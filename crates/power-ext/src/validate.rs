//! Function-body validation and compilation.
//!
//! The algorithm is the one in the WebAssembly specification's validation
//! appendix: an operand stack of types (with "unknown" for the polymorphic
//! stack after an unconditional branch) and a control stack of frames, each
//! remembering the operand height at its start and the types it takes and
//! produces. Every instruction pops what it consumes, so an instruction
//! that would pop below its block's start is **stack underflow** and any
//! type disagreement is a **type mismatch**: both refuse the module.
//!
//! While validating, the body is lowered to [`Op`]s. Structured control
//! flow becomes jumps: a branch to a `loop` jumps back to its first op, a
//! branch to a `block`/`if` (or the function) is patched to the op after its
//! `end`. Because operand heights are static in reachable code, each branch
//! also carries how many values it keeps (the label's arity) and how many it
//! discards beneath them.

use alloc::vec;
use alloc::vec::Vec;

use crate::exec::Op;
use crate::module::{Func, Module, Target};
use crate::reader::{Reader, malformed};
use crate::{FuncType, Invalid, Limits, LoadError, ValType};

const I32: ValType = ValType::I32;
const I64: ValType = ValType::I64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Func,
    Block,
    Loop,
    If,
    Else,
}

#[derive(Clone, Copy, Debug)]
enum Fixup {
    Op(u32),
    Table(u32, u32),
}

struct Ctrl {
    kind: Kind,
    params: Vec<ValType>,
    results: Vec<ValType>,
    height: usize,
    unreachable: bool,
    /// First op of a loop (its branch target).
    start: u32,
    /// Forward branches to patch with the op index after `end`.
    fixups: Vec<Fixup>,
    /// The `If` op to patch with the start of `else` (or `end`).
    if_op: Option<u32>,
}

impl Ctrl {
    fn label(&self) -> &[ValType] {
        if self.kind == Kind::Loop { &self.params } else { &self.results }
    }
}

struct V<'m> {
    m: &'m Module,
    declared: &'m [u32],
    func: u32,
    at: usize,
    locals: Vec<ValType>,
    stack: Vec<Option<ValType>>,
    ctrls: Vec<Ctrl>,
    code: Vec<Op>,
    tables: Vec<Vec<Target>>,
    max_height: usize,
    nesting: usize,
}

/// Natural alignment (log2 bytes) of a load or store, and the value type.
pub(crate) fn mem_access(op: u8) -> Option<(u32, ValType)> {
    Some(match op {
        0x28 | 0x36 => (2, I32),
        0x29 | 0x37 => (3, I64),
        0x2c | 0x2d | 0x3a => (0, I32),
        0x2e | 0x2f | 0x3b => (1, I32),
        0x30 | 0x31 | 0x3c => (0, I64),
        0x32 | 0x33 | 0x3d => (1, I64),
        0x34 | 0x35 | 0x3e => (2, I64),
        _ => return None,
    })
}

/// Operand and result types of a numeric opcode of the subset.
fn numeric(op: u8) -> Option<(&'static [ValType], ValType)> {
    Some(match op {
        0x45 => (&[I32], I32),
        0x46..=0x4f => (&[I32, I32], I32),
        0x50 => (&[I64], I32),
        0x51..=0x5a => (&[I64, I64], I32),
        0x67..=0x69 => (&[I32], I32),
        0x6a..=0x78 => (&[I32, I32], I32),
        0x79..=0x7b => (&[I64], I64),
        0x7c..=0x8a => (&[I64, I64], I64),
        0xa7 => (&[I64], I32),
        0xac | 0xad => (&[I32], I64),
        0xc0 | 0xc1 => (&[I32], I32),
        0xc2..=0xc4 => (&[I64], I64),
        _ => return None,
    })
}

impl V<'_> {
    fn err(&self, why: Invalid) -> LoadError {
        LoadError::Invalid { func: self.func, at: self.at, why }
    }

    fn push(&mut self, t: Option<ValType>) {
        self.stack.push(t);
        self.max_height = self.max_height.max(self.stack.len());
    }

    fn push_vals(&mut self, ts: &[ValType]) {
        for &t in ts {
            self.push(Some(t));
        }
    }

    fn pop(&mut self) -> Result<Option<ValType>, LoadError> {
        let c = self.ctrls.last().expect("a frame");
        if self.stack.len() == c.height {
            if c.unreachable {
                return Ok(None);
            }
            return Err(self.err(Invalid::StackUnderflow));
        }
        Ok(self.stack.pop().expect("above the frame"))
    }

    fn pop_expect(&mut self, t: ValType) -> Result<Option<ValType>, LoadError> {
        match self.pop()? {
            Some(x) if x != t => Err(self.err(Invalid::TypeMismatch)),
            Some(x) => Ok(Some(x)),
            None => Ok(Some(t)),
        }
    }

    fn pop_vals(&mut self, ts: &[ValType]) -> Result<Vec<Option<ValType>>, LoadError> {
        let mut out = vec![None; ts.len()];
        for (i, &t) in ts.iter().enumerate().rev() {
            out[i] = self.pop_expect(t)?;
        }
        Ok(out)
    }

    fn push_ctrl(&mut self, kind: Kind, ty: FuncType, if_op: Option<u32>) -> Result<(), LoadError> {
        if self.ctrls.len() >= self.nesting {
            return Err(LoadError::Limit("block nesting"));
        }
        let height = self.stack.len();
        let start = self.code.len() as u32;
        self.push_vals(&ty.params);
        self.ctrls.push(Ctrl {
            kind,
            params: ty.params,
            results: ty.results,
            height,
            unreachable: false,
            start,
            fixups: Vec::new(),
            if_op,
        });
        Ok(())
    }

    fn pop_ctrl(&mut self) -> Result<Ctrl, LoadError> {
        let results = self.ctrls.last().expect("a frame").results.clone();
        self.pop_vals(&results)?;
        let c = self.ctrls.last().expect("a frame");
        if self.stack.len() != c.height {
            return Err(self.err(Invalid::ExtraValues));
        }
        Ok(self.ctrls.pop().expect("a frame"))
    }

    fn set_unreachable(&mut self) {
        let c = self.ctrls.last_mut().expect("a frame");
        self.stack.truncate(c.height);
        c.unreachable = true;
    }

    /// The frame `depth` labels out, and a target for a branch to it from
    /// the current height (`to` is a placeholder for forward branches).
    fn target(&self, depth: u32) -> Result<(usize, Target), LoadError> {
        let n = self.ctrls.len();
        if depth as usize >= n {
            return Err(self.err(Invalid::BadLabel));
        }
        let idx = n - 1 - depth as usize;
        let c = &self.ctrls[idx];
        let keep = c.label().len();
        // Exact in reachable code; dead code never runs, so any value does.
        let drop = self.stack.len().saturating_sub(c.height + keep);
        let to = if c.kind == Kind::Loop { c.start } else { 0 };
        Ok((idx, Target { to, drop: drop as u32, keep: keep as u32 }))
    }

    fn fixup(&mut self, idx: usize, f: Fixup) {
        if self.ctrls[idx].kind != Kind::Loop {
            self.ctrls[idx].fixups.push(f);
        }
    }

    fn emit(&mut self, op: Op) -> u32 {
        self.code.push(op);
        (self.code.len() - 1) as u32
    }

    fn patch(&mut self, f: Fixup, to: u32) {
        match f {
            Fixup::Op(i) => match &mut self.code[i as usize] {
                Op::Br(t) | Op::BrIf(t) => t.to = to,
                Op::Jump { to: x } => *x = to,
                other => unreachable!("fixup on {other:?}"),
            },
            Fixup::Table(t, e) => self.tables[t as usize][e as usize].to = to,
        }
    }

    fn block_type(&mut self, r: &mut Reader<'_>) -> Result<FuncType, LoadError> {
        let at = r.at();
        match r.peek()? {
            0x40 => {
                r.byte()?;
                Ok(FuncType::default())
            }
            0x7f | 0x7e | 0x7d | 0x7c | 0x7b | 0x70 | 0x6f => {
                let t = r.valtype()?;
                Ok(FuncType { params: Vec::new(), results: vec![t] })
            }
            _ => {
                let i = r.s33()?;
                if i < 0 {
                    return Err(malformed(at, "bad block type"));
                }
                self.m.types().get(i as usize).cloned().ok_or(self.err(Invalid::BadType))
            }
        }
    }

    fn memarg(&mut self, r: &mut Reader<'_>, natural: u32) -> Result<u32, LoadError> {
        let align = r.u32()?;
        let offset = r.u32()?;
        if align > natural {
            return Err(self.err(Invalid::BadAlignment));
        }
        if self.m.memory().is_none() {
            return Err(self.err(Invalid::NoMemory));
        }
        Ok(offset)
    }

    fn need_memory(&self) -> Result<(), LoadError> {
        if self.m.memory().is_none() { Err(self.err(Invalid::NoMemory)) } else { Ok(()) }
    }

    fn reserved_zero(&self, r: &mut Reader<'_>) -> Result<(), LoadError> {
        let at = r.at();
        if r.byte()? != 0 {
            return Err(malformed(at, "reserved byte is not zero"));
        }
        Ok(())
    }

    /// Validate and compile the instruction sequence of the body.
    fn body(&mut self, r: &mut Reader<'_>) -> Result<(), LoadError> {
        loop {
            self.at = r.at();
            if r.is_empty() {
                return Err(malformed(self.at, "function body without its end"));
            }
            let op = r.byte()?;
            match op {
                0x00 => {
                    self.emit(Op::Unreachable);
                    self.set_unreachable();
                }
                0x01 => {}
                0x02 | 0x03 => {
                    let ty = self.block_type(r)?;
                    self.pop_vals(&ty.params)?;
                    self.push_ctrl(if op == 0x02 { Kind::Block } else { Kind::Loop }, ty, None)?;
                }
                0x04 => {
                    let ty = self.block_type(r)?;
                    self.pop_expect(I32)?;
                    self.pop_vals(&ty.params)?;
                    let i = self.emit(Op::If { to: 0 });
                    self.push_ctrl(Kind::If, ty, Some(i))?;
                }
                0x05 => {
                    if self.ctrls.last().map(|c| c.kind) != Some(Kind::If) {
                        return Err(self.err(Invalid::BadNesting));
                    }
                    let results = self.ctrls.last().expect("if").results.clone();
                    self.pop_vals(&results)?;
                    if self.stack.len() != self.ctrls.last().expect("if").height {
                        return Err(self.err(Invalid::ExtraValues));
                    }
                    let j = self.emit(Op::Jump { to: 0 });
                    let else_start = self.code.len() as u32;
                    let c = self.ctrls.last_mut().expect("if");
                    c.fixups.push(Fixup::Op(j));
                    let if_op = c.if_op.take().expect("if op");
                    c.kind = Kind::Else;
                    c.unreachable = false;
                    let params = c.params.clone();
                    if let Op::If { to } = &mut self.code[if_op as usize] {
                        *to = else_start;
                    }
                    self.push_vals(&params);
                }
                0x0b => {
                    let c = self.pop_ctrl()?;
                    if c.kind == Kind::If && c.params != c.results {
                        // `if` without `else` passes its parameters through.
                        return Err(self.err(Invalid::TypeMismatch));
                    }
                    if c.kind == Kind::Func {
                        let ret = self.code.len() as u32;
                        for f in c.fixups {
                            self.patch(f, ret);
                        }
                        self.emit(Op::Return);
                        if !r.is_empty() {
                            return Err(malformed(r.at(), "code after the function's end"));
                        }
                        return Ok(());
                    }
                    let end = self.code.len() as u32;
                    if let Some(i) = c.if_op
                        && let Op::If { to } = &mut self.code[i as usize]
                    {
                        *to = end;
                    }
                    for f in c.fixups {
                        self.patch(f, end);
                    }
                    self.push_vals(&c.results);
                }
                0x0c => {
                    let l = r.u32()?;
                    let (idx, t) = self.target(l)?;
                    let label = self.ctrls[idx].label().to_vec();
                    self.pop_vals(&label)?;
                    let i = self.emit(Op::Br(t));
                    self.fixup(idx, Fixup::Op(i));
                    self.set_unreachable();
                }
                0x0d => {
                    let l = r.u32()?;
                    self.pop_expect(I32)?;
                    let (idx, t) = self.target(l)?;
                    let label = self.ctrls[idx].label().to_vec();
                    let vals = self.pop_vals(&label)?;
                    for v in vals {
                        self.push(v);
                    }
                    let i = self.emit(Op::BrIf(t));
                    self.fixup(idx, Fixup::Op(i));
                }
                0x0e => {
                    let n = r.len(1 << 16, "br_table entries")?;
                    let mut labels = Vec::with_capacity(n + 1);
                    for _ in 0..=n {
                        labels.push(r.u32()?);
                    }
                    self.pop_expect(I32)?;
                    let default = *labels.last().expect("default");
                    let (didx, _) = self.target(default)?;
                    let arity = self.ctrls[didx].label().len();
                    let table = self.tables.len() as u32;
                    let mut targets = Vec::with_capacity(labels.len());
                    let mut fixups = Vec::new();
                    for (e, &l) in labels.iter().enumerate() {
                        let (idx, t) = self.target(l)?;
                        let label = self.ctrls[idx].label().to_vec();
                        if label.len() != arity {
                            return Err(self.err(Invalid::BranchArity));
                        }
                        let vals = self.pop_vals(&label)?;
                        for v in vals {
                            self.push(v);
                        }
                        targets.push(t);
                        fixups.push((idx, Fixup::Table(table, e as u32)));
                    }
                    self.tables.push(targets);
                    for (idx, f) in fixups {
                        self.fixup(idx, f);
                    }
                    let label = self.ctrls[didx].label().to_vec();
                    self.pop_vals(&label)?;
                    self.emit(Op::BrTable { table });
                    self.set_unreachable();
                }
                0x0f => {
                    let results = self.ctrls[0].results.clone();
                    self.pop_vals(&results)?;
                    self.emit(Op::Return);
                    self.set_unreachable();
                }
                0x10 => {
                    let f = r.u32()?;
                    let ty = self.m.func_type_of(f, self.declared).cloned().ok_or(self.err(Invalid::BadFunction))?;
                    self.pop_vals(&ty.params)?;
                    self.push_vals(&ty.results);
                    self.emit(Op::Call { func: f });
                }
                0x11 => return Err(LoadError::Unsupported { at: self.at, what: "call_indirect" }),
                0x12 | 0x13 => return Err(LoadError::Unsupported { at: self.at, what: "tail calls" }),
                0x1a => {
                    self.pop()?;
                    self.emit(Op::Drop);
                }
                0x1b => {
                    self.pop_expect(I32)?;
                    let a = self.pop()?;
                    let b = self.pop()?;
                    if let (Some(x), Some(y)) = (a, b)
                        && x != y
                    {
                        return Err(self.err(Invalid::TypeMismatch));
                    }
                    self.push(a.or(b));
                    self.emit(Op::Select);
                }
                0x1c => {
                    if r.u32()? != 1 {
                        return Err(self.err(Invalid::TypeMismatch));
                    }
                    let t = r.valtype()?;
                    self.pop_expect(I32)?;
                    self.pop_expect(t)?;
                    self.pop_expect(t)?;
                    self.push(Some(t));
                    self.emit(Op::Select);
                }
                0x20..=0x22 => {
                    let x = r.u32()?;
                    let t = *self.locals.get(x as usize).ok_or(self.err(Invalid::BadLocal))?;
                    match op {
                        0x20 => {
                            self.push(Some(t));
                            self.emit(Op::LocalGet(x));
                        }
                        0x21 => {
                            self.pop_expect(t)?;
                            self.emit(Op::LocalSet(x));
                        }
                        _ => {
                            self.pop_expect(t)?;
                            self.push(Some(t));
                            self.emit(Op::LocalTee(x));
                        }
                    }
                }
                0x23 | 0x24 => {
                    let x = r.u32()?;
                    let g = *self.m.global(x).ok_or(self.err(Invalid::BadGlobal))?;
                    if op == 0x23 {
                        self.push(Some(g.ty));
                        self.emit(Op::GlobalGet(x));
                    } else {
                        if !g.mutable {
                            return Err(self.err(Invalid::ImmutableGlobal));
                        }
                        self.pop_expect(g.ty)?;
                        self.emit(Op::GlobalSet(x));
                    }
                }
                0x25 | 0x26 => return Err(LoadError::Unsupported { at: self.at, what: "tables" }),
                0x2a | 0x2b | 0x38 | 0x39 => {
                    return Err(LoadError::Unsupported { at: self.at, what: "floating point" });
                }
                0x28..=0x35 => {
                    let (natural, t) = mem_access(op).expect("load");
                    let offset = self.memarg(r, natural)?;
                    self.pop_expect(I32)?;
                    self.push(Some(t));
                    self.emit(Op::Load { op, offset });
                }
                0x36..=0x3e => {
                    let (natural, t) = mem_access(op).expect("store");
                    let offset = self.memarg(r, natural)?;
                    self.pop_expect(t)?;
                    self.pop_expect(I32)?;
                    self.emit(Op::Store { op, offset });
                }
                0x3f | 0x40 => {
                    self.reserved_zero(r)?;
                    self.need_memory()?;
                    if op == 0x3f {
                        self.push(Some(I32));
                        self.emit(Op::MemorySize);
                    } else {
                        self.pop_expect(I32)?;
                        self.push(Some(I32));
                        self.emit(Op::MemoryGrow);
                    }
                }
                0x41 => {
                    let v = r.i32()?;
                    self.push(Some(I32));
                    self.emit(Op::Const(u64::from(v as u32)));
                }
                0x42 => {
                    let v = r.i64()?;
                    self.push(Some(I64));
                    self.emit(Op::Const(v as u64));
                }
                0x43 | 0x44 | 0x5b..=0x66 | 0x8b..=0xa6 | 0xa8..=0xab | 0xae..=0xbf => {
                    return Err(LoadError::Unsupported { at: self.at, what: "floating point" });
                }
                0x45..=0xc4 => {
                    let (args, res) = numeric(op).ok_or(malformed(self.at, "unknown opcode"))?;
                    self.pop_vals(args)?;
                    self.push(Some(res));
                    self.emit(Op::Num(op));
                }
                0xd0..=0xd6 => return Err(LoadError::Unsupported { at: self.at, what: "reference types" }),
                0xfc => match r.u32()? {
                    10 => {
                        self.reserved_zero(r)?;
                        self.reserved_zero(r)?;
                        self.need_memory()?;
                        self.pop_vals(&[I32, I32, I32])?;
                        self.emit(Op::MemoryCopy);
                    }
                    11 => {
                        self.reserved_zero(r)?;
                        self.need_memory()?;
                        self.pop_vals(&[I32, I32, I32])?;
                        self.emit(Op::MemoryFill);
                    }
                    0..=7 => return Err(LoadError::Unsupported { at: self.at, what: "floating point" }),
                    8 | 9 => return Err(LoadError::Unsupported { at: self.at, what: "passive data segments" }),
                    12..=17 => return Err(LoadError::Unsupported { at: self.at, what: "tables" }),
                    _ => return Err(malformed(self.at, "unknown opcode")),
                },
                0xfd => return Err(LoadError::Unsupported { at: self.at, what: "SIMD" }),
                0xfe => return Err(LoadError::Unsupported { at: self.at, what: "threads" }),
                _ => return Err(malformed(self.at, "unknown opcode")),
            }
        }
    }
}

/// Validate and compile the body of function `index` (type `ty`).
pub(crate) fn function(
    m: &Module,
    declared: &[u32],
    index: u32,
    ty: u32,
    r: &mut Reader<'_>,
    limits: &Limits,
) -> Result<Func, LoadError> {
    let fty = m.types().get(ty as usize).cloned().ok_or(LoadError::Invalid {
        func: index,
        at: r.at(),
        why: Invalid::BadType,
    })?;
    let mut locals = fty.params.clone();
    let groups = r.len(limits.locals, "locals")?;
    for _ in 0..groups {
        let n = r.u32()? as usize;
        let t = r.valtype()?;
        if locals.len() + n > limits.locals {
            return Err(LoadError::Limit("locals"));
        }
        locals.extend(core::iter::repeat_n(t, n));
    }
    if locals.len() > limits.locals {
        return Err(LoadError::Limit("locals"));
    }
    let params = fty.params.len() as u32;
    let results = fty.results.len() as u32;
    let nlocals = locals.len() as u32 - params;
    let mut v = V {
        m,
        declared,
        func: index,
        at: r.at(),
        locals,
        stack: Vec::new(),
        ctrls: Vec::new(),
        code: Vec::new(),
        tables: Vec::new(),
        max_height: 0,
        nesting: limits.nesting,
    };
    // The function body is a block taking nothing (the parameters are
    // locals) and producing the results.
    v.push_ctrl(Kind::Func, FuncType { params: Vec::new(), results: fty.results }, None)?;
    v.body(r)?;
    Ok(Func { ty, params, locals: nlocals, results, code: v.code, tables: v.tables, max_height: v.max_height as u32 })
}
