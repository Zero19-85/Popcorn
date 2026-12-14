//! A small WebAssembly assembler: builds module binaries from code written
//! with [`Code`]'s instruction methods. Used by tests and by the kernel's
//! self-test (the kernel workspace has no Wasm toolchain). It emits exactly
//! what it is told, invalid code included, so tests can also build modules
//! the verifier must refuse.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ValType;

/// Opcodes of the subset.
#[allow(missing_docs)]
pub mod op {
    pub const I32_EQZ: u8 = 0x45;
    pub const I32_EQ: u8 = 0x46;
    pub const I32_NE: u8 = 0x47;
    pub const I32_LT_S: u8 = 0x48;
    pub const I32_LT_U: u8 = 0x49;
    pub const I32_GT_S: u8 = 0x4a;
    pub const I32_GT_U: u8 = 0x4b;
    pub const I32_LE_U: u8 = 0x4d;
    pub const I32_GE_U: u8 = 0x4f;
    pub const I64_EQZ: u8 = 0x50;
    pub const I64_EQ: u8 = 0x51;
    pub const I64_LT_U: u8 = 0x54;
    pub const I32_CLZ: u8 = 0x67;
    pub const I32_POPCNT: u8 = 0x69;
    pub const I32_ADD: u8 = 0x6a;
    pub const I32_SUB: u8 = 0x6b;
    pub const I32_MUL: u8 = 0x6c;
    pub const I32_DIV_S: u8 = 0x6d;
    pub const I32_DIV_U: u8 = 0x6e;
    pub const I32_REM_S: u8 = 0x6f;
    pub const I32_REM_U: u8 = 0x70;
    pub const I32_AND: u8 = 0x71;
    pub const I32_OR: u8 = 0x72;
    pub const I32_XOR: u8 = 0x73;
    pub const I32_SHL: u8 = 0x74;
    pub const I32_SHR_S: u8 = 0x75;
    pub const I32_SHR_U: u8 = 0x76;
    pub const I32_ROTL: u8 = 0x77;
    pub const I64_ADD: u8 = 0x7c;
    pub const I64_SUB: u8 = 0x7d;
    pub const I64_MUL: u8 = 0x7e;
    pub const I64_DIV_S: u8 = 0x7f;
    pub const I64_REM_U: u8 = 0x82;
    pub const I64_AND: u8 = 0x83;
    pub const I64_XOR: u8 = 0x85;
    pub const I64_SHL: u8 = 0x86;
    pub const I64_SHR_U: u8 = 0x88;
    pub const I64_ROTL: u8 = 0x89;
    pub const I32_WRAP_I64: u8 = 0xa7;
    pub const I64_EXTEND_I32_S: u8 = 0xac;
    pub const I64_EXTEND_I32_U: u8 = 0xad;
    pub const I32_EXTEND8_S: u8 = 0xc0;
    pub const I64_EXTEND32_S: u8 = 0xc4;
    pub const I32_LOAD: u8 = 0x28;
    pub const I64_LOAD: u8 = 0x29;
    pub const I32_LOAD8_S: u8 = 0x2c;
    pub const I32_LOAD8_U: u8 = 0x2d;
    pub const I32_LOAD16_U: u8 = 0x2f;
    pub const I64_LOAD32_S: u8 = 0x34;
    pub const I32_STORE: u8 = 0x36;
    pub const I64_STORE: u8 = 0x37;
    pub const I32_STORE8: u8 = 0x3a;
    pub const I32_STORE16: u8 = 0x3b;
    pub const F32_ADD: u8 = 0x92;
}

fn uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn sleb(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0);
        if done {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn name(out: &mut Vec<u8>, s: &str) {
    uleb(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

/// A block type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bt {
    /// No values.
    Empty,
    /// One result.
    Val(ValType),
    /// A type index (parameters and results).
    Type(u32),
}

/// An instruction sequence (a function body without its locals).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Code(pub Vec<u8>);

#[allow(missing_docs)]
impl Code {
    pub fn new() -> Self {
        Self(Vec::new())
    }
    fn bt(mut self, bt: Bt) -> Self {
        match bt {
            Bt::Empty => self.0.push(0x40),
            Bt::Val(t) => self.0.push(t.code()),
            Bt::Type(i) => sleb(&mut self.0, i64::from(i)),
        }
        self
    }
    fn idx(mut self, op: u8, i: u32) -> Self {
        self.0.push(op);
        uleb(&mut self.0, u64::from(i));
        self
    }
    pub fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }
    pub fn op(mut self, op: u8) -> Self {
        self.0.push(op);
        self
    }
    pub fn unreachable(self) -> Self {
        self.op(0x00)
    }
    pub fn nop(self) -> Self {
        self.op(0x01)
    }
    pub fn block(self, bt: Bt) -> Self {
        self.op(0x02).bt(bt)
    }
    pub fn loop_(self, bt: Bt) -> Self {
        self.op(0x03).bt(bt)
    }
    pub fn if_(self, bt: Bt) -> Self {
        self.op(0x04).bt(bt)
    }
    pub fn else_(self) -> Self {
        self.op(0x05)
    }
    pub fn end(self) -> Self {
        self.op(0x0b)
    }
    pub fn br(self, l: u32) -> Self {
        self.idx(0x0c, l)
    }
    pub fn br_if(self, l: u32) -> Self {
        self.idx(0x0d, l)
    }
    pub fn br_table(mut self, labels: &[u32], default: u32) -> Self {
        self.0.push(0x0e);
        uleb(&mut self.0, labels.len() as u64);
        for &l in labels {
            uleb(&mut self.0, u64::from(l));
        }
        uleb(&mut self.0, u64::from(default));
        self
    }
    pub fn return_(self) -> Self {
        self.op(0x0f)
    }
    pub fn call(self, f: u32) -> Self {
        self.idx(0x10, f)
    }
    pub fn drop(self) -> Self {
        self.op(0x1a)
    }
    pub fn select(self) -> Self {
        self.op(0x1b)
    }
    pub fn local_get(self, i: u32) -> Self {
        self.idx(0x20, i)
    }
    pub fn local_set(self, i: u32) -> Self {
        self.idx(0x21, i)
    }
    pub fn local_tee(self, i: u32) -> Self {
        self.idx(0x22, i)
    }
    pub fn global_get(self, i: u32) -> Self {
        self.idx(0x23, i)
    }
    pub fn global_set(self, i: u32) -> Self {
        self.idx(0x24, i)
    }
    pub fn i32_const(mut self, v: i32) -> Self {
        self.0.push(0x41);
        sleb(&mut self.0, i64::from(v));
        self
    }
    pub fn i64_const(mut self, v: i64) -> Self {
        self.0.push(0x42);
        sleb(&mut self.0, v);
        self
    }
    /// A load or store with alignment `align` (log2) and `offset`.
    pub fn mem(mut self, op: u8, align: u32, offset: u32) -> Self {
        self.0.push(op);
        uleb(&mut self.0, u64::from(align));
        uleb(&mut self.0, u64::from(offset));
        self
    }
    pub fn memory_size(self) -> Self {
        self.raw(&[0x3f, 0x00])
    }
    pub fn memory_grow(self) -> Self {
        self.raw(&[0x40, 0x00])
    }
    pub fn memory_copy(self) -> Self {
        self.raw(&[0xfc, 10, 0, 0])
    }
    pub fn memory_fill(self) -> Self {
        self.raw(&[0xfc, 11, 0])
    }
}

struct Func {
    ty: u32,
    /// `None`: `code` is the whole body, locals vector included.
    locals: Option<Vec<(u32, ValType)>>,
    code: Vec<u8>,
}

/// A module under construction.
#[derive(Default)]
pub struct ModuleBuilder {
    types: Vec<(Vec<ValType>, Vec<ValType>)>,
    imports: Vec<(String, String, u32)>,
    funcs: Vec<Func>,
    memory: Option<(u32, Option<u32>)>,
    globals: Vec<(ValType, bool, i64)>,
    exports: Vec<(String, u8, u32)>,
    start: Option<u32>,
    data: Vec<(u32, Vec<u8>)>,
}

impl core::fmt::Debug for ModuleBuilder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ModuleBuilder({} types, {} functions)", self.types.len(), self.funcs.len())
    }
}

impl ModuleBuilder {
    /// An empty module.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add (or reuse) a function type; its index.
    pub fn ty(&mut self, params: &[ValType], results: &[ValType]) -> u32 {
        let t = (params.to_vec(), results.to_vec());
        if let Some(i) = self.types.iter().position(|x| *x == t) {
            return i as u32;
        }
        self.types.push(t);
        (self.types.len() - 1) as u32
    }

    /// Import a function (call before adding functions); its index.
    pub fn import(&mut self, module: &str, field: &str, params: &[ValType], results: &[ValType]) -> u32 {
        assert!(self.funcs.is_empty(), "imports come before functions");
        let ty = self.ty(params, results);
        self.imports.push((module.into(), field.into(), ty));
        (self.imports.len() - 1) as u32
    }

    /// Add a function; its index (imports included). The body gets its
    /// final `end` here.
    pub fn func(&mut self, params: &[ValType], results: &[ValType], locals: &[(u32, ValType)], code: Code) -> u32 {
        let ty = self.ty(params, results);
        let mut c = code.0;
        c.push(0x0b);
        self.funcs.push(Func { ty, locals: Some(locals.to_vec()), code: c });
        (self.imports.len() + self.funcs.len() - 1) as u32
    }

    /// Add a function whose body bytes (locals vector included, no `end`
    /// appended) are used exactly as given: for malformed-module tests.
    pub fn func_raw(&mut self, params: &[ValType], results: &[ValType], body: &[u8]) -> u32 {
        let ty = self.ty(params, results);
        self.funcs.push(Func { ty, locals: None, code: body.to_vec() });
        (self.imports.len() + self.funcs.len() - 1) as u32
    }

    /// One memory of `min` pages (and at most `max`).
    pub fn memory(&mut self, min: u32, max: Option<u32>) -> &mut Self {
        self.memory = Some((min, max));
        self
    }

    /// A global; its index.
    pub fn global(&mut self, ty: ValType, mutable: bool, init: i64) -> u32 {
        self.globals.push((ty, mutable, init));
        (self.globals.len() - 1) as u32
    }

    /// Export function `f` as `name`.
    pub fn export_func(&mut self, name: &str, f: u32) -> &mut Self {
        self.exports.push((name.into(), 0, f));
        self
    }

    /// Export the memory as `name`.
    pub fn export_memory(&mut self, name: &str) -> &mut Self {
        self.exports.push((name.into(), 2, 0));
        self
    }

    /// Export global `g` as `name`.
    pub fn export_global(&mut self, name: &str, g: u32) -> &mut Self {
        self.exports.push((name.into(), 3, g));
        self
    }

    /// Run function `f` at instantiation.
    pub fn start(&mut self, f: u32) -> &mut Self {
        self.start = Some(f);
        self
    }

    /// An active data segment at `offset`.
    pub fn data(&mut self, offset: u32, bytes: &[u8]) -> &mut Self {
        self.data.push((offset, bytes.to_vec()));
        self
    }

    /// The binary.
    pub fn build(&self) -> Vec<u8> {
        let mut out = Vec::from(&b"\0asm\x01\0\0\0"[..]);
        let mut section = |id: u8, body: Vec<u8>| {
            out.push(id);
            uleb(&mut out, body.len() as u64);
            out.extend_from_slice(&body);
        };
        if !self.types.is_empty() {
            let mut b = Vec::new();
            uleb(&mut b, self.types.len() as u64);
            for (p, r) in &self.types {
                b.push(0x60);
                uleb(&mut b, p.len() as u64);
                b.extend(p.iter().map(|t| t.code()));
                uleb(&mut b, r.len() as u64);
                b.extend(r.iter().map(|t| t.code()));
            }
            section(1, b);
        }
        if !self.imports.is_empty() {
            let mut b = Vec::new();
            uleb(&mut b, self.imports.len() as u64);
            for (m, f, t) in &self.imports {
                name(&mut b, m);
                name(&mut b, f);
                b.push(0);
                uleb(&mut b, u64::from(*t));
            }
            section(2, b);
        }
        if !self.funcs.is_empty() {
            let mut b = Vec::new();
            uleb(&mut b, self.funcs.len() as u64);
            for f in &self.funcs {
                uleb(&mut b, u64::from(f.ty));
            }
            section(3, b);
        }
        if let Some((min, max)) = self.memory {
            let mut b = alloc::vec![1];
            match max {
                None => {
                    b.push(0);
                    uleb(&mut b, u64::from(min));
                }
                Some(m) => {
                    b.push(1);
                    uleb(&mut b, u64::from(min));
                    uleb(&mut b, u64::from(m));
                }
            }
            section(5, b);
        }
        if !self.globals.is_empty() {
            let mut b = Vec::new();
            uleb(&mut b, self.globals.len() as u64);
            for &(t, m, v) in &self.globals {
                b.push(t.code());
                b.push(u8::from(m));
                b.push(if t == ValType::I32 { 0x41 } else { 0x42 });
                sleb(&mut b, v);
                b.push(0x0b);
            }
            section(6, b);
        }
        if !self.exports.is_empty() {
            let mut b = Vec::new();
            uleb(&mut b, self.exports.len() as u64);
            for (n, k, i) in &self.exports {
                name(&mut b, n);
                b.push(*k);
                uleb(&mut b, u64::from(*i));
            }
            section(7, b);
        }
        if let Some(s) = self.start {
            let mut b = Vec::new();
            uleb(&mut b, u64::from(s));
            section(8, b);
        }
        if !self.funcs.is_empty() {
            let mut b = Vec::new();
            uleb(&mut b, self.funcs.len() as u64);
            for f in &self.funcs {
                let mut body = Vec::new();
                if let Some(locals) = &f.locals {
                    uleb(&mut body, locals.len() as u64);
                    for &(n, t) in locals {
                        uleb(&mut body, u64::from(n));
                        body.push(t.code());
                    }
                }
                body.extend_from_slice(&f.code);
                uleb(&mut b, body.len() as u64);
                b.extend_from_slice(&body);
            }
            section(10, b);
        }
        if !self.data.is_empty() {
            let mut b = Vec::new();
            uleb(&mut b, self.data.len() as u64);
            for (off, bytes) in &self.data {
                b.push(0);
                b.push(0x41);
                sleb(&mut b, i64::from(*off as i32));
                b.push(0x0b);
                uleb(&mut b, bytes.len() as u64);
                b.extend_from_slice(bytes);
            }
            section(11, b);
        }
        out
    }
}

/// Ready-made modules for tests and self-tests.
pub mod samples {
    use super::*;
    use crate::ValType::{I32, I64};

    /// A packet filter: exports memory, `input` (= 0x100) and
    /// `filter(ptr, len) -> i32` that drops (0) packets shorter than 4
    /// bytes or whose first byte is `0xbd`, and packets whose 16-bit
    /// big-endian "port" at bytes 2..4 is in `blocked` (a sorted list baked
    /// into the module's data); passes (1) everything else. Also exports
    /// `count() -> i32`: packets dropped so far (a mutable global).
    pub fn packet_filter(blocked: &[u16]) -> Vec<u8> {
        let mut m = ModuleBuilder::new();
        m.memory(1, Some(1)).export_memory("memory");
        let input = m.global(I32, false, 0x100);
        let dropped = m.global(I32, true, 0);
        m.export_global("input", input);
        // The block list at 0x10: count (u32) then u16 entries.
        let mut table = Vec::new();
        table.extend_from_slice(&(blocked.len() as u32).to_le_bytes());
        for p in blocked {
            table.extend_from_slice(&p.to_le_bytes());
        }
        m.data(0x10, &table);
        // locals: 0 ptr, 1 len, 2 port, 3 i
        let drop_it =
            Code::new().global_get(dropped).i32_const(1).op(op::I32_ADD).global_set(dropped).i32_const(0).return_();
        let code = Code::new()
            // too short?
            .local_get(1)
            .i32_const(4)
            .op(op::I32_LT_U)
            .if_(Bt::Empty)
            .raw(&drop_it.0)
            .end()
            // first byte 0xbd?
            .local_get(0)
            .mem(op::I32_LOAD8_U, 0, 0)
            .i32_const(0xbd)
            .op(op::I32_EQ)
            .if_(Bt::Empty)
            .raw(&drop_it.0)
            .end()
            // port = mem[ptr+2] << 8 | mem[ptr+3]
            .local_get(0)
            .mem(op::I32_LOAD8_U, 0, 2)
            .i32_const(8)
            .op(op::I32_SHL)
            .local_get(0)
            .mem(op::I32_LOAD8_U, 0, 3)
            .op(op::I32_OR)
            .local_set(2)
            // for i in 0..count: if table[i] == port: drop
            .block(Bt::Empty)
            .loop_(Bt::Empty)
            .local_get(3)
            .i32_const(0x10)
            .mem(op::I32_LOAD, 2, 0)
            .op(op::I32_GE_U)
            .br_if(1)
            .local_get(3)
            .i32_const(1)
            .op(op::I32_SHL)
            .mem(op::I32_LOAD16_U, 1, 0x14)
            .local_get(2)
            .op(op::I32_EQ)
            .if_(Bt::Empty)
            .raw(&drop_it.0)
            .end()
            .local_get(3)
            .i32_const(1)
            .op(op::I32_ADD)
            .local_set(3)
            .br(0)
            .end()
            .end()
            .i32_const(1);
        let f = m.func(&[I32, I32], &[I32], &[(2, I32)], code);
        m.export_func("filter", f);
        let count = m.func(&[], &[I32], &[], Code::new().global_get(dropped));
        m.export_func("count", count);
        m.build()
    }

    /// `spin() -> i32`: an infinite loop (traps only by running out of fuel).
    pub fn infinite_loop() -> Vec<u8> {
        let mut m = ModuleBuilder::new();
        let code = Code::new().loop_(Bt::Empty).br(0).end().i32_const(0);
        let f = m.func(&[], &[I32], &[], code);
        m.export_func("spin", f);
        m.build()
    }

    /// `fib(n: i64) -> i64`, recursive (calls, i64 arithmetic).
    pub fn fib() -> Vec<u8> {
        let mut m = ModuleBuilder::new();
        let code = Code::new()
            .local_get(0)
            .i64_const(2)
            .op(op::I64_LT_U)
            .if_(Bt::Val(I64))
            .local_get(0)
            .else_()
            .local_get(0)
            .i64_const(1)
            .op(op::I64_SUB)
            .call(0)
            .local_get(0)
            .i64_const(2)
            .op(op::I64_SUB)
            .call(0)
            .op(op::I64_ADD)
            .end();
        let f = m.func(&[I64], &[I64], &[], code);
        m.export_func("fib", f);
        m.build()
    }

    /// A telemetry extension importing `aetherion.emit` and `aetherion.log`:
    /// `observe(ptr, len) -> i32` emits (kind 1, len) and logs the event's
    /// first byte as text; `log_hello() -> i32` logs "hello".
    pub fn telemetry() -> Vec<u8> {
        let mut m = ModuleBuilder::new();
        let log = m.import("aetherion", "log", &[I32, I32], &[]);
        let emit = m.import("aetherion", "emit", &[I32, I64], &[I32]);
        m.memory(1, Some(1)).export_memory("memory");
        m.data(0, b"hello");
        let observe = Code::new()
            .i32_const(1)
            .local_get(1)
            .op(op::I64_EXTEND_I32_U)
            .call(emit)
            .drop()
            .local_get(0)
            .i32_const(1)
            .call(log)
            .i32_const(1);
        let f = m.func(&[I32, I32], &[I32], &[], observe);
        m.export_func("observe", f);
        let hello = Code::new().i32_const(0).i32_const(5).call(log).i32_const(0);
        let g = m.func(&[], &[I32], &[], hello);
        m.export_func("log_hello", g);
        m.build()
    }
}
