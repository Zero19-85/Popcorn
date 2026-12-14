//! The fuel-metered interpreter.
//!
//! * **State is data.** An [`Execution`] holds the value stack (locals and
//!   operands of every frame) and the call frames; the interpreter is a loop
//!   over [`Op`]s, never Rust recursion, so wasm recursion depth is bounded
//!   by [`Limits::call_depth`](crate::Limits) and cannot touch the kernel
//!   stack.
//! * **Fuel.** Every op costs one unit; `call` two; `memory.grow` 64 per
//!   page; `memory.copy` / `memory.fill` one per 64 bytes on top. When an
//!   op's cost exceeds what is left, the invocation traps with
//!   [`Trap::OutOfFuel`] before running it: the same program with the same
//!   inputs and fuel traps at the same op every time.
//! * **Slices.** [`Instance::run`] stops after `slice` units with
//!   [`Status::Paused`] and continues where it stopped on the next call, so
//!   an embedder can yield the CPU between slices.
//! * **Bounds.** Every linear-memory access computes `address + offset +
//!   size` in `u64` and traps with [`Trap::MemoryOutOfBounds`] past the end;
//!   the value stack and the call depth are checked at every call (a callee's
//!   locals plus its validated maximum operand height must fit).

use alloc::vec;
use alloc::vec::Vec;

use crate::host::{Class, Host, HostFn, LOG_MAX};
use crate::module::{Module, Target};
use crate::{Limits, LoadError, WASM_PAGE};

/// A compiled instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Trap.
    Unreachable,
    /// Unconditional branch.
    Br(Target),
    /// Branch if the popped `i32` is non-zero.
    BrIf(Target),
    /// Branch through table `table` of the function.
    BrTable {
        /// Table index.
        table: u32,
    },
    /// Pop an `i32`; if zero, jump to `to` (the `else` or past the `end`).
    If {
        /// Op index.
        to: u32,
    },
    /// Jump (the end of a `then` arm).
    Jump {
        /// Op index.
        to: u32,
    },
    /// Return from the function (its results are on top).
    Return,
    /// Call function `func` (imports first: a host function).
    Call {
        /// Function index.
        func: u32,
    },
    /// Discard the top value.
    Drop,
    /// `select`.
    Select,
    /// `local.get`.
    LocalGet(u32),
    /// `local.set`.
    LocalSet(u32),
    /// `local.tee`.
    LocalTee(u32),
    /// `global.get`.
    GlobalGet(u32),
    /// `global.set`.
    GlobalSet(u32),
    /// A load (`op` is the Wasm opcode).
    Load {
        /// Opcode.
        op: u8,
        /// Static offset.
        offset: u32,
    },
    /// A store.
    Store {
        /// Opcode.
        op: u8,
        /// Static offset.
        offset: u32,
    },
    /// `memory.size`.
    MemorySize,
    /// `memory.grow`.
    MemoryGrow,
    /// `memory.copy`.
    MemoryCopy,
    /// `memory.fill`.
    MemoryFill,
    /// Push a constant (an `i32` zero-extended).
    Const(u64),
    /// A numeric opcode (`0x45..=0xc4`).
    Num(u8),
}

/// Why an invocation stopped abnormally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trap {
    /// `unreachable` ran.
    Unreachable,
    /// The fuel ran out.
    OutOfFuel,
    /// A linear-memory access (or an input copy) past the end of memory.
    MemoryOutOfBounds,
    /// Integer division or remainder by zero.
    DivideByZero,
    /// `INT_MIN / -1`.
    IntegerOverflow,
    /// Calls nested deeper than the limit.
    CallStackExhausted,
    /// Locals and operands of all frames exceed the value-stack limit.
    ValueStackExhausted,
    /// A host function of this class was called without authority.
    HostDenied(Class),
    /// The function was called with arguments that do not fit its type.
    BadArguments,
}

impl Trap {
    /// Stable code (audit records).
    pub fn code(self) -> u64 {
        match self {
            Trap::Unreachable => 1,
            Trap::OutOfFuel => 2,
            Trap::MemoryOutOfBounds => 3,
            Trap::DivideByZero => 4,
            Trap::IntegerOverflow => 5,
            Trap::CallStackExhausted => 6,
            Trap::ValueStackExhausted => 7,
            Trap::HostDenied(_) => 8,
            Trap::BadArguments => 9,
        }
    }

    /// The errno a bus client sees.
    pub fn errno(self) -> i64 {
        match self {
            Trap::Unreachable => 131,        // ENOTRECOVERABLE
            Trap::OutOfFuel => 62,           // ETIME
            Trap::MemoryOutOfBounds => 14,   // EFAULT
            Trap::DivideByZero => 33,        // EDOM
            Trap::IntegerOverflow => 75,     // EOVERFLOW
            Trap::CallStackExhausted => 40,  // ELOOP
            Trap::ValueStackExhausted => 12, // ENOMEM
            Trap::HostDenied(_) => 1,        // EPERM
            Trap::BadArguments => 22,        // EINVAL
        }
    }
}

/// Fuel of one invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fuel {
    remaining: u64,
    used: u64,
}

impl Fuel {
    /// `n` units.
    pub const fn new(n: u64) -> Self {
        Self { remaining: n, used: 0 }
    }
    /// Units left.
    pub fn remaining(&self) -> u64 {
        self.remaining
    }
    /// Units spent.
    pub fn used(&self) -> u64 {
        self.used
    }
    fn charge(&mut self, n: u64) -> Result<(), Trap> {
        if n > self.remaining {
            return Err(Trap::OutOfFuel);
        }
        self.remaining -= n;
        self.used += n;
        Ok(())
    }
}

/// How a slice of execution ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// The function returned these values (`i32`s zero-extended).
    Done(Vec<u64>),
    /// The slice is used up; call [`Instance::run`] again to continue.
    Paused,
}

#[derive(Clone, Copy, Debug)]
struct Frame {
    /// Defined-function index (imports excluded).
    func: u32,
    pc: u32,
    /// Stack index of local 0.
    base: u32,
}

/// One invocation in progress.
#[derive(Debug, Default)]
pub struct Execution {
    stack: Vec<u64>,
    frames: Vec<Frame>,
    results: usize,
    done: bool,
}

impl Execution {
    /// Frames on the call stack.
    pub fn depth(&self) -> usize {
        self.frames.len()
    }
}

/// A module with its memory and globals.
#[derive(Clone, Debug)]
pub struct Instance {
    module: Module,
    memory: Vec<u8>,
    max_pages: u32,
    globals: Vec<u64>,
    limits: Limits,
}

fn mask(v: u64, i32: bool) -> u64 {
    if i32 { v & 0xffff_ffff } else { v }
}

impl Instance {
    /// Allocate the memory, apply data segments and initialise globals. The
    /// start function, if any, is *not* run: see [`Instance::start_function`].
    pub fn new(module: Module, limits: &Limits) -> Result<Instance, LoadError> {
        let (pages, max) = module.memory().map_or((0, 0), |m| (m.min, m.max));
        let mut memory = vec![0u8; pages as usize * WASM_PAGE];
        for (off, bytes) in &module.data {
            let end = *off as usize + bytes.len();
            if end > memory.len() {
                return Err(LoadError::DataOutOfBounds);
            }
            memory[*off as usize..end].copy_from_slice(bytes);
        }
        let globals = module.globals.iter().map(|g| g.init).collect();
        Ok(Instance { module, memory, max_pages: max, globals, limits: *limits })
    }

    /// The module.
    pub fn module(&self) -> &Module {
        &self.module
    }

    /// Bytes of linear memory.
    pub fn memory_len(&self) -> usize {
        self.memory.len()
    }

    /// Copy out of linear memory; `false` if out of bounds.
    pub fn read(&self, off: u64, out: &mut [u8]) -> bool {
        match off.checked_add(out.len() as u64) {
            Some(end) if end <= self.memory.len() as u64 => {
                out.copy_from_slice(&self.memory[off as usize..end as usize]);
                true
            }
            _ => false,
        }
    }

    /// Copy into linear memory; `false` (nothing written) if out of bounds.
    pub fn write(&mut self, off: u64, data: &[u8]) -> bool {
        match off.checked_add(data.len() as u64) {
            Some(end) if end <= self.memory.len() as u64 => {
                self.memory[off as usize..end as usize].copy_from_slice(data);
                true
            }
            _ => false,
        }
    }

    /// Value of global `i`.
    pub fn global(&self, i: u32) -> Option<u64> {
        self.globals.get(i as usize).copied()
    }

    /// The start function's index, if the module has one.
    pub fn start_function(&self) -> Option<u32> {
        self.module.start
    }

    /// Begin calling function `func` with `args` (one per parameter; `i32`
    /// arguments are truncated). Host functions cannot be called directly.
    pub fn start(&self, func: u32, args: &[u64]) -> Result<Execution, Trap> {
        let imports = self.module.imports.len() as u32;
        let ty = self.module.func_type(func).ok_or(Trap::BadArguments)?;
        if func < imports || args.len() != ty.params.len() {
            return Err(Trap::BadArguments);
        }
        let mut ex = Execution { results: ty.results.len(), ..Execution::default() };
        let stack: Vec<u64> = args.iter().zip(&ty.params).map(|(&a, &t)| mask(a, t == crate::ValType::I32)).collect();
        ex.stack = stack;
        self.enter(&mut ex, func - imports, 0)?;
        Ok(ex)
    }

    /// Push a frame for defined function `f` whose arguments are the top of
    /// the stack.
    fn enter(&self, ex: &mut Execution, f: u32, return_pc: u32) -> Result<(), Trap> {
        let func = &self.module.funcs[f as usize];
        if ex.frames.len() >= self.limits.call_depth {
            return Err(Trap::CallStackExhausted);
        }
        let base = ex.stack.len() - func.params as usize;
        let need = base + func.params as usize + func.locals as usize + func.max_height as usize;
        if need > self.limits.value_stack {
            return Err(Trap::ValueStackExhausted);
        }
        if let Some(top) = ex.frames.last_mut() {
            top.pc = return_pc;
        }
        ex.stack.resize(base + (func.params + func.locals) as usize, 0);
        ex.frames.push(Frame { func: f, pc: 0, base: base as u32 });
        Ok(())
    }

    /// Run `ex` for at most `slice` fuel units (and at most what `fuel`
    /// holds). A trap ends the execution for good.
    pub fn run(
        &mut self,
        ex: &mut Execution,
        fuel: &mut Fuel,
        slice: u64,
        host: &mut dyn Host,
    ) -> Result<Status, Trap> {
        if ex.done || ex.frames.is_empty() {
            return Err(Trap::BadArguments);
        }
        let r = self.exec(ex, fuel, slice, host);
        if !matches!(r, Ok(Status::Paused)) {
            ex.done = true;
        }
        r
    }

    /// Run to completion (no pauses).
    pub fn invoke(&mut self, func: u32, args: &[u64], fuel: &mut Fuel, host: &mut dyn Host) -> Result<Vec<u64>, Trap> {
        let mut ex = self.start(func, args)?;
        match self.run(&mut ex, fuel, u64::MAX, host)? {
            Status::Done(v) => Ok(v),
            Status::Paused => unreachable!("an unbounded slice never pauses"),
        }
    }

    fn exec(&mut self, ex: &mut Execution, fuel: &mut Fuel, slice: u64, host: &mut dyn Host) -> Result<Status, Trap> {
        let imports = self.module.imports.len() as u32;
        let mut budget = slice;
        let top = *ex.frames.last().expect("a frame");
        let (mut fi, mut pc, mut base) = (top.func, top.pc, top.base as usize);
        let stack = &mut ex.stack;
        loop {
            if budget == 0 {
                ex.frames.last_mut().expect("a frame").pc = pc;
                return Ok(Status::Paused);
            }
            let func = &self.module.funcs[fi as usize];
            let op = func.code[pc as usize];
            pc += 1;
            let cost = match op {
                Op::Call { .. } => 2,
                _ => 1,
            };
            fuel.charge(cost)?;
            budget = budget.saturating_sub(cost);
            match op {
                Op::Unreachable => return Err(Trap::Unreachable),
                Op::Br(t) => {
                    branch(stack, t);
                    pc = t.to;
                }
                Op::BrIf(t) => {
                    if stack.pop().expect("validated") as u32 != 0 {
                        branch(stack, t);
                        pc = t.to;
                    }
                }
                Op::BrTable { table } => {
                    let i = stack.pop().expect("validated") as u32 as usize;
                    let tab = &func.tables[table as usize];
                    let t = tab[i.min(tab.len() - 1)];
                    branch(stack, t);
                    pc = t.to;
                }
                Op::If { to } => {
                    if stack.pop().expect("validated") as u32 == 0 {
                        pc = to;
                    }
                }
                Op::Jump { to } => pc = to,
                Op::Return => {
                    let n = func.results as usize;
                    let len = stack.len();
                    stack.copy_within(len - n..len, base);
                    stack.truncate(base + n);
                    ex.frames.pop();
                    match ex.frames.last() {
                        None => {
                            debug_assert_eq!(stack.len(), ex.results);
                            return Ok(Status::Done(core::mem::take(stack)));
                        }
                        Some(f) => {
                            (fi, pc, base) = (f.func, f.pc, f.base as usize);
                        }
                    }
                }
                Op::Call { func: callee } => {
                    if callee < imports {
                        let h = self.module.imports[callee as usize].host;
                        host_call(h, stack, &self.memory, host)?;
                    } else {
                        let saved = ex.frames.len();
                        // `enter` needs the execution: reborrow around it.
                        let f = callee - imports;
                        let cf = &self.module.funcs[f as usize];
                        if saved >= self.limits.call_depth {
                            return Err(Trap::CallStackExhausted);
                        }
                        let nb = stack.len() - cf.params as usize;
                        let need = nb + (cf.params + cf.locals + cf.max_height) as usize;
                        if need > self.limits.value_stack {
                            return Err(Trap::ValueStackExhausted);
                        }
                        ex.frames.last_mut().expect("caller").pc = pc;
                        stack.resize(nb + (cf.params + cf.locals) as usize, 0);
                        ex.frames.push(Frame { func: f, pc: 0, base: nb as u32 });
                        (fi, pc, base) = (f, 0, nb);
                    }
                }
                Op::Drop => {
                    stack.pop();
                }
                Op::Select => {
                    let c = stack.pop().expect("validated") as u32;
                    let b = stack.pop().expect("validated");
                    let a = stack.last_mut().expect("validated");
                    if c == 0 {
                        *a = b;
                    }
                }
                Op::LocalGet(i) => stack.push(stack[base + i as usize]),
                Op::LocalSet(i) => {
                    let v = stack.pop().expect("validated");
                    stack[base + i as usize] = v;
                }
                Op::LocalTee(i) => {
                    let v = *stack.last().expect("validated");
                    stack[base + i as usize] = v;
                }
                Op::GlobalGet(i) => stack.push(self.globals[i as usize]),
                Op::GlobalSet(i) => self.globals[i as usize] = stack.pop().expect("validated"),
                Op::Load { op, offset } => {
                    let addr = stack.pop().expect("validated") as u32;
                    let v = load(&self.memory, op, u64::from(addr) + u64::from(offset))?;
                    stack.push(v);
                }
                Op::Store { op, offset } => {
                    let v = stack.pop().expect("validated");
                    let addr = stack.pop().expect("validated") as u32;
                    store(&mut self.memory, op, u64::from(addr) + u64::from(offset), v)?;
                }
                Op::MemorySize => stack.push((self.memory.len() / WASM_PAGE) as u64),
                Op::MemoryGrow => {
                    let n = stack.pop().expect("validated") as u32;
                    let old = (self.memory.len() / WASM_PAGE) as u32;
                    let ok = u64::from(old) + u64::from(n) <= u64::from(self.max_pages);
                    if ok {
                        fuel.charge(64 * u64::from(n))?;
                        budget = budget.saturating_sub(64 * u64::from(n));
                        self.memory.resize((old + n) as usize * WASM_PAGE, 0);
                        stack.push(u64::from(old));
                    } else {
                        stack.push(u64::from(u32::MAX));
                    }
                }
                Op::MemoryCopy => {
                    let n = u64::from(stack.pop().expect("validated") as u32);
                    let src = u64::from(stack.pop().expect("validated") as u32);
                    let dst = u64::from(stack.pop().expect("validated") as u32);
                    let len = self.memory.len() as u64;
                    if src + n > len || dst + n > len {
                        return Err(Trap::MemoryOutOfBounds);
                    }
                    fuel.charge(n / 64)?;
                    budget = budget.saturating_sub(n / 64);
                    self.memory.copy_within(src as usize..(src + n) as usize, dst as usize);
                }
                Op::MemoryFill => {
                    let n = u64::from(stack.pop().expect("validated") as u32);
                    let val = stack.pop().expect("validated") as u8;
                    let dst = u64::from(stack.pop().expect("validated") as u32);
                    if dst + n > self.memory.len() as u64 {
                        return Err(Trap::MemoryOutOfBounds);
                    }
                    fuel.charge(n / 64)?;
                    budget = budget.saturating_sub(n / 64);
                    self.memory[dst as usize..(dst + n) as usize].fill(val);
                }
                Op::Const(v) => stack.push(v),
                Op::Num(code) => numeric(code, stack)?,
            }
        }
    }
}

/// Keep the top `keep` values, discard the `drop` beneath them.
fn branch(stack: &mut Vec<u64>, t: Target) {
    if t.drop > 0 {
        let len = stack.len();
        let keep = t.keep as usize;
        stack.copy_within(len - keep..len, len - keep - t.drop as usize);
        stack.truncate(len - t.drop as usize);
    }
}

fn bounds(memory: &[u8], ea: u64, size: u64) -> Result<usize, Trap> {
    match ea.checked_add(size) {
        Some(end) if end <= memory.len() as u64 => Ok(ea as usize),
        _ => Err(Trap::MemoryOutOfBounds),
    }
}

fn load(memory: &[u8], op: u8, ea: u64) -> Result<u64, Trap> {
    let size: u64 = match op {
        0x29 => 8,
        0x28 | 0x34 | 0x35 => 4,
        0x2e | 0x2f | 0x32 | 0x33 => 2,
        _ => 1,
    };
    let at = bounds(memory, ea, size)?;
    let mut b = [0u8; 8];
    b[..size as usize].copy_from_slice(&memory[at..at + size as usize]);
    let raw = u64::from_le_bytes(b);
    Ok(match op {
        0x28 | 0x29 | 0x2d | 0x2f | 0x31 | 0x33 | 0x35 => raw,
        0x2c => u64::from(raw as u8 as i8 as i32 as u32),
        0x2e => u64::from(raw as u16 as i16 as i32 as u32),
        0x30 => raw as u8 as i8 as i64 as u64,
        0x32 => raw as u16 as i16 as i64 as u64,
        0x34 => raw as u32 as i32 as i64 as u64,
        _ => unreachable!("validated load {op:#x}"),
    })
}

fn store(memory: &mut [u8], op: u8, ea: u64, v: u64) -> Result<(), Trap> {
    let size: u64 = match op {
        0x37 => 8,
        0x36 | 0x3e => 4,
        0x3b | 0x3d => 2,
        _ => 1,
    };
    let at = bounds(memory, ea, size)?;
    memory[at..at + size as usize].copy_from_slice(&v.to_le_bytes()[..size as usize]);
    Ok(())
}

fn host_call(h: HostFn, stack: &mut Vec<u64>, memory: &[u8], host: &mut dyn Host) -> Result<(), Trap> {
    if !host.allowed(h.class()) {
        return Err(Trap::HostDenied(h.class()));
    }
    match h {
        HostFn::Log => {
            let len = u64::from(stack.pop().expect("validated") as u32);
            let ptr = u64::from(stack.pop().expect("validated") as u32);
            let at = bounds(memory, ptr, len)?;
            let n = (len as usize).min(LOG_MAX);
            host.log(&memory[at..at + n]);
        }
        HostFn::NowNs => stack.push(host.now_ns()),
        HostFn::Emit => {
            let value = stack.pop().expect("validated");
            let kind = stack.pop().expect("validated") as u32;
            stack.push(u64::from(host.emit(kind, value)));
        }
        HostFn::Random => stack.push(host.random()),
    }
    Ok(())
}

fn numeric(op: u8, s: &mut Vec<u64>) -> Result<(), Trap> {
    let b32 = |v: bool| u64::from(v);
    match op {
        0x45 => {
            let a = s.pop().expect("validated") as u32;
            s.push(b32(a == 0));
        }
        0x46..=0x4f => {
            let b = s.pop().expect("validated") as u32;
            let a = s.pop().expect("validated") as u32;
            let (sa, sb) = (a as i32, b as i32);
            s.push(b32(match op {
                0x46 => a == b,
                0x47 => a != b,
                0x48 => sa < sb,
                0x49 => a < b,
                0x4a => sa > sb,
                0x4b => a > b,
                0x4c => sa <= sb,
                0x4d => a <= b,
                0x4e => sa >= sb,
                _ => a >= b,
            }));
        }
        0x50 => {
            let a = s.pop().expect("validated");
            s.push(b32(a == 0));
        }
        0x51..=0x5a => {
            let b = s.pop().expect("validated");
            let a = s.pop().expect("validated");
            let (sa, sb) = (a as i64, b as i64);
            s.push(b32(match op {
                0x51 => a == b,
                0x52 => a != b,
                0x53 => sa < sb,
                0x54 => a < b,
                0x55 => sa > sb,
                0x56 => a > b,
                0x57 => sa <= sb,
                0x58 => a <= b,
                0x59 => sa >= sb,
                _ => a >= b,
            }));
        }
        0x67..=0x69 => {
            let a = s.pop().expect("validated") as u32;
            s.push(u64::from(match op {
                0x67 => a.leading_zeros(),
                0x68 => a.trailing_zeros(),
                _ => a.count_ones(),
            }));
        }
        0x6a..=0x78 => {
            let b = s.pop().expect("validated") as u32;
            let a = s.pop().expect("validated") as u32;
            let (sa, sb) = (a as i32, b as i32);
            let r: u32 = match op {
                0x6a => a.wrapping_add(b),
                0x6b => a.wrapping_sub(b),
                0x6c => a.wrapping_mul(b),
                0x6d => {
                    if sb == 0 {
                        return Err(Trap::DivideByZero);
                    }
                    if sa == i32::MIN && sb == -1 {
                        return Err(Trap::IntegerOverflow);
                    }
                    (sa / sb) as u32
                }
                0x6e => a.checked_div(b).ok_or(Trap::DivideByZero)?,
                0x6f => {
                    if sb == 0 {
                        return Err(Trap::DivideByZero);
                    }
                    sa.wrapping_rem(sb) as u32
                }
                0x70 => a.checked_rem(b).ok_or(Trap::DivideByZero)?,
                0x71 => a & b,
                0x72 => a | b,
                0x73 => a ^ b,
                0x74 => a.wrapping_shl(b),
                0x75 => sa.wrapping_shr(b) as u32,
                0x76 => a.wrapping_shr(b),
                0x77 => a.rotate_left(b % 32),
                _ => a.rotate_right(b % 32),
            };
            s.push(u64::from(r));
        }
        0x79..=0x7b => {
            let a = s.pop().expect("validated");
            s.push(u64::from(match op {
                0x79 => a.leading_zeros(),
                0x7a => a.trailing_zeros(),
                _ => a.count_ones(),
            }));
        }
        0x7c..=0x8a => {
            let b = s.pop().expect("validated");
            let a = s.pop().expect("validated");
            let (sa, sb) = (a as i64, b as i64);
            let r: u64 = match op {
                0x7c => a.wrapping_add(b),
                0x7d => a.wrapping_sub(b),
                0x7e => a.wrapping_mul(b),
                0x7f => {
                    if sb == 0 {
                        return Err(Trap::DivideByZero);
                    }
                    if sa == i64::MIN && sb == -1 {
                        return Err(Trap::IntegerOverflow);
                    }
                    (sa / sb) as u64
                }
                0x80 => a.checked_div(b).ok_or(Trap::DivideByZero)?,
                0x81 => {
                    if sb == 0 {
                        return Err(Trap::DivideByZero);
                    }
                    sa.wrapping_rem(sb) as u64
                }
                0x82 => a.checked_rem(b).ok_or(Trap::DivideByZero)?,
                0x83 => a & b,
                0x84 => a | b,
                0x85 => a ^ b,
                0x86 => a.wrapping_shl(b as u32),
                0x87 => sa.wrapping_shr(b as u32) as u64,
                0x88 => a.wrapping_shr(b as u32),
                0x89 => a.rotate_left((b % 64) as u32),
                _ => a.rotate_right((b % 64) as u32),
            };
            s.push(r);
        }
        0xa7 => {
            let a = s.pop().expect("validated");
            s.push(a & 0xffff_ffff);
        }
        0xac => {
            let a = s.pop().expect("validated") as u32;
            s.push(a as i32 as i64 as u64);
        }
        0xad => {
            let a = s.pop().expect("validated") as u32;
            s.push(u64::from(a));
        }
        0xc0 | 0xc1 => {
            let a = s.pop().expect("validated") as u32;
            let r = if op == 0xc0 { a as u8 as i8 as i32 } else { a as u16 as i16 as i32 };
            s.push(u64::from(r as u32));
        }
        0xc2..=0xc4 => {
            let a = s.pop().expect("validated");
            s.push(match op {
                0xc2 => a as u8 as i8 as i64 as u64,
                0xc3 => a as u16 as i16 as i64 as u64,
                _ => a as u32 as i32 as i64 as u64,
            });
        }
        _ => unreachable!("validated numeric op {op:#x}"),
    }
    Ok(())
}
