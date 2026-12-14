//! Aetherion sandboxed kernel extensions.
//!
//! Hot-loadable code (packet / event filters, telemetry hooks) runs in Ring 0
//! as **WebAssembly**, never as native code:
//!
//! * **Verifier** ([`module`]): a binary module is parsed and every function
//!   body is type-checked with the standard operand-stack / control-stack
//!   algorithm before anything runs. Malformed bytes, unknown opcodes, stack
//!   underflow, type mismatches, bad indices, branches to missing labels and
//!   everything outside the supported subset are refused with a
//!   [`LoadError`]. The subset is the integer core: `i32`/`i64`, structured
//!   control flow (`block`/`loop`/`if`/`br`/`br_if`/`br_table`, multi-value
//!   block types), calls, locals, globals, one linear memory with every load
//!   and store width, `memory.size`/`grow`/`copy`/`fill`. No floats (the
//!   kernel is soft-float and float NaN bits are not deterministic), no
//!   tables or `call_indirect`, no SIMD, threads or reference types.
//! * **Compiler**: validation also lowers each body to a flat array of
//!   [`exec::Op`]s with precomputed branch targets and stack adjustments, so
//!   the interpreter never searches for an `end`.
//! * **Interpreter** ([`exec`]): explicit value and call stacks (no Rust
//!   recursion: deep wasm recursion cannot overflow a kernel stack), every
//!   linear-memory access bounds-checked as `u64` arithmetic, integer traps
//!   (division by zero, overflow) as Wasm specifies, bounded value and call
//!   stacks. **Fuel**: every executed instruction costs fuel (bulk memory
//!   operations and `memory.grow` cost proportionally); an invocation that
//!   runs out traps with [`exec::Trap::OutOfFuel`] at exactly the same
//!   instruction every time. Execution is **resumable**: the kernel runs an
//!   invocation in slices and lets the scheduler run between them, so even an
//!   infinite loop neither hangs nor monopolises a CPU before its fuel ends.
//! * **Host functions** ([`host`]): an extension can only import functions of
//!   module `aetherion` from a fixed table, each in a [`host::Class`]. Which
//!   classes it may call is decided by a capability (`Object::ExtHost`) and
//!   re-checked through [`host::Host::allowed`] on **every** call: a call
//!   without authority traps with [`exec::Trap::HostDenied`].
//! * **Runtime** ([`runtime`]): loaded extensions with their instances,
//!   per-extension fuel limits, event hooks (filter verdicts fail closed,
//!   telemetry fails open) and counters.
//! * **Intents** ([`service`]): `ext.load`, `ext.invoke`, `ext.unload` on
//!   `dominion-bus`, gated by `Object::ExtRuntime` / `Object::Extension` /
//!   `Object::ExtHost` capabilities and audited in the caller's chain.
//! * [`build`] assembles modules (tests, self-tests and tools have no Wasm
//!   toolchain in the kernel workspace).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod build;
pub mod exec;
pub mod host;
pub mod module;
mod reader;
pub mod runtime;
pub mod service;
#[cfg(test)]
mod tests;
mod validate;

pub use exec::{Execution, Fuel, Instance, Status, Trap};
pub use module::Module;
pub use runtime::{Hook, HookReport, Runtime, Verdict};

use alloc::vec::Vec;

/// A value type of the supported subset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValType {
    /// 32-bit integer.
    I32,
    /// 64-bit integer.
    I64,
}

impl ValType {
    /// Binary encoding.
    pub const fn code(self) -> u8 {
        match self {
            ValType::I32 => 0x7f,
            ValType::I64 => 0x7e,
        }
    }
}

/// A function signature.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct FuncType {
    /// Parameters.
    pub params: Vec<ValType>,
    /// Results.
    pub results: Vec<ValType>,
}

/// Why a validation failed inside a function body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// An instruction needed more operands than the block has.
    StackUnderflow,
    /// An operand had the wrong type.
    TypeMismatch,
    /// A block ended with extra values on its stack.
    ExtraValues,
    /// A branch names a label that does not exist.
    BadLabel,
    /// A local index out of range.
    BadLocal,
    /// A global index out of range.
    BadGlobal,
    /// `global.set` of an immutable global.
    ImmutableGlobal,
    /// A function index out of range.
    BadFunction,
    /// A type index out of range.
    BadType,
    /// A memory instruction without a memory.
    NoMemory,
    /// A memory access alignment larger than its natural alignment.
    BadAlignment,
    /// `else` outside an `if`, or `end` / the body's end mismatched.
    BadNesting,
    /// `br_table` targets with different arities.
    BranchArity,
}

/// Why a module was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// Not a well-formed binary (bad magic, truncated, bad LEB128, bad
    /// section order or size, ...). `at` is the byte offset.
    Malformed {
        /// Byte offset.
        at: usize,
        /// What was wrong.
        what: &'static str,
    },
    /// Well-formed but outside the supported subset (floats, tables, ...).
    Unsupported {
        /// Byte offset.
        at: usize,
        /// The feature.
        what: &'static str,
    },
    /// A function body failed validation.
    Invalid {
        /// Function index (imports included).
        func: u32,
        /// Byte offset of the instruction.
        at: usize,
        /// The rule broken.
        why: Invalid,
    },
    /// A policy limit was exceeded (module size, functions, locals, memory
    /// pages, data, ...).
    Limit(&'static str),
    /// An import is not a known host function of module `aetherion`, or its
    /// signature differs from the host function's.
    UnknownImport,
    /// A data segment does not fit the memory.
    DataOutOfBounds,
    /// The start function trapped while instantiating.
    StartTrapped(exec::Trap),
}

impl LoadError {
    /// The errno a bus client sees (`ENOEXEC` for anything about the module
    /// itself, `E2BIG` for limits).
    pub fn errno(self) -> i64 {
        match self {
            LoadError::Limit(_) => 7,
            _ => 8,
        }
    }
}

/// Policy limits for loading and running modules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of one module binary.
    pub module_bytes: usize,
    /// Type entries.
    pub types: usize,
    /// Functions (imports included).
    pub funcs: usize,
    /// Locals of one function (parameters included).
    pub locals: usize,
    /// Bytes of one function body.
    pub body_bytes: usize,
    /// Nesting depth of blocks in one function.
    pub nesting: usize,
    /// Globals.
    pub globals: usize,
    /// Exports.
    pub exports: usize,
    /// Linear-memory pages (64 KiB each), declared maximum included.
    pub memory_pages: u32,
    /// Total bytes of data segments.
    pub data_bytes: usize,
    /// Value-stack slots of one invocation (locals + operands, all frames).
    pub value_stack: usize,
    /// Call depth of one invocation.
    pub call_depth: usize,
}

impl Limits {
    /// The kernel's defaults: 64 KiB modules, 1 MiB of linear memory.
    pub const DEFAULT: Limits = Limits {
        module_bytes: 64 << 10,
        types: 256,
        funcs: 1024,
        locals: 1024,
        body_bytes: 64 << 10,
        nesting: 256,
        globals: 256,
        exports: 256,
        memory_pages: 16,
        data_bytes: 256 << 10,
        value_stack: 16 << 10,
        call_depth: 128,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Linear-memory page size.
pub const WASM_PAGE: usize = 64 << 10;
