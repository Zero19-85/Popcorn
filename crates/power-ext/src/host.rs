//! Host functions: the only way out of the sandbox.
//!
//! An extension imports functions of module `aetherion` by name; the
//! signature must match the table below exactly, or the module is refused
//! at load ([`crate::LoadError::UnknownImport`]). Each function belongs to a
//! [`Class`]; whether an extension may call a class is a capability
//! decision (`Object::ExtHost` in the kernel) made by [`Host::allowed`]
//! **before every call**, so revoking the capability stops calls at once. A
//! call that is not allowed traps the invocation with
//! [`crate::Trap::HostDenied`]; the host function does not run.
//!
//! | name     | signature            | class       | does                                   |
//! |----------|----------------------|-------------|----------------------------------------|
//! | `log`    | `(ptr i32, len i32)` | `LOG`       | kernel log line (at most 256 bytes)     |
//! | `now_ns` | `() -> i64`          | `CLOCK`     | monotonic nanoseconds                   |
//! | `emit`   | `(kind i32, v i64) -> i32` | `TELEMETRY` | telemetry record (1 kept, 0 dropped) |
//! | `random` | `() -> i64`          | `RANDOM`    | random bits                             |

use core::ops::BitOr;

use crate::{FuncType, ValType};

/// A set of host-function classes (bits of `Object::ExtHost`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Class(pub u64);

impl Class {
    /// Nothing.
    pub const NONE: Class = Class(0);
    /// `log`.
    pub const LOG: Class = Class(1 << 0);
    /// `now_ns`.
    pub const CLOCK: Class = Class(1 << 1);
    /// `emit`.
    pub const TELEMETRY: Class = Class(1 << 2);
    /// `random`.
    pub const RANDOM: Class = Class(1 << 3);
    /// Every class.
    pub const ALL: Class = Class(0xf);

    /// Every bit of `other` is set.
    pub const fn contains(self, other: Class) -> bool {
        self.0 & other.0 == other.0
    }

    /// Bits in both.
    pub const fn and(self, other: Class) -> Class {
        Class(self.0 & other.0)
    }
}

impl BitOr for Class {
    type Output = Class;
    fn bitor(self, rhs: Class) -> Class {
        Class(self.0 | rhs.0)
    }
}

/// A host function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostFn {
    /// `log(ptr, len)`.
    Log,
    /// `now_ns() -> i64`.
    NowNs,
    /// `emit(kind, value) -> i32`.
    Emit,
    /// `random() -> i64`.
    Random,
}

/// Longest `log` message (longer ones are truncated).
pub const LOG_MAX: usize = 256;

const I32: ValType = ValType::I32;
const I64: ValType = ValType::I64;

impl HostFn {
    /// Every host function.
    pub const ALL: [HostFn; 4] = [HostFn::Log, HostFn::NowNs, HostFn::Emit, HostFn::Random];

    /// Import name.
    pub const fn name(self) -> &'static str {
        match self {
            HostFn::Log => "log",
            HostFn::NowNs => "now_ns",
            HostFn::Emit => "emit",
            HostFn::Random => "random",
        }
    }

    /// The host function named `name` in module `aetherion`.
    pub fn by_name(name: &str) -> Option<HostFn> {
        Self::ALL.into_iter().find(|h| h.name() == name)
    }

    /// Its class.
    pub const fn class(self) -> Class {
        match self {
            HostFn::Log => Class::LOG,
            HostFn::NowNs => Class::CLOCK,
            HostFn::Emit => Class::TELEMETRY,
            HostFn::Random => Class::RANDOM,
        }
    }

    /// (parameters, results).
    pub const fn signature(self) -> (&'static [ValType], &'static [ValType]) {
        match self {
            HostFn::Log => (&[I32, I32], &[]),
            HostFn::NowNs => (&[], &[I64]),
            HostFn::Emit => (&[I32, I64], &[I32]),
            HostFn::Random => (&[], &[I64]),
        }
    }

    /// `ty` is exactly this function's signature.
    pub fn signature_matches(self, ty: &FuncType) -> bool {
        let (p, r) = self.signature();
        ty.params == p && ty.results == r
    }
}

/// What the embedder provides to running extensions.
pub trait Host {
    /// Extension `ext` runs next (hooks run several extensions with one
    /// host). The default ignores it.
    fn select(&mut self, _ext: u64) {}
    /// May the extension being run call functions of `class` right now?
    /// Asked before every host call.
    fn allowed(&mut self, class: Class) -> bool;
    /// A log message (already bounds-checked, at most [`LOG_MAX`] bytes).
    fn log(&mut self, msg: &[u8]);
    /// Monotonic nanoseconds.
    fn now_ns(&mut self) -> u64;
    /// A telemetry record; `false` if it was dropped (buffer full).
    fn emit(&mut self, kind: u32, value: u64) -> bool;
    /// Random bits.
    fn random(&mut self) -> u64;
}

/// A host that allows nothing (for modules that import nothing).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHost;

impl Host for NoHost {
    fn allowed(&mut self, _class: Class) -> bool {
        false
    }
    fn log(&mut self, _msg: &[u8]) {}
    fn now_ns(&mut self) -> u64 {
        0
    }
    fn emit(&mut self, _kind: u32, _value: u64) -> bool {
        false
    }
    fn random(&mut self) -> u64 {
        0
    }
}
