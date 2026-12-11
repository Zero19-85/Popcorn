//! "Borg" speculative soft-start (safe Rust only).
//!
//! When a Windows program calls a symbol the native dispatcher
//! (`popcorn-win32-rs`) does not have, the call raises a structured
//! `MissingSymbol` trap instead of crashing. This crate decides what happens
//! next, in four stages:
//!
//! 1. **Speculative sandbox wrap** ([`Engine::missing`]): the calling thread
//!    is already paused (blocked in the call). The process is checkpointed
//!    (`popcorn-snap` memory image + a PopcornFS copy-on-write snapshot of
//!    its working directory) and an `adapt.missing_symbol` intent goes out
//!    on the bus to an authorized shim provider (an agent holding READ on
//!    that intent). The notice carries only the DLL, symbol, signature hint
//!    and a case number: never the process, its paths or its memory.
//! 2. **Shim registration** (`adapt.install_shim`, [`service`]): the
//!    provider hands in a shim, a fuel-metered `popcorn-ext` WebAssembly
//!    module (no imports at all) or the name of a registered safe-Rust
//!    handler ([`NativeShim`]), plus signature test vectors. The shim must
//!    pass every vector in a fresh instance before it is bound; then it is
//!    bound to the missing symbol for that process only and the process
//!    resumes, still inside the checkpoint's sandbox.
//! 3. **"Hunky-dory" verification** ([`Engine::event`], [`Engine::tick`]):
//!    during the [`Policy::window_ns`] window any fault, shim trap (fuel
//!    included), capability denial or non-zero exit rewinds the process and
//!    its working directory to the pre-shim checkpoint (no saved file is
//!    damaged) and the provider may try again ([`Policy::max_attempts`]). A
//!    clean window, or a clean exit, commits the sandbox and **promotes**
//!    the shim: from then on it serves every process.
//! 4. **Anonymized upstream bundle** (`adapt.export_bundle`, [`bundle`]):
//!    opt-in (EXECUTE on the shim capability, which `init` grants only when
//!    the owner opts in), only for a promoted shim. The bundle holds the shim
//!    code (WebAssembly custom sections stripped) or the handler name, the
//!    DLL / symbol / hint and the test vectors, nothing else: it is scanned
//!    for every identifier the service was told to protect, and signed with
//!    a fresh ML-DSA-65 key per bundle (never the machine's attestation key,
//!    which would identify the machine) plus a BLAKE3 digest.
//!
//! The crate is pure policy: [`Engine`] turns inputs into [`Action`]s that
//! the kernel performs (freeze, checkpoint, restore, bind, promote) and
//! reports back. Every shim runs under fuel; nothing here touches a process.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod bundle;
pub mod engine;
pub mod service;
pub mod shim;
#[cfg(test)]
mod tests;

pub use bundle::{Bundle, BundleCode, BundleError, Forbidden, SignedBundle};
pub use engine::{Action, Case, Engine, Event, Stage};
pub use service::{Adapt, Notice};
pub use shim::{Fault, NativeShim, ShimError, Shims, SigTest};

/// The agent registry, taken only for short sections: the kernel's is an
/// IRQ-safe spinlock, so no shim, test vector or signature runs under it.
pub trait Reg {
    /// Run `f` on the registry.
    fn with<R>(&mut self, f: impl FnOnce(&mut popcorn_agent::Registry) -> R) -> R;
}

impl Reg for popcorn_agent::Registry {
    fn with<R>(&mut self, f: impl FnOnce(&mut popcorn_agent::Registry) -> R) -> R {
        f(self)
    }
}

/// Tunables of the soft-start pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// How long a bound shim must run cleanly before it is promoted.
    pub window_ns: u64,
    /// Shims tried for one case before the symbol is given up.
    pub max_attempts: u32,
    /// How long a case waits for a provider's shim before giving up.
    pub wait_ns: u64,
    /// Fuel per shim call (and per test vector).
    pub shim_fuel: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self { window_ns: 2_000_000_000, max_attempts: 3, wait_ns: 30_000_000_000, shim_fuel: 100_000 }
    }
}
