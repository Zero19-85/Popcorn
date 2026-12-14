//! Aetherion native Win32 / NT hot paths.
//!
//! A clean-room, safe-Rust dispatcher for the Windows primitives games and
//! applications call at high frequency, served straight over Aetherion's own
//! services instead of through a Linux-ABI translation layer:
//!
//! * **Objects and synchronization**: `NtCreateEvent` / `NtSetEvent` /
//!   `NtResetEvent`, `NtCreateSemaphore` / `NtReleaseSemaphore`,
//!   `NtCreateMutant` / `NtReleaseMutant`, `NtWaitForSingleObject` /
//!   `NtWaitForMultipleObjects` (wait-any / wait-all, relative and absolute
//!   timeouts, abandoned mutants), `NtDuplicateObject`, `NtClose`, on the
//!   kernel NT-sync engine ([`ophanim_agent::ntsync`]); waits never spin.
//! * **Handles are capabilities** ([`handles`]): every Win32 handle names an
//!   `Object::Win32` capability in the process agent's table, derived from
//!   the process's service capability with rights from the access mask and
//!   re-checked on every use.
//! * **Timing**: `QueryPerformanceCounter` / `QueryPerformanceFrequency`
//!   and `NtQueryPerformanceCounter` (10 MHz, monotonic, from the kernel's
//!   TSC clock).
//! * **Virtual memory**: `NtAllocateVirtualMemory` (reserve / commit),
//!   `NtFreeVirtualMemory` (release / decommit), `NtProtectVirtualMemory`,
//!   with **W^X** enforced: writable + executable is refused
//!   (`STATUS_DYNAMIC_CODE_BLOCKED`).
//! * **Files**: `NtCreateFile` / `NtReadFile` / `NtWriteFile` over the
//!   process's AetherionFS capability (`\??\Z:\` paths and relative names,
//!   synchronous I/O).
//! * **DXGI fast path**: `aetherion_dxgi.dll!AetherionDxgiOpenLane` /
//!   `AetherionDxgiPresent` / `AetherionDxgiSubmit` turn a GPU bypass lane into
//!   a handle (gated by the process's GPU capability) and present or submit
//!   through it in one GPU job.
//!
//! The [`Win32Registry`] maps `(dll, symbol)` to a native ([`Func`]) or a
//! promoted shim; an import nothing implements makes calls return
//! [`Outcome::Missing`] with a structured [`MissingSymbol`] `{ dll, symbol,
//! signature_hint }`, which the host turns into a Virtue soft-start incident
//! (virtue-adapt) instead of a crash.
//!
//! The host (the kernel's personality) implements [`Env`]: memory copies,
//! the NT-sync engine, mappings, files, lanes, shims, the clock, and the
//! process's authority. A call may need slow work ([`Fail::Defer`]: run a
//! job without the personality lock, then dispatch again) or sleep
//! ([`Fail::Block`]); the dispatcher changes no state before its last such
//! step, so a re-dispatched call behaves as one atomic run.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod env;
pub mod handles;
pub mod names;
pub mod nt;
pub mod process;
pub mod registry;

#[cfg(test)]
mod tests;

pub use env::{Env, EnvResult, Fail, OpenRequest, Opened, Prot, Service};
pub use handles::{Entry, HandleTable, Kind};
pub use process::{Import, Outcome, Stats, Win32Process};
pub use registry::{Binding, Func, MissingSymbol, NATIVES, ShimRef, Sig, Win32Registry};
