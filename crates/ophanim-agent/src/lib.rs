//! Aetherion processes, threads and agents (safe Rust only).
//!
//! * [`budget`]: hard resource limits (CPU slices, tokens, memory, spawns),
//!   charged all-or-nothing.
//! * [`audit`]: append-only, hash-chained audit ring per agent.
//! * [`agent`]: [`Agent`]s, first-class resumable principals, each with its
//!   own capability table, budget and audit log, in a [`Registry`] where every
//!   cross-agent operation is mediated by `cherub-cap` capabilities.
//! * [`sched`]: [`Process`] (address space), threads on guard-paged kernel
//!   stacks, per-CPU run queues with blocking wait/wake-up and deadlines,
//!   built on the frame's context switch.
//! * [`user`]: preemptively scheduled Ring-3 threads driven by a pluggable
//!   [`user::UserHandler`] (a system-call personality).
//! * [`sync`]: a sleeping [`sync::Mutex`] for slow paths (held with
//!   interrupts on; contenders block in the scheduler instead of spinning).
//! * [`ntsync`]: Windows NT semaphores, mutexes and events with atomic
//!   wait-any / wait-all, for `/dev/ntsync` (blocking via the scheduler).
//! * [`cores`]: isolated gaming-core reservations (policy; enforced by
//!   [`sched::reserve_cores`]).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod acct;
pub mod agent;
pub mod audit;
pub mod budget;
pub mod cores;
pub mod ntsync;
pub mod sched;
pub mod sync;
pub mod user;

pub use agent::{Agent, AgentCheckpoint, AgentError, AgentId, AgentState, Object, Registry};
pub use audit::{AuditEntry, AuditKind, AuditLog};
pub use budget::{Budget, BudgetExceeded, RESOURCES, Resource};
pub use sched::{Pid, Placement, Process, ThreadInfo, ThreadState, Tid};
pub use user::{Step, UserHandler, UserStats};

use seraph_frame::sync::{SpinGuard, SpinLock};

static REGISTRY: SpinLock<Option<Registry>> = SpinLock::new(None);

/// The kernel's agent registry (created on first use). Do not hold the guard
/// across `sched::yield_now`.
pub fn registry() -> SpinGuard<'static, Option<Registry>> {
    let mut r = REGISTRY.lock();
    if r.is_none() {
        *r = Some(Registry::new());
    }
    r
}

/// Run `f` on the registry.
pub fn with_registry<R>(f: impl FnOnce(&mut Registry) -> R) -> R {
    f(registry().as_mut().expect("initialised by registry()"))
}
