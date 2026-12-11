//! Popcorn's Linux x86-64 personality (safe Rust only).
//!
//! Runs unmodified static Linux executables (`ET_EXEC` or static-pie, e.g.
//! anything linked against musl) on Popcorn:
//!
//! * [`elf`]: ELF64 validation (W^X segments, no overlap, no interpreter).
//! * [`stack`]: the System V initial stack (argc, argv, envp, auxv).
//! * [`mm`]: virtual memory areas over a [`mm::UserSpace`] (the frame's
//!   user address space in the kernel): demand paging, `brk`/`mmap`/
//!   `munmap`/`mprotect` with strict W^X, fork copies, exact page
//!   accounting.
//! * [`vfs`]: lexical paths and the kernel-backed `/proc`, `/sys`, `/dev`.
//! * [`Linux`]: processes, threads, file descriptors, pipes, futexes, epoll
//!   and the system-call dispatcher, translating each call onto native
//!   Popcorn objects through a [`Host`]:
//!   - every process is an **agent** with its own capability table holding
//!     a volume capability (its file-system authority, checked on every
//!     path operation through the PopcornFS `Volume` service);
//!   - open files are PopcornFS **file capabilities** held by the
//!     personality's agent (open file descriptions outlive the process
//!     that opened them, as in Linux);
//!   - memory comes from popcorn-mm frames mapped by the frame's
//!     `AddressSpace`.
//!
//! Blocking calls never spin: the dispatcher records what the thread waits
//! for and returns [`popcorn_agent::Step::Block`]; the thread sleeps in the
//! scheduler and the call is dispatched again when it is woken (by
//! [`Effects::wake`]) or its deadline passes.
//!
//! Slow work never runs under the personality's lock: volume I/O, program
//! loading, fork copies and GPU commands are [`Job`]s the kernel runs with
//! the lock dropped, replaying the call with the result ([`jobs`]); slow
//! teardown is [`Deferred`].
//!
//! Everything here is hardware independent and host-tested (with a
//! hash-map user space and PopcornFS on a `MemDisk`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod drm;
pub mod elf;
pub mod errno;
mod files;
pub mod jobs;
mod linux;
pub mod mm;
mod procfs;
pub mod stack;
mod syscalls;
pub mod vfs;

#[cfg(test)]
mod tests;

pub use jobs::{Deferred, Dispatch, Job, JobOut};
pub use linux::{Config, Effects, ExitStatus, Host, Linux, NewThread, ProcInfo, Progress, Stats, SystemInfo};
pub use mm::{Prot, UserSpace};
