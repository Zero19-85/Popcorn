//! Aetherion's Linux x86-64 personality (safe Rust only).
//!
//! Runs unmodified static Linux executables (`ET_EXEC` or static-pie, e.g.
//! anything linked against musl) on Aetherion:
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
//!   Aetherion objects through a [`Host`]:
//!   - every process is an **agent** with its own capability table holding
//!     a volume capability (its file-system authority, checked on every
//!     path operation through the AetherionFS `Volume` service);
//!   - open files are AetherionFS **file capabilities** held by the
//!     personality's agent (open file descriptions outlive the process
//!     that opened them, as in Linux);
//!   - memory comes from cherub-mm frames mapped by the frame's
//!     `AddressSpace`.
//!
//! Blocking calls never spin: the dispatcher records what the thread waits
//! for and returns [`ophanim_agent::Step::Block`]; the thread sleeps in the
//! scheduler and the call is dispatched again when it is woken (by
//! [`Effects::wake`]) or its deadline passes.
//!
//! Slow work never runs under the personality's lock: volume I/O, program
//! loading, fork copies and GPU commands are [`Job`]s the kernel runs with
//! the lock dropped, replaying the call with the result ([`jobs`]); slow
//! teardown is [`Deferred`].
//!
//! Windows-on-Linux primitives: [`ntsync`] (`/dev/ntsync`, in-kernel NT
//! semaphores, mutexes and events), Syscall User Dispatch with `SIGSYS`
//! delivery and `rt_sigreturn`, per-thread FS/GS bases, and [`lanes`]
//! (zero-copy ring lanes to the NVMe controller and the GPU).
//!
//! Everything here is hardware independent and host-tested (with a
//! hash-map user space and AetherionFS on a `MemDisk`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub(crate) mod asig;
pub mod attest;
pub mod bus;
pub mod caps;
pub mod datadev;
pub mod dirsnap;
pub mod drm;
pub mod elf;
mod epoll;
pub mod errno;
mod eventfd;
mod files;
mod fill;
mod futex;
pub mod i386;
pub mod inet;
pub mod inetp;
pub mod input;
pub mod jobs;
pub mod keymap;
pub mod kmsg;
pub mod landlock;
pub mod lanes;
mod linux;
pub(crate) mod locks;
pub mod logs;
pub mod mm;
pub mod netdev;
pub mod ntsync;
pub mod power;
mod procfs;
pub mod pty;
pub mod shm;
mod signals;
pub mod snap;
pub mod stack;
mod syscalls;
pub mod sysfs;
pub mod tty;
pub mod unix;
pub mod vfs;
mod waitq;
pub mod win32;
pub mod wx;

#[cfg(test)]
mod tests;

pub use jobs::{Deferred, Dispatch, Job, JobOut};
pub use lanes::{BlockGeometry, BlockLanes, BlockOp, BlockOpKind};
pub use linux::{
    Config, CpuTime, Effects, ExitStatus, Host, KINTENTS, Linux, NewThread, ProcInfo, Progress, Stats, SystemInfo,
};
pub use mm::{Prot, Rmw, RmwFault, UserSpace};
pub use snap::{Captured, build_mm};
pub use sysfs::Inventory;
pub use win32::{AdaptEvent, VALUES_ONLY, WIN32_CALL, WIN32_IMPORT};
