//! Aetherion deterministic process checkpoints ("time travel").
//!
//! A **checkpoint** is the complete state of a frozen Ring-3 process,
//! captured so the process can later be rewound to exactly that point, or a
//! new process started from it (deterministic replay / branching):
//!
//! * every thread's user context (general registers, RIP/RSP/RFLAGS, FS/GS
//!   bases, the `FXSAVE64` image, Syscall User Dispatch state), serialized by
//!   `seraph-frame` (opaque bytes here) and restored only through its
//!   validating constructor;
//! * the memory map (regions with their protections) and the contents of
//!   every populated private page, copied into kernel-only pages
//!   ([`PageStore`]);
//! * the open handles (descriptor -> open file description, offset, flags);
//! * the personality's own process state (opaque bytes: working directory,
//!   program break, signal dispositions, ...);
//! * optionally a **AetherionFS scope**: a directory whose contents are
//!   captured by an O(1) copy-on-write volume snapshot and rewound with the
//!   process (files outside the scope are not touched).
//!
//! **Integrity.** [`Checkpoint::seal`] binds everything with keyed BLAKE3
//! (a per-boot key): each page's digest covers (checkpoint id, address,
//! contents) and a MAC covers the canonical encoding of every other field
//! and all page digests. [`Checkpoint::verify`] re-reads every page and
//! recomputes everything; a restore or fork never starts from an image
//! that does not verify. Images serialize to a self-contained byte stream
//! ([`Checkpoint::to_bytes`] / [`Checkpoint::from_bytes`]) whose decoding
//! is bounds-checked and verified before any page is stored.
//!
//! [`service`] serves `snap.create`, `snap.restore`, `snap.fork` and
//! `snap.drop` on `dominion-bus`, gated by `Object::Snap` and
//! `Object::Checkpoint` capabilities and audited in the caller's chain.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod image;
pub mod service;
#[cfg(test)]
mod tests;
pub mod wire;

pub use image::{
    Checkpoint, FsScope, Handle, Meta, PAGE, PageImage, PageStore, Region, Section, SnapError, ThreadImage, VecStore,
};
