//! Popcorn zero-copy shared-memory rings (safe Rust only).
//!
//! * [`queue`]: the lock-free protocols: single-producer/single-consumer
//!   ([`Producer`]/[`Consumer`]) and multi-producer/single-consumer
//!   ([`mp_push`]/[`MpConsumer`]) rings over cache-line-padded shared words,
//!   with acquire/release ordering and validation of everything the
//!   (untrusted) peer writes.
//! * [`entry`]: io_uring-style fixed-size descriptors ([`Sqe`], [`Cqe`]);
//!   payloads stay in shared buffers ([`Payload`]) and are read in place.
//! * [`io`]: rings as kernel objects ([`IoRing`]: a submission queue plus an
//!   optional completion queue in one [`Backing`]), named by `popcorn-cap`
//!   capabilities held by agents. Attaching an endpoint ([`Submitter`],
//!   [`Reaper`], [`Server`]) checks the capability and is audited; the queue
//!   operations through an endpoint are then lock-free, and revoking a
//!   capability through [`Rings::revoke`] invalidates every endpoint of the
//!   ring at once.
//!
//! The memory itself comes from a [`Backing`]: in the kernel a frame
//! [`SharedMemory`](popcorn_frame::shm::SharedMemory) region (which can also
//! be mapped into Ring 3), on the host a boxed slice of atomics.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod entry;
pub mod io;
pub mod queue;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;

use popcorn_agent::AgentError;
use popcorn_frame::shm::SharedMemory;

pub use entry::{Cqe, Entry, Sqe};
pub use io::{IoRing, Reaper, RingConfig, RingId, Rings, Server, Submitter, UserClaim};
pub use queue::{Consumer, Geometry, MpConsumer, Producer, RingView, mp_push};

/// Ring failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingError {
    /// No free slot (backpressure: retry after the consumer catches up).
    Full,
    /// The peer published an impossible index or sequence number.
    Corrupt,
    /// The memory is smaller than the ring geometry needs.
    TooSmall,
    /// Capacity not a power of two in range, or bad entry size.
    BadGeometry,
    /// The entry type does not match the ring's entry size.
    WrongEntry,
    /// A multi-producer push lost the reservation race too many times.
    Contended,
    /// The capability check failed.
    Denied(AgentError),
    /// The capability does not name a ring.
    NotARing,
    /// No such ring.
    NoSuchRing,
    /// The role (single submitter, reaper or server) is already taken.
    Busy,
    /// A capability to the ring was revoked since this endpoint attached.
    Revoked,
    /// The ring has no completion queue.
    NoCompletionQueue,
    /// A payload reference is out of bounds or misaligned.
    BadBuffer,
    /// Only the ring's owner may do this.
    NotOwner,
}

impl RingError {
    /// Stable code for audit records.
    pub fn code(self) -> u64 {
        match self {
            Self::Full => 1,
            Self::Corrupt => 2,
            Self::TooSmall => 3,
            Self::BadGeometry => 4,
            Self::WrongEntry => 5,
            Self::Contended => 6,
            Self::Denied(_) => 7,
            Self::NotARing => 8,
            Self::NoSuchRing => 9,
            Self::Busy => 10,
            Self::Revoked => 11,
            Self::NoCompletionQueue => 12,
            Self::BadBuffer => 13,
            Self::NotOwner => 14,
        }
    }
}

/// Memory a ring or payload area lives in.
pub trait Backing: Send + Sync {
    /// The memory as 64-bit atomic words.
    fn words(&self) -> &[AtomicU64];
    /// The frame region behind it, if any (so the kernel can map it into a
    /// user address space).
    fn shared_memory(&self) -> Option<&SharedMemory> {
        None
    }
}

impl Backing for SharedMemory {
    fn words(&self) -> &[AtomicU64] {
        SharedMemory::words(self)
    }
    fn shared_memory(&self) -> Option<&SharedMemory> {
        Some(self)
    }
}

impl Backing for Box<[AtomicU64]> {
    fn words(&self) -> &[AtomicU64] {
        self
    }
}

impl Backing for Vec<AtomicU64> {
    fn words(&self) -> &[AtomicU64] {
        self
    }
}

/// `n` zeroed atomic words on the heap (host tests, kernel-private rings).
pub fn zeroed(n: usize) -> Box<[AtomicU64]> {
    (0..n).map(|_| AtomicU64::new(0)).collect()
}

/// A shared buffer that descriptors point into. Payload bytes are never
/// copied by the ring: the consumer reads them where the producer wrote them.
#[derive(Clone, Copy, Debug)]
pub struct Payload<'a> {
    words: &'a [AtomicU64],
}

impl<'a> Payload<'a> {
    /// A payload area over `words`.
    pub fn new(words: &'a [AtomicU64]) -> Self {
        Self { words }
    }

    /// Size in bytes.
    pub fn bytes(&self) -> u64 {
        self.words.len() as u64 * 8
    }

    /// The words of `[offset, offset + len)` (bytes; `offset` 8-byte aligned,
    /// `len` rounded up to whole words), checked against the area.
    pub fn get(&self, offset: u64, len: u32) -> Result<&'a [AtomicU64], RingError> {
        if !offset.is_multiple_of(8) {
            return Err(RingError::BadBuffer);
        }
        let start = usize::try_from(offset / 8).map_err(|_| RingError::BadBuffer)?;
        let n = (len as usize).div_ceil(8);
        let end = start.checked_add(n).ok_or(RingError::BadBuffer)?;
        self.words.get(start..end).ok_or(RingError::BadBuffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_bounds() {
        let mem = zeroed(16);
        let p = Payload::new(&mem);
        assert_eq!(p.bytes(), 128);
        assert_eq!(p.get(0, 128).unwrap().len(), 16);
        assert_eq!(p.get(120, 1).unwrap().len(), 1, "partial word rounds up");
        assert_eq!(p.get(120, 9).unwrap_err(), RingError::BadBuffer, "runs past the end");
        assert_eq!(p.get(4, 4).unwrap_err(), RingError::BadBuffer, "misaligned");
        assert_eq!(p.get(u64::MAX - 7, 8).unwrap_err(), RingError::BadBuffer);
        assert_eq!(p.get(128, 0).unwrap().len(), 0);
    }
}
