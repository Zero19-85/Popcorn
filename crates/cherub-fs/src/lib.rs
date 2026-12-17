//! AetherionFS: a copy-on-write, BLAKE3-verified filesystem (safe Rust only).
//!
//! * **Merkle tree of everything.** Metadata lives in a CoW B+tree whose
//!   block pointers carry the BLAKE3 digest of the block they point to;
//!   file data lives in *extents* (up to 64 KiB, contiguous blocks) named by
//!   the digest of their content. Every node and extent is verified on every
//!   read, so a flipped bit anywhere below a superblock surfaces as
//!   [`FsError::Corrupt`] instead of wrong data. Identical extents are stored
//!   once (content-addressed deduplication).
//! * **Never overwrite live data.** Changes go to fresh blocks; a commit
//!   writes them, flushes, then writes the superblock (generation g in slot
//!   g % 2, checksummed) and flushes again. Blocks reachable from the
//!   previous generation are not reused until the next commit, so a crash or
//!   torn write at any point leaves the last (or the one before) commit
//!   intact: mount picks the newest valid superblock.
//! * **O(1) snapshots and rollback.** A snapshot records the committed root
//!   pointer under a name in a separate snapshot tree; rolling back makes a
//!   snapshot's root the live root again. Nothing is copied: unchanged
//!   subtrees stay shared, and garbage collection ([`AetherionFs::gc`], a mark
//!   from every live root) reclaims what no root reaches.
//! * **Semantic metadata bound to content.** Extended attributes are stored
//!   with the digest of the object's content at the time they were set and a
//!   keyed BLAKE3 MAC under the kernel's key, so the kernel can tell
//!   "attested about this exact content" from stale or forged metadata.
//! * **Conventional paths.** `/dir/file` names, directories, files with
//!   holes, truncation; object numbers are never reused.
//!
//! [`service`] puts the filesystem behind `cherub-cap` capabilities
//! (`Object::Volume`, `Object::File`) and serves the `file.open` and
//! `file.snapshot.*` intents on `dominion-bus`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

/// BLAKE3 lives in `cherub-crypto`; re-exported so `cherub_fs::blake3` keeps working.
pub use cherub_crypto::blake3;
pub mod block;
pub mod crypt;
pub mod format;
mod fs;
pub mod service;
#[cfg(test)]
mod tests;
mod tree;

pub use blake3::Digest;
pub use block::{BLOCK_SIZE, BlockDevice, IoError, MemDisk};
pub use format::{DirEntry, ObjectKind, ROOT_OBJECT};
pub use fs::{
    AetherionFs, FsInfo, FsStats, GcReport, MAX_HOPS, MAX_TREE_DEPTH, ScrubReport, SnapshotInfo, Stat, TreeShape,
    Walked, Xattr,
};

/// Filesystem failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsError {
    /// The device failed.
    Io(IoError),
    /// A block's content does not match the digest that names it (or does
    /// not parse): bit rot, a torn write, or tampering.
    Corrupt {
        /// First block of the damaged node or extent.
        block: u64,
    },
    /// No valid superblock.
    NotFormatted,
    /// Device too small (or smaller than the superblock says).
    TooSmall,
    /// No such file, directory or attribute.
    NotFound,
    /// The name already exists.
    Exists,
    /// A path component is not a directory.
    NotDir,
    /// The object is a directory.
    IsDir,
    /// Directory not empty.
    NotEmpty,
    /// Empty name, `.`/`..`, or a name containing `/` or NUL.
    BadName,
    /// Name longer than 255 bytes (64 for snapshots).
    NameTooLong,
    /// No free blocks, even after garbage collection.
    NoSpace,
    /// Attribute value or record too large.
    ValueTooLarge,
    /// Offset arithmetic overflow.
    TooLarge,
    /// No snapshot by that name.
    NoSuchSnapshot,
    /// A snapshot with that name exists.
    SnapshotExists,
    /// An attribute's MAC does not verify under the volume key.
    Tampered,
    /// A commit failed part-way; the volume must be remounted (the on-disk
    /// state is still the last commit).
    Poisoned,
    /// A directory would be moved below itself (`rename`).
    InvalidMove,
    /// Too many symbolic links followed resolving a path (more than
    /// [`fs::MAX_HOPS`]), or a link where a regular file was required.
    Loop,
    /// The volume is encrypted: it mounts only with its key
    /// ([`AetherionFs::unlock`], [`AetherionFs::mount_unlocked`]).
    Locked,
    /// The passphrase (or key) is not this volume's.
    WrongKey,
    /// A lock header asks for a cost outside the limits
    /// ([`crypt::MAX_M_KIB`], [`crypt::MAX_T`], [`crypt::MAX_P`]), or the
    /// passphrase is longer than [`crypt::MAX_PASSPHRASE`].
    LockParams,
    /// Not enough memory for the passphrase hash.
    NoMemory,
    /// The object already has [`format::MAX_LINKS`] names (`EMLINK`).
    TooManyLinks,
    /// A subtree restore would change an object that also has a name
    /// outside the subtree (a hard link leaving it): refused (`EXDEV`),
    /// since files outside the restored directory are never touched.
    CrossLinked,
}

impl FsError {
    /// Whether the error may strike in the middle of a change, so the open
    /// transaction is discarded. Every other error is detected before
    /// anything changes.
    pub(crate) fn aborts(self) -> bool {
        matches!(self, Self::Io(_) | Self::Corrupt { .. } | Self::NoSpace | Self::Poisoned | Self::ValueTooLarge)
    }

    /// POSIX-style error number (negative), for intent replies.
    pub fn errno(self) -> i64 {
        match self {
            Self::Io(_) => -5,
            Self::Corrupt { .. } => -74,
            Self::NotFormatted | Self::Poisoned => -19,
            Self::TooSmall | Self::NoSpace => -28,
            Self::NotFound | Self::NoSuchSnapshot => -2,
            Self::Exists | Self::SnapshotExists => -17,
            Self::NotDir => -20,
            Self::IsDir => -21,
            Self::NotEmpty => -39,
            Self::BadName => -22,
            Self::NameTooLong => -36,
            Self::ValueTooLarge | Self::TooLarge => -27,
            Self::Tampered => -1,
            Self::InvalidMove => -22,
            Self::Loop => -40,
            Self::Locked => -126,
            Self::WrongKey => -129,
            Self::LockParams => -22,
            Self::NoMemory => -12,
            Self::TooManyLinks => -31,
            Self::CrossLinked => -18,
        }
    }
}
