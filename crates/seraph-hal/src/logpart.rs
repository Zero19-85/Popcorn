//! The boot disk's log partition: which blocks of it may ever be written.
//!
//! A log partition is the GPT partition named [`NAME`] (exactly, UTF-16)
//! with the Microsoft basic data type, holding a FAT32 volume whose root
//! directory has *preallocated* record files ([`crate::fat::records`]).
//! [`plan`] reads it and returns the record files with their blocks as
//! disk LBAs. Those blocks are the only ones a writer may touch: never the
//! GPT, never another partition (the ESP), never the FAT32 boot sector,
//! FSInfo, FATs or directories, and never a cluster past a file's size, so
//! the file system's metadata stays exactly what the host wrote and a
//! record file keeps its name, size and chain. Writing in place is all a
//! log needs; growing or creating files is the host's business.
//!
//! [`plan`] refuses a disk with no such partition, with two of them, with
//! one of another type or one that is not an acceptable FAT32 volume, and
//! one without a single record file. Every extent is checked to lie inside
//! the partition's data area (after the FATs) and inside no other
//! partition, whatever the FAT said. Which disk is asked is the caller's
//! policy (the kernel asks only for the uniquely identified boot disk).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::fat::{self, FatError, RecordFile};
use crate::gpt::{Partition, types};

/// The partition name.
pub const NAME: &str = "SOVLOGS";

/// Why a disk has no usable log partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogError {
    /// No partition is named [`NAME`].
    Missing,
    /// This many are.
    Several(usize),
    /// The partition (by index) is not of the basic data type.
    WrongType(u32),
    /// Its volume was refused.
    Fat(FatError),
    /// It holds no preallocated record file.
    NoFiles,
    /// An extent fell outside the data area or into another partition.
    Outside,
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogError::Missing => write!(f, "no partition named {NAME}"),
            LogError::Several(n) => write!(f, "{n} partitions named {NAME}"),
            LogError::WrongType(i) => write!(f, "partition {i} named {NAME} is not a basic data partition"),
            LogError::Fat(e) => write!(f, "{e}"),
            LogError::NoFiles => write!(f, "no preallocated record file"),
            LogError::Outside => write!(f, "a record extent lies outside the data area"),
        }
    }
}

/// A usable log partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogPlan {
    /// The partition's 1-based index.
    pub index: u32,
    /// Its first and last LBA.
    pub first_lba: u64,
    /// Last LBA (inclusive).
    pub last_lba: u64,
    /// First LBA of the FAT32 data area.
    pub data_lba: u64,
    /// Record files, extents as disk LBAs.
    pub files: Vec<RecordFile>,
    /// Regular files that were not usable record files.
    pub skipped: u32,
    /// Bytes per cluster.
    pub cluster_bytes: u64,
}

impl LogPlan {
    /// Every writable `(LBA, blocks)` extent, sorted.
    pub fn extents(&self) -> Vec<(u64, u64)> {
        let mut v: Vec<(u64, u64)> = self.files.iter().flat_map(|f| f.extents.iter().copied()).collect();
        v.sort_unstable();
        v
    }

    /// Writable blocks.
    pub fn blocks(&self) -> u64 {
        self.files.iter().map(RecordFile::blocks).sum()
    }

    /// The file named `name`.
    pub fn file(&self, name: &str) -> Option<(usize, &RecordFile)> {
        self.files.iter().enumerate().find(|(_, f)| f.name == name)
    }

    /// File names (for logs).
    pub fn names(&self) -> Vec<String> {
        self.files.iter().map(|f| f.name.clone()).collect()
    }
}

/// Find and read the log partition among `parts` (a validated GPT's) of a
/// disk of `block_size`-byte blocks; `read(lba, buf)` reads one disk block.
pub fn plan(
    parts: &[Partition],
    block_size: u32,
    read: &mut impl FnMut(u64, &mut [u8]) -> bool,
) -> Result<LogPlan, LogError> {
    let named: Vec<&Partition> = parts.iter().filter(|p| p.name() == NAME).collect();
    let p = match named.as_slice() {
        [] => return Err(LogError::Missing),
        [p] => *p,
        many => return Err(LogError::Several(many.len())),
    };
    if p.type_guid != types::MS_BASIC_DATA {
        return Err(LogError::WrongType(p.index));
    }
    let (first, blocks) = (p.first_lba, p.blocks());
    // Partition-relative reads, refused past its end.
    let mut rel = |lba: u64, buf: &mut [u8]| lba < blocks && read(first + lba, buf);
    let v = fat::open(block_size, blocks, &mut rel).map_err(LogError::Fat)?;
    let r = fat::records(&v, &mut rel).map_err(LogError::Fat)?;
    if r.files.is_empty() {
        return Err(LogError::NoFiles);
    }
    let data_lba = first + v.data_start;
    let mut files = r.files;
    for f in &mut files {
        for e in &mut f.extents {
            e.0 += first;
            let end = e.0.checked_add(e.1).ok_or(LogError::Outside)?;
            let inside = e.0 >= data_lba && end <= first + v.blocks && end - 1 <= p.last_lba;
            let foreign = parts.iter().any(|o| o.index != p.index && e.0 <= o.last_lba && end > o.first_lba);
            if !inside || foreign {
                return Err(LogError::Outside);
            }
        }
    }
    Ok(LogPlan {
        index: p.index,
        first_lba: first,
        last_lba: p.last_lba,
        data_lba,
        files,
        skipped: r.skipped,
        cluster_bytes: v.cluster_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fat::tests::{Img, small};
    use crate::gpt::{Guid, NAME_UNITS};

    fn part(index: u32, t: Guid, first: u64, last: u64, name: &str) -> Partition {
        let mut n = [0u16; NAME_UNITS];
        for (k, c) in name.encode_utf16().enumerate() {
            n[k] = c;
        }
        Partition { index, type_guid: t, guid: Guid::ZERO, first_lba: first, last_lba: last, attributes: 0, name: n }
    }

    const AT: u64 = 1 << 20;

    fn disk(img: &Img) -> impl FnMut(u64, &mut [u8]) -> bool + '_ {
        let mut r = img.reader();
        move |lba, buf| lba >= AT && r(lba - AT, buf)
    }

    #[test]
    fn finds_the_record_files_on_the_log_partition() {
        let mut img = small();
        let a = img.file(b"RECORD00LOG", 256 * 1024);
        let b = img.file(b"RECORD01LOG", 256 * 1024);
        img.file(b"ODD     TXT", 100);
        img.finish();
        let parts = [
            part(1, types::ESP, 2048, AT - 1, "EFI System Partition"),
            part(2, types::MS_BASIC_DATA, AT, AT + img.total - 1, NAME),
        ];
        let plan = plan(&parts, 512, &mut disk(&img)).expect("log partition");
        assert_eq!((plan.index, plan.first_lba, plan.skipped, plan.cluster_bytes), (2, AT, 1, 512));
        assert_eq!(plan.data_lba, AT + img.data_start());
        assert_eq!(plan.names(), ["RECORD00.LOG", "RECORD01.LOG"]);
        assert_eq!(plan.extents(), vec![(AT + img.cluster_block(a), 512), (AT + img.cluster_block(b), 512)]);
        assert_eq!(plan.blocks(), 1024);
        assert_eq!(plan.file("RECORD01.LOG").map(|f| f.0), Some(1));
        // Nothing below the data area: GPT, ESP, boot sector, FATs, root
        // directory (cluster 2) are all outside.
        for (s, _) in plan.extents() {
            assert!(s > AT + img.cluster_block(2));
        }
    }

    #[test]
    fn refusals() {
        let mut img = small();
        img.file(b"RECORD00LOG", 4096);
        img.finish();
        let end = AT + img.total - 1;
        let esp = part(1, types::ESP, 2048, AT - 1, "EFI System Partition");
        let logs = part(2, types::MS_BASIC_DATA, AT, end, NAME);
        let try_ = |parts: &[Partition]| plan(parts, 512, &mut disk(&img));
        assert_eq!(try_(core::slice::from_ref(&esp)), Err(LogError::Missing));
        assert_eq!(
            try_(&[esp.clone(), part(2, types::MS_BASIC_DATA, AT, end, "sovlogs")]),
            Err(LogError::Missing),
            "names are exact"
        );
        assert_eq!(
            try_(&[esp.clone(), logs.clone(), part(3, types::MS_BASIC_DATA, end + 1, end + 9, NAME)]),
            Err(LogError::Several(2))
        );
        assert_eq!(try_(&[esp.clone(), part(2, types::LINUX_FS, AT, end, NAME)]), Err(LogError::WrongType(2)));
        // The ESP named SOVLOGS: wrong type, never written.
        assert_eq!(try_(&[part(1, types::ESP, AT, end, NAME)]), Err(LogError::WrongType(1)));
        // A partition shorter than its volume says.
        assert_eq!(
            try_(&[esp.clone(), part(2, types::MS_BASIC_DATA, AT, end - 1, NAME)]),
            Err(LogError::Fat(FatError::NotFat32("volume or FAT size")))
        );
        // A volume whose files are all unusable.
        let mut empty = small();
        empty.file(b"ODD     TXT", 100);
        empty.finish();
        assert_eq!(plan(&[esp.clone(), logs.clone()], 512, &mut disk(&empty)), Err(LogError::NoFiles));
        // Not FAT at all.
        assert_eq!(
            plan(&[esp.clone(), logs.clone()], 512, &mut |_, b: &mut [u8]| {
                b.fill(0);
                true
            }),
            Err(LogError::Fat(FatError::NotFat32("boot sector signature")))
        );
        // Another partition overlapping a record file (an invalid GPT the
        // parser would refuse anyway): refused here too.
        let cl = AT + img.cluster_block(3);
        assert_eq!(try_(&[esp, logs, part(3, types::LINUX_FS, cl, cl, "x")]), Err(LogError::Outside));
    }
}
