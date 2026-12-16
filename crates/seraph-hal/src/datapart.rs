//! The boot disk's data partition: the one block range the persistent
//! `/data` volume may write.
//!
//! A data partition is the GPT partition named [`NAME`] (exactly, UTF-16)
//! with the type [`types::AETHERION_DATA`], holding an AetherionFS volume
//! the host formatted (the kernel never formats it). [`plan`] finds it and
//! returns its range as disk LBAs with the AetherionFS geometry over it
//! (4 KiB blocks, [`DataPlan::lba`]). Those blocks are the only ones the
//! volume's writer may touch: never the GPT, never the boot partition (the
//! ESP), never another partition.
//!
//! [`plan`] refuses a disk with no such partition, with two of them, with
//! one of another type, one whose start is not 4 KiB aligned or that is too
//! small for a volume, and one that is not wholly inside the GPT's usable
//! range or that touches the boot partition or any other partition. Which
//! disk is asked is the caller's policy (the kernel asks only for the
//! uniquely identified boot disk).

use core::fmt;

use crate::gpt::{Partition, types};

/// The partition name.
pub const NAME: &str = "SOVDATA";

/// AetherionFS block size.
pub const FS_BLOCK: u64 = 4096;

/// Fewest AetherionFS blocks a data partition must hold (1 MiB).
pub const MIN_FS_BLOCKS: u64 = 256;

/// Why a disk has no usable data partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataError {
    /// No partition is named [`NAME`].
    Missing,
    /// This many are.
    Several(usize),
    /// The partition (by index) is not of the Aetherion data type.
    WrongType(u32),
    /// The disk's block size does not divide 4 KiB (or is not 512..=4096).
    BlockSize(u32),
    /// The partition does not start on a 4 KiB boundary.
    Unaligned(u32),
    /// It holds fewer than [`MIN_FS_BLOCKS`] AetherionFS blocks.
    TooSmall(u32),
    /// It reaches outside the usable range, into the boot partition or
    /// into another partition.
    Outside(u32),
}

impl fmt::Display for DataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DataError::Missing => write!(f, "no partition named {NAME}"),
            DataError::Several(n) => write!(f, "{n} partitions named {NAME}"),
            DataError::WrongType(i) => write!(f, "partition {i} named {NAME} is not an Aetherion data partition"),
            DataError::BlockSize(b) => write!(f, "{b}-byte blocks do not divide 4 KiB"),
            DataError::Unaligned(i) => write!(f, "partition {i} does not start on a 4 KiB boundary"),
            DataError::TooSmall(i) => write!(f, "partition {i} is smaller than 1 MiB"),
            DataError::Outside(i) => write!(f, "partition {i} reaches outside its own blocks"),
        }
    }
}

/// A usable data partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataPlan {
    /// The partition's 1-based index.
    pub index: u32,
    /// First LBA.
    pub first_lba: u64,
    /// Last LBA of the volume (inclusive): the partition's last whole
    /// 4 KiB block.
    pub last_lba: u64,
    /// The disk's block size.
    pub block_size: u32,
    /// AetherionFS blocks.
    pub fs_blocks: u64,
}

impl DataPlan {
    /// Disk blocks per AetherionFS block.
    pub fn per_block(&self) -> u64 {
        FS_BLOCK / u64::from(self.block_size)
    }

    /// The disk LBA of AetherionFS block `b` (`None` past the volume).
    pub fn lba(&self, b: u64) -> Option<u64> {
        (b < self.fs_blocks).then(|| self.first_lba + b * self.per_block())
    }

    /// The write window: one extent, (first LBA, disk blocks).
    pub fn extent(&self) -> (u64, u64) {
        (self.first_lba, self.last_lba - self.first_lba + 1)
    }
}

/// Find the data partition among `parts` (a disk of `block_size`-byte
/// blocks, whose GPT's usable range is `usable` and whose boot partition, if
/// it is the boot disk, spans `boot`).
pub fn plan(
    parts: &[Partition],
    block_size: u32,
    usable: (u64, u64),
    boot: Option<(u64, u64)>,
) -> Result<DataPlan, DataError> {
    let named: alloc::vec::Vec<&Partition> = parts.iter().filter(|p| p.name() == NAME).collect();
    let p = match named.as_slice() {
        [] => return Err(DataError::Missing),
        [p] => *p,
        many => return Err(DataError::Several(many.len())),
    };
    if p.type_guid != types::AETHERION_DATA {
        return Err(DataError::WrongType(p.index));
    }
    let bs = u64::from(block_size);
    if !(512..=4096).contains(&block_size) || !FS_BLOCK.is_multiple_of(bs) {
        return Err(DataError::BlockSize(block_size));
    }
    let per = FS_BLOCK / bs;
    if p.first_lba % per != 0 {
        return Err(DataError::Unaligned(p.index));
    }
    let fs_blocks = p.blocks() / per;
    if fs_blocks < MIN_FS_BLOCKS {
        return Err(DataError::TooSmall(p.index));
    }
    let (first, last) = (p.first_lba, p.first_lba + fs_blocks * per - 1);
    let disjoint = |(a, b): (u64, u64)| last < a || first > b;
    let others = parts.iter().filter(|o| o.index != p.index).all(|o| disjoint((o.first_lba, o.last_lba)));
    if first < usable.0 || last > usable.1 || !boot.is_none_or(disjoint) || !others {
        return Err(DataError::Outside(p.index));
    }
    Ok(DataPlan { index: p.index, first_lba: first, last_lba: last, block_size, fs_blocks })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpt::{Guid, NAME_UNITS};

    fn part(index: u32, t: Guid, first: u64, last: u64, name: &str) -> Partition {
        let mut n = [0u16; NAME_UNITS];
        for (d, c) in n.iter_mut().zip(name.encode_utf16()) {
            *d = c;
        }
        Partition {
            index,
            type_guid: t,
            guid: Guid([index as u8; 16]),
            first_lba: first,
            last_lba: last,
            attributes: 0,
            name: n,
        }
    }

    #[test]
    fn the_data_partition_is_found_by_name_and_type_and_kept_to_its_blocks() {
        let esp = part(1, types::ESP, 2048, 133_119, "EFI");
        let data = part(2, types::AETHERION_DATA, 133_120, 264_191, NAME);
        let usable = (34, 1_000_000);
        let p = plan(&[esp, data], 512, usable, Some((2048, 133_119))).unwrap();
        assert_eq!((p.index, p.first_lba, p.last_lba, p.fs_blocks, p.per_block()), (2, 133_120, 264_191, 16_384, 8));
        assert_eq!(
            (p.lba(0), p.lba(1), p.lba(16_383), p.lba(16_384)),
            (Some(133_120), Some(133_128), Some(264_184), None)
        );
        assert_eq!(p.extent(), (133_120, 131_072));
        // A tail shorter than one 4 KiB block is left out of the volume.
        let odd = part(2, types::AETHERION_DATA, 133_120, 264_195, NAME);
        assert_eq!(plan(&[odd], 512, usable, None).unwrap().last_lba, 264_191);
        // 4 KiB sectors: one LBA per block.
        let big = part(1, types::AETHERION_DATA, 256, 1279, NAME);
        let p = plan(&[big], 4096, (6, 2000), None).unwrap();
        assert_eq!((p.per_block(), p.fs_blocks, p.lba(3)), (1, 1024, Some(259)));
    }

    #[test]
    fn anything_doubtful_is_refused() {
        let usable = (34, 1_000_000);
        let ok = |i, f, l| part(i, types::AETHERION_DATA, f, l, NAME);
        assert_eq!(plan(&[], 512, usable, None), Err(DataError::Missing));
        assert_eq!(
            plan(&[part(1, types::AETHERION_DATA, 2048, 9999, "DATA")], 512, usable, None),
            Err(DataError::Missing)
        );
        assert_eq!(plan(&[ok(1, 2048, 9999), ok(2, 10_240, 20_000)], 512, usable, None), Err(DataError::Several(2)));
        assert_eq!(
            plan(&[part(3, types::MS_BASIC_DATA, 2048, 9999, NAME)], 512, usable, None),
            Err(DataError::WrongType(3))
        );
        assert_eq!(plan(&[ok(1, 2048, 9999)], 520, usable, None), Err(DataError::BlockSize(520)));
        assert_eq!(plan(&[ok(1, 2048, 9999)], 8192, usable, None), Err(DataError::BlockSize(8192)));
        assert_eq!(plan(&[ok(1, 2049, 9999)], 512, usable, None), Err(DataError::Unaligned(1)));
        assert_eq!(plan(&[ok(1, 2048, 4094)], 512, usable, None), Err(DataError::TooSmall(1)));
        assert!(plan(&[ok(1, 2048, 4095)], 512, usable, None).is_ok(), "exactly 1 MiB");
        assert_eq!(plan(&[ok(1, 2048, 9999)], 512, (4096, 1_000_000), None), Err(DataError::Outside(1)));
        assert_eq!(plan(&[ok(1, 2048, 9999)], 512, (34, 9000), None), Err(DataError::Outside(1)));
        assert_eq!(plan(&[ok(1, 2048, 9999)], 512, usable, Some((9000, 12_000))), Err(DataError::Outside(1)));
        let other = part(2, types::LINUX_FS, 8192, 12_000, "x");
        assert_eq!(plan(&[ok(1, 2048, 9999), other], 512, usable, None), Err(DataError::Outside(1)));
    }
}
