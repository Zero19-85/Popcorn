//! GUID Partition Table (UEFI 2.10 §5.3), read-only.
//!
//! [`read`] takes a disk's block size and block count and a block reader,
//! and returns the partitions only after every check passed:
//! * LBA 0 holds a protective MBR (boot signature, an 0xEE partition; a
//!   hybrid MBR is accepted);
//! * the header has the `EFI PART` signature, a size of 92 bytes up to one
//!   block, a matching CRC32, its own LBA in `MyLBA`, a usable range inside
//!   the disk, and an entry array (128-byte entries or larger multiples of
//!   8, at most [`MAX_ENTRIES`] / [`MAX_ENTRY_BYTES`]) that lies on the disk
//!   outside the usable range;
//! * the entry array matches its CRC32, and every used entry lies inside
//!   the usable range without overlapping another one.
//!
//! The primary header (LBA 1) is used when it is valid; the backup header
//! (last LBA) is then checked against it (same disk GUID and entry CRC,
//! pointing back at LBA 1) and the result reported. A disk whose primary
//! header is damaged is read from the backup, as UEFI firmware does.
//! Nothing is ever repaired or written.
//!
//! [`find_boot_disk`] picks the disk whose GPT disk GUID (and, if given,
//! one partition GUID) is the one the bootloader reported, and refuses to
//! pick when two disks carry it (cloned sticks).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Entries read at most.
pub const MAX_ENTRIES: u32 = 1024;
/// Bytes of entry array read at most.
pub const MAX_ENTRY_BYTES: usize = 128 * 1024;
/// UTF-16 code units in a partition name.
pub const NAME_UNITS: usize = 36;

/// A GUID in GPT's on-disk byte order (the first three fields little-endian).
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    /// All zero (an unused entry's type).
    pub const ZERO: Guid = Guid([0; 16]);

    /// The GUID `aaaaaaaa-bbbb-cccc-dddd-dddddddddddd` from its fields.
    pub const fn from_fields(a: u32, b: u16, c: u16, d: [u8; 8]) -> Self {
        let a = a.to_le_bytes();
        let b = b.to_le_bytes();
        let c = c.to_le_bytes();
        Guid([a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
    }

    /// Whether every byte is zero.
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 16]
    }

    fn at(b: &[u8], off: usize) -> Self {
        let mut g = [0u8; 16];
        g.copy_from_slice(&b[off..off + 16]);
        Guid(g)
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = &self.0;
        write!(
            f,
            "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-",
            u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
            u16::from_le_bytes([g[4], g[5]]),
            u16::from_le_bytes([g[6], g[7]]),
            g[8],
            g[9]
        )?;
        for b in &g[10..] {
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Partition type GUIDs this kernel names.
pub mod types {
    use super::Guid;

    /// EFI System Partition.
    pub const ESP: Guid =
        Guid::from_fields(0xC12A_7328, 0xF81F, 0x11D2, [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B]);
    /// Microsoft basic data (FAT, exFAT, NTFS data volumes).
    pub const MS_BASIC_DATA: Guid =
        Guid::from_fields(0xEBD0_A0A2, 0xB9E5, 0x4433, [0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7]);
    /// Microsoft reserved.
    pub const MS_RESERVED: Guid =
        Guid::from_fields(0xE3C9_E316, 0x0B5C, 0x4DB8, [0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE]);
    /// Windows recovery environment.
    pub const MS_RECOVERY: Guid =
        Guid::from_fields(0xDE94_BBA4, 0x06D1, 0x4D40, [0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC]);
    /// Linux filesystem data.
    pub const LINUX_FS: Guid =
        Guid::from_fields(0x0FC6_3DAF, 0x8483, 0x4772, [0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4]);
    /// Linux swap.
    pub const LINUX_SWAP: Guid =
        Guid::from_fields(0x0657_FD6D, 0xA4AB, 0x43C4, [0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F, 0x4F]);
    /// BIOS boot partition (GRUB).
    pub const BIOS_BOOT: Guid =
        Guid::from_fields(0x2168_6148, 0x6449, 0x6E6F, [0x74, 0x4E, 0x65, 0x65, 0x64, 0x45, 0x46, 0x49]);
    /// Aetherion's persistent data volume (AetherionFS, mounted at `/data`):
    /// `41455448-4441-5441-A000-534F56444154` ("AETH" "DA" "TA" "SOVDAT").
    /// Part of the on-disk format.
    pub const AETHERION_DATA: Guid =
        Guid::from_fields(0x4145_5448, 0x4441, 0x5441, [0xA0, 0x00, 0x53, 0x4F, 0x56, 0x44, 0x41, 0x54]);

    /// Short name of a partition type.
    pub fn name(t: &Guid) -> &'static str {
        match *t {
            ESP => "EFI system",
            MS_BASIC_DATA => "basic data",
            MS_RESERVED => "MS reserved",
            MS_RECOVERY => "WinRE",
            LINUX_FS => "Linux fs",
            LINUX_SWAP => "Linux swap",
            BIOS_BOOT => "BIOS boot",
            AETHERION_DATA => "Aetherion data",
            _ => "other",
        }
    }
}

/// CRC-32 (IEEE 802.3, reflected), as GPT uses.
pub fn crc32(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };
    let mut crc = !0u32;
    for &b in data {
        crc = TABLE[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Why a table was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GptError {
    /// The block size is not a power of two in 512..=4096, or the disk is
    /// too small to hold a GPT.
    BadDisk,
    /// The reader failed on this LBA.
    Read(u64),
    /// LBA 0 has no protective MBR (boot signature + an 0xEE partition).
    NoProtectiveMbr,
    /// No `EFI PART` signature.
    NoSignature,
    /// Header size outside 92..=block size.
    BadHeaderSize,
    /// Header CRC32 mismatch.
    HeaderCrc,
    /// `MyLBA` is not where the header was read.
    WrongLba,
    /// Usable range, alternate LBA or entry array outside the disk or
    /// overlapping each other.
    BadGeometry,
    /// Entry size not a multiple of 8 of at least 128 bytes, or too many
    /// entries.
    BadEntries,
    /// Entry array CRC32 mismatch.
    EntriesCrc,
    /// A used entry outside the usable range or ending before it starts
    /// (its 1-based index).
    BadPartition(u32),
    /// Two used entries overlap (1-based indices).
    Overlap(u32, u32),
}

impl fmt::Display for GptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GptError::BadDisk => write!(f, "block size or disk size unusable"),
            GptError::Read(lba) => write!(f, "read of LBA {lba} failed"),
            GptError::NoProtectiveMbr => write!(f, "no protective MBR"),
            GptError::NoSignature => write!(f, "no GPT signature"),
            GptError::BadHeaderSize => write!(f, "bad header size"),
            GptError::HeaderCrc => write!(f, "header CRC mismatch"),
            GptError::WrongLba => write!(f, "header names another LBA"),
            GptError::BadGeometry => write!(f, "usable range / entry array outside the disk"),
            GptError::BadEntries => write!(f, "bad entry size or count"),
            GptError::EntriesCrc => write!(f, "entry array CRC mismatch"),
            GptError::BadPartition(i) => write!(f, "partition {i} outside the usable range"),
            GptError::Overlap(a, b) => write!(f, "partitions {a} and {b} overlap"),
        }
    }
}

/// A validated GPT header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// LBA of this header.
    pub my_lba: u64,
    /// LBA of the other header.
    pub alternate_lba: u64,
    /// First LBA a partition may use.
    pub first_usable: u64,
    /// Last LBA a partition may use.
    pub last_usable: u64,
    /// The disk's GUID.
    pub disk_guid: Guid,
    /// First LBA of the entry array.
    pub entries_lba: u64,
    /// Entries in the array.
    pub entry_count: u32,
    /// Bytes per entry.
    pub entry_size: u32,
    /// CRC32 of the entry array.
    pub entries_crc: u32,
}

impl Header {
    /// Bytes of the entry array.
    pub fn entry_bytes(&self) -> usize {
        self.entry_count as usize * self.entry_size as usize
    }

    /// Blocks the entry array occupies.
    pub fn entry_blocks(&self, block_size: u32) -> u64 {
        (self.entry_bytes() as u64).div_ceil(u64::from(block_size))
    }
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(x)
}

fn block_size_ok(bs: u32) -> bool {
    bs.is_power_of_two() && (512..=4096).contains(&bs)
}

/// Validate the header in `block` (one block, read from `lba` of a disk of
/// `blocks` blocks of `block.len()` bytes).
pub fn parse_header(block: &[u8], lba: u64, blocks: u64) -> Result<Header, GptError> {
    let bs = u32::try_from(block.len()).map_err(|_| GptError::BadDisk)?;
    if !block_size_ok(bs) || blocks < 3 {
        return Err(GptError::BadDisk);
    }
    if &block[..8] != b"EFI PART" {
        return Err(GptError::NoSignature);
    }
    let size = u32_at(block, 12) as usize;
    if size < 92 || size > block.len() {
        return Err(GptError::BadHeaderSize);
    }
    let mut copy = block[..size].to_vec();
    copy[16..20].fill(0);
    if crc32(&copy) != u32_at(block, 16) {
        return Err(GptError::HeaderCrc);
    }
    let h = Header {
        my_lba: u64_at(block, 24),
        alternate_lba: u64_at(block, 32),
        first_usable: u64_at(block, 40),
        last_usable: u64_at(block, 48),
        disk_guid: Guid::at(block, 56),
        entries_lba: u64_at(block, 72),
        entry_count: u32_at(block, 80),
        entry_size: u32_at(block, 84),
        entries_crc: u32_at(block, 88),
    };
    if h.my_lba != lba {
        return Err(GptError::WrongLba);
    }
    if h.entry_size < 128 || h.entry_size % 8 != 0 || h.entry_count > MAX_ENTRIES || h.entry_bytes() > MAX_ENTRY_BYTES {
        return Err(GptError::BadEntries);
    }
    let last = blocks - 1;
    let entries_end = h.entries_lba.checked_add(h.entry_blocks(bs)).ok_or(GptError::BadGeometry)?;
    let usable = h.first_usable..=h.last_usable;
    let geometry_ok = h.first_usable <= h.last_usable
        && h.first_usable > 1
        && h.last_usable < last
        && h.alternate_lba <= last
        && h.alternate_lba != h.my_lba
        && !usable.contains(&h.my_lba)
        && !usable.contains(&h.alternate_lba)
        && h.entries_lba > 0
        && entries_end <= blocks
        // The entry array lies wholly before or after the usable range and
        // does not cover either header.
        && (entries_end <= h.first_usable || h.entries_lba > h.last_usable)
        && !(h.entries_lba..entries_end).contains(&h.my_lba)
        && !(h.entries_lba..entries_end).contains(&h.alternate_lba);
    if !geometry_ok {
        return Err(GptError::BadGeometry);
    }
    Ok(h)
}

/// One used partition entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partition {
    /// 1-based index in the entry array (what Limine and Linux call the
    /// partition number).
    pub index: u32,
    /// Type GUID.
    pub type_guid: Guid,
    /// Unique partition GUID.
    pub guid: Guid,
    /// First LBA.
    pub first_lba: u64,
    /// Last LBA (inclusive).
    pub last_lba: u64,
    /// Attribute bits.
    pub attributes: u64,
    /// Name (UTF-16LE, NUL-padded).
    pub name: [u16; NAME_UNITS],
}

impl Partition {
    /// Blocks it spans.
    pub fn blocks(&self) -> u64 {
        self.last_lba - self.first_lba + 1
    }

    /// Its name, unpaired surrogates replaced.
    pub fn name(&self) -> String {
        let n = self.name.iter().position(|&c| c == 0).unwrap_or(NAME_UNITS);
        char::decode_utf16(self.name[..n].iter().copied()).map(|c| c.unwrap_or('\u{FFFD}')).collect()
    }

    /// Short type name ([`types::name`]).
    pub fn kind(&self) -> &'static str {
        types::name(&self.type_guid)
    }
}

/// Check the entry array `bytes` against header `h` and return the used
/// entries.
pub fn parse_entries(h: &Header, bytes: &[u8]) -> Result<Vec<Partition>, GptError> {
    let n = h.entry_bytes();
    if bytes.len() < n {
        return Err(GptError::BadEntries);
    }
    if crc32(&bytes[..n]) != h.entries_crc {
        return Err(GptError::EntriesCrc);
    }
    let mut parts: Vec<Partition> = Vec::new();
    for (i, e) in bytes[..n].chunks_exact(h.entry_size as usize).enumerate() {
        let type_guid = Guid::at(e, 0);
        if type_guid.is_zero() {
            continue;
        }
        let index = i as u32 + 1;
        let (first_lba, last_lba) = (u64_at(e, 32), u64_at(e, 40));
        if first_lba > last_lba || first_lba < h.first_usable || last_lba > h.last_usable {
            return Err(GptError::BadPartition(index));
        }
        let mut name = [0u16; NAME_UNITS];
        for (k, c) in name.iter_mut().enumerate() {
            *c = u16::from_le_bytes([e[56 + 2 * k], e[57 + 2 * k]]);
        }
        parts.push(Partition {
            index,
            type_guid,
            guid: Guid::at(e, 16),
            first_lba,
            last_lba,
            attributes: u64_at(e, 48),
            name,
        });
    }
    let mut by_start: Vec<&Partition> = parts.iter().collect();
    by_start.sort_by_key(|p| p.first_lba);
    for w in by_start.windows(2) {
        if w[1].first_lba <= w[0].last_lba {
            return Err(GptError::Overlap(w[0].index.min(w[1].index), w[0].index.max(w[1].index)));
        }
    }
    Ok(parts)
}

/// Whether `block0` is a protective (or hybrid) MBR.
pub fn protective_mbr(block0: &[u8]) -> bool {
    block0.len() >= 512
        && block0[510] == 0x55
        && block0[511] == 0xAA
        && (0..4).any(|i| block0[446 + 16 * i + 4] == 0xEE)
}

/// What the backup header said about the primary one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backup {
    /// Valid, and it describes the same table.
    Agrees,
    /// Valid, but its disk GUID, entry CRC or alternate LBA differ.
    Differs,
    /// Unreadable or invalid.
    Bad(GptError),
    /// The table was read from the backup (the primary is bad).
    InUse(GptError),
}

/// A disk's partition table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gpt {
    /// The header the partitions come from.
    pub header: Header,
    /// Used entries, in array order.
    pub partitions: Vec<Partition>,
    /// The other header.
    pub backup: Backup,
}

impl Gpt {
    /// The partition with unique GUID `g`.
    pub fn partition(&self, g: &Guid) -> Option<&Partition> {
        self.partitions.iter().find(|p| p.guid == *g)
    }

    /// The partition with 1-based index `i`.
    pub fn by_index(&self, i: u32) -> Option<&Partition> {
        self.partitions.iter().find(|p| p.index == i)
    }
}

/// Read and validate the GPT of a disk of `blocks` blocks of `block_size`
/// bytes; `read(lba, buf)` fills `buf` (a whole number of blocks) from
/// `lba`.
pub fn read(block_size: u32, blocks: u64, read: &mut impl FnMut(u64, &mut [u8]) -> bool) -> Result<Gpt, GptError> {
    if !block_size_ok(block_size) || blocks < 3 {
        return Err(GptError::BadDisk);
    }
    let bs = block_size as usize;
    let mut block = vec![0u8; bs];
    if !read(0, &mut block) {
        return Err(GptError::Read(0));
    }
    if !protective_mbr(&block) {
        return Err(GptError::NoProtectiveMbr);
    }
    let mut table = |lba: u64| -> Result<(Header, Vec<Partition>), GptError> {
        let mut block = vec![0u8; bs];
        if !read(lba, &mut block) {
            return Err(GptError::Read(lba));
        }
        let h = parse_header(&block, lba, blocks)?;
        let mut entries = vec![0u8; h.entry_blocks(block_size) as usize * bs];
        if !read(h.entries_lba, &mut entries) {
            return Err(GptError::Read(h.entries_lba));
        }
        Ok((h, parse_entries(&h, &entries)?))
    };
    match table(1) {
        Ok((header, partitions)) => {
            let backup = match table(header.alternate_lba) {
                Ok((b, _))
                    if b.disk_guid == header.disk_guid
                        && b.entries_crc == header.entries_crc
                        && b.alternate_lba == 1 =>
                {
                    Backup::Agrees
                }
                Ok(_) => Backup::Differs,
                Err(e) => Backup::Bad(e),
            };
            Ok(Gpt { header, partitions, backup })
        }
        Err(primary) => {
            let (header, partitions) = table(blocks - 1).map_err(|_| primary)?;
            Ok(Gpt { header, partitions, backup: Backup::InUse(primary) })
        }
    }
}

/// Which disk is the boot disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootMatch {
    /// The disk at this position.
    Found(usize),
    /// No disk carries the GUID.
    NotFound,
    /// This many disks carry it (cloned media): none is chosen.
    Ambiguous(usize),
    /// The disk at this position carries the disk GUID but not the
    /// partition GUID the bootloader named.
    PartitionMissing(usize),
}

/// The disk whose GPT disk GUID is `disk` (and which holds a partition with
/// GUID `part`, when the bootloader named one), among `disks` (`None`: no
/// valid GPT). A zero `disk` GUID matches nothing.
pub fn find_boot_disk<'a>(
    disks: impl IntoIterator<Item = Option<&'a Gpt>>,
    disk: &Guid,
    part: Option<&Guid>,
) -> BootMatch {
    if disk.is_zero() {
        return BootMatch::NotFound;
    }
    let mut hits =
        disks.into_iter().enumerate().filter_map(|(i, g)| g.filter(|g| g.header.disk_guid == *disk).map(|g| (i, g)));
    let Some((i, g)) = hits.next() else { return BootMatch::NotFound };
    let more = hits.count();
    if more > 0 {
        return BootMatch::Ambiguous(more + 1);
    }
    match part {
        Some(p) if !p.is_zero() && g.partition(p).is_none() => BootMatch::PartitionMissing(i),
        _ => BootMatch::Found(i),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test disk: `blocks` blocks of `bs` bytes with a protective MBR,
    /// primary and backup GPT and `parts` = (type, first, last, name).
    struct Disk {
        bs: usize,
        bytes: Vec<u8>,
    }

    const DISK: Guid = Guid::from_fields(0x1234_5678, 0x9abc, 0x4def, [0x80, 1, 2, 3, 4, 5, 6, 7]);

    fn part_guid(i: u32) -> Guid {
        Guid::from_fields(0xa000_0000 + i, 0x1111, 0x4222, [0x83, 0, 0, 0, 0, 0, 0, i as u8])
    }

    impl Disk {
        fn new(bs: usize, blocks: u64, parts: &[(Guid, u64, u64, &str)]) -> Self {
            let mut bytes = vec![0u8; bs * blocks as usize];
            // Protective MBR.
            bytes[446 + 4] = 0xEE;
            bytes[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
            bytes[446 + 12..446 + 16].copy_from_slice(&(blocks.min(0xffff_ffff) as u32 - 1).to_le_bytes());
            bytes[510] = 0x55;
            bytes[511] = 0xAA;
            let count = 128u32;
            let entry_blocks = (count as usize * 128).div_ceil(bs) as u64;
            let mut entries = vec![0u8; count as usize * 128];
            for (i, (t, first, last, name)) in parts.iter().enumerate() {
                let e = &mut entries[i * 128..(i + 1) * 128];
                e[..16].copy_from_slice(&t.0);
                e[16..32].copy_from_slice(&part_guid(i as u32 + 1).0);
                e[32..40].copy_from_slice(&first.to_le_bytes());
                e[40..48].copy_from_slice(&last.to_le_bytes());
                for (k, c) in name.encode_utf16().enumerate() {
                    e[56 + 2 * k..58 + 2 * k].copy_from_slice(&c.to_le_bytes());
                }
            }
            let ecrc = crc32(&entries);
            let first_usable = 2 + entry_blocks;
            let last_usable = blocks - 2 - entry_blocks;
            let mut d = Disk { bs, bytes };
            d.put(2, &entries);
            d.put(blocks - 1 - entry_blocks, &entries);
            let h = Self::header(1, blocks - 1, first_usable, last_usable, 2, count, ecrc);
            d.put(1, &h);
            let b = Self::header(blocks - 1, 1, first_usable, last_usable, blocks - 1 - entry_blocks, count, ecrc);
            d.put(blocks - 1, &b);
            d
        }

        fn header(my: u64, alt: u64, first: u64, last: u64, entries: u64, count: u32, ecrc: u32) -> Vec<u8> {
            let mut h = vec![0u8; 92];
            h[..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            h[24..32].copy_from_slice(&my.to_le_bytes());
            h[32..40].copy_from_slice(&alt.to_le_bytes());
            h[40..48].copy_from_slice(&first.to_le_bytes());
            h[48..56].copy_from_slice(&last.to_le_bytes());
            h[56..72].copy_from_slice(&DISK.0);
            h[72..80].copy_from_slice(&entries.to_le_bytes());
            h[80..84].copy_from_slice(&count.to_le_bytes());
            h[84..88].copy_from_slice(&128u32.to_le_bytes());
            h[88..92].copy_from_slice(&ecrc.to_le_bytes());
            let crc = crc32(&h);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
            h
        }

        fn put(&mut self, lba: u64, data: &[u8]) {
            let at = lba as usize * self.bs;
            self.bytes[at..at + data.len()].copy_from_slice(data);
        }

        fn blocks(&self) -> u64 {
            (self.bytes.len() / self.bs) as u64
        }

        /// Re-seal the header at `lba` after editing it.
        fn reseal(&mut self, lba: u64) {
            let at = lba as usize * self.bs;
            let h = &mut self.bytes[at..at + 92];
            h[16..20].fill(0);
            let crc = crc32(h);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
        }

        fn read(&self) -> Result<Gpt, GptError> {
            let (bs, bytes) = (self.bs, &self.bytes);
            read(bs as u32, self.blocks(), &mut |lba, buf| {
                let at = lba as usize * bs;
                match bytes.get(at..at + buf.len()) {
                    Some(src) => {
                        buf.copy_from_slice(src);
                        true
                    }
                    None => false,
                }
            })
        }
    }

    fn two_parts(bs: usize, blocks: u64) -> Disk {
        let unit = (1 << 20) / bs as u64; // 1 MiB
        Disk::new(
            bs,
            blocks,
            &[
                (types::ESP, unit, 3 * unit - 1, "EFI system"),
                (types::MS_BASIC_DATA, 3 * unit, 5 * unit - 1, "SOVLOGS"),
            ],
        )
    }

    #[test]
    fn crc32_and_guid_text() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        // GPT's mixed-endian encoding: the ESP type as it lies on disk.
        assert_eq!(
            types::ESP.0,
            [0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B]
        );
        assert_eq!(alloc::format!("{}", types::ESP), "C12A7328-F81F-11D2-BA4B-00A0C93EC93B");
        assert_eq!(alloc::format!("{}", types::MS_BASIC_DATA), "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7");
        assert_eq!(types::name(&types::LINUX_FS), "Linux fs");
        assert_eq!(types::name(&DISK), "other");
        assert!(Guid::ZERO.is_zero() && !DISK.is_zero());
    }

    #[test]
    fn reads_a_table_with_512_and_4096_byte_blocks() {
        for (bs, blocks) in [(512usize, 131_072u64), (4096, 16_384)] {
            let d = two_parts(bs, blocks);
            let g = d.read().expect("valid GPT");
            assert_eq!(g.backup, Backup::Agrees, "{bs}");
            assert_eq!(g.header.disk_guid, DISK);
            assert_eq!(g.header.my_lba, 1);
            assert_eq!(g.header.alternate_lba, blocks - 1);
            assert_eq!(g.partitions.len(), 2);
            let esp = &g.partitions[0];
            assert_eq!((esp.index, esp.kind(), esp.name().as_str()), (1, "EFI system", "EFI system"));
            let logs = g.by_index(2).expect("partition 2");
            assert_eq!((logs.kind(), logs.name().as_str(), logs.guid), ("basic data", "SOVLOGS", part_guid(2)));
            assert_eq!(g.partition(&part_guid(1)).map(|p| p.index), Some(1));
            assert!(g.partition(&part_guid(9)).is_none());
            assert_eq!(esp.blocks(), esp.last_lba - esp.first_lba + 1);
        }
    }

    #[test]
    fn damaged_primary_falls_back_to_the_backup() {
        let mut d = two_parts(512, 65_536);
        d.bytes[512 + 60] ^= 1; // the disk GUID, CRC not updated
        let g = d.read().expect("backup");
        assert_eq!(g.backup, Backup::InUse(GptError::HeaderCrc));
        assert_eq!(g.header.my_lba, 65_535);
        assert_eq!(g.partitions.len(), 2);

        // A damaged backup is reported, the primary still used.
        let mut d = two_parts(512, 65_536);
        d.bytes[65_535 * 512] = b'X';
        assert_eq!(d.read().expect("primary").backup, Backup::Bad(GptError::NoSignature));

        // A backup describing another disk.
        let mut d = two_parts(512, 65_536);
        d.bytes[65_535 * 512 + 56] ^= 0xff;
        d.reseal(65_535);
        assert_eq!(d.read().expect("primary").backup, Backup::Differs);

        // Both bad: the primary's error.
        let mut d = two_parts(512, 65_536);
        d.bytes[512] = b'X';
        d.bytes[65_535 * 512] = b'X';
        assert_eq!(d.read(), Err(GptError::NoSignature));
    }

    #[test]
    fn refusals() {
        let blocks = 65_536u64;
        // No protective MBR.
        let mut d = two_parts(512, blocks);
        d.bytes[446 + 4] = 0x07;
        assert_eq!(d.read(), Err(GptError::NoProtectiveMbr));
        let mut d = two_parts(512, blocks);
        d.bytes[511] = 0;
        assert_eq!(d.read(), Err(GptError::NoProtectiveMbr));

        // Header field edits (re-sealed, so only the semantic check fails).
        let edit = |off: usize, v: u64| {
            let mut d = two_parts(512, blocks);
            d.bytes[512 + off..512 + off + 8].copy_from_slice(&v.to_le_bytes());
            d.reseal(1);
            d.bytes[(blocks as usize - 1) * 512] = b'X'; // no backup to fall back to
            d.read()
        };
        assert_eq!(edit(24, 5), Err(GptError::WrongLba));
        assert_eq!(edit(40, 1), Err(GptError::BadGeometry), "usable range over the header");
        assert_eq!(edit(48, blocks), Err(GptError::BadGeometry), "usable range past the disk");
        assert_eq!(edit(32, blocks), Err(GptError::BadGeometry), "alternate past the disk");
        assert_eq!(edit(72, 40), Err(GptError::BadGeometry), "entries inside the usable range");
        assert_eq!(edit(72, blocks - 2), Err(GptError::BadGeometry), "entries past the disk");
        assert_eq!(edit(72, 0), Err(GptError::BadGeometry), "entries over the MBR");
        assert_eq!(edit(80, u64::from(MAX_ENTRIES + 1) | (128 << 32)), Err(GptError::BadEntries));
        assert_eq!(edit(80, 128 | (100 << 32)), Err(GptError::BadEntries), "entry size 100");
        assert_eq!(edit(80, 128 | (132 << 32)), Err(GptError::BadEntries), "entry size not a multiple of 8");
        assert_eq!(edit(80, 1024 | (4096 << 32)), Err(GptError::BadEntries), "4 MiB of entries");

        // Header size and CRC.
        let mut d = two_parts(512, blocks);
        d.bytes[512 + 12..512 + 16].copy_from_slice(&600u32.to_le_bytes());
        d.bytes[(blocks as usize - 1) * 512] = b'X';
        assert_eq!(d.read(), Err(GptError::BadHeaderSize));

        // Entry array CRC, partitions outside the range or overlapping.
        let mut d = two_parts(512, blocks);
        d.bytes[2 * 512 + 128 + 60] ^= 1;
        d.bytes[(blocks as usize - 1) * 512] = b'X';
        assert_eq!(d.read(), Err(GptError::EntriesCrc));
        let d = Disk::new(512, blocks, &[(types::ESP, 10, 100, "low")]);
        assert_eq!(d.read(), Err(GptError::BadPartition(1)));
        let d = Disk::new(512, blocks, &[(types::ESP, 2048, blocks - 2, "high")]);
        assert_eq!(d.read(), Err(GptError::BadPartition(1)));
        let d = Disk::new(512, blocks, &[(types::ESP, 4096, 2048, "backwards")]);
        assert_eq!(d.read(), Err(GptError::BadPartition(1)));
        let d = Disk::new(512, blocks, &[(types::ESP, 2048, 8191, "a"), (types::LINUX_FS, 8191, 9000, "b")]);
        assert_eq!(d.read(), Err(GptError::Overlap(1, 2)));
        let d = Disk::new(512, blocks, &[(types::ESP, 9000, 9999, "a"), (types::LINUX_FS, 2048, 9000, "b")]);
        assert_eq!(d.read(), Err(GptError::Overlap(1, 2)), "unsorted entries");

        // Disk shape and reader failures.
        assert_eq!(read(1000, 100, &mut |_, _| true), Err(GptError::BadDisk));
        assert_eq!(read(512, 2, &mut |_, _| true), Err(GptError::BadDisk));
        assert_eq!(read(512, 100, &mut |_, _| false), Err(GptError::Read(0)));
        let d = two_parts(512, blocks);
        let got = read(512, blocks, &mut |lba, buf| {
            if lba >= 2 {
                return false;
            }
            buf.copy_from_slice(&d.bytes[lba as usize * 512..lba as usize * 512 + buf.len()]);
            true
        });
        assert_eq!(got, Err(GptError::Read(2)));
        assert!(parse_header(&[0u8; 100], 1, blocks).is_err());
    }

    #[test]
    fn unused_entries_and_names() {
        let mut parts = vec![(types::ESP, 2048u64, 4095u64, "")];
        parts.push((Guid::ZERO, 0, 0, ""));
        parts.push((types::LINUX_FS, 4096, 8191, "Ünïcödé name 💾"));
        let d = Disk::new(512, 65_536, &parts);
        let g = d.read().expect("valid");
        let idx: Vec<u32> = g.partitions.iter().map(|p| p.index).collect();
        assert_eq!(idx, [1, 3], "entry 2 is unused; numbering keeps the array position");
        assert_eq!(g.partitions[1].name(), "Ünïcödé name 💾");
        assert_eq!(g.partitions[0].name(), "");
        // An unpaired surrogate is replaced, not refused.
        let mut d = Disk::new(512, 65_536, &[(types::ESP, 2048, 4095, "ab")]);
        d.bytes[2 * 512 + 58..2 * 512 + 60].copy_from_slice(&0xD800u16.to_le_bytes());
        let crc = crc32(&d.bytes[2 * 512..2 * 512 + 128 * 128]);
        d.bytes[512 + 88..512 + 92].copy_from_slice(&crc.to_le_bytes());
        d.reseal(1);
        assert_eq!(d.read().expect("valid").partitions[0].name(), "a\u{FFFD}");
    }

    #[test]
    fn boot_disk_by_guid_never_by_position() {
        let boot = two_parts(512, 65_536).read().expect("boot");
        let mut other = boot.clone();
        other.header.disk_guid = part_guid(77);
        let esp = part_guid(1);

        // Found wherever it is; a disk without a GPT is skipped.
        assert_eq!(find_boot_disk([Some(&other), None, Some(&boot)], &DISK, Some(&esp)), BootMatch::Found(2));
        assert_eq!(find_boot_disk([Some(&boot), Some(&other)], &DISK, None), BootMatch::Found(0));
        assert_eq!(find_boot_disk([Some(&boot)], &DISK, Some(&Guid::ZERO)), BootMatch::Found(0));
        // Not there, or the bootloader gave no GUID.
        assert_eq!(find_boot_disk([Some(&other), None], &DISK, Some(&esp)), BootMatch::NotFound);
        assert_eq!(find_boot_disk([Some(&boot)], &Guid::ZERO, None), BootMatch::NotFound);
        assert_eq!(find_boot_disk(core::iter::empty(), &DISK, None), BootMatch::NotFound);
        // A clone of the boot stick: neither is chosen.
        assert_eq!(
            find_boot_disk([Some(&boot), Some(&other), Some(&boot)], &DISK, Some(&esp)),
            BootMatch::Ambiguous(2)
        );
        // The disk GUID matches but the partition the bootloader named is
        // not on it.
        assert_eq!(find_boot_disk([Some(&boot)], &DISK, Some(&part_guid(9))), BootMatch::PartitionMissing(0));
    }
}
