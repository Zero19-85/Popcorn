//! FAT32, read-only, and only as far as the log partition needs: the
//! preallocated record files in its root directory and the blocks they
//! occupy.
//!
//! [`open`] checks the boot sector (jump, 0x55AA, bytes per sector equal to
//! the disk's block size, a power-of-two cluster size up to 64 KiB, one or
//! two FATs, the FAT32 layout: no fixed root directory, a 32-bit FAT size,
//! a root cluster inside the volume) and that the volume *is* FAT32 by the
//! specification's one rule, at least 65 525 clusters: a smaller volume is
//! FAT16 whatever its label says, and reading its 16-bit FAT as 32-bit
//! entries would give wrong block ranges.
//!
//! [`records`] lists the regular files of the root directory (long names
//! when their checksum matches, else the 8.3 name) and keeps a file only if
//! it is *preallocated*: a size that is a non-zero multiple of the block
//! size, a cluster chain of exactly the clusters the size needs, ending in
//! an end-of-chain mark, with no cluster out of the volume or marked bad,
//! and (with two mirrored FATs) the same entries in both copies. Anything
//! else is skipped and counted. A cluster claimed twice (by two files, or a
//! file and the root directory) refuses the whole volume: its FAT cannot be
//! trusted.
//!
//! Extents come out in volume-relative blocks, inside the data area. This
//! module never writes; what may be written is the caller's decision.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Fewest clusters of a FAT32 volume (fewer is FAT16 or FAT12).
pub const FAT32_MIN_CLUSTERS: u64 = 65_525;
/// Record files listed at most.
pub const MAX_FILES: usize = 64;
/// Bytes of root directory read at most (2048 entries).
pub const MAX_ROOT_BYTES: usize = 64 * 1024;
/// End-of-chain marks are this or above (28-bit entries).
const EOC: u32 = 0x0FFF_FFF8;
/// A bad cluster.
const BAD: u32 = 0x0FFF_FFF7;
const ATTR_VOLUME: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LFN: u8 = 0x0F;

/// Why a volume was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatError {
    /// A block could not be read.
    Read(u64),
    /// Not a FAT32 volume this reader accepts (which check failed).
    NotFat32(&'static str),
    /// The root directory's chain is broken.
    BadRoot,
    /// A cluster belongs to two chains.
    CrossLinked(u32),
}

impl fmt::Display for FatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FatError::Read(lba) => write!(f, "read error at block {lba}"),
            FatError::NotFat32(w) => write!(f, "not FAT32 ({w})"),
            FatError::BadRoot => write!(f, "broken root directory chain"),
            FatError::CrossLinked(c) => write!(f, "cluster {c} is in two chains"),
        }
    }
}

/// A FAT32 volume's geometry (blocks relative to the volume's start).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Volume {
    /// Bytes per block (= bytes per sector).
    pub block_size: u32,
    /// Blocks per cluster.
    pub cluster_blocks: u32,
    /// First FAT.
    pub fat_start: u64,
    /// Blocks per FAT.
    pub fat_blocks: u64,
    /// FATs (1 or 2).
    pub fats: u8,
    /// Which FAT is used (0 unless mirroring is off).
    pub active_fat: u8,
    /// Whether every FAT holds the same entries.
    pub mirrored: bool,
    /// First block of cluster 2.
    pub data_start: u64,
    /// Data clusters (numbered 2..clusters + 2).
    pub clusters: u64,
    /// The root directory's first cluster.
    pub root_cluster: u32,
    /// Blocks of the volume.
    pub blocks: u64,
}

impl Volume {
    /// First block of cluster `c` (2..clusters + 2).
    pub fn cluster_block(&self, c: u32) -> u64 {
        self.data_start + u64::from(c - 2) * u64::from(self.cluster_blocks)
    }

    /// Bytes per cluster.
    pub fn cluster_bytes(&self) -> u64 {
        u64::from(self.cluster_blocks) * u64::from(self.block_size)
    }

    fn valid(&self, c: u32) -> bool {
        c >= 2 && u64::from(c) < self.clusters + 2
    }
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Read and check the boot sector of a volume of `blocks` blocks of
/// `block_size` bytes (`read(block, buf)` reads volume-relative blocks).
pub fn open(block_size: u32, blocks: u64, read: &mut impl FnMut(u64, &mut [u8]) -> bool) -> Result<Volume, FatError> {
    let bad = FatError::NotFat32;
    if !(512..=4096).contains(&block_size) || !block_size.is_power_of_two() || blocks == 0 {
        return Err(bad("block size"));
    }
    let mut bs = vec![0u8; block_size as usize];
    if !read(0, &mut bs) {
        return Err(FatError::Read(0));
    }
    if bs[510] != 0x55 || bs[511] != 0xAA || !matches!(bs[0], 0xEB | 0xE9) {
        return Err(bad("boot sector signature"));
    }
    if u32::from(u16_at(&bs, 11)) != block_size {
        return Err(bad("bytes per sector differ from the disk's block size"));
    }
    let spc = bs[13];
    if spc == 0 || !spc.is_power_of_two() || u64::from(spc) * u64::from(block_size) > 64 * 1024 {
        return Err(bad("cluster size"));
    }
    let reserved = u64::from(u16_at(&bs, 14));
    let fats = bs[16];
    if reserved == 0 || !(1..=2).contains(&fats) {
        return Err(bad("reserved sectors or FAT count"));
    }
    // FAT32: no fixed root directory, no 16-bit sizes.
    if u16_at(&bs, 17) != 0 || u16_at(&bs, 19) != 0 || u16_at(&bs, 22) != 0 {
        return Err(bad("FAT12/16 fields set"));
    }
    let total = u64::from(u32_at(&bs, 32));
    let fat_blocks = u64::from(u32_at(&bs, 36));
    if total == 0 || total > blocks || fat_blocks == 0 {
        return Err(bad("volume or FAT size"));
    }
    let ext = u16_at(&bs, 40);
    let (mirrored, active_fat) = if ext & 0x80 == 0 { (true, 0) } else { (false, (ext & 0x0f) as u8) };
    if active_fat >= fats {
        return Err(bad("active FAT"));
    }
    if u16_at(&bs, 42) != 0 {
        return Err(bad("FAT32 version"));
    }
    let data_start = reserved + u64::from(fats) * fat_blocks;
    if data_start >= total {
        return Err(bad("no data area"));
    }
    let clusters = (total - data_start) / u64::from(spc);
    if clusters < FAT32_MIN_CLUSTERS {
        return Err(bad("fewer than 65525 clusters: FAT16"));
    }
    // Every cluster needs its 4-byte entry.
    if (clusters + 2) * 4 > fat_blocks * u64::from(block_size) {
        return Err(bad("FAT too small for the volume"));
    }
    let v = Volume {
        block_size,
        cluster_blocks: u32::from(spc),
        fat_start: reserved,
        fat_blocks,
        fats,
        active_fat,
        mirrored: mirrored && fats == 2,
        data_start,
        clusters,
        root_cluster: u32_at(&bs, 44) & 0x0FFF_FFFF,
        blocks: total,
    };
    if !v.valid(v.root_cluster) {
        return Err(bad("root cluster"));
    }
    Ok(v)
}

/// FAT entries read through a one-block cache per FAT.
struct Fat<'r, R: FnMut(u64, &mut [u8]) -> bool> {
    v: Volume,
    read: &'r mut R,
    cache: [(u64, Vec<u8>); 2],
}

impl<R: FnMut(u64, &mut [u8]) -> bool> Fat<'_, R> {
    fn entry_in(&mut self, fat: u8, c: u32) -> Result<u32, FatError> {
        let bs = u64::from(self.v.block_size);
        let off = u64::from(c) * 4;
        let lba = self.v.fat_start + u64::from(fat) * self.v.fat_blocks + off / bs;
        let slot = &mut self.cache[usize::from(fat)];
        if slot.0 != lba || slot.1.is_empty() {
            slot.1.resize(bs as usize, 0);
            if !(self.read)(lba, &mut slot.1) {
                slot.1.clear();
                return Err(FatError::Read(lba));
            }
            slot.0 = lba;
        }
        Ok(u32_at(&slot.1, (off % bs) as usize) & 0x0FFF_FFFF)
    }

    /// The entry for cluster `c`, `None` when mirrored copies disagree.
    fn entry(&mut self, c: u32) -> Result<Option<u32>, FatError> {
        let e = self.entry_in(self.v.active_fat, c)?;
        if self.v.mirrored && self.entry_in(1, c)? != e {
            return Ok(None);
        }
        Ok(Some(e))
    }

    /// The chain from `first`, at most `max` clusters, if it ends in an
    /// end-of-chain mark within them and every link is valid.
    fn chain(&mut self, first: u32, max: u64) -> Result<Option<Vec<u32>>, FatError> {
        let mut out = Vec::new();
        let mut c = first;
        loop {
            if !self.v.valid(c) || out.len() as u64 >= max {
                return Ok(None);
            }
            out.push(c);
            match self.entry(c)? {
                Some(n) if n >= EOC => return Ok(Some(out)),
                Some(n) if n == BAD || n < 2 => return Ok(None),
                Some(n) => c = n,
                None => return Ok(None),
            }
        }
    }
}

/// A preallocated file of the root directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordFile {
    /// Its name (long name, else `NAME.EXT`).
    pub name: String,
    /// Bytes (a multiple of the block size).
    pub size: u64,
    /// Volume-relative `(first block, blocks)` runs, in file order,
    /// covering exactly `size` bytes.
    pub extents: Vec<(u64, u64)>,
}

impl RecordFile {
    /// Blocks.
    pub fn blocks(&self) -> u64 {
        self.extents.iter().map(|e| e.1).sum()
    }

    /// The volume blocks holding file blocks `first..first + count`, as
    /// runs in file order; `None` past the end.
    pub fn map(&self, first: u64, count: u64) -> Option<Vec<(u64, u64)>> {
        let end = first.checked_add(count)?;
        if end > self.blocks() {
            return None;
        }
        let mut out = Vec::new();
        let mut at = 0u64; // file block where the current extent starts
        for &(start, n) in &self.extents {
            let (lo, hi) = (first.max(at), end.min(at + n));
            if lo < hi {
                out.push((start + (lo - at), hi - lo));
            }
            at += n;
        }
        Some(out)
    }
}

/// The record files of a volume.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Records {
    /// Kept files, in directory order.
    pub files: Vec<RecordFile>,
    /// Regular files skipped (not preallocated, not a usable name, over
    /// [`MAX_FILES`]).
    pub skipped: u32,
}

/// Long-name checksum of an 8.3 name.
fn lfn_checksum(short: &[u8]) -> u8 {
    short.iter().fold(0u8, |s, &c| s.rotate_right(1).wrapping_add(c))
}

fn short_name(e: &[u8]) -> String {
    let part = |b: &[u8]| String::from_utf8_lossy(b).trim_end().into();
    let (base, ext): (String, String) = (part(&e[0..8]), part(&e[8..11]));
    let mut base = base;
    // 0x05 stands for a leading 0xE5.
    if base.as_bytes().first() == Some(&0x05) {
        base.replace_range(..1, "\u{e5}");
    }
    if ext.is_empty() { base } else { alloc::format!("{base}.{ext}") }
}

/// A name usable as a device path component: printable ASCII, no `/`.
fn usable(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && name.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'/')
}

/// The preallocated record files of `v`'s root directory.
pub fn records(v: &Volume, read: &mut impl FnMut(u64, &mut [u8]) -> bool) -> Result<Records, FatError> {
    let mut fat = Fat { v: *v, read, cache: [(0, Vec::new()), (0, Vec::new())] };
    let root_max = (MAX_ROOT_BYTES as u64 / v.cluster_bytes()).max(1);
    let root = fat.chain(v.root_cluster, root_max)?.ok_or(FatError::BadRoot)?;
    let mut used: BTreeSet<u32> = BTreeSet::new();
    for &c in &root {
        if !used.insert(c) {
            return Err(FatError::BadRoot);
        }
    }
    let mut dir = vec![0u8; root.len() * v.cluster_bytes() as usize];
    for (i, &c) in root.iter().enumerate() {
        for b in 0..v.cluster_blocks {
            let at = (i * v.cluster_blocks as usize + b as usize) * v.block_size as usize;
            let lba = v.cluster_block(c) + u64::from(b);
            if !(fat.read)(lba, &mut dir[at..at + v.block_size as usize]) {
                return Err(FatError::Read(lba));
            }
        }
    }
    let mut out = Records::default();
    let mut lfn: Vec<u16> = Vec::new();
    let mut lfn_sum: Option<u8> = None;
    for e in dir.chunks(32) {
        if e[0] == 0 {
            break;
        }
        if e[0] == 0xE5 {
            lfn.clear();
            lfn_sum = None;
            continue;
        }
        if e[11] & 0x3f == ATTR_LFN {
            let mut u: Vec<u16> = (1..11)
                .step_by(2)
                .chain((14..26).step_by(2))
                .chain((28..32).step_by(2))
                .map(|o| u16_at(e, o))
                .collect();
            if e[0] & 0x40 != 0 {
                lfn.clear();
                lfn_sum = Some(e[13]);
            } else if lfn_sum != Some(e[13]) {
                lfn_sum = None;
            }
            u.extend_from_slice(&lfn);
            lfn = u;
            continue;
        }
        let long = lfn_sum.filter(|&s| s == lfn_checksum(&e[0..11])).map(|_| {
            let units: Vec<u16> = lfn.iter().copied().take_while(|&c| c != 0).collect();
            String::from_utf16_lossy(&units)
        });
        lfn.clear();
        lfn_sum = None;
        if e[11] & (ATTR_VOLUME | ATTR_DIRECTORY) != 0 {
            continue;
        }
        let name = long.unwrap_or_else(|| short_name(e));
        let size = u64::from(u32_at(e, 28));
        let first = (u32::from(u16_at(e, 20)) << 16) | u32::from(u16_at(e, 26));
        let bs = u64::from(v.block_size);
        if size == 0 || size % bs != 0 || !usable(&name) || out.files.len() >= MAX_FILES {
            out.skipped += 1;
            continue;
        }
        let need = size.div_ceil(v.cluster_bytes());
        let Some(chain) = fat.chain(first, need)? else {
            out.skipped += 1;
            continue;
        };
        if chain.len() as u64 != need {
            out.skipped += 1;
            continue;
        }
        for &c in &chain {
            if !used.insert(c) {
                return Err(FatError::CrossLinked(c));
            }
        }
        // Runs of consecutive clusters, cut to `size`.
        let mut left = size / bs;
        let mut extents: Vec<(u64, u64)> = Vec::new();
        for &c in &chain {
            let n = left.min(u64::from(v.cluster_blocks));
            left -= n;
            let start = v.cluster_block(c);
            match extents.last_mut() {
                Some(last) if last.0 + last.1 == start => last.1 += n,
                _ => extents.push((start, n)),
            }
        }
        out.files.push(RecordFile { name, size, extents });
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    /// A sparse FAT32 volume: 512-byte sectors, `spc` per cluster, two
    /// FATs, root at cluster 2.
    pub(crate) struct Img {
        pub blocks: BTreeMap<u64, Vec<u8>>,
        pub total: u64,
        pub spc: u64,
        pub fat: u64,
        pub next: u32,
        pub root: Vec<[u8; 32]>,
    }

    pub(crate) const RES: u64 = 32;

    impl Img {
        pub fn new(total: u64, spc: u64) -> Self {
            let fat = (total - RES).div_ceil(128 * spc + 1).max(1);
            let mut i = Img { blocks: BTreeMap::new(), total, spc, fat, next: 3, root: Vec::new() };
            let mut b = vec![0u8; 512];
            b[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
            b[11..13].copy_from_slice(&512u16.to_le_bytes());
            b[13] = spc as u8;
            b[14..16].copy_from_slice(&(RES as u16).to_le_bytes());
            b[16] = 2;
            b[21] = 0xF8;
            b[32..36].copy_from_slice(&(total as u32).to_le_bytes());
            b[36..40].copy_from_slice(&(fat as u32).to_le_bytes());
            b[44..48].copy_from_slice(&2u32.to_le_bytes());
            b[82..90].copy_from_slice(b"FAT32   ");
            b[510] = 0x55;
            b[511] = 0xAA;
            i.blocks.insert(0, b);
            i.set(0, 0x0FFF_FFF8);
            i.set(1, 0x0FFF_FFFF);
            i.set(2, 0x0FFF_FFFF);
            i
        }
        fn byte(&mut self, at: u64) -> &mut u8 {
            let blk = self.blocks.entry(at / 512).or_insert_with(|| vec![0; 512]);
            &mut blk[(at % 512) as usize]
        }
        pub fn put(&mut self, at: u64, data: &[u8]) {
            for (k, &d) in data.iter().enumerate() {
                *self.byte(at + k as u64) = d;
            }
        }
        /// Set FAT entry `c` in both copies.
        pub fn set(&mut self, c: u32, v: u32) {
            self.set_in(0, c, v);
            self.set_in(1, c, v);
        }
        pub fn set_in(&mut self, fat: u64, c: u32, v: u32) {
            let at = (RES + fat * self.fat) * 512 + u64::from(c) * 4;
            self.put(at, &v.to_le_bytes());
        }
        pub fn data_start(&self) -> u64 {
            RES + 2 * self.fat
        }
        pub fn cluster_block(&self, c: u32) -> u64 {
            self.data_start() + u64::from(c - 2) * self.spc
        }
        /// A file of `size` bytes over the given clusters (linked in
        /// order), directory entry with an 8.3 name.
        pub fn file_on(&mut self, name: &[u8; 11], size: u32, clusters: &[u32]) {
            for w in clusters.windows(2) {
                self.set(w[0], w[1]);
            }
            if let Some(&last) = clusters.last() {
                self.set(last, 0x0FFF_FFFF);
            }
            let first = clusters.first().copied().unwrap_or(0);
            let mut e = [0u8; 32];
            e[..11].copy_from_slice(name);
            e[11] = 0x20;
            e[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
            e[26..28].copy_from_slice(&(first as u16).to_le_bytes());
            e[28..32].copy_from_slice(&size.to_le_bytes());
            self.root.push(e);
        }
        /// A contiguous preallocated file.
        pub fn file(&mut self, name: &[u8; 11], size: u32) -> u32 {
            let n = u64::from(size).div_ceil(self.spc * 512).max(1) as u32;
            let first = self.next;
            let cl: Vec<u32> = (first..first + n).collect();
            self.next += n;
            self.file_on(name, size, &cl);
            first
        }
        /// Write the root directory into cluster 2.
        pub fn finish(&mut self) {
            let flat: Vec<u8> = self.root.concat();
            let at = self.cluster_block(2) * 512;
            self.put(at, &flat);
        }
        pub fn reader(&self) -> impl FnMut(u64, &mut [u8]) -> bool + '_ {
            move |lba, buf| {
                if lba >= self.total || buf.len() != 512 {
                    return false;
                }
                match self.blocks.get(&lba) {
                    Some(b) => buf.copy_from_slice(b),
                    None => buf.fill(0),
                }
                true
            }
        }
    }

    /// 70 000 one-sector clusters: just FAT32.
    pub(crate) fn small() -> Img {
        Img::new(RES + 2 * 547 + 70_000, 1)
    }

    fn lfn(long: &str, short: &[u8; 11]) -> Vec<[u8; 32]> {
        let units: Vec<u16> = long
            .encode_utf16()
            .chain([0])
            .chain(core::iter::repeat(0xFFFF))
            .take(13 * long.encode_utf16().count().div_ceil(13))
            .collect();
        let n = units.len() / 13;
        let sum = lfn_checksum(short);
        (0..n)
            .rev()
            .map(|k| {
                let mut e = [0u8; 32];
                e[0] = (k as u8 + 1) | if k + 1 == n { 0x40 } else { 0 };
                e[11] = ATTR_LFN;
                e[13] = sum;
                let part = &units[k * 13..k * 13 + 13];
                for (j, o) in (1..11).step_by(2).chain((14..26).step_by(2)).chain((28..32).step_by(2)).enumerate() {
                    e[o..o + 2].copy_from_slice(&part[j].to_le_bytes());
                }
                e
            })
            .collect()
    }

    #[test]
    fn preallocated_files_and_their_blocks() {
        let mut img = small();
        let a = img.file(b"RECORD00LOG", 256 * 1024);
        // A fragmented file: clusters 600..604, then 900..904.
        let frag: Vec<u32> = (600..604).chain(900..904).collect();
        img.file_on(b"FRAG    BIN", 8 * 512, &frag);
        // A long name.
        let long = lfn("Boot Record.log", b"BOOTRE~1LOG");
        img.root.extend(long);
        let c = img.file(b"BOOTRE~1LOG", 4096);
        img.finish();
        let v = open(512, img.total, &mut img.reader()).expect("FAT32");
        assert_eq!((v.cluster_blocks, v.fats, v.mirrored, v.root_cluster), (1, 2, true, 2));
        assert!(v.clusters >= FAT32_MIN_CLUSTERS);
        let r = records(&v, &mut img.reader()).expect("records");
        assert_eq!(r.skipped, 0);
        let names: Vec<&str> = r.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["RECORD00.LOG", "FRAG.BIN", "Boot Record.log"]);
        let f = &r.files[0];
        assert_eq!((f.size, f.blocks(), f.extents.clone()), (256 * 1024, 512, vec![(img.cluster_block(a), 512)]));
        let g = &r.files[1];
        assert_eq!(g.extents, vec![(img.cluster_block(600), 4), (img.cluster_block(900), 4)]);
        assert_eq!(g.map(2, 4), Some(vec![(img.cluster_block(602), 2), (img.cluster_block(900), 2)]));
        assert_eq!(g.map(0, 8).map(|m| m.len()), Some(2));
        assert_eq!(g.map(7, 2), None, "past the end");
        assert_eq!(g.map(u64::MAX, 2), None, "overflow");
        assert_eq!(r.files[2].extents, vec![(img.cluster_block(c), 8)]);
        // Every extent lies in the data area.
        for f in &r.files {
            assert!(f.extents.iter().all(|&(s, n)| s >= v.data_start && s + n <= v.blocks));
        }
    }

    #[test]
    fn what_is_not_preallocated_is_skipped() {
        let mut img = small();
        img.file(b"GOOD    LOG", 1024);
        img.file_on(b"EMPTY   LOG", 0, &[]);
        img.file(b"ODD     LOG", 1000); // not whole blocks
        // Chain longer than the size needs.
        img.file_on(b"LONG    LOG", 512, &[700, 701]);
        // Chain shorter than the size.
        img.file_on(b"SHORT   LOG", 2048, &[710, 711]);
        // A chain into a free (0) entry.
        img.file_on(b"BROKEN  LOG", 1024, &[720, 721]);
        img.set(720, 0);
        // A bad cluster.
        img.file_on(b"BADCL   LOG", 1024, &[730, 731]);
        img.set(730, BAD);
        // FAT copies disagree.
        img.file_on(b"MIRROR  LOG", 1024, &[740, 741]);
        img.set_in(1, 740, 742);
        // Out of the volume.
        img.file_on(b"OUTSIDE LOG", 512, &[0x0FFF_0000]);
        // A loop: 750 -> 751 -> 750 (the size wants 4 clusters).
        img.file_on(b"LOOP    LOG", 2048, &[750, 751]);
        img.set(751, 750);
        // A directory, a volume label, a deleted entry: not files at all.
        let mut d = [0u8; 32];
        d[..11].copy_from_slice(b"SUBDIR     ");
        d[11] = ATTR_DIRECTORY;
        img.root.push(d);
        d[..11].copy_from_slice(b"LABEL      ");
        d[11] = ATTR_VOLUME;
        img.root.push(d);
        d[0] = 0xE5;
        d[11] = 0x20;
        img.root.push(d);
        img.file(b"GOOD2   LOG", 512);
        img.finish();
        let v = open(512, img.total, &mut img.reader()).expect("FAT32");
        let r = records(&v, &mut img.reader()).expect("records");
        let names: Vec<&str> = r.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["GOOD.LOG", "GOOD2.LOG"]);
        assert_eq!(r.skipped, 9);
    }

    #[test]
    fn cross_links_refuse_the_volume() {
        let mut img = small();
        img.file_on(b"A       LOG", 1024, &[800, 801]);
        img.file_on(b"B       LOG", 1024, &[802, 801]);
        img.finish();
        let v = open(512, img.total, &mut img.reader()).expect("FAT32");
        // B's chain 802 -> 801 is A's tail: 801 is claimed twice.
        assert_eq!(records(&v, &mut img.reader()), Err(FatError::CrossLinked(801)));
        // A file over the root directory's cluster.
        let mut img = small();
        img.file_on(b"ROOT    LOG", 512, &[2]);
        img.finish();
        let v = open(512, img.total, &mut img.reader()).expect("FAT32");
        assert_eq!(records(&v, &mut img.reader()), Err(FatError::CrossLinked(2)));
    }

    #[test]
    fn boot_sectors_that_are_refused() {
        let img = small();
        let ok = |img: &Img| open(512, img.total, &mut img.reader());
        assert!(ok(&img).is_ok());
        let mutate = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut i = small();
            f(i.blocks.get_mut(&0).expect("boot sector"));
            ok(&i)
        };
        assert_eq!(mutate(&|b| b[510] = 0), Err(FatError::NotFat32("boot sector signature")));
        assert_eq!(mutate(&|b| b[0] = 0), Err(FatError::NotFat32("boot sector signature")));
        assert!(mutate(&|b| b[11..13].copy_from_slice(&4096u16.to_le_bytes())).is_err());
        assert_eq!(mutate(&|b| b[13] = 3), Err(FatError::NotFat32("cluster size")));
        assert_eq!(mutate(&|b| b[16] = 3), Err(FatError::NotFat32("reserved sectors or FAT count")));
        assert_eq!(mutate(&|b| b[17] = 1), Err(FatError::NotFat32("FAT12/16 fields set")));
        assert_eq!(mutate(&|b| b[44] = 1), Err(FatError::NotFat32("root cluster")));
        assert_eq!(mutate(&|b| b[40] = 0x80 | 0x05), Err(FatError::NotFat32("active FAT")));
        // A volume larger than the partition.
        assert_eq!(open(512, img.total - 1, &mut img.reader()), Err(FatError::NotFat32("volume or FAT size")));
        // The disk's block size must be the sector size.
        assert!(open(4096, img.total, &mut img.reader()).is_err());
        // Too few clusters: FAT16 by definition.
        let tiny = Img::new(RES + 2 * 100 + 60_000, 1);
        assert_eq!(ok(&tiny), Err(FatError::NotFat32("fewer than 65525 clusters: FAT16")));
        // A FAT too small for the clusters.
        assert_eq!(
            mutate(&|b| b[36..40].copy_from_slice(&100u32.to_le_bytes())),
            Err(FatError::NotFat32("FAT too small for the volume"))
        );
        // Unreadable.
        assert_eq!(open(512, 10, &mut |_, _| false), Err(FatError::Read(0)));
        // Mirroring off: FAT 1 active, its copy alone counts.
        let mut img = small();
        img.put(40, &[0x81, 0]);
        img.file_on(b"ONE     LOG", 512, &[900]);
        img.set_in(0, 900, 0); // stale FAT 0: ignored
        img.finish();
        let v = open(512, img.total, &mut img.reader()).expect("FAT32");
        assert_eq!((v.mirrored, v.active_fat), (false, 1));
        assert_eq!(records(&v, &mut img.reader()).expect("records").files.len(), 1);
    }
}
