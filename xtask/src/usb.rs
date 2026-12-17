//! Raw bootable USB images: a GPT disk with one EFI System Partition
//! formatted FAT32, written byte for byte by this module (no mtools, mkfs,
//! loop devices or root needed), so `cargo xtask usb-image` works the same on
//! Linux, WSL and macOS hosts and the result can be written to a stick with
//! `dd` or Rufus (DD mode).
//!
//! Layout (512-byte sectors):
//! * LBA 0: protective MBR (one 0xEE partition), so BIOS tools leave it alone;
//! * LBA 1 / 2..34: primary GPT header and 128 partition entries;
//! * LBA 2048 ..: the ESP (EFI System Partition type GUID), FAT32 with
//!   512-byte clusters, 32 reserved sectors (FSInfo at 1, backup boot sector
//!   at 6), two FATs, long (VFAT) names for anything that is not an
//!   upper-case 8.3 name;
//! * with a [`LogSpec`] (`--logs`), right after the ESP (1 MiB aligned): the
//!   `SOVLOGS` partition (Microsoft basic data type), FAT32 with 512-byte
//!   clusters, label `SOVLOGS`, holding *preallocated*, zero-filled record
//!   files in its root directory (one contiguous chain each). The kernel
//!   writes only inside those files' clusters, in place (issue #27b), so the
//!   host can read the records back with any FAT driver;
//! * with a data volume (`--data`, issue #27c), after those (1 MiB aligned):
//!   the `SOVDATA` partition (Aetherion data type), holding an AetherionFS
//!   image byte for byte: the kernel mounts it as `/data` and writes only
//!   inside it;
//! * the last 33 sectors: backup partition entries and header.
//!
//! Everything is deterministic: GUIDs and the volume serial are derived from
//! the contents, timestamps are fixed.

use std::collections::{BTreeMap, HashSet};

pub const SECTOR: u64 = 512;
/// First LBA of the ESP (1 MiB alignment).
const PART_START: u64 = 2048;
/// GPT partition entries (128 x 128 bytes = 32 sectors).
const GPT_ENTRIES: u64 = 128;
const GPT_ENTRY_SIZE: u64 = 128;
const GPT_ENTRY_SECTORS: u64 = GPT_ENTRIES * GPT_ENTRY_SIZE / SECTOR;
/// FAT32 parameters.
const RESERVED_SECTORS: u64 = 32;
const FATS: u64 = 2;
const SECTORS_PER_CLUSTER: u64 = 1;
const CLUSTER: u64 = SECTORS_PER_CLUSTER * SECTOR;
/// Fewer clusters than this is FAT16 by definition.
const FAT32_MIN_CLUSTERS: u64 = 65_525;
const EOC: u32 = 0x0FFF_FFFF;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LFN: u8 = 0x0F;
/// 2026-01-01 00:00:00 as FAT date/time.
const FAT_DATE: u16 = ((2026 - 1980) << 9) | (1 << 5) | 1;
const FAT_TIME: u16 = 0;

/// EFI System Partition type GUID.
pub const ESP_TYPE: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
/// Microsoft basic data partition type GUID (the log partition's).
pub const BASIC_DATA_TYPE: &str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
/// GPT name of the log partition (the kernel matches it exactly).
pub const LOG_PART_NAME: &str = "SOVLOGS";
/// Aetherion data partition type GUID (`seraph_hal::gpt::types::AETHERION_DATA`).
pub const DATA_TYPE: &str = "41455448-4441-5441-A000-534F56444154";
/// GPT name of the data partition (`seraph_hal::datapart::NAME`).
pub const DATA_PART_NAME: &str = "SOVDATA";

/// A log partition: its size and its preallocated record files.
#[derive(Clone, Debug)]
pub struct LogSpec {
    /// Partition size in MiB (FAT32 with 512-byte clusters needs >= 33).
    pub mib: u64,
    /// (8.3 or long name, bytes; a nonzero multiple of 512) per file.
    pub files: Vec<(String, u64)>,
}

impl LogSpec {
    /// `count` record files `RECORDnn.LOG` of `bytes` each on a `mib` MiB
    /// partition.
    pub fn records(mib: u64, count: usize, bytes: u64) -> Self {
        LogSpec { mib, files: (0..count).map(|i| (format!("RECORD{i:02}.LOG"), bytes)).collect() }
    }
}

type Result<T = ()> = std::result::Result<T, String>;

/// CRC-32 (IEEE 802.3, reflected), as GPT uses.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// 64-bit FNV-1a (for deterministic GUIDs / serials).
fn fnv64(data: &[u8], seed: u64) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ seed;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// GPT's mixed-endian encoding of a textual GUID.
pub fn guid_bytes(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|&c| c != '-').collect();
    if hex.len() != 32 || s.len() != 36 {
        return None;
    }
    let mut raw = [0u8; 16];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    raw[0..4].reverse();
    raw[4..6].reverse();
    raw[6..8].reverse();
    Some(raw)
}

/// A version-4-shaped GUID from two hashes.
fn derived_guid(a: u64, b: u64) -> [u8; 16] {
    let mut g = [0u8; 16];
    g[..8].copy_from_slice(&a.to_le_bytes());
    g[8..].copy_from_slice(&b.to_le_bytes());
    g[7] = (g[7] & 0x0f) | 0x40; // version 4 (time_hi is little-endian)
    g[8] = (g[8] & 0x3f) | 0x80; // RFC 4122 variant
    g
}

// ---------------------------------------------------------------------------
// FAT32
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Dir {
    dirs: BTreeMap<String, Dir>,
    files: BTreeMap<String, Vec<u8>>,
}

impl Dir {
    fn insert(&mut self, path: &str, data: Vec<u8>) -> Result {
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        let (name, dirs) = parts.split_last().ok_or_else(|| format!("empty path {path:?}"))?;
        let mut d = self;
        for p in dirs {
            if d.files.contains_key(*p) {
                return Err(format!("{path:?}: {p:?} is a file"));
            }
            d = d.dirs.entry((*p).to_owned()).or_default();
        }
        if d.dirs.contains_key(*name) || d.files.insert((*name).to_owned(), data).is_some() {
            return Err(format!("{path:?} given twice"));
        }
        Ok(())
    }
}

const SHORT_SPECIAL: &[u8] = b"!#$%&'()-@^_`{}~";

fn short_char_ok(c: u8) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_digit() || SHORT_SPECIAL.contains(&c)
}

/// `name` as an exact 8.3 short name (upper case, legal characters).
fn exact_short(name: &str) -> Option<[u8; 11]> {
    let (base, ext) = match name.split_once('.') {
        Some((b, e)) => (b, e),
        None => (name, ""),
    };
    let ok = |s: &str, max: usize| s.len() <= max && s.bytes().all(short_char_ok);
    if base.is_empty() || !ok(base, 8) || !ok(ext, 3) || ext.contains('.') {
        return None;
    }
    let mut out = [b' '; 11];
    out[..base.len()].copy_from_slice(base.as_bytes());
    out[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
    Some(out)
}

/// The short name for `long` in a directory that already uses `used`, and
/// whether a long-name entry must carry the real spelling.
fn short_name(long: &str, used: &mut HashSet<[u8; 11]>) -> Result<([u8; 11], bool)> {
    if let Some(s) = exact_short(long)
        && used.insert(s)
    {
        return Ok((s, false));
    }
    if let Some(s) = exact_short(&long.to_ascii_uppercase())
        && used.insert(s)
    {
        return Ok((s, true));
    }
    let clean = |s: &str| -> Vec<u8> {
        s.bytes()
            .map(|c| c.to_ascii_uppercase())
            .filter(|&c| c != b' ' && c != b'.')
            .map(|c| if short_char_ok(c) { c } else { b'_' })
            .collect()
    };
    let (base, ext) = match long.rsplit_once('.') {
        Some((b, e)) if !b.is_empty() => (clean(b), clean(e)),
        _ => (clean(long), Vec::new()),
    };
    for n in 1..1_000_000u32 {
        let tail = format!("~{n}");
        let keep = 8 - tail.len();
        let mut s = [b' '; 11];
        let b = &base[..base.len().min(keep)];
        s[..b.len()].copy_from_slice(b);
        s[b.len()..b.len() + tail.len()].copy_from_slice(tail.as_bytes());
        let e = &ext[..ext.len().min(3)];
        s[8..8 + e.len()].copy_from_slice(e);
        if used.insert(s) {
            return Ok((s, true));
        }
    }
    Err(format!("no free short name for {long:?}"))
}

/// The checksum of a short name that long-name entries carry.
pub fn lfn_checksum(short: &[u8; 11]) -> u8 {
    short.iter().fold(0u8, |sum, &c| ((sum & 1) << 7).wrapping_add(sum >> 1).wrapping_add(c))
}

/// Long-name entries for `long` (physical order: last part first).
fn lfn_entries(long: &str, short: &[u8; 11]) -> Result<Vec<[u8; 32]>> {
    let mut units: Vec<u16> = long.encode_utf16().collect();
    if units.is_empty() || units.len() > 255 {
        return Err(format!("bad long name {long:?}"));
    }
    let parts = units.len().div_ceil(13);
    if units.len() % 13 != 0 {
        units.push(0);
        units.resize(parts * 13, 0xFFFF);
    }
    let sum = lfn_checksum(short);
    let mut out = Vec::with_capacity(parts);
    for i in (0..parts).rev() {
        let c = &units[i * 13..i * 13 + 13];
        let mut e = [0u8; 32];
        e[0] = (i as u8 + 1) | if i == parts - 1 { 0x40 } else { 0 };
        for (k, &u) in c[0..5].iter().enumerate() {
            e[1 + 2 * k..3 + 2 * k].copy_from_slice(&u.to_le_bytes());
        }
        e[11] = ATTR_LFN;
        e[13] = sum;
        for (k, &u) in c[5..11].iter().enumerate() {
            e[14 + 2 * k..16 + 2 * k].copy_from_slice(&u.to_le_bytes());
        }
        for (k, &u) in c[11..13].iter().enumerate() {
            e[28 + 2 * k..30 + 2 * k].copy_from_slice(&u.to_le_bytes());
        }
        out.push(e);
    }
    Ok(out)
}

fn dirent(name: &[u8; 11], attr: u8, cluster: u32, size: u32) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name);
    e[11] = attr;
    e[14..16].copy_from_slice(&FAT_TIME.to_le_bytes());
    e[16..18].copy_from_slice(&FAT_DATE.to_le_bytes());
    e[18..20].copy_from_slice(&FAT_DATE.to_le_bytes());
    e[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    e[22..24].copy_from_slice(&FAT_TIME.to_le_bytes());
    e[24..26].copy_from_slice(&FAT_DATE.to_le_bytes());
    e[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
    e
}

/// The volume being written: the partition's bytes plus allocation state.
struct Volume {
    bytes: Vec<u8>,
    fat_sectors: u64,
    clusters: u64,
    next: u32,
}

impl Volume {
    fn data_start(&self) -> u64 {
        RESERVED_SECTORS + FATS * self.fat_sectors
    }

    /// Allocate a contiguous chain of `n` clusters (n > 0); returns the first.
    fn alloc(&mut self, n: u64) -> Result<u32> {
        let first = self.next;
        let end = u64::from(first) + n;
        if end > self.clusters + 2 {
            return Err("FAT32 volume full".into());
        }
        for c in first..end as u32 {
            let next = if u64::from(c) + 1 == end { EOC } else { c + 1 };
            self.set_fat(c, next);
        }
        self.next = end as u32;
        Ok(first)
    }

    fn set_fat(&mut self, cluster: u32, value: u32) {
        for f in 0..FATS {
            let at = ((RESERVED_SECTORS + f * self.fat_sectors) * SECTOR) as usize + cluster as usize * 4;
            self.bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
    }

    fn cluster_offset(&self, cluster: u32) -> usize {
        ((self.data_start() + (u64::from(cluster) - 2) * SECTORS_PER_CLUSTER) * SECTOR) as usize
    }

    fn write_at_cluster(&mut self, cluster: u32, data: &[u8]) {
        let at = self.cluster_offset(cluster);
        self.bytes[at..at + data.len()].copy_from_slice(data);
    }

    /// Write directory `dir` (whose own cluster chain starts at `me`;
    /// `parent` 0 for the root) and everything below it.
    fn write_dir(&mut self, dir: &Dir, me: u32, parent: Option<u32>) -> Result {
        let mut used = HashSet::new();
        let mut entries: Vec<[u8; 32]> = Vec::new();
        if let Some(p) = parent {
            entries.push(dirent(b".          ", ATTR_DIRECTORY, me, 0));
            entries.push(dirent(b"..         ", ATTR_DIRECTORY, p, 0));
        }
        let mut children: Vec<(&Dir, u32)> = Vec::new();
        let mut named = |long: &str, entries: &mut Vec<[u8; 32]>| -> Result<[u8; 11]> {
            let (short, lfn) = short_name(long, &mut used)?;
            if lfn {
                entries.extend(lfn_entries(long, &short)?);
            }
            Ok(short)
        };
        for (name, sub) in &dir.dirs {
            let short = named(name, &mut entries)?;
            let first = self.alloc(dir_clusters(sub))?;
            entries.push(dirent(&short, ATTR_DIRECTORY, first, 0));
            children.push((sub, first));
        }
        for (name, data) in &dir.files {
            let short = named(name, &mut entries)?;
            let size = u32::try_from(data.len()).map_err(|_| format!("{name}: larger than 4 GiB"))?;
            let first = if data.is_empty() { 0 } else { self.alloc((data.len() as u64).div_ceil(CLUSTER))? };
            if first != 0 {
                self.write_at_cluster(first, data);
            }
            entries.push(dirent(&short, ATTR_ARCHIVE, first, size));
        }
        let flat: Vec<u8> = entries.concat();
        if flat.len() as u64 > dir_clusters(dir) * CLUSTER {
            return Err("directory sizing mismatch".into());
        }
        self.write_at_cluster(me, &flat);
        for (sub, first) in children {
            // ".." of a directory directly under the root is cluster 0.
            self.write_dir(sub, first, Some(if parent.is_none() { 0 } else { me }))?;
        }
        Ok(())
    }
}

/// Directory entries (32 bytes each) `dir` needs, dot entries excluded.
fn dir_entry_count(dir: &Dir) -> u64 {
    let mut used = HashSet::new();
    let mut n = 0;
    for name in dir.dirs.keys().chain(dir.files.keys()) {
        let lfn = short_name(name, &mut used).map(|(_, l)| l).unwrap_or(true);
        n += 1 + if lfn { name.encode_utf16().count().div_ceil(13) as u64 } else { 0 };
    }
    n
}

/// Clusters directory `dir` occupies (the root has no dot entries; one
/// spare entry slot keeps an end marker).
fn dir_clusters(dir: &Dir) -> u64 {
    ((dir_entry_count(dir) + 2 + 1) * 32).div_ceil(CLUSTER).max(1)
}

/// FAT sectors for a volume of `sectors` (Microsoft's formula).
fn fat_sectors(sectors: u64) -> u64 {
    let per = (256 * SECTORS_PER_CLUSTER + FATS) / 2;
    (sectors - RESERVED_SECTORS).div_ceil(per)
}

/// Format `sectors` sectors as FAT32 labelled `label` holding `root`.
fn fat32(sectors: u64, hidden: u64, serial: u32, label: &[u8; 11], root: &Dir) -> Result<Vec<u8>> {
    let fat = fat_sectors(sectors);
    let clusters = (sectors - RESERVED_SECTORS - FATS * fat) / SECTORS_PER_CLUSTER;
    if clusters < FAT32_MIN_CLUSTERS {
        return Err(format!("{clusters} clusters is too small for FAT32"));
    }
    if (clusters + 2) * 4 > fat * SECTOR {
        return Err("FAT too small".into());
    }
    let mut v = Volume { bytes: vec![0; (sectors * SECTOR) as usize], fat_sectors: fat, clusters, next: 2 };
    // Boot sector.
    let mut bs = [0u8; 512];
    bs[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    bs[3..11].copy_from_slice(b"AETHERIO");
    bs[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    bs[13] = SECTORS_PER_CLUSTER as u8;
    bs[14..16].copy_from_slice(&(RESERVED_SECTORS as u16).to_le_bytes());
    bs[16] = FATS as u8;
    bs[21] = 0xF8; // fixed disk
    bs[24..26].copy_from_slice(&63u16.to_le_bytes());
    bs[26..28].copy_from_slice(&255u16.to_le_bytes());
    bs[28..32].copy_from_slice(&(hidden as u32).to_le_bytes());
    bs[32..36].copy_from_slice(&(sectors as u32).to_le_bytes());
    bs[36..40].copy_from_slice(&(fat as u32).to_le_bytes());
    bs[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster
    bs[48..50].copy_from_slice(&1u16.to_le_bytes()); // FSInfo
    bs[50..52].copy_from_slice(&6u16.to_le_bytes()); // backup boot sector
    bs[64] = 0x80;
    bs[66] = 0x29;
    bs[67..71].copy_from_slice(&serial.to_le_bytes());
    bs[71..82].copy_from_slice(label);
    bs[82..90].copy_from_slice(b"FAT32   ");
    bs[510] = 0x55;
    bs[511] = 0xAA;
    // FAT[0] = media, FAT[1] = clean shutdown, root directory chain.
    v.set_fat(0, 0x0FFF_FFF8);
    v.set_fat(1, EOC);
    let root_first = v.alloc(dir_clusters(root))?;
    debug_assert_eq!(root_first, 2);
    v.write_dir(root, root_first, None)?;
    // FSInfo (free count and next free hint).
    let mut fsinfo = [0u8; 512];
    fsinfo[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    fsinfo[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    let free = clusters + 2 - u64::from(v.next);
    fsinfo[488..492].copy_from_slice(&(free as u32).to_le_bytes());
    fsinfo[492..496].copy_from_slice(&v.next.to_le_bytes());
    fsinfo[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());
    for (at, s) in [(0, &bs), (1, &fsinfo), (6, &bs), (7, &fsinfo)] {
        v.bytes[at * 512..at * 512 + 512].copy_from_slice(s);
    }
    Ok(v.bytes)
}

// ---------------------------------------------------------------------------
// GPT
// ---------------------------------------------------------------------------

fn gpt_header(
    my: u64,
    alternate: u64,
    entries_lba: u64,
    last_usable: u64,
    disk: &[u8; 16],
    entries_crc: u32,
) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[0..8].copy_from_slice(b"EFI PART");
    h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    h[12..16].copy_from_slice(&92u32.to_le_bytes());
    h[24..32].copy_from_slice(&my.to_le_bytes());
    h[32..40].copy_from_slice(&alternate.to_le_bytes());
    h[40..48].copy_from_slice(&(2 + GPT_ENTRY_SECTORS).to_le_bytes());
    h[48..56].copy_from_slice(&last_usable.to_le_bytes());
    h[56..72].copy_from_slice(disk);
    h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    h[80..84].copy_from_slice(&(GPT_ENTRIES as u32).to_le_bytes());
    h[84..88].copy_from_slice(&(GPT_ENTRY_SIZE as u32).to_le_bytes());
    h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let crc = crc32(&h[..92]);
    h[16..20].copy_from_slice(&crc.to_le_bytes());
    h
}

/// One GPT partition entry.
fn gpt_entry(type_guid: &str, guid: &[u8; 16], first: u64, last: u64, name: &str) -> [u8; 128] {
    let mut e = [0u8; 128];
    e[0..16].copy_from_slice(&guid_bytes(type_guid).expect("partition type GUID"));
    e[16..32].copy_from_slice(guid);
    e[32..40].copy_from_slice(&first.to_le_bytes());
    e[40..48].copy_from_slice(&last.to_le_bytes());
    for (i, u) in name.encode_utf16().enumerate() {
        e[56 + 2 * i..58 + 2 * i].copy_from_slice(&u.to_le_bytes());
    }
    e
}

/// Build a GPT disk image of at least `min_mib` MiB (grown in 64 MiB steps
/// if the files need it) whose ESP holds `files` (`path` -> contents,
/// `/`-separated, directories created as needed), followed by a log
/// partition when `logs` asks for one (the image grows by its size).
/// Only the tests use it; the commands call [`build_image_with`].
#[cfg(test)]
pub fn build_image(files: &[(&str, Vec<u8>)], min_mib: u64, logs: Option<&LogSpec>) -> Result<Vec<u8>> {
    build_image_with(files, min_mib, logs, None)
}

/// Build a GPT disk image as `build_image` (tests) does, with a `SOVDATA`
/// partition after the others holding `data` (an AetherionFS image, a whole
/// number of MiB) when given.
pub fn build_image_with(
    files: &[(&str, Vec<u8>)],
    min_mib: u64,
    logs: Option<&LogSpec>,
    data: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut root = Dir::default();
    let mut seed = Vec::new();
    for (path, data) in files {
        root.insert(path, data.clone())?;
        seed.extend_from_slice(path.as_bytes());
        seed.extend_from_slice(&(data.len() as u64).to_le_bytes());
        seed.extend_from_slice(&fnv64(data, 0).to_le_bytes());
    }
    let mut log_root = Dir::default();
    if let Some(spec) = logs {
        seed.extend_from_slice(b"\0SOVLOGS");
        seed.extend_from_slice(&spec.mib.to_le_bytes());
        for (name, bytes) in &spec.files {
            if *bytes == 0 || bytes % SECTOR != 0 || name.contains('/') {
                return Err(format!("log file {name:?}: {bytes} bytes is not a nonzero multiple of {SECTOR}"));
            }
            log_root.insert(name, vec![0; *bytes as usize])?;
            seed.extend_from_slice(name.as_bytes());
            seed.extend_from_slice(&bytes.to_le_bytes());
        }
        if spec.files.is_empty() {
            return Err("a log partition needs record files".into());
        }
    }
    if let Some(data) = data {
        if data.is_empty() || data.len() % (1 << 20) != 0 {
            return Err(format!("a data volume of {} bytes is not a whole number of MiB", data.len()));
        }
        seed.extend_from_slice(b"\0SOVDATA");
        seed.extend_from_slice(&fnv64(data, 8).to_le_bytes());
    }
    let payload: u64 = files.iter().map(|(_, d)| (d.len() as u64).div_ceil(CLUSTER) * CLUSTER).sum();
    // Room for the payload, the FATs (~1/128 of the volume), directories
    // and the GPT/alignment margins, with slack.
    let need_mib = (payload + payload / 64 + (8 << 20)).div_ceil(1 << 20);
    let mib = if need_mib <= min_mib { min_mib } else { need_mib.div_ceil(64) * 64 };
    let mib_sectors = (1 << 20) / SECTOR;
    // The ESP ends 1 MiB before `mib`; a log partition follows it, then the
    // last MiB is left for the backup GPT.
    let part_end = mib * mib_sectors - PART_START; // exclusive
    let log_range = logs.map(|spec| (part_end, part_end + spec.mib * mib_sectors));
    let after_logs = log_range.map_or(part_end, |(_, end)| end);
    let data_range = data.map(|d| (after_logs, after_logs + d.len() as u64 / SECTOR));
    let total = data_range.map_or(after_logs, |(_, end)| end) + PART_START;
    let part_sectors = part_end - PART_START;
    let h = fnv64(&seed, 1);
    let disk_guid = derived_guid(h, fnv64(&seed, 2));
    let part_guid = derived_guid(fnv64(&seed, 3), fnv64(&seed, 4));
    let fs = fat32(part_sectors, PART_START, h as u32, b"AETHERION  ", &root)?;
    let log_fs = match log_range {
        Some((first, end)) => Some(fat32(end - first, first, fnv64(&seed, 5) as u32, b"SOVLOGS    ", &log_root)?),
        None => None,
    };

    let mut img = vec![0u8; (total * SECTOR) as usize];
    // Protective MBR.
    let mbr = &mut img[..512];
    mbr[446 + 1..446 + 4].copy_from_slice(&[0x00, 0x02, 0x00]);
    mbr[446 + 4] = 0xEE;
    mbr[446 + 5..446 + 8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&(u32::try_from(total - 1).unwrap_or(u32::MAX)).to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    // Partition entries.
    let mut entries = vec![0u8; (GPT_ENTRIES * GPT_ENTRY_SIZE) as usize];
    entries[..128].copy_from_slice(&gpt_entry(ESP_TYPE, &part_guid, PART_START, part_end - 1, "EFI System Partition"));
    if let Some((first, end)) = log_range {
        let guid = derived_guid(fnv64(&seed, 6), fnv64(&seed, 7));
        entries[128..256].copy_from_slice(&gpt_entry(BASIC_DATA_TYPE, &guid, first, end - 1, LOG_PART_NAME));
    }
    if let Some((first, end)) = data_range {
        let guid = derived_guid(fnv64(&seed, 9), fnv64(&seed, 10));
        let at = if log_range.is_some() { 256 } else { 128 };
        entries[at..at + 128].copy_from_slice(&gpt_entry(DATA_TYPE, &guid, first, end - 1, DATA_PART_NAME));
    }
    let entries_crc = crc32(&entries);
    let last_usable = total - 2 - GPT_ENTRY_SECTORS;
    let backup_entries = total - 1 - GPT_ENTRY_SECTORS;
    let s = |lba: u64| (lba * SECTOR) as usize;
    img[s(1)..s(2)].copy_from_slice(&gpt_header(1, total - 1, 2, last_usable, &disk_guid, entries_crc));
    img[s(2)..s(2 + GPT_ENTRY_SECTORS)].copy_from_slice(&entries);
    img[s(backup_entries)..s(total - 1)].copy_from_slice(&entries);
    img[s(total - 1)..s(total)].copy_from_slice(&gpt_header(
        total - 1,
        1,
        backup_entries,
        last_usable,
        &disk_guid,
        entries_crc,
    ));
    img[s(PART_START)..s(part_end)].copy_from_slice(&fs);
    if let (Some((first, end)), Some(log_fs)) = (log_range, &log_fs) {
        img[s(first)..s(end)].copy_from_slice(log_fs);
    }
    if let (Some((first, end)), Some(data)) = (data_range, data) {
        img[s(first)..s(end)].copy_from_slice(data);
    }
    Ok(img)
}

// ---------------------------------------------------------------------------
// Reading the log partition back (the self-test's host side)
// ---------------------------------------------------------------------------

/// A record file of an image's log partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRecord {
    /// Its name (the long name if it has one).
    pub name: String,
    /// Its bytes in the image file: (offset, length), in file order,
    /// contiguous runs merged; the lengths add up to the file's size.
    pub ranges: Vec<(u64, u64)>,
}

impl LogRecord {
    /// The file's contents in `img`.
    pub fn read(&self, img: &[u8]) -> Vec<u8> {
        self.ranges.iter().flat_map(|&(o, n)| img[o as usize..(o + n) as usize].iter().copied()).collect()
    }

    /// Whether `img[off..off + len]` lies inside this file.
    pub fn covers(&self, off: u64, len: u64) -> bool {
        self.ranges.iter().any(|&(o, n)| off >= o && off + len <= o + n)
    }
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"))
}

/// The byte range (offset, length) of the partition of `img` whose GPT name
/// is `name` and whose type GUID is `type_guid` (read from the primary GPT).
pub fn partition_range(img: &[u8], name: &str, type_guid: &str) -> Result<(u64, u64)> {
    let get = |o: u64, n: u64| -> Result<&[u8]> {
        img.get(o as usize..(o + n) as usize).ok_or_else(|| format!("image too short for {n} bytes at {o}"))
    };
    let hdr = get(SECTOR, SECTOR)?;
    if &hdr[..8] != b"EFI PART" {
        return Err("no primary GPT header".into());
    }
    let (ents_lba, count, size) = (le64(hdr, 72), u64::from(le32(hdr, 80)), u64::from(le32(hdr, 84)));
    let ents = get(ents_lba * SECTOR, count * size)?;
    let want: Vec<u16> = name.encode_utf16().collect();
    let e = ents
        .chunks(size as usize)
        .find(|e| {
            let n: Vec<u16> = (0..36).map(|i| le16(e, 56 + 2 * i)).take_while(|&u| u != 0).collect();
            e[..16] != [0; 16] && n == want
        })
        .ok_or_else(|| format!("no {name} partition"))?;
    if Some(e[..16].try_into().expect("16 bytes")) != guid_bytes(type_guid) {
        return Err(format!("the {name} partition has the wrong type"));
    }
    let (first, last) = (le64(e, 32), le64(e, 40));
    Ok((first * SECTOR, (last + 1 - first) * SECTOR))
}

/// The record files of `img`'s log partition (GPT name [`LOG_PART_NAME`]),
/// read independently of the builder: primary GPT, FAT32 boot sector, the
/// root directory (8.3 and long names) and each file's cluster chain.
pub fn log_records(img: &[u8]) -> Result<Vec<LogRecord>> {
    let get = |o: u64, n: u64| -> Result<&[u8]> {
        img.get(o as usize..(o + n) as usize).ok_or_else(|| format!("image too short for {n} bytes at {o}"))
    };
    let hdr = get(SECTOR, SECTOR)?;
    if &hdr[..8] != b"EFI PART" {
        return Err("no primary GPT header".into());
    }
    let (ents_lba, count, size) = (le64(hdr, 72), u64::from(le32(hdr, 80)), u64::from(le32(hdr, 84)));
    let ents = get(ents_lba * SECTOR, count * size)?;
    let want: Vec<u16> = LOG_PART_NAME.encode_utf16().collect();
    let part = ents
        .chunks(size as usize)
        .find(|e| {
            let name: Vec<u16> = (0..36).map(|i| le16(e, 56 + 2 * i)).take_while(|&u| u != 0).collect();
            e[..16] != [0; 16] && name == want
        })
        .ok_or("no SOVLOGS partition")?;
    if part[..16] != guid_bytes(BASIC_DATA_TYPE).expect("basic data GUID") {
        return Err("the SOVLOGS partition is not a basic data partition".into());
    }
    let base = le64(part, 32) * SECTOR;
    let bs = get(base, SECTOR)?;
    let bps = u64::from(le16(bs, 11));
    let spc = u64::from(bs[13]);
    let reserved = u64::from(le16(bs, 14));
    let fats = u64::from(bs[16]);
    let fat_sz = u64::from(le32(bs, 36));
    if &bs[82..90] != b"FAT32   " || bps == 0 || spc == 0 {
        return Err("SOVLOGS does not hold FAT32".into());
    }
    let fat_at = base + reserved * bps;
    let data = base + (reserved + fats * fat_sz) * bps;
    let cluster_bytes = spc * bps;
    let chain = |first: u32| -> Result<Vec<u64>> {
        let mut out = Vec::new();
        let mut c = first;
        while (2..0x0FFF_FFF8).contains(&c) {
            if out.len() > 1 << 24 {
                return Err("FAT chain loops".into());
            }
            out.push(data + u64::from(c - 2) * cluster_bytes);
            c = le32(get(fat_at + u64::from(c) * 4, 4)?, 0) & 0x0FFF_FFFF;
        }
        Ok(out)
    };
    let mut dir = Vec::new();
    for at in chain(le32(bs, 44))? {
        dir.extend_from_slice(get(at, cluster_bytes)?);
    }
    let mut out = Vec::new();
    let mut lfn: Vec<u16> = Vec::new();
    for e in dir.chunks(32) {
        match e[0] {
            0 => break,
            0xE5 => {
                lfn.clear();
                continue;
            }
            _ => {}
        }
        if e[11] == ATTR_LFN {
            let mut u: Vec<u16> = Vec::new();
            for o in (1..11).step_by(2).chain((14..26).step_by(2)).chain((28..32).step_by(2)) {
                u.push(le16(e, o));
            }
            if e[0] & 0x40 != 0 {
                lfn.clear();
            }
            u.extend_from_slice(&lfn);
            lfn = u;
            continue;
        }
        let long: Vec<u16> = lfn.iter().copied().take_while(|&c| c != 0).collect();
        lfn.clear();
        if e[11] & (ATTR_DIRECTORY | 0x08) != 0 {
            continue;
        }
        let name = if long.is_empty() {
            let base = String::from_utf8_lossy(&e[0..8]).trim_end().to_owned();
            let ext = String::from_utf8_lossy(&e[8..11]).trim_end().to_owned();
            if ext.is_empty() { base } else { format!("{base}.{ext}") }
        } else {
            String::from_utf16_lossy(&long)
        };
        let first = (u32::from(le16(e, 20)) << 16) | u32::from(le16(e, 26));
        let mut left = u64::from(le32(e, 28));
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for at in chain(first)? {
            if left == 0 {
                break;
            }
            let n = left.min(cluster_bytes);
            match ranges.last_mut() {
                Some((o, len)) if *o + *len == at => *len += n,
                _ => ranges.push((at, n)),
            }
            left -= n;
        }
        if left != 0 {
            return Err(format!("{name}: its chain is shorter than its size"));
        }
        out.push(LogRecord { name, ranges });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16_at(b: &[u8], o: usize) -> u16 {
        u16::from_le_bytes([b[o], b[o + 1]])
    }
    fn u32_at(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
    }
    fn u64_at(b: &[u8], o: usize) -> u64 {
        u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
    }

    /// A minimal independent FAT32 reader: resolves `path` (long names,
    /// case-insensitive like UEFI's FAT driver) and returns the file.
    fn read_file(fs: &[u8], path: &str) -> Option<Vec<u8>> {
        let bps = u64::from(u16_at(fs, 11));
        let spc = u64::from(fs[13]);
        let reserved = u64::from(u16_at(fs, 14));
        let fats = u64::from(fs[16]);
        let fat_sz = u64::from(u32_at(fs, 36));
        let data = (reserved + fats * fat_sz) * bps;
        let fat = |c: u32| u32_at(fs, (reserved * bps) as usize + c as usize * 4) & 0x0FFF_FFFF;
        let chain = |first: u32, len: Option<usize>| -> Vec<u8> {
            let mut out = Vec::new();
            let mut c = first;
            while (2..0x0FFF_FFF8).contains(&c) {
                let at = (data + u64::from(c - 2) * spc * bps) as usize;
                out.extend_from_slice(&fs[at..at + (spc * bps) as usize]);
                c = fat(c);
            }
            if let Some(l) = len {
                out.truncate(l);
            }
            out
        };
        let mut dir = chain(u32_at(fs, 44), None);
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        for (i, part) in parts.iter().enumerate() {
            let mut lfn: Vec<u16> = Vec::new();
            let mut found = None;
            for e in dir.chunks(32) {
                if e[0] == 0 {
                    break;
                }
                if e[0] == 0xE5 {
                    continue;
                }
                if e[11] == ATTR_LFN {
                    let mut u = Vec::new();
                    for o in (1..11).step_by(2).chain((14..26).step_by(2)).chain((28..32).step_by(2)) {
                        u.push(u16_at(e, o));
                    }
                    if e[0] & 0x40 != 0 {
                        lfn.clear();
                    }
                    u.extend_from_slice(&lfn);
                    lfn = u;
                    continue;
                }
                let long: String =
                    String::from_utf16_lossy(&lfn.iter().copied().take_while(|&c| c != 0).collect::<Vec<_>>());
                lfn.clear();
                let short = {
                    let base = String::from_utf8_lossy(&e[0..8]).trim_end().to_owned();
                    let ext = String::from_utf8_lossy(&e[8..11]).trim_end().to_owned();
                    if ext.is_empty() { base } else { format!("{base}.{ext}") }
                };
                if long.eq_ignore_ascii_case(part) || short.eq_ignore_ascii_case(part) {
                    let cl = (u32::from(u16_at(e, 20)) << 16) | u32::from(u16_at(e, 26));
                    found = Some((e[11], cl, u32_at(e, 28)));
                    break;
                }
            }
            let (attr, cl, size) = found?;
            if i + 1 == parts.len() {
                return (attr & ATTR_DIRECTORY == 0).then(|| chain(cl, Some(size as usize)));
            }
            dir = chain(cl, None);
        }
        None
    }

    #[test]
    fn crc_and_guids() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let g = guid_bytes(ESP_TYPE).unwrap();
        assert_eq!(g, [0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B]);
        assert!(guid_bytes("not-a-guid").is_none());
    }

    #[test]
    fn short_names_and_checksums() {
        let mut used = HashSet::new();
        assert_eq!(short_name("BOOTX64.EFI", &mut used).unwrap(), (*b"BOOTX64 EFI", false));
        assert_eq!(short_name("boot", &mut used).unwrap(), (*b"BOOT       ", true));
        assert_eq!(short_name("limine.conf", &mut used).unwrap(), (*b"LIMINE~1CON", true));
        assert_eq!(short_name("aetherion-kernel", &mut used).unwrap(), (*b"AETHER~1   ", true));
        assert_eq!(short_name("aetherion-kernel.old", &mut used).unwrap(), (*b"AETHER~1OLD", true));
        assert_eq!(short_name("Boot", &mut used).unwrap(), (*b"BOOT~1     ", true), "BOOT is taken");
        // Reference values from an independent implementation of the spec's rotate-add.
        assert_eq!(lfn_checksum(b"FOO     BAR"), 0x53);
        assert_eq!(lfn_checksum(b"LIMINE~1CON"), 0x86);
        let e = lfn_entries("limine.conf", b"LIMINE~1CON").unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0][0], 0x41);
        assert_eq!(e[0][11], ATTR_LFN);
        // 14 characters need two entries, last part first.
        let e = lfn_entries("aetherion-kernel", b"AETHER~1   ").unwrap();
        assert_eq!((e.len(), e[0][0], e[1][0]), (2, 0x42, 0x01));
    }

    #[test]
    fn boot_image_round_trip() {
        let efi: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
        let kernel: Vec<u8> = (0..1_234_567u32).map(|i| (i >> 3) as u8).collect();
        let conf = b"timeout: 0\n".to_vec();
        let many: Vec<(String, Vec<u8>)> =
            (0..40).map(|i| (format!("boot/extra/file-number-{i}.txt"), vec![i as u8; i])).collect();
        let mut files: Vec<(&str, Vec<u8>)> = vec![
            ("EFI/BOOT/BOOTX64.EFI", efi.clone()),
            ("boot/limine/limine.conf", conf.clone()),
            ("boot/aetherion-kernel", kernel.clone()),
        ];
        files.extend(many.iter().map(|(p, d)| (p.as_str(), d.clone())));
        let img = build_image(&files, 64, None).unwrap();
        let total = img.len() as u64 / SECTOR;
        assert_eq!(img.len(), 64 << 20);
        // Protective MBR.
        assert_eq!((img[450], img[510], img[511]), (0xEE, 0x55, 0xAA));
        // Primary and backup GPT headers + entries check out.
        for (lba, entries_lba) in [(1, 2), (total - 1, total - 33)] {
            let h = &img[(lba * SECTOR) as usize..(lba * SECTOR) as usize + 92];
            assert_eq!(&h[..8], b"EFI PART");
            let mut z = h.to_vec();
            z[16..20].fill(0);
            assert_eq!(crc32(&z), u32_at(h, 16), "header CRC at LBA {lba}");
            assert_eq!(u64_at(h, 24), lba);
            assert_eq!(u64_at(h, 72), entries_lba);
            let ents = &img[(entries_lba * SECTOR) as usize..((entries_lba + 32) * SECTOR) as usize];
            assert_eq!(crc32(ents), u32_at(h, 88));
            assert_eq!(&ents[..16], &guid_bytes(ESP_TYPE).unwrap());
        }
        let (first, last) = (u64_at(&img, 1024 + 32), u64_at(&img, 1024 + 40));
        assert_eq!(first, 2048);
        assert!(last < total - 33);
        let fs = &img[(first * SECTOR) as usize..((last + 1) * SECTOR) as usize];
        assert_eq!(&fs[82..90], b"FAT32   ");
        assert_eq!(u32_at(fs, 28), 2048, "hidden sectors = partition start");
        assert_eq!(u32_at(fs, 32) as u64, last + 1 - first);
        assert_eq!(&fs[6 * 512..6 * 512 + 90], &fs[..90], "backup boot sector");
        // Every file reads back, by long name and case-insensitively.
        assert_eq!(read_file(fs, "EFI/BOOT/BOOTX64.EFI").unwrap(), efi);
        assert_eq!(read_file(fs, "efi/boot/bootx64.efi").unwrap(), efi);
        assert_eq!(read_file(fs, "boot/limine/limine.conf").unwrap(), conf);
        assert_eq!(read_file(fs, "boot/aetherion-kernel").unwrap(), kernel);
        for (p, d) in &many {
            assert_eq!(&read_file(fs, p).unwrap(), d, "{p}");
        }
        assert!(read_file(fs, "boot/missing").is_none());
        assert!(read_file(fs, "boot/limine").is_none(), "a directory is not a file");
        // Deterministic.
        assert_eq!(build_image(&files, 64, None).unwrap(), img);
        // Duplicates and file/dir clashes are refused.
        assert!(build_image(&[("a/b", vec![1]), ("a/b", vec![2])], 64, None).is_err());
        assert!(build_image(&[("a", vec![1]), ("a/b", vec![2])], 64, None).is_err());
    }

    #[test]
    fn log_partition_with_preallocated_records() {
        let files: Vec<(&str, Vec<u8>)> =
            vec![("EFI/BOOT/BOOTX64.EFI", vec![0x5A; 70_000]), ("boot/aetherion-kernel", vec![7; 300_000])];
        let mut spec = LogSpec::records(40, 8, 256 << 10);
        spec.files.push(("Boot History.log".into(), 64 << 10));
        let img = build_image(&files, 64, Some(&spec)).unwrap();
        let total = img.len() as u64 / SECTOR;
        assert_eq!(img.len(), (64 + 40) << 20, "the ESP keeps its size, the log partition follows");
        let ents = &img[1024..1024 + 32 * 512];
        let h = &img[512..512 + 92];
        assert_eq!(crc32(ents), u32_at(h, 88));
        assert_eq!(u64_at(h, 32), total - 1, "backup header at the end of the grown disk");
        let backup = &img[((total - 33) * SECTOR) as usize..((total - 1) * SECTOR) as usize];
        assert_eq!(backup, ents);
        let (esp_first, esp_last) = (u64_at(ents, 32), u64_at(ents, 40));
        let log = &ents[128..256];
        let (first, last) = (u64_at(log, 32), u64_at(log, 40));
        assert_eq!((esp_first, esp_last + 1), (2048, first), "SOVLOGS starts where the ESP ends");
        assert_eq!(first % 2048, 0, "1 MiB aligned");
        assert_eq!((last + 1 - first) * SECTOR, 40 << 20);
        assert!(last < total - 33);
        assert_eq!(&log[..16], &guid_bytes(BASIC_DATA_TYPE).unwrap());
        assert_ne!(&log[16..32], &ents[16..32], "its own partition GUID");
        let name: Vec<u16> = (0..7).map(|i| u16_at(log, 56 + 2 * i)).collect();
        assert_eq!((String::from_utf16(&name).unwrap(), u16_at(log, 70)), (LOG_PART_NAME.into(), 0));
        // The log volume: FAT32 by cluster count, labelled, with the files.
        let fs = &img[(first * SECTOR) as usize..((last + 1) * SECTOR) as usize];
        assert_eq!((&fs[82..90], &fs[71..82]), (&b"FAT32   "[..], &b"SOVLOGS    "[..]));
        assert_eq!(u32_at(fs, 28) as u64, first, "hidden sectors = partition start");
        let fat_sz = u64::from(u32_at(fs, 36));
        let clusters = (last + 1 - first) - 32 - 2 * fat_sz;
        assert!(clusters >= FAT32_MIN_CLUSTERS, "{clusters} clusters");
        for i in 0..8 {
            assert_eq!(read_file(fs, &format!("RECORD{i:02}.LOG")).unwrap(), vec![0; 256 << 10]);
        }
        assert_eq!(read_file(fs, "boot history.log").unwrap(), vec![0; 64 << 10]);
        // The ESP is still what it was.
        let esp = &img[(2048 * SECTOR) as usize..(first * SECTOR) as usize];
        assert_eq!(read_file(esp, "boot/aetherion-kernel").unwrap(), vec![7; 300_000]);
        // The independent reader finds every record, one contiguous run
        // each, inside the log partition's data area.
        let recs = log_records(&img).unwrap();
        assert_eq!(recs.len(), 9);
        assert_eq!(recs[0].name, "Boot History.log", "sorted by name, long name kept");
        let data_start = (first + 32 + 2 * fat_sz) * SECTOR;
        for r in &recs {
            assert_eq!(r.ranges.len(), 1, "{}", r.name);
            let (o, n) = r.ranges[0];
            assert!(o >= data_start && o + n <= (last + 1) * SECTOR, "{} at {o}", r.name);
            assert_eq!(r.read(&img), vec![0; n as usize]);
            assert!(r.covers(o, n) && !r.covers(o, n + 1) && !r.covers(o - 1, 1));
        }
        assert_eq!((recs[1].name.as_str(), recs[1].ranges[0].1), ("RECORD00.LOG", 256 << 10));
        // Deterministic, and another spec is another disk.
        assert_eq!(build_image(&files, 64, Some(&spec)).unwrap(), img);
        let other = build_image(&files, 64, Some(&LogSpec::records(40, 7, 256 << 10))).unwrap();
        assert_ne!(&other[512 + 56..512 + 72], &img[512 + 56..512 + 72], "disk GUID");
        // Without one, nothing to find; bad specs are refused.
        assert!(log_records(&build_image(&files, 64, None).unwrap()).is_err());
        assert!(build_image(&files, 64, Some(&LogSpec::records(40, 1, 100))).is_err());
        assert!(build_image(&files, 64, Some(&LogSpec::records(40, 0, 512))).is_err());
        assert!(build_image(&files, 64, Some(&LogSpec::records(20, 1, 512))).is_err(), "too small for FAT32");
    }

    #[test]
    fn data_partition_after_the_logs() {
        let files: Vec<(&str, Vec<u8>)> = vec![("boot/aetherion-kernel", vec![7; 300_000])];
        let spec = LogSpec::records(40, 8, 256 << 10);
        let data: Vec<u8> = (0..(8u32 << 20)).map(|i| (i % 251) as u8).collect();
        let img = build_image_with(&files, 64, Some(&spec), Some(&data)).unwrap();
        assert_eq!(img.len(), (64 + 40 + 8) << 20);
        let ents = &img[1024..1024 + 32 * 512];
        assert_eq!(crc32(ents), u32_at(&img[512..604], 88));
        let (log_last, d) = (u64_at(&ents[128..256], 40), &ents[256..384]);
        let (first, last) = (u64_at(d, 32), u64_at(d, 40));
        assert_eq!(first, log_last + 1, "SOVDATA follows SOVLOGS");
        assert_eq!(first % 8, 0, "4 KiB aligned");
        assert_eq!(&d[..16], &guid_bytes(DATA_TYPE).unwrap());
        assert_eq!(&img[(first * SECTOR) as usize..((last + 1) * SECTOR) as usize], &data[..]);
        assert!(last < img.len() as u64 / SECTOR - 33);
        assert_eq!(partition_range(&img, DATA_PART_NAME, DATA_TYPE).unwrap(), (first * SECTOR, 8 << 20));
        assert!(partition_range(&img, DATA_PART_NAME, BASIC_DATA_TYPE).is_err(), "type checked");
        // The log records are where they were without it.
        let without = build_image(&files, 64, Some(&spec)).unwrap();
        assert_eq!(log_records(&img).unwrap(), log_records(&without).unwrap());
        // Without logs it follows the ESP; another volume is another disk.
        let alone = build_image_with(&files, 64, None, Some(&data)).unwrap();
        let e = &alone[1024 + 128..1024 + 256];
        assert_eq!((u64_at(e, 32), &e[..16]), (64 * 2048 - 2048, &guid_bytes(DATA_TYPE).unwrap()[..]));
        let other = build_image_with(&files, 64, None, Some(&data[..4 << 20])).unwrap();
        assert_ne!(&other[512 + 56..512 + 72], &alone[512 + 56..512 + 72], "disk GUID");
        assert!(build_image_with(&files, 64, None, Some(&data[..1000])).is_err());
        assert!(partition_range(&without, DATA_PART_NAME, DATA_TYPE).is_err());
    }

    #[test]
    fn grows_for_big_payloads() {
        let big = vec![0xA5u8; 70 << 20];
        let img = build_image(&[("boot/aetherion-kernel", big)], 64, None).unwrap();
        assert_eq!(img.len(), 128 << 20);
    }
}
