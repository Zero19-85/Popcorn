//! ACPI table walker (mechanism only).
//!
//! The frame follows the bootloader's RSDP to the XSDT (RSDT on ACPI 1.0),
//! validates every checksum and copies each table into the kernel heap, plus
//! the DSDT the FADT points at.
//! Interpreting the tables (MADT, MCFG, DMAR, IVRS, FADT...) is policy and
//! lives in `popcorn-hal`, which only ever sees these copies.
//!
//! Firmware memory is read only where the memory map says ACPI tables may
//! live (ACPI reclaimable / NVS, and bootloader-reclaimable memory, which is
//! never handed out, through the HHDM; reserved ranges through a temporary
//! uncached mapping), never RAM in use or unknown MMIO. A table may span
//! adjacent regions of one of those two classes.
//!
//! Real firmware is not always tidy: an XSDT that does not validate falls
//! back to the RSDT, and a table that cannot be read is counted in
//! `rejected` instead of failing the walk.

use alloc::vec::Vec;
use core::fmt;

use crate::boot::{self, MemoryKind};
use crate::sync::InitOnce;

/// Upper bound for one table (sanity check against corrupt headers; desktop
/// DSDTs run to a few hundred KiB).
pub const MAX_TABLE_BYTES: u32 = 1 << 20;
/// Most tables the walker keeps (desktop boards ship dozens of SSDTs).
pub const MAX_TABLES: usize = 256;

/// One validated ACPI table, copied out of firmware memory.
pub struct AcpiTable {
    signature: [u8; 4],
    phys: u64,
    bytes: Vec<u8>,
}

impl AcpiTable {
    /// Four-character signature, e.g. `b"APIC"` for the MADT.
    pub fn signature(&self) -> [u8; 4] {
        self.signature
    }

    /// Signature as text.
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.signature).unwrap_or("????")
    }

    /// Physical address it was copied from.
    pub fn phys(&self) -> u64 {
        self.phys
    }

    /// The whole table, header included (checksum verified).
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for AcpiTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AcpiTable({} @ {:#x}, {} bytes)", self.name(), self.phys, self.bytes.len())
    }
}

/// Everything the walker found.
#[derive(Debug)]
pub struct AcpiTables {
    /// RSDP physical address.
    pub rsdp: u64,
    /// RSDP revision (0 = ACPI 1.0 with RSDT, 2+ = XSDT).
    pub revision: u8,
    /// OEM ID from the RSDP.
    pub oem: [u8; 6],
    /// Tables in XSDT order.
    pub tables: Vec<AcpiTable>,
    /// Entries skipped (bad checksum, unreadable memory, too large).
    pub rejected: usize,
}

impl AcpiTables {
    /// First table with `signature`.
    pub fn find(&self, signature: &[u8; 4]) -> Option<&AcpiTable> {
        self.tables.iter().find(|t| &t.signature == signature)
    }
}

/// Walker failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpiError {
    /// The bootloader reported no RSDP.
    NoRsdp,
    /// RSDP signature/checksum wrong.
    BadRsdp,
    /// XSDT/RSDT unreadable or its checksum is wrong.
    BadRootTable,
    /// Firmware memory outside ACPI/reserved ranges was referenced.
    NotFirmwareMemory,
    /// Heap not ready.
    NoHeap,
}

/// Where firmware bytes at `[pa, pa + len)` can be read from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Hhdm(u64),
    Reserved,
}

/// Where a region of `kind` can be read from, if tables may live there.
fn source_of(kind: MemoryKind, hhdm: u64) -> Option<Source> {
    match kind {
        MemoryKind::AcpiReclaimable | MemoryKind::AcpiNvs | MemoryKind::BootloaderReclaimable => {
            Some(Source::Hhdm(hhdm))
        }
        MemoryKind::Reserved => Some(Source::Reserved),
        _ => None,
    }
}

/// `[pa, pa + len)` must be covered without gaps by memory-map regions of a
/// single [`Source`] class.
fn classify(pa: u64, len: u64) -> Option<Source> {
    let info = boot::info()?;
    let end = pa.checked_add(len)?;
    let hhdm = info.hhdm_offset();
    let (mut at, mut class) = (pa, None);
    while at < end {
        let r = info.memory_map().iter().find(|r| r.base <= at && at < r.end())?;
        let src = source_of(r.kind, hhdm)?;
        if class.is_some_and(|c| c != src) {
            return None;
        }
        class = Some(src);
        at = r.end();
    }
    class
}

/// Copy `len` firmware bytes at physical `pa`.
fn read_firmware(pa: u64, len: u32) -> Result<Vec<u8>, AcpiError> {
    let len64 = u64::from(len);
    let src = classify(pa, len64).ok_or(AcpiError::NotFirmwareMemory)?;
    let (va, mapped) = match src {
        Source::Hhdm(hhdm) => (hhdm + pa, false),
        Source::Reserved => (crate::paging::map_mmio(pa, len64).map_err(|_| AcpiError::NotFirmwareMemory)?, true),
    };
    let mut out = Vec::with_capacity(len as usize);
    for i in 0..len64 {
        // SAFETY: `[pa, pa + len)` lies inside one ACPI-reclaimable/NVS region
        // (mapped read/write in the HHDM, never handed out as RAM) or a
        // reserved region we just mapped; byte reads by volatile copy only.
        out.push(unsafe { core::ptr::read_volatile((va + i) as *const u8) });
    }
    if mapped {
        crate::paging::unmap_mmio(va, pa, len64);
    }
    Ok(out)
}

fn checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b)) == 0
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from(u32_at(b, off)) | (u64::from(u32_at(b, off + 4)) << 32)
}

/// Read one table (header first for its length), verifying the checksum.
fn read_table(pa: u64) -> Result<AcpiTable, AcpiError> {
    let header = read_firmware(pa, 36)?;
    let len = u32_at(&header, 4);
    if !(36..=MAX_TABLE_BYTES).contains(&len) {
        return Err(AcpiError::BadRootTable);
    }
    let bytes = read_firmware(pa, len)?;
    if !checksum_ok(&bytes) {
        return Err(AcpiError::BadRootTable);
    }
    Ok(AcpiTable { signature: [bytes[0], bytes[1], bytes[2], bytes[3]], phys: pa, bytes })
}

#[cfg(target_os = "none")]
fn rsdp() -> Option<u64> {
    boot::limine::rsdp()
}

#[cfg(not(target_os = "none"))]
fn rsdp() -> Option<u64> {
    None
}

fn walk() -> Result<AcpiTables, AcpiError> {
    let rsdp_pa = rsdp().ok_or(AcpiError::NoRsdp)?;
    if crate::heap::arena().is_none() {
        return Err(AcpiError::NoHeap);
    }
    let v1 = read_firmware(rsdp_pa, 20).map_err(|_| AcpiError::BadRsdp)?;
    if &v1[..8] != b"RSD PTR " || !checksum_ok(&v1) {
        return Err(AcpiError::BadRsdp);
    }
    let revision = v1[15];
    let oem = [v1[9], v1[10], v1[11], v1[12], v1[13], v1[14]];
    let (root_pa, entry_size) = if revision >= 2 {
        let full = read_firmware(rsdp_pa, 36).map_err(|_| AcpiError::BadRsdp)?;
        if !checksum_ok(&full) {
            return Err(AcpiError::BadRsdp);
        }
        (u64_at(&full, 24), 8)
    } else {
        (u64::from(u32_at(&v1, 16)), 4)
    };
    let root_table = |pa: u64, sig: &[u8; 4]| read_table(pa).ok().filter(|t| &t.signature == sig);
    let rsdt_pa = u64::from(u32_at(&v1, 16));
    let (root, entry_size) = match (entry_size, root_table(root_pa, if entry_size == 8 { b"XSDT" } else { b"RSDT" })) {
        (_, Some(t)) => (t, entry_size),
        // A broken or missing XSDT: the ACPI 1.0 RSDT still lists the tables.
        (8, None) if rsdt_pa != 0 => (root_table(rsdt_pa, b"RSDT").ok_or(AcpiError::BadRootTable)?, 4),
        _ => return Err(AcpiError::BadRootTable),
    };
    let mut tables = Vec::new();
    let mut rejected = 0;
    for chunk in root.bytes[36..].chunks_exact(entry_size) {
        let pa = if entry_size == 8 { u64_at(chunk, 0) } else { u64::from(u32_at(chunk, 0)) };
        if tables.len() == MAX_TABLES {
            rejected += 1;
            continue;
        }
        match read_table(pa) {
            Ok(t) => tables.push(t),
            Err(_) => rejected += 1,
        }
    }
    // The DSDT is not listed in the XSDT: the FADT points at it (X_DSDT at
    // offset 140 wins over the 32-bit DSDT at 40). Copied like any other
    // table so policy can read its `\_S5_` package for soft-off.
    let dsdt_pa = tables.iter().find(|t| &t.signature == b"FACP").map(|f| {
        let x = (f.bytes.len() >= 148).then(|| u64_at(&f.bytes, 140)).filter(|&a| a != 0);
        x.unwrap_or_else(|| if f.bytes.len() >= 44 { u64::from(u32_at(&f.bytes, 40)) } else { 0 })
    });
    if let Some(pa) = dsdt_pa.filter(|&pa| pa != 0) {
        match read_table(pa) {
            Ok(t) if &t.signature == b"DSDT" && tables.len() < MAX_TABLES => tables.push(t),
            _ => rejected += 1,
        }
    }
    Ok(AcpiTables { rsdp: rsdp_pa, revision, oem, tables, rejected })
}

static TABLES: InitOnce<Option<Result<AcpiTables, AcpiError>>> = InitOnce::new(None);

/// Walk and copy the ACPI tables (first call; later calls return the same
/// result). Needs the kernel heap.
pub fn tables() -> Result<&'static AcpiTables, AcpiError> {
    if let Some(Some(r)) = TABLES.get() {
        return r.as_ref().map_err(|e| *e);
    }
    let result = walk();
    if matches!(result, Err(AcpiError::NoHeap)) {
        return Err(AcpiError::NoHeap); // retry possible once the heap is up
    }
    TABLES.init(|t| *t = Some(result));
    match TABLES.get() {
        Some(Some(r)) => r.as_ref().map_err(|e| *e),
        _ => Err(AcpiError::NoHeap), // a concurrent first call is still running
    }
}
