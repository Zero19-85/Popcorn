//! Device memory (MMIO) ownership.
//!
//! Every MMIO range the frame maps is first *claimed* here. A claim is
//! refused if the range
//! * overlaps anything the memory map calls RAM (usable, reclaimable, ACPI,
//!   kernel, framebuffer, bad), so a device mapping can never alias memory
//!   Rust objects live in;
//! * lies beyond the CPU's physical address width;
//! * overlaps the MSI doorbell window `0xFEE0_0000..0xFEF0_0000` (the one
//!   exception is the frame's own xAPIC register page,
//!   [`MmioRegion::claim_local_apic`], which lives there);
//! * overlaps another claim (IOMMU registers, ECAM, I/O APIC, a BAR...).
//!
//! The resulting [`MmioRegion`] is uncached, rw-, NX and accessed only with
//! bounds-checked volatile loads/stores, optionally with holes that are
//! refused (MSI-X tables, which only the frame may program).

use alloc::vec::Vec;
use core::fmt;
use core::ptr;

use crate::boot::{self, MemoryKind};
use crate::sync::SpinLock;

/// MSI/interrupt doorbell range (never mappable).
pub const MSI_WINDOW: (u64, u64) = (0xfee0_0000, 0xfef0_0000);

/// Who holds a claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// I/O APIC registers.
    IoApic,
    /// PCIe ECAM.
    Ecam,
    /// IOMMU registers.
    Iommu,
    /// A PCI BAR (frame-internal MSI-X access or a driver mapping).
    Bar,
    /// Firmware tables read through a temporary mapping.
    Firmware,
    /// The TPM's locality-0 register window.
    Tpm,
    /// The HPET register block (a calibration reference clock).
    Hpet,
    /// The local APIC's xAPIC register page (frame-internal, permanent).
    LocalApic,
}

/// Why a claim was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmioError {
    /// Empty, unaligned or overflowing range.
    BadRange,
    /// Overlaps RAM according to the memory map.
    Ram,
    /// Beyond the physical address width.
    BeyondPhysical,
    /// Overlaps the MSI window.
    MsiWindow,
    /// Overlaps an existing claim.
    Claimed(Owner),
    /// Paging not active / mapping failed.
    MapFailed,
}

static CLAIMS: SpinLock<Vec<(u64, u64, Owner)>> = SpinLock::new(Vec::new());

fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

fn check(start: u64, end: u64) -> Result<(), MmioError> {
    if overlaps((start, end), MSI_WINDOW) {
        return Err(MmioError::MsiWindow);
    }
    check_not_ram(start, end)
}

/// Every check of [`check`] but the MSI window.
fn check_not_ram(start: u64, end: u64) -> Result<(), MmioError> {
    if end <= start {
        return Err(MmioError::BadRange);
    }
    if end > 1u64 << crate::cpu::phys_addr_bits() {
        return Err(MmioError::BeyondPhysical);
    }
    let info = boot::info().ok_or(MmioError::MapFailed)?;
    let ram = |k: MemoryKind| !matches!(k, MemoryKind::Reserved | MemoryKind::Unknown(_));
    if info.memory_map().iter().any(|r| ram(r.kind) && overlaps((start, end), (r.base, r.end()))) {
        return Err(MmioError::Ram);
    }
    Ok(())
}

/// A claimed and mapped MMIO range.
pub struct MmioRegion {
    pa: u64,
    va: u64,
    len: u64,
    holes: [(u64, u64); 2],
    claimed: bool,
}

impl MmioRegion {
    /// Claim `[pa, pa + len)` for `owner` and map it uncached.
    pub(crate) fn claim(pa: u64, len: u64, owner: Owner) -> Result<Self, MmioError> {
        let end = pa.checked_add(len).ok_or(MmioError::BadRange)?;
        check(pa, end)?;
        Self::claim_checked(pa, end, owner)
    }

    /// Claim the xAPIC register page at `pa` (4 KiB-aligned), for the
    /// frame's `apic` only. It normally sits at `0xFEE0_0000`, inside the MSI
    /// window that [`claim`](Self::claim) refuses to everyone else; every
    /// other check still applies, and the claim (`Owner::LocalApic`) keeps
    /// any later claim or alias off the page.
    pub(crate) fn claim_local_apic(pa: u64) -> Result<Self, MmioError> {
        if !pa.is_multiple_of(4096) {
            return Err(MmioError::BadRange);
        }
        let end = pa.checked_add(4096).ok_or(MmioError::BadRange)?;
        check_not_ram(pa, end)?;
        Self::claim_checked(pa, end, Owner::LocalApic)
    }

    fn claim_checked(pa: u64, end: u64, owner: Owner) -> Result<Self, MmioError> {
        let len = end - pa;
        {
            let mut claims = CLAIMS.lock();
            if let Some(&(_, _, o)) = claims.iter().find(|&&(s, e, _)| overlaps((s, e), (pa, end))) {
                return Err(MmioError::Claimed(o));
            }
            claims.push((pa, end, owner));
        }
        match crate::paging::map_mmio(pa, len) {
            Ok(va) => Ok(Self { pa, va, len, holes: [(0, 0); 2], claimed: true }),
            Err(_) => {
                release(pa, end);
                Err(MmioError::MapFailed)
            }
        }
    }

    /// Map a second, unclaimed view of part of a PCI BAR (the frame's own
    /// MSI-X table access; drivers' BAR regions have a hole there). Refused
    /// if it overlaps anything but BAR claims. Frame-internal.
    pub(crate) fn alias(pa: u64, len: u64) -> Result<Self, MmioError> {
        let end = pa.checked_add(len).ok_or(MmioError::BadRange)?;
        check(pa, end)?;
        if let Some(&(_, _, o)) =
            CLAIMS.lock().iter().find(|&&(s, e, o)| o != Owner::Bar && overlaps((s, e), (pa, end)))
        {
            return Err(MmioError::Claimed(o));
        }
        let va = crate::paging::map_mmio(pa, len).map_err(|_| MmioError::MapFailed)?;
        Ok(Self { pa, va, len, holes: [(0, 0); 2], claimed: false })
    }

    /// Refuse accesses to `[off, off + len)` (up to two holes).
    pub(crate) fn with_hole(mut self, off: u64, len: u64) -> Self {
        if let Some(slot) = self.holes.iter_mut().find(|h| h.1 == 0) {
            *slot = (off, off.saturating_add(len));
        }
        self
    }

    /// Virtual address of the mapping (frame-internal).
    pub(crate) fn va(&self) -> u64 {
        self.va
    }

    /// Physical base.
    pub fn pa(&self) -> u64 {
        self.pa
    }

    /// Length in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Never empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Accessible offsets: in bounds, aligned to `size`, outside every hole.
    fn ptr(&self, off: u64, size: u64) -> Option<u64> {
        let end = off.checked_add(size)?;
        if end > self.len || !off.is_multiple_of(size) || self.holes.iter().any(|&h| overlaps((off, end), h)) {
            return None;
        }
        Some(self.va + off)
    }

    /// 8-bit read (registers the spec defines as bytes, e.g. VirtIO
    /// `device_status`).
    pub fn read8(&self, off: u64) -> Option<u8> {
        let p = self.ptr(off, 1)?;
        // SAFETY: as for `read32`, one byte.
        Some(unsafe { ptr::read_volatile(p as *const u8) })
    }

    /// 8-bit write; `false` if refused.
    pub fn write8(&self, off: u64, v: u8) -> bool {
        let Some(p) = self.ptr(off, 1) else { return false };
        // SAFETY: as for `write32`, one byte.
        unsafe { ptr::write_volatile(p as *mut u8, v) };
        true
    }

    /// 16-bit read (naturally aligned).
    pub fn read16(&self, off: u64) -> Option<u16> {
        let p = self.ptr(off, 2)?;
        // SAFETY: as for `read32`, two aligned bytes.
        Some(unsafe { ptr::read_volatile(p as *const u16) })
    }

    /// 16-bit write (naturally aligned); `false` if refused.
    pub fn write16(&self, off: u64, v: u16) -> bool {
        let Some(p) = self.ptr(off, 2) else { return false };
        // SAFETY: as for `write32`, two aligned bytes.
        unsafe { ptr::write_volatile(p as *mut u16, v) };
        true
    }

    /// 32-bit read.
    pub fn read32(&self, off: u64) -> Option<u32> {
        let p = self.ptr(off, 4)?;
        // SAFETY: in bounds of a live uncached device mapping (never RAM, see
        // `check`), aligned, outside the refused holes; volatile, by copy.
        Some(unsafe { ptr::read_volatile(p as *const u32) })
    }

    /// 32-bit write; `false` if refused.
    pub fn write32(&self, off: u64, v: u32) -> bool {
        let Some(p) = self.ptr(off, 4) else { return false };
        // SAFETY: as for `read32`. A device register write cannot touch RAM
        // directly; DMA it may trigger is subject to the IOMMU (bus mastering
        // is only enabled behind an enforcing IOMMU, see `pci`).
        unsafe { ptr::write_volatile(p as *mut u32, v) };
        true
    }

    /// 64-bit read.
    pub fn read64(&self, off: u64) -> Option<u64> {
        let p = self.ptr(off, 8)?;
        // SAFETY: as for `read32`.
        Some(unsafe { ptr::read_volatile(p as *const u64) })
    }

    /// 64-bit write; `false` if refused.
    pub fn write64(&self, off: u64, v: u64) -> bool {
        let Some(p) = self.ptr(off, 8) else { return false };
        // SAFETY: as for `write32`.
        unsafe { ptr::write_volatile(p as *mut u64, v) };
        true
    }
}

fn release(start: u64, end: u64) {
    CLAIMS.lock().retain(|&(s, e, _)| (s, e) != (start, end));
}

impl Drop for MmioRegion {
    fn drop(&mut self) {
        crate::paging::unmap_mmio(self.va, self.pa, self.len);
        if self.claimed {
            release(self.pa, self.pa + self.len);
        }
    }
}

impl fmt::Debug for MmioRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MmioRegion({:#x}+{:#x} @ {:#x})", self.pa, self.len, self.va)
    }
}

/// Current claims (for diagnostics).
pub fn claims() -> Vec<(u64, u64, Owner)> {
    CLAIMS.lock().clone()
}
