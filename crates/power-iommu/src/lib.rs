//! Aetherion IOMMU DMA-firewall policy.
//!
//! The hardware engine (register programming, I/O page tables, invalidation)
//! lives in `seraph_frame::iommu`; this crate decides how to use it:
//!
//! * [`init`] switches every remapping unit to default deny and classifies
//!   the outcome as a [`Firewall`] state;
//! * [`IovaAllocator`] hands out I/O virtual address ranges, never the zero
//!   page or the MSI doorbell window;
//! * [`DmaSpace`] couples a frame [`Domain`] with an allocator, so a driver
//!   gets DMA pages by IOVA and never names a physical address;
//! * [`describe`] turns VT-d fault reasons / AMD-Vi event codes into text.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

use seraph_frame::iommu::{self, Domain, Fault, IommuError, Kind, UnitInfo};
use seraph_frame::mem::PhysFrame;
use seraph_frame::paging::FrameSource;
use seraph_frame::pci::PciAddress;
use seraph_frame::shm::SharedMemory;

/// Page size for DMA mappings.
pub const PAGE: u64 = 4096;

/// What the DMA firewall is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Firewall {
    /// No remapping hardware: devices stay without bus mastering.
    Unavailable,
    /// Every unit denies DMA by default.
    Enforcing {
        /// Hardware family.
        kind: Kind,
        /// Units enforcing.
        units: usize,
    },
    /// Some units failed to come up; devices behind them stay without bus
    /// mastering.
    Degraded {
        /// Hardware family.
        kind: Kind,
        /// Units enforcing.
        enforcing: usize,
        /// Units that failed.
        failed: usize,
    },
}

impl Firewall {
    /// Whether at least one unit enforces.
    pub fn is_enforcing(&self) -> bool {
        matches!(self, Self::Enforcing { .. } | Self::Degraded { enforcing: 1.., .. })
    }
}

impl fmt::Display for Firewall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("unavailable"),
            Self::Enforcing { kind, units } => write!(f, "{} default-deny on {} unit(s)", kind_name(*kind), units),
            Self::Degraded { kind, enforcing, failed } => {
                write!(f, "{} degraded: {} enforcing, {} failed", kind_name(*kind), enforcing, failed)
            }
        }
    }
}

/// Short name of a hardware family.
pub fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::IntelVtd => "Intel VT-d",
        Kind::AmdVi => "AMD-Vi",
    }
}

/// Classify unit states.
pub fn assess(units: &[UnitInfo]) -> Firewall {
    let Some(first) = units.first() else { return Firewall::Unavailable };
    let enforcing = units.iter().filter(|u| u.enforcing).count();
    let failed = units.len() - enforcing;
    if failed == 0 {
        Firewall::Enforcing { kind: first.kind, units: enforcing }
    } else {
        Firewall::Degraded { kind: first.kind, enforcing, failed }
    }
}

/// Turn on default-deny DMA translation on every unit firmware describes.
pub fn init() -> (Firewall, Vec<UnitInfo>) {
    match iommu::enable() {
        Ok(units) => (assess(&units), units),
        Err(_) => (Firewall::Unavailable, Vec::new()),
    }
}

/// Human-readable fault cause.
pub fn describe(kind: Kind, reason: u8) -> &'static str {
    match kind {
        Kind::IntelVtd => match reason {
            0x1 => "root entry not present",
            0x2 => "context entry not present",
            0x3 => "invalid context entry",
            0x4 => "address beyond guest width",
            0x5 => "write not permitted",
            0x6 => "read not permitted",
            0x7 => "page table walk error",
            0x8 => "root table address invalid",
            0x9 => "context table address invalid",
            0xa => "reserved bit in root entry",
            0xb => "reserved bit in context entry",
            0xc => "reserved bit in page table entry",
            0xd => "translation type blocked",
            _ => "unknown VT-d fault",
        },
        Kind::AmdVi => match reason {
            0x1 => "illegal device table entry",
            0x2 => "I/O page fault",
            0x3 => "device table hardware error",
            0x4 => "page table hardware error",
            0x5 => "illegal command",
            0x6 => "command hardware error",
            0x7 => "IOTLB invalidation timeout",
            0x8 => "invalid device request",
            _ => "unknown AMD-Vi event",
        },
    }
}

/// Faults of `source` among `faults`.
pub fn faults_from(faults: &[Fault], addr: PciAddress) -> impl Iterator<Item = &Fault> {
    faults.iter().filter(move |f| f.segment == addr.segment() && f.source == addr.bdf())
}

/// Allocation failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaError {
    /// IOVA space exhausted.
    NoIova,
    /// No frame available.
    NoMemory,
    /// The hardware engine refused.
    Iommu(IommuError),
}

/// First-fit allocator of page-granular IOVA ranges inside `[base, limit)`,
/// with `IOVA_RESERVED` and page 0 carved out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IovaAllocator {
    /// Free `(start, end)` ranges, sorted and coalesced.
    free: Vec<(u64, u64)>,
}

impl IovaAllocator {
    /// Allocator over `[base, limit)` (page aligned inward, clamped to the
    /// engine's IOVA width).
    pub fn new(base: u64, limit: u64) -> Self {
        let base = base.max(PAGE).next_multiple_of(PAGE);
        let limit = (limit.min(1 << iommu::IOVA_BITS)) & !(PAGE - 1);
        let mut a = Self { free: Vec::new() };
        if base < limit {
            a.free.push((base, limit));
        }
        a.carve(iommu::IOVA_RESERVED.0, iommu::IOVA_RESERVED.1);
        a
    }

    fn carve(&mut self, lo: u64, hi: u64) {
        let mut out = Vec::with_capacity(self.free.len() + 1);
        for &(s, e) in &self.free {
            if e <= lo || hi <= s {
                out.push((s, e));
                continue;
            }
            if s < lo {
                out.push((s, lo));
            }
            if hi < e {
                out.push((hi, e));
            }
        }
        self.free = out;
    }

    /// Allocate `pages` contiguous pages.
    pub fn alloc(&mut self, pages: u64) -> Option<u64> {
        let len = pages.checked_mul(PAGE).filter(|&l| l > 0)?;
        let i = self.free.iter().position(|&(s, e)| e - s >= len)?;
        let start = self.free[i].0;
        if self.free[i].1 - start == len {
            self.free.remove(i);
        } else {
            self.free[i].0 += len;
        }
        Some(start)
    }

    /// Return `[start, start + pages * PAGE)`. Refuses ranges that overlap
    /// free space (double free) or are misaligned.
    pub fn free(&mut self, start: u64, pages: u64) -> bool {
        let Some(end) = pages.checked_mul(PAGE).and_then(|l| start.checked_add(l)) else { return false };
        if !start.is_multiple_of(PAGE) || pages == 0 || self.free.iter().any(|&(s, e)| start < e && s < end) {
            return false;
        }
        let i = self.free.partition_point(|&(s, _)| s < start);
        self.free.insert(i, (start, end));
        // Coalesce neighbours.
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.free.len());
        for &(s, e) in &self.free {
            match merged.last_mut() {
                Some(last) if last.1 == s => last.1 = e,
                _ => merged.push((s, e)),
            }
        }
        self.free = merged;
        true
    }

    /// Free bytes.
    pub fn available(&self) -> u64 {
        self.free.iter().map(|&(s, e)| e - s).sum()
    }
}

/// A device-facing DMA address space: an IOMMU domain plus IOVA policy.
#[derive(Debug)]
pub struct DmaSpace {
    domain: Domain,
    iova: IovaAllocator,
}

impl DmaSpace {
    /// New space whose IOVAs fall in `[base, limit)` (e.g. a device's DMA
    /// mask).
    pub fn new(base: u64, limit: u64) -> Result<Self, DmaError> {
        Ok(Self { domain: Domain::new().map_err(DmaError::Iommu)?, iova: IovaAllocator::new(base, limit) })
    }

    /// The underlying domain.
    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    /// Route `addr`'s DMA here.
    pub fn attach(&mut self, addr: PciAddress) -> Result<(), DmaError> {
        self.domain.attach(addr).map_err(DmaError::Iommu)
    }

    /// Back to default deny.
    pub fn detach(&mut self, addr: PciAddress) -> Result<(), DmaError> {
        self.domain.detach(addr).map_err(DmaError::Iommu)
    }

    /// Map a fresh zeroed page from `frames`; returns its IOVA.
    pub fn alloc_page(&mut self, frames: &dyn FrameSource, writable: bool) -> Result<u64, DmaError> {
        let iova = self.iova.alloc(1).ok_or(DmaError::NoIova)?;
        let Some(frame) = frames.allocate_frame(seraph_frame::addr::PageSize::Size4K) else {
            self.iova.free(iova, 1);
            return Err(DmaError::NoMemory);
        };
        // Claimed frames are zero (`mem::claim`).
        self.domain.map(iova, frame, writable).map_err(|(e, frame)| {
            frames.release_frame(frame);
            self.iova.free(iova, 1);
            DmaError::Iommu(e)
        })?;
        Ok(iova)
    }

    /// Unmap `iova` and give its page back to `frames` (after the IOTLB no
    /// longer holds it).
    pub fn free_page(&mut self, frames: &dyn FrameSource, iova: u64) -> Result<(), DmaError> {
        let frame: PhysFrame = self.domain.unmap(iova).map_err(DmaError::Iommu)?;
        frames.release_frame(frame);
        self.iova.free(iova, 1);
        Ok(())
    }

    /// Read the `u64` at `iova + offset` by copy.
    pub fn read_u64(&self, iova: u64, offset: u64) -> Option<u64> {
        self.domain.frame(iova)?.read_u64(offset)
    }

    /// Write the `u64` at `iova + offset` by copy.
    pub fn write_u64(&self, iova: u64, offset: u64, value: u64) -> bool {
        self.domain.frame(iova).is_some_and(|f| f.write_u64(offset, value))
    }

    /// Read the naturally aligned `u16` at `iova + offset` (one access).
    pub fn read_u16(&self, iova: u64, offset: u64) -> Option<u16> {
        self.domain.frame(iova)?.read_u16(offset)
    }

    /// Write the naturally aligned `u16` at `iova + offset` (one access).
    pub fn write_u16(&self, iova: u64, offset: u64, value: u16) -> bool {
        self.domain.frame(iova).is_some_and(|f| f.write_u16(offset, value))
    }

    /// Read the naturally aligned `u32` at `iova + offset` (one access).
    pub fn read_u32(&self, iova: u64, offset: u64) -> Option<u32> {
        self.domain.frame(iova)?.read_u32(offset)
    }

    /// Write the naturally aligned `u32` at `iova + offset` (one access).
    pub fn write_u32(&self, iova: u64, offset: u64, value: u32) -> bool {
        self.domain.frame(iova).is_some_and(|f| f.write_u32(offset, value))
    }

    /// Map every page of the shared region `shm` at fresh contiguous IOVAs
    /// (zero-copy device access to memory that is also mapped elsewhere,
    /// e.g. a scanout buffer user space draws into). Returns the first IOVA;
    /// the domain keeps a handle to the region until it is unmapped.
    pub fn map_shared(&mut self, shm: &SharedMemory, writable: bool) -> Result<u64, DmaError> {
        let pages = shm.pages() as u64;
        let base = self.iova.alloc(pages).ok_or(DmaError::NoIova)?;
        // One IOTLB invalidation for the whole region (all or nothing).
        if let Err(e) = self.domain.map_shared_range(base, shm, writable) {
            // Reuse the IOVAs only if the undo left nothing behind.
            if !(0..pages).any(|i| self.domain.is_mapped(base + i * 4096)) {
                self.iova.free(base, pages);
            }
            return Err(DmaError::Iommu(e));
        }
        Ok(base)
    }

    /// Unmap a region mapped by [`map_shared`](Self::map_shared) (`pages`
    /// pages at `iova`), with one IOTLB invalidation. All or nothing: its
    /// IOVAs are reused only once every page came out.
    pub fn unmap_shared(&mut self, iova: u64, pages: u64) -> Result<(), DmaError> {
        self.domain.unmap_shared_range(iova, pages).map_err(DmaError::Iommu)?;
        self.iova.free(iova, pages);
        Ok(())
    }

    /// Copy bytes out of the page mapped at `iova`, from `offset`.
    pub fn read_bytes(&self, iova: u64, offset: u64, out: &mut [u8]) -> bool {
        self.domain.frame(iova).is_some_and(|f| f.read_bytes(offset, out))
    }

    /// Copy bytes into the page mapped at `iova`, at `offset`.
    pub fn write_bytes(&self, iova: u64, offset: u64, data: &[u8]) -> bool {
        self.domain.frame(iova).is_some_and(|f| f.write_bytes(offset, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(kind: Kind, enforcing: bool) -> UnitInfo {
        UnitInfo {
            kind,
            base: 0xfed9_0000,
            segment: 0,
            covers_all: true,
            version: 0x10,
            cap: 0,
            ecap: 0,
            enforcing,
            interrupt_remap: false,
            queued_invalidation: false,
            error: (!enforcing).then_some(IommuError::Timeout),
        }
    }

    #[test]
    fn firewall_states() {
        assert_eq!(assess(&[]), Firewall::Unavailable);
        assert!(!Firewall::Unavailable.is_enforcing());
        let ok = assess(&[info(Kind::IntelVtd, true)]);
        assert_eq!(ok, Firewall::Enforcing { kind: Kind::IntelVtd, units: 1 });
        assert!(ok.is_enforcing());
        let mixed = assess(&[info(Kind::AmdVi, true), info(Kind::AmdVi, false)]);
        assert_eq!(mixed, Firewall::Degraded { kind: Kind::AmdVi, enforcing: 1, failed: 1 });
        assert!(mixed.is_enforcing());
        assert!(!assess(&[info(Kind::AmdVi, false)]).is_enforcing());
        assert_eq!(alloc::format!("{ok}"), "Intel VT-d default-deny on 1 unit(s)");
    }

    #[test]
    fn fault_text() {
        assert_eq!(describe(Kind::IntelVtd, 1), "root entry not present");
        assert_eq!(describe(Kind::IntelVtd, 2), "context entry not present");
        assert_eq!(describe(Kind::AmdVi, 2), "I/O page fault");
        assert_eq!(describe(Kind::AmdVi, 0xf), "unknown AMD-Vi event");
    }

    #[test]
    fn faults_filtered_by_source() {
        let edu = PciAddress::new(0, 0, 3, 0).unwrap();
        let f = |source| Fault { unit: 0, segment: 0, source, address: 0, write: true, reason: 1 };
        let all = [f(edu.bdf()), f(0x10), f(edu.bdf())];
        assert_eq!(faults_from(&all, edu).count(), 2);
    }

    #[test]
    fn iova_skips_zero_page_and_msi_window() {
        let mut a = IovaAllocator::new(0, 0x1_0000_0000);
        let first = a.alloc(1).unwrap();
        assert_eq!(first, PAGE, "page 0 is never handed out");
        assert_eq!(a.available(), 0x1_0000_0000 - 2 * PAGE - (iommu::IOVA_RESERVED.1 - iommu::IOVA_RESERVED.0));
        // Nothing allocated may touch the MSI range.
        let mut b = IovaAllocator::new(0xfed0_0000, 0xff10_0000);
        while let Some(v) = b.alloc(16) {
            assert!(v + 16 * PAGE <= iommu::IOVA_RESERVED.0 || v >= iommu::IOVA_RESERVED.1, "{v:#x}");
        }
    }

    #[test]
    fn iova_free_coalesces_and_rejects_double_free() {
        let mut a = IovaAllocator::new(0x10_0000, 0x20_0000);
        let total = a.available();
        let x = a.alloc(4).unwrap();
        let y = a.alloc(2).unwrap();
        assert_eq!(y, x + 4 * PAGE);
        assert!(a.free(x, 4));
        assert!(!a.free(x, 4), "double free refused");
        assert!(!a.free(x + 1, 1), "misaligned refused");
        assert!(a.free(y, 2));
        assert_eq!(a.available(), total);
        assert_eq!(a.free.len(), 1, "coalesced back into one range");
        assert_eq!(a.alloc(0x100), Some(0x10_0000));
        assert_eq!(a.alloc(0x100), None, "exhausted");
    }

    #[test]
    fn iova_clamped_to_engine_width() {
        let a = IovaAllocator::new(1 << 40, u64::MAX);
        assert_eq!(a.available(), 0);
        assert_eq!(IovaAllocator::new(5, 3).available(), 0);
    }
}
