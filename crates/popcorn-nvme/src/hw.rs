//! Binding to the frame: BAR0 through `MmioRegion`, DMA pages from an
//! IOMMU-enforced `DmaSpace`, MSI-X entries routed by the frame.
//!
//! [`attach`] keeps the DMA-firewall order: refuse unless an enforcing IOMMU
//! guards the function, attach it to a fresh domain, *then* turn bus
//! mastering on, *then* let the controller see queue memory. [`PciNvme::detach`]
//! undoes it in reverse: controller shut down and disabled, MSI-X masked and
//! vectors freed, bus mastering off, and finally the domain dropped (device
//! back to default deny, IOTLB invalidated before any page is freed).

use alloc::vec::Vec;

use popcorn_frame::mmio::MmioRegion;
use popcorn_frame::paging::FrameSource;
use popcorn_frame::pci::{self, PciAddress};
use popcorn_frame::shm::SharedMemory;
use popcorn_frame::sync::SpinLock;
use popcorn_frame::{iommu, irq};
use popcorn_iommu::DmaSpace;

use crate::direct::{DirectRegion, MAX_REGION_PAGES};
use crate::{Config, Controller, DmaMemory, InterruptRouter, NvmeError, Registers, irqstat};

/// I/O virtual addresses handed to the controller (above 4 GiB: no IOVA
/// equals the physical address of the page behind it by accident).
pub const IOVA_BASE: u64 = 1 << 32;
/// End of the controller's IOVA window.
pub const IOVA_LIMIT: u64 = 1 << iommu::IOVA_BITS;

impl Registers for MmioRegion {
    fn read32(&self, off: u64) -> Option<u32> {
        MmioRegion::read32(self, off)
    }
    fn write32(&self, off: u64, value: u32) -> bool {
        MmioRegion::write32(self, off, value)
    }
}

/// DMA pages from an IOMMU domain the controller is attached to.
///
/// The space sits behind a spinlock so that regions can be mapped into the
/// domain while the controller runs (bypass lanes: [`PciNvme::map_region`])
/// through a shared `&PciNvme`. Every access is short; the lock is never
/// held across a device wait. **The last handle of a `SharedMemory` must
/// never be dropped under it** (its unmap shoots down other CPUs' TLBs):
/// callers of [`PciNvme::unmap_region`] keep their own handle and drop it
/// afterwards.
pub struct HwDma {
    space: SpinLock<DmaSpace>,
    frames: &'static dyn FrameSource,
}

impl core::fmt::Debug for HwDma {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HwDma({:?})", self.space.lock().domain().id())
    }
}

impl HwDma {
    /// Run `f` on the domain (e.g. to count its mappings).
    pub fn with_space<T>(&self, f: impl FnOnce(&DmaSpace) -> T) -> T {
        f(&self.space.lock())
    }
}

impl DmaMemory for HwDma {
    fn alloc_page(&mut self) -> Option<u64> {
        self.space.get_mut().alloc_page(self.frames, true).ok()
    }
    fn free_page(&mut self, iova: u64) {
        // On an invalidation failure the domain keeps (leaks) the page.
        let _ = self.space.get_mut().free_page(self.frames, iova);
    }
    fn read_u64(&self, iova: u64, off: u64) -> Option<u64> {
        self.space.lock().read_u64(iova, off)
    }
    fn write_u64(&self, iova: u64, off: u64, value: u64) -> bool {
        self.space.lock().write_u64(iova, off, value)
    }
    fn read_bytes(&self, iova: u64, off: u64, out: &mut [u8]) -> bool {
        self.space.lock().read_bytes(iova, off, out)
    }
    fn write_bytes(&self, iova: u64, off: u64, data: &[u8]) -> bool {
        self.space.lock().write_bytes(iova, off, data)
    }
}

/// Routes a function's MSI-X entries to CPUs through the frame.
#[derive(Debug)]
pub struct MsixRouter {
    addr: PciAddress,
    entries: u16,
    routed: Vec<(u16, u8)>,
}

impl MsixRouter {
    /// Router for `addr` (no entries if it has no MSI-X capability).
    pub fn new(addr: PciAddress) -> Self {
        Self { addr, entries: pci::msix_entries(addr).unwrap_or(0), routed: Vec::new() }
    }

    /// `(entry, vector)` pairs routed so far.
    pub fn routes(&self) -> &[(u16, u8)] {
        &self.routed
    }
}

impl InterruptRouter for MsixRouter {
    fn route(&mut self, entry: u16, cpu: usize) -> Option<u8> {
        if entry >= self.entries {
            return None;
        }
        let v = irq::alloc_vector(irqstat::handler)?;
        if pci::enable_msix(self.addr, entry, cpu, v).is_err() {
            irq::free_vector(v);
            return None;
        }
        self.routed.push((entry, v));
        Some(v)
    }

    fn release(&mut self) {
        for (entry, v) in self.routed.drain(..) {
            let _ = pci::mask_msix(self.addr, entry);
            irq::free_vector(v);
        }
    }
}

/// An NVMe controller on PCI, attached and running.
pub struct PciNvme {
    addr: PciAddress,
    domain: u16,
    router: MsixRouter,
    ctrl: Controller<MmioRegion, HwDma>,
}

impl core::fmt::Debug for PciNvme {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PciNvme({} domain {} {:?})", self.addr, self.domain, self.ctrl)
    }
}

/// Bring up the controller at `addr` behind its own IOMMU domain.
pub fn attach(addr: PciAddress, frames: &'static dyn FrameSource, cfg: Config) -> Result<PciNvme, NvmeError> {
    // Refuse before touching the device: without an enforcing IOMMU the
    // controller could DMA anywhere once it masters the bus.
    if !iommu::guards(addr) {
        return Err(NvmeError::NoIommu);
    }
    let regs = pci::map_bar(addr, 0).map_err(NvmeError::Pci)?;
    let mut space = DmaSpace::new(IOVA_BASE, IOVA_LIMIT).map_err(NvmeError::Iommu)?;
    space.attach(addr).map_err(NvmeError::Iommu)?;
    let domain = space.domain().id();
    pci::set_bus_master(addr, true).map_err(NvmeError::Pci)?;
    let mut router = MsixRouter::new(addr);
    match Controller::init(regs, HwDma { space: SpinLock::new(space), frames }, &mut router, cfg) {
        Ok(ctrl) => Ok(PciNvme { addr, domain, router, ctrl }),
        Err((e, regs, dma)) => {
            // Controller disabled by init; stop mastering before the domain goes.
            let _ = pci::set_bus_master(addr, false);
            drop(dma);
            drop(regs);
            Err(e)
        }
    }
}

impl PciNvme {
    /// PCI address.
    pub fn addr(&self) -> PciAddress {
        self.addr
    }

    /// IOMMU domain ID the controller is confined to.
    pub fn domain(&self) -> u16 {
        self.domain
    }

    /// The driver.
    pub fn controller(&self) -> &Controller<MmioRegion, HwDma> {
        &self.ctrl
    }

    /// MSI-X `(entry, vector)` routes.
    pub fn routes(&self) -> &[(u16, u8)] {
        self.router.routes()
    }

    /// Make `data` (rw-) and its PRP `table` (r--, one page) visible to the
    /// controller at fresh IOVAs of its domain, for zero-copy direct I/O
    /// ([`Controller::submit_direct`](crate::Controller::submit_direct)).
    /// The table is filled here (entry *i* = IOVA of data page *i*) before
    /// the device can see it. Returns the region; undo with
    /// [`unmap_region`](Self::unmap_region).
    pub fn map_region(&self, data: &SharedMemory, table: &SharedMemory) -> Result<DirectRegion, NvmeError> {
        let pages = data.pages() as u64;
        if pages > MAX_REGION_PAGES || table.pages() != 1 {
            return Err(NvmeError::BadLength);
        }
        let mut space = self.ctrl.dma().space.lock();
        let iova = space.map_shared(data, true).map_err(NvmeError::Iommu)?;
        for (i, w) in table.words().iter().enumerate() {
            let v = if (i as u64) < pages { iova + i as u64 * crate::PAGE as u64 } else { 0 };
            w.store(v, core::sync::atomic::Ordering::Relaxed);
        }
        let t = match space.map_shared(table, false) {
            Ok(t) => t,
            Err(e) => {
                // The caller still holds `data`: this drop is never the last.
                let _ = space.unmap_shared(iova, pages);
                return Err(NvmeError::Iommu(e));
            }
        };
        DirectRegion::new(iova, pages, t)
    }

    /// Remove a region [`map_region`](Self::map_region) made. Returns only
    /// after the IOTLB no longer holds any of it. The caller must still
    /// hold its own handles to both shared regions (see [`HwDma`]).
    pub fn unmap_region(&self, region: &DirectRegion) -> Result<(), NvmeError> {
        let mut space = self.ctrl.dma().space.lock();
        let a = space.unmap_shared(region.iova, region.pages);
        let b = space.unmap_shared(region.table, 1);
        a.and(b).map_err(NvmeError::Iommu)
    }

    /// Pages mapped in the controller's domain (leak accounting).
    pub fn domain_mappings(&self) -> usize {
        self.ctrl.dma().with_space(|s| s.domain().mappings().count())
    }

    /// Shut the controller down and release everything (see the module docs
    /// for the order). Returns the first shutdown error, if any.
    pub fn detach(self) -> Result<(), NvmeError> {
        let Self { addr, mut router, ctrl, .. } = self;
        let (regs, dma, result) = ctrl.shutdown();
        router.release();
        let _ = pci::set_bus_master(addr, false);
        drop(dma); // detach from the domain, invalidate, free the remaining pages
        drop(regs); // unmap BAR0, release the claim
        result
    }
}
