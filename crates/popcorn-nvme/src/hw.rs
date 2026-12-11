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
use popcorn_frame::{iommu, irq};
use popcorn_iommu::DmaSpace;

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
pub struct HwDma {
    space: DmaSpace,
    frames: &'static dyn FrameSource,
}

impl core::fmt::Debug for HwDma {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HwDma({:?})", self.space)
    }
}

impl HwDma {
    /// The domain.
    pub fn space(&self) -> &DmaSpace {
        &self.space
    }
}

impl DmaMemory for HwDma {
    fn alloc_page(&mut self) -> Option<u64> {
        self.space.alloc_page(self.frames, true).ok()
    }
    fn free_page(&mut self, iova: u64) {
        // On an invalidation failure the domain keeps (leaks) the page.
        let _ = self.space.free_page(self.frames, iova);
    }
    fn read_u64(&self, iova: u64, off: u64) -> Option<u64> {
        self.space.read_u64(iova, off)
    }
    fn write_u64(&self, iova: u64, off: u64, value: u64) -> bool {
        self.space.write_u64(iova, off, value)
    }
    fn read_bytes(&self, iova: u64, off: u64, out: &mut [u8]) -> bool {
        self.space.read_bytes(iova, off, out)
    }
    fn write_bytes(&self, iova: u64, off: u64, data: &[u8]) -> bool {
        self.space.write_bytes(iova, off, data)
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
    match Controller::init(regs, HwDma { space, frames }, &mut router, cfg) {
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
