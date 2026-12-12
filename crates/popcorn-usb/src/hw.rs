//! Binding to the frame: BAR 0 through `pci::map_bar` (an `MmioRegion`,
//! MSI-X table and PBA left as holes), DMA pages through an
//! IOMMU-enforced `DmaSpace`, interrupter 0 on MSI-X entry 0 (or MSI).
//!
//! [`attach`] keeps the DMA-firewall order of `popcorn_nvme::hw::attach`:
//! refuse unless an enforcing IOMMU guards the function, attach it to a
//! fresh (default-deny) domain, *then* turn bus mastering on, *then* give
//! the controller its rings. The IOVA window lies below 4 GiB (and below
//! the MSI window), so controllers without 64-bit addressing (AC64 = 0)
//! work too. [`Binding::detach`] undoes it in reverse after the driver
//! halted and reset the controller: interrupts masked and freed, bus
//! mastering off, domain dropped, BAR unmapped last.

use alloc::vec::Vec;

use popcorn_frame::iommu;
use popcorn_frame::irq::{self, IrqHandler};
use popcorn_frame::mmio::MmioRegion;
use popcorn_frame::paging::FrameSource;
use popcorn_frame::pci::{self, PciAddress};
use popcorn_iommu::DmaSpace;

use crate::xhci::{Config, Xhci};
use crate::{Dma, InterruptRouter, Platform, Regs, UsbError};

/// First IOVA handed to the controller.
pub const IOVA_BASE: u64 = 0x1000_0000;
/// End of the controller's IOVA window (below the MSI window and 4 GiB).
pub const IOVA_LIMIT: u64 = 0xe000_0000;

/// PCI class / subclass / programming interface of an xHCI.
pub const CLASS: (u8, u8, u8) = (0x0c, 0x03, 0x30);

/// BAR 0.
#[derive(Debug)]
pub struct MmioRegs(MmioRegion);

impl Regs for MmioRegs {
    fn read32(&self, off: u64) -> Option<u32> {
        self.0.read32(off)
    }
    fn write32(&mut self, off: u64, v: u32) -> bool {
        self.0.write32(off, v)
    }
}

/// DMA pages in the controller's IOMMU domain.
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

impl Dma for HwDma {
    fn alloc_page(&mut self) -> Option<u64> {
        self.space.alloc_page(self.frames, true).ok()
    }
    fn free_page(&mut self, iova: u64) {
        // On an invalidation failure the domain keeps (leaks) the page.
        let _ = self.space.free_page(self.frames, iova);
    }
    fn read_u32(&self, iova: u64, off: u64) -> Option<u32> {
        self.space.read_u32(iova, off)
    }
    fn read_u64(&self, iova: u64, off: u64) -> Option<u64> {
        self.space.read_u64(iova, off)
    }
    fn write_u32(&mut self, iova: u64, off: u64, v: u32) -> bool {
        self.space.write_u32(iova, off, v)
    }
    fn write_u64(&mut self, iova: u64, off: u64, v: u64) -> bool {
        self.space.write_u64(iova, off, v)
    }
    fn read_bytes(&self, iova: u64, off: u64, out: &mut [u8]) -> bool {
        self.space.read_bytes(iova, off, out)
    }
    fn write_bytes(&mut self, iova: u64, off: u64, data: &[u8]) -> bool {
        self.space.write_bytes(iova, off, data)
    }
    fn mapped_pages(&self) -> usize {
        self.space.domain().mappings().count()
    }
}

/// The clock: the TSC through the kernel's calibration.
#[derive(Clone, Copy, Debug)]
pub struct Clock(pub fn() -> u64);

impl Platform for Clock {
    fn now_ns(&self) -> u64 {
        (self.0)()
    }
}

/// Interrupter 0 on MSI-X entry 0, else the function's MSI.
#[derive(Debug)]
pub struct Router {
    addr: PciAddress,
    cpu: usize,
    handler: IrqHandler,
    msix: Option<u8>,
    msi: Option<u8>,
}

impl Router {
    /// `"MSI-X"`, `"MSI"` or `"polled"`.
    pub fn mode(&self) -> &'static str {
        match (self.msix, self.msi) {
            (Some(_), _) => "MSI-X",
            (None, Some(_)) => "MSI",
            _ => "polled",
        }
    }
}

impl InterruptRouter for Router {
    fn route(&mut self, entry: u16) -> Option<u8> {
        if entry != 0 || self.msix.is_some() || self.msi.is_some() {
            return None;
        }
        let v = irq::alloc_vector(self.handler)?;
        if pci::msix_entries(self.addr).unwrap_or(0) > 0 && pci::enable_msix(self.addr, 0, self.cpu, v).is_ok() {
            self.msix = Some(v);
            return Some(v);
        }
        if pci::enable_msi(self.addr, self.cpu, v).is_ok() {
            self.msi = Some(v);
            return Some(v);
        }
        irq::free_vector(v);
        None
    }
    fn release(&mut self) {
        if let Some(v) = self.msix.take() {
            let _ = pci::mask_msix(self.addr, 0);
            irq::free_vector(v);
        }
        if let Some(v) = self.msi.take() {
            let _ = pci::disable_msi(self.addr);
            irq::free_vector(v);
        }
    }
}

/// The driver the kernel runs.
pub type HwXhci = Xhci<MmioRegs, HwDma, Clock>;

/// What [`attach`] set up besides the driver.
#[derive(Debug)]
pub struct Binding {
    addr: PciAddress,
    domain: u16,
    router: Router,
}

impl Binding {
    /// PCI address.
    pub fn addr(&self) -> PciAddress {
        self.addr
    }

    /// IOMMU domain the controller is confined to.
    pub fn domain(&self) -> u16 {
        self.domain
    }

    /// Interrupt delivery.
    pub fn mode(&self) -> &'static str {
        self.router.mode()
    }

    /// Halt and reset the controller and free its memory, then mask and
    /// free the interrupt, stop bus mastering, drop the domain and unmap
    /// the BAR.
    pub fn detach(mut self, x: HwXhci) {
        let (regs, dma) = x.shutdown();
        self.router.release();
        let _ = pci::set_bus_master(self.addr, false);
        drop(dma);
        drop(regs);
    }
}

/// Whether `addr` is an xHCI (class 0C:03:30).
pub fn is_xhci(addr: PciAddress) -> bool {
    pci::read32(addr, 8).is_some_and(|v| ((v >> 24) as u8, (v >> 16) as u8, (v >> 8) as u8) == CLASS)
}

/// Bring up the xHCI at `addr` behind its own IOMMU domain, interrupter 0
/// raising `handler` on `cpu`.
pub fn attach(
    addr: PciAddress,
    frames: &'static dyn FrameSource,
    handler: IrqHandler,
    cpu: usize,
    clock: fn() -> u64,
    cfg: Config,
) -> Result<(HwXhci, Binding), UsbError> {
    // Refuse before touching the device: without an enforcing IOMMU it
    // could DMA anywhere once it masters the bus.
    if !iommu::guards(addr) {
        return Err(UsbError::NoIommu);
    }
    if !is_xhci(addr) {
        return Err(UsbError::NotSupported("not an xHCI"));
    }
    let regs = MmioRegs(pci::map_bar(addr, 0).map_err(|_| UsbError::Mmio)?);
    let mut space = DmaSpace::new(IOVA_BASE, IOVA_LIMIT).map_err(|_| UsbError::NoIommu)?;
    space.attach(addr).map_err(|_| UsbError::NoIommu)?;
    let domain = space.domain().id();
    pci::set_bus_master(addr, true).map_err(|_| UsbError::NoIommu)?;
    let mut router = Router { addr, cpu, handler, msix: None, msi: None };
    match Xhci::init(regs, HwDma { space, frames }, Clock(clock), &mut router, cfg) {
        Ok(x) => Ok((x, Binding { addr, domain, router })),
        Err((e, regs, dma)) => {
            router.release();
            // Halted and reset by init; stop mastering before the domain goes.
            let _ = pci::set_bus_master(addr, false);
            drop(dma);
            drop(regs);
            Err(e)
        }
    }
}

/// Every xHCI among `devices` (address order), at most `max`.
pub fn find(devices: impl Iterator<Item = PciAddress>, max: usize) -> Vec<PciAddress> {
    devices.filter(|a| is_xhci(*a)).take(max).collect()
}
