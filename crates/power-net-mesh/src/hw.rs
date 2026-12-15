//! Binding to the frame: VirtIO PCI windows through `frame::virtio`, the
//! RTL8125's register BAR through `pci::map_bar` (an `MmioRegion`, MSI-X
//! table and PBA left as holes), DMA pages and receive areas through an
//! IOMMU-enforced `DmaSpace`, MSI-X entries (or a single MSI) routed by the
//! frame. [`HwNic`] lets one kernel mesh drive both kinds.
//!
//! [`attach`] and [`attach_rtl8125`] keep the DMA-firewall order of
//! `seraph_nvme::hw::attach`:
//! refuse unless an enforcing IOMMU guards the function, attach it to a
//! fresh (default-deny) domain, *then* turn bus mastering on, *then* let the
//! device see queue memory (the driver refuses devices without
//! `ACCESS_PLATFORM`). Receive areas are `frame::shm::SharedMemory` mapped
//! rw- into the domain (held by the domain until its unmap's IOTLB
//! invalidation completed). [`Binding::detach`] undoes it in reverse after
//! the driver reset the device: MSI-X masked and vectors freed, bus
//! mastering off, domain dropped last.

use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;

use power_iommu::DmaSpace;
use seraph_frame::irq::{self, IrqHandler};
use seraph_frame::mmio::MmioRegion;
use seraph_frame::paging::FrameSource;
use seraph_frame::pci::{self, PciAddress};
use seraph_frame::shm::SharedMemory;
use seraph_frame::{iommu, virtio};

use crate::nic::{DriverStats, Link, NicDriver, RxDone};
use crate::rtl8125::{self, Rtl8125};
use crate::virtio_net::{self, Config, VirtioNet};
use crate::{Area, Dma, InterruptRouter, NetError, Transport, Window};

/// I/O virtual addresses handed to the device (above 4 GiB).
pub const IOVA_BASE: u64 = 1 << 32;
/// End of the device's IOVA window.
pub const IOVA_LIMIT: u64 = 1 << iommu::IOVA_BITS;

impl Area for SharedMemory {
    fn pages(&self) -> usize {
        SharedMemory::pages(self)
    }
    fn words(&self) -> &[AtomicU64] {
        SharedMemory::words(self)
    }
}

fn window(w: Window) -> virtio::Window {
    match w {
        Window::Common => virtio::Window::Common,
        Window::Device => virtio::Window::Device,
        Window::Isr => virtio::Window::Isr,
    }
}

/// The frame's VirtIO PCI transport.
#[derive(Debug)]
pub struct MmioTransport(virtio::Transport);

impl Transport for MmioTransport {
    fn read8(&self, w: Window, off: u64) -> Option<u8> {
        self.0.read8(window(w), off)
    }
    fn read16(&self, w: Window, off: u64) -> Option<u16> {
        self.0.read16(window(w), off)
    }
    fn read32(&self, w: Window, off: u64) -> Option<u32> {
        self.0.read32(window(w), off)
    }
    fn write8(&mut self, w: Window, off: u64, v: u8) -> bool {
        self.0.write8(window(w), off, v)
    }
    fn write16(&mut self, w: Window, off: u64, v: u16) -> bool {
        self.0.write16(window(w), off, v)
    }
    fn write32(&mut self, w: Window, off: u64, v: u32) -> bool {
        self.0.write32(window(w), off, v)
    }
    fn notify(&mut self, notify_off: u16, queue: u16) -> bool {
        self.0.notify(notify_off, queue)
    }
}

/// DMA pages and shared areas in the IOMMU domain the NIC is attached to.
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
    type Area = SharedMemory;

    fn alloc_page(&mut self) -> Option<u64> {
        self.space.alloc_page(self.frames, true).ok()
    }
    fn free_page(&mut self, iova: u64) {
        // On an invalidation failure the domain keeps (leaks) the page.
        let _ = self.space.free_page(self.frames, iova);
    }
    fn read_u16(&self, iova: u64, off: u64) -> Option<u16> {
        self.space.read_u16(iova, off)
    }
    fn read_u32(&self, iova: u64, off: u64) -> Option<u32> {
        self.space.read_u32(iova, off)
    }
    fn write_u16(&mut self, iova: u64, off: u64, v: u16) -> bool {
        self.space.write_u16(iova, off, v)
    }
    fn write_u32(&mut self, iova: u64, off: u64, v: u32) -> bool {
        self.space.write_u32(iova, off, v)
    }
    fn write_u64(&mut self, iova: u64, off: u64, v: u64) -> bool {
        self.space.write_u64(iova, off, v)
    }
    fn write_bytes(&mut self, iova: u64, off: u64, data: &[u8]) -> bool {
        self.space.write_bytes(iova, off, data)
    }
    fn alloc_area(&mut self, pages: usize) -> Option<SharedMemory> {
        SharedMemory::new(pages).ok()
    }
    fn map_area(&mut self, area: &SharedMemory, writable: bool) -> Option<u64> {
        self.space.map_shared(area, writable).ok()
    }
    fn unmap_area(&mut self, iova: u64, pages: usize) -> bool {
        self.space.unmap_shared(iova, pages as u64).is_ok()
    }
    fn mapped_pages(&self) -> usize {
        self.space.domain().mappings().count()
    }
}

/// Routes a function's MSI-X entries to one CPU through the frame (entry 0
/// falls back to the function's single MSI when it has no MSI-X and the
/// router allows it).
#[derive(Debug)]
pub struct MsixRouter {
    addr: PciAddress,
    entries: u16,
    cpu: usize,
    handler: IrqHandler,
    routed: Vec<(u16, u8)>,
    msi_fallback: bool,
    msi: Option<u8>,
}

impl MsixRouter {
    /// `(entry, vector)` pairs routed.
    pub fn routes(&self) -> &[(u16, u8)] {
        &self.routed
    }
}

impl MsixRouter {
    fn new(addr: PciAddress, cpu: usize, handler: IrqHandler, msi_fallback: bool) -> Self {
        let entries = pci::msix_entries(addr).unwrap_or(0);
        Self { addr, entries, cpu, handler, routed: Vec::new(), msi_fallback, msi: None }
    }

    /// The MSI vector, when entry 0 fell back to MSI.
    pub fn msi(&self) -> Option<u8> {
        self.msi
    }
}

impl InterruptRouter for MsixRouter {
    fn route(&mut self, entry: u16) -> Option<u8> {
        if self.entries == 0 && entry == 0 && self.msi_fallback && self.msi.is_none() {
            let v = irq::alloc_vector(self.handler)?;
            if pci::enable_msi(self.addr, self.cpu, v).is_err() {
                irq::free_vector(v);
                return None;
            }
            self.msi = Some(v);
            return Some(v);
        }
        if entry >= self.entries {
            return None;
        }
        let v = irq::alloc_vector(self.handler)?;
        if pci::enable_msix(self.addr, entry, self.cpu, v).is_err() {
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
        if let Some(v) = self.msi.take() {
            let _ = pci::disable_msi(self.addr);
            irq::free_vector(v);
        }
    }
}

/// The driver type the kernel runs.
pub type HwVirtioNet = VirtioNet<MmioTransport, HwDma>;

/// What [`attach`] set up besides the driver: the function and its MSI-X
/// routes.
#[derive(Debug)]
pub struct Binding {
    addr: PciAddress,
    domain: u16,
    router: MsixRouter,
    /// ASPM found enabled and turned off at attach (RTL8125 only).
    aspm: Option<pci::AspmWas>,
}

impl Binding {
    /// PCI address.
    pub fn addr(&self) -> PciAddress {
        self.addr
    }

    /// IOMMU domain the function is confined to.
    pub fn domain(&self) -> u16 {
        self.domain
    }

    /// ASPM the attach found enabled and turned off (RTL8125: `None` when
    /// the function has no PCIe capability; VirtIO: never touched).
    pub fn aspm_was(&self) -> Option<pci::AspmWas> {
        self.aspm
    }

    /// The interrupt is a single MSI (no MSI-X table).
    pub fn uses_msi(&self) -> bool {
        self.router.msi().is_some()
    }

    /// MSI-X `(entry, vector)` routes.
    pub fn routes(&self) -> &[(u16, u8)] {
        self.router.routes()
    }

    /// Detach `nic` (stopped by `Nic::shutdown`, or never given a receive
    /// area): the driver resets the device and frees its rings, then the
    /// interrupts are masked and freed, bus mastering goes off, the domain is
    /// dropped (detach, invalidate, remaining pages freed) and the BARs are
    /// unmapped last.
    pub fn detach(mut self, nic: HwNic) {
        let (bars, dma) = match nic {
            HwNic::Virtio(n) => {
                let (t, d) = n.shutdown();
                (Bars::Virtio(t), d)
            }
            HwNic::Rtl8125(n) => {
                let (r, d) = n.shutdown();
                (Bars::Rtl8125(r), d)
            }
        };
        self.router.release();
        let _ = pci::set_bus_master(self.addr, false);
        drop(dma);
        drop(bars);
    }
}

/// Register windows of a NIC (dropped last: unmaps the BARs).
#[derive(Debug)]
enum Bars {
    Virtio(#[allow(dead_code)] MmioTransport),
    Rtl8125(#[allow(dead_code)] MmioRegs),
}

/// Whether `addr` is a modern VirtIO-Net function.
pub fn is_virtio_net(addr: PciAddress) -> bool {
    pci::read32(addr, 0).is_some_and(|id| id as u16 == virtio::VENDOR && (id >> 16) as u16 == virtio_net::DEVICE_ID)
}

/// Bring up the VirtIO-Net at `addr` behind its own IOMMU domain, its
/// queue interrupts raising `handler` on `cpu`.
pub fn attach(
    addr: PciAddress,
    frames: &'static dyn FrameSource,
    handler: IrqHandler,
    cpu: usize,
    cfg: Config,
) -> Result<(HwVirtioNet, Binding), NetError> {
    // Refuse before touching the device: without an enforcing IOMMU it could
    // DMA anywhere once it masters the bus.
    if !iommu::guards(addr) {
        return Err(NetError::NoIommu);
    }
    if !is_virtio_net(addr) {
        return Err(NetError::NotSupported);
    }
    let transport = MmioTransport(virtio::probe(addr).map_err(|_| NetError::NotSupported)?);
    let mut space = DmaSpace::new(IOVA_BASE, IOVA_LIMIT).map_err(|_| NetError::NoIommu)?;
    space.attach(addr).map_err(|_| NetError::NoIommu)?;
    let domain = space.domain().id();
    pci::set_bus_master(addr, true).map_err(|_| NetError::NoIommu)?;
    let mut router = MsixRouter::new(addr, cpu, handler, false);
    match VirtioNet::init(transport, HwDma { space, frames }, &mut router, cfg) {
        Ok(net) => Ok((net, Binding { addr, domain, router, aspm: None })),
        Err((e, transport, dma)) => {
            router.release();
            // Device reset by init; stop mastering before the domain goes.
            let _ = pci::set_bus_master(addr, false);
            drop(dma);
            drop(transport);
            Err(e)
        }
    }
}

/// The RTL8125's register BAR.
#[derive(Debug)]
pub struct MmioRegs(MmioRegion);

impl rtl8125::Regs for MmioRegs {
    fn read8(&self, off: u64) -> Option<u8> {
        self.0.read8(off)
    }
    fn read16(&self, off: u64) -> Option<u16> {
        self.0.read16(off)
    }
    fn read32(&self, off: u64) -> Option<u32> {
        self.0.read32(off)
    }
    fn write8(&mut self, off: u64, v: u8) -> bool {
        self.0.write8(off, v)
    }
    fn write16(&mut self, off: u64, v: u16) -> bool {
        self.0.write16(off, v)
    }
    fn write32(&mut self, off: u64, v: u32) -> bool {
        self.0.write32(off, v)
    }
}

/// The RTL8125 driver the kernel runs.
pub type HwRtl8125 = Rtl8125<MmioRegs, HwDma>;

/// Whether `addr` is a Realtek RTL8125 (10ec:8125 / 10ec:3000).
pub fn is_rtl8125(addr: PciAddress) -> bool {
    pci::read32(addr, 0)
        .is_some_and(|id| id as u16 == rtl8125::VENDOR && rtl8125::DEVICE_IDS.contains(&((id >> 16) as u16)))
}

/// The first memory BAR (the RTL8125's registers; BAR0 is I/O ports).
fn register_bar(addr: PciAddress) -> Option<u8> {
    let mut i = 0;
    while i < 6 {
        if let Ok(b) = pci::bar_info(addr, i) {
            return (b.size >= 0x4000).then_some(i);
        }
        i += 1;
    }
    None
}

/// Bring up the RTL8125 at `addr` behind its own IOMMU domain, its
/// interrupt (MSI-X entry 0, else MSI) raising `handler` on `cpu`.
pub fn attach_rtl8125(
    addr: PciAddress,
    frames: &'static dyn FrameSource,
    handler: IrqHandler,
    cpu: usize,
    cfg: rtl8125::Config,
) -> Result<(HwRtl8125, Binding), NetError> {
    if !iommu::guards(addr) {
        return Err(NetError::NoIommu);
    }
    if !is_rtl8125(addr) {
        return Err(NetError::NotSupported);
    }
    let bar = register_bar(addr).ok_or(NetError::NotSupported)?;
    // ASPM off on the link before the chip is touched (Linux disables L1 on
    // the RTL8125 unless the board vendor tuned the chip for it; with it,
    // RTL8125s stall or drop frames). Never turned back on.
    let aspm = pci::disable_aspm(addr).ok();
    let regs = MmioRegs(pci::map_bar(addr, bar).map_err(|_| NetError::Mmio)?);
    let mut space = DmaSpace::new(IOVA_BASE, IOVA_LIMIT).map_err(|_| NetError::NoIommu)?;
    space.attach(addr).map_err(|_| NetError::NoIommu)?;
    let domain = space.domain().id();
    pci::set_bus_master(addr, true).map_err(|_| NetError::NoIommu)?;
    let mut router = MsixRouter::new(addr, cpu, handler, true);
    match Rtl8125::init(regs, HwDma { space, frames }, &mut router, cfg) {
        Ok(n) => Ok((n, Binding { addr, domain, router, aspm })),
        Err((e, regs, dma)) => {
            router.release();
            let _ = pci::set_bus_master(addr, false);
            drop(dma);
            drop(regs);
            Err(e)
        }
    }
}

/// A NIC of either kind, so one kernel mesh can drive both.
#[derive(Debug)]
pub enum HwNic {
    /// A modern VirtIO-Net function (QEMU).
    Virtio(HwVirtioNet),
    /// A Realtek RTL8125 2.5GbE.
    Rtl8125(HwRtl8125),
}

macro_rules! each {
    ($self:expr, $n:ident => $e:expr) => {
        match $self {
            HwNic::Virtio($n) => $e,
            HwNic::Rtl8125($n) => $e,
        }
    };
}

impl HwNic {
    /// RTL8125: the chip family ("RTL8125B", ...).
    pub fn chip(&self) -> Option<&'static str> {
        match self {
            HwNic::Virtio(_) => None,
            HwNic::Rtl8125(n) => Some(n.chip()),
        }
    }

    /// RTL8125: what bring-up found and did, and the interrupt status bits
    /// seen so far.
    pub fn rtl_report(&self) -> Option<(rtl8125::BringUp, u32)> {
        match self {
            HwNic::Virtio(_) => None,
            HwNic::Rtl8125(n) => Some((n.bring_up_report(), n.status_seen())),
        }
    }
}

impl NicDriver for HwNic {
    type Dma = HwDma;

    fn kind(&self) -> &'static str {
        each!(self, n => n.kind())
    }
    fn mac(&self) -> [u8; 6] {
        each!(self, n => NicDriver::mac(n))
    }
    fn irq_vectors(&self) -> [Option<u8>; 2] {
        each!(self, n => n.irq_vectors())
    }
    fn stats(&self) -> DriverStats {
        each!(self, n => NicDriver::stats(n))
    }
    fn rx_capacity(&self) -> usize {
        each!(self, n => NicDriver::rx_capacity(n))
    }
    fn rx_posted(&self) -> usize {
        each!(self, n => NicDriver::rx_posted(n))
    }
    fn dma(&self) -> &HwDma {
        each!(self, n => NicDriver::dma(n))
    }
    fn dma_mut(&mut self) -> &mut HwDma {
        each!(self, n => NicDriver::dma_mut(n))
    }
    fn post_slot(&mut self, slot_iova: u64, len: u32, token: u64) -> Result<(), NetError> {
        each!(self, n => n.post_slot(slot_iova, len, token))
    }
    fn poll_rx(&mut self) -> Vec<RxDone> {
        each!(self, n => NicDriver::poll_rx(n))
    }
    fn poll_tx(&mut self) -> usize {
        each!(self, n => NicDriver::poll_tx(n))
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), NetError> {
        each!(self, n => NicDriver::send(n, frame))
    }
    fn link(&self) -> Link {
        each!(self, n => n.link())
    }
    fn quiesce(&mut self) {
        each!(self, n => n.quiesce())
    }
}
