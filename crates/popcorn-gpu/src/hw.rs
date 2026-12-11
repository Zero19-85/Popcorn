//! Binding to the frame: VirtIO PCI windows through `frame::virtio`, DMA
//! pages and buffer memory through an IOMMU-enforced `DmaSpace`, MSI-X
//! entries routed by the frame.
//!
//! [`attach`] keeps the DMA-firewall order of `popcorn_nvme::hw::attach`:
//! refuse unless an enforcing IOMMU guards the function, attach it to a
//! fresh domain, *then* turn bus mastering on, *then* let the device see
//! queue memory (the driver refuses devices without `ACCESS_PLATFORM`, which
//! would bypass the IOMMU). Buffer memory is `frame::shm::SharedMemory`: the
//! same pages a process maps rw- NX are mapped into the device's domain
//! **read-only** (scanout only reads them), each page held alive by the
//! domain until its unmap's IOTLB invalidation completed.
//! [`PciGpu::detach`] undoes everything in reverse: device reset, MSI-X
//! masked and vectors freed, bus mastering off, domain dropped last.

use alloc::vec::Vec;

use popcorn_frame::irq::{self, IrqHandler};
use popcorn_frame::paging::FrameSource;
use popcorn_frame::pci::{self, PciAddress};
use popcorn_frame::shm::SharedMemory;
use popcorn_frame::{iommu, virtio};
use popcorn_iommu::DmaSpace;

use crate::kms::{GpuDevice, RenderQueue};
use crate::virtio_gpu::{self, Config, VirtioGpu};
use crate::{DeviceInfo, Display, Dma, Format, GpuError, InterruptRouter, Memory, Platform, Rect, Transport, Window};

/// I/O virtual addresses handed to the device (above 4 GiB: no IOVA equals
/// the physical address of the page behind it by accident).
pub const IOVA_BASE: u64 = 1 << 32;
/// End of the device's IOVA window.
pub const IOVA_LIMIT: u64 = 1 << iommu::IOVA_BITS;

impl Memory for SharedMemory {
    fn pages(&self) -> usize {
        SharedMemory::pages(self)
    }
    fn id(&self) -> u64 {
        SharedMemory::id(self)
    }
    fn words(&self) -> &[core::sync::atomic::AtomicU64] {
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

/// DMA pages and buffer mappings in an IOMMU domain the device is attached to.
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
    type Memory = SharedMemory;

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
    fn read_bytes(&self, iova: u64, off: u64, out: &mut [u8]) -> bool {
        self.space.read_bytes(iova, off, out)
    }
    fn write_bytes(&mut self, iova: u64, off: u64, data: &[u8]) -> bool {
        self.space.write_bytes(iova, off, data)
    }
    fn alloc_memory(&mut self, pages: usize) -> Option<SharedMemory> {
        SharedMemory::new(pages).ok()
    }
    fn map_memory(&mut self, mem: &SharedMemory, writable: bool) -> Option<u64> {
        self.space.map_shared(mem, writable).ok()
    }
    fn unmap_memory(&mut self, iova: u64, pages: usize) -> bool {
        self.space.unmap_shared(iova, pages as u64).is_ok()
    }
}

/// Routes a function's MSI-X entries to one CPU through the frame.
#[derive(Debug)]
pub struct MsixRouter {
    addr: PciAddress,
    entries: u16,
    cpu: usize,
    handler: IrqHandler,
    routed: Vec<(u16, u8)>,
}

impl MsixRouter {
    /// `(entry, vector)` pairs routed.
    pub fn routes(&self) -> &[(u16, u8)] {
        &self.routed
    }
}

impl InterruptRouter for MsixRouter {
    fn route(&mut self, entry: u16) -> Option<u8> {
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
    }
}

/// The driver type the kernel runs.
pub type HwVirtioGpu<P> = VirtioGpu<MmioTransport, HwDma, P>;

/// A VirtIO-GPU on PCI, attached and running.
pub struct PciGpu<P: Platform> {
    addr: PciAddress,
    domain: u16,
    router: MsixRouter,
    gpu: HwVirtioGpu<P>,
}

impl<P: Platform> core::fmt::Debug for PciGpu<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PciGpu({} domain {} {:?})", self.addr, self.domain, self.gpu)
    }
}

/// Whether `addr` is a modern VirtIO-GPU function.
pub fn is_virtio_gpu(addr: PciAddress) -> bool {
    pci::read32(addr, 0).is_some_and(|id| id as u16 == virtio::VENDOR && (id >> 16) as u16 == virtio_gpu::DEVICE_ID)
}

/// Bring up the VirtIO-GPU at `addr` behind its own IOMMU domain, its
/// control-queue completions raising `handler` on `cpu`.
pub fn attach<P: Platform>(
    addr: PciAddress,
    frames: &'static dyn FrameSource,
    platform: P,
    handler: IrqHandler,
    cpu: usize,
    cfg: Config,
) -> Result<PciGpu<P>, GpuError> {
    // Refuse before touching the device: without an enforcing IOMMU it could
    // DMA anywhere once it masters the bus.
    if !iommu::guards(addr) {
        return Err(GpuError::NoIommu);
    }
    if !is_virtio_gpu(addr) {
        return Err(GpuError::NotSupported);
    }
    let transport = MmioTransport(virtio::probe(addr).map_err(|_| GpuError::NotSupported)?);
    let mut space = DmaSpace::new(IOVA_BASE, IOVA_LIMIT).map_err(|_| GpuError::NoIommu)?;
    space.attach(addr).map_err(|_| GpuError::NoIommu)?;
    let domain = space.domain().id();
    pci::set_bus_master(addr, true).map_err(|_| GpuError::NoIommu)?;
    let mut router =
        MsixRouter { addr, entries: pci::msix_entries(addr).unwrap_or(0), cpu, handler, routed: Vec::new() };
    match VirtioGpu::init(transport, HwDma { space, frames }, platform, &mut router, cfg) {
        Ok(gpu) => Ok(PciGpu { addr, domain, router, gpu }),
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

impl<P: Platform> PciGpu<P> {
    /// PCI address.
    pub fn addr(&self) -> PciAddress {
        self.addr
    }

    /// IOMMU domain ID the device is confined to.
    pub fn domain(&self) -> u16 {
        self.domain
    }

    /// MSI-X `(entry, vector)` routes.
    pub fn routes(&self) -> &[(u16, u8)] {
        self.router.routes()
    }

    /// The driver.
    pub fn driver(&mut self) -> &mut HwVirtioGpu<P> {
        &mut self.gpu
    }

    /// The driver, read-only.
    pub fn driver_ref(&self) -> &HwVirtioGpu<P> {
        &self.gpu
    }

    /// IOVA pages mapped in the device's domain now (DMA pages + buffers).
    pub fn mapped_pages(&self) -> usize {
        self.gpu.dma().space().domain().mappings().count()
    }

    /// Reset the device and release everything (see the module docs for
    /// the order).
    pub fn detach(self) {
        let Self { addr, mut router, gpu, .. } = self;
        let (transport, dma) = gpu.shutdown();
        router.release();
        let _ = pci::set_bus_master(addr, false);
        drop(dma); // detach from the domain, invalidate, free the remaining pages
        drop(transport); // unmap the BARs, release the claims
    }
}

impl<P: Platform> GpuDevice for PciGpu<P> {
    type Memory = SharedMemory;

    fn info(&self) -> DeviceInfo {
        self.gpu.info()
    }
    fn displays(&mut self) -> Result<Vec<Display>, GpuError> {
        self.gpu.displays()
    }
    fn alloc(&mut self, bytes: u64) -> Result<Vec<SharedMemory>, GpuError> {
        GpuDevice::alloc(&mut self.gpu, bytes)
    }
    fn create(&mut self, width: u32, height: u32, format: Format, memory: &[SharedMemory]) -> Result<u32, GpuError> {
        GpuDevice::create(&mut self.gpu, width, height, format, memory)
    }
    fn destroy(&mut self, resource: u32) -> Result<(), GpuError> {
        GpuDevice::destroy(&mut self.gpu, resource)
    }
    fn scanout(&mut self, scanout: u32, target: Option<(u32, Rect)>) -> Result<(), GpuError> {
        self.gpu.scanout(scanout, target)
    }
    fn flush(&mut self, resource: u32, rect: Rect, pitch: u32) -> Result<(), GpuError> {
        GpuDevice::flush(&mut self.gpu, resource, rect, pitch)
    }
    fn resources(&self) -> usize {
        GpuDevice::resources(&self.gpu)
    }
    fn render(&mut self) -> Option<&mut dyn RenderQueue> {
        self.gpu.render()
    }
    fn map_window(&mut self, memory: &SharedMemory) -> Result<u64, GpuError> {
        self.gpu.map_window(memory)
    }
    fn unmap_window(&mut self, window: u64, pages: usize) -> Result<(), GpuError> {
        self.gpu.unmap_window(window, pages)
    }
    fn window_pages(&self) -> usize {
        self.gpu.window_pages()
    }
}
