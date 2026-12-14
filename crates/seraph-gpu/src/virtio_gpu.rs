//! VirtIO-GPU driver (VirtIO 1.x modern device, §5.7).
//!
//! Bring-up follows §3.1.1: reset, ACKNOWLEDGE, DRIVER, feature negotiation,
//! FEATURES_OK (re-checked), queue setup, DRIVER_OK. The driver **requires**
//! `VIRTIO_F_VERSION_1` and `VIRTIO_F_ACCESS_PLATFORM`: without the latter
//! the device would use physical addresses and bypass the IOMMU, so such a
//! device is refused. Commands go over the control queue one at a time (a
//! command page the device reads and a response page it writes); the
//! completion is awaited through the [`Platform`] (the MSI-X interrupt of
//! the queue ends the wait early) with a timeout. After a timeout the device
//! is considered broken and gets no more commands: it may still own the
//! command pages.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::kms::{GpuDevice, RenderQueue};
use crate::proto::{self, Command, MemEntry, Response};
use crate::virtqueue::{Buffer, SplitQueue};
use crate::{
    DeviceInfo, Display, Dma, Format, GpuError, InterruptRouter, MAX_CHUNK_PAGES, Memory, PAGE, Platform, Rect,
    Transport, Window,
};

// Common configuration layout (§4.1.4.3).
const DEVICE_FEATURE_SELECT: u64 = 0x00;
const DEVICE_FEATURE: u64 = 0x04;
const DRIVER_FEATURE_SELECT: u64 = 0x08;
const DRIVER_FEATURE: u64 = 0x0c;
const MSIX_CONFIG: u64 = 0x10;
const NUM_QUEUES: u64 = 0x12;
const DEVICE_STATUS: u64 = 0x14;
const QUEUE_SELECT: u64 = 0x16;
const QUEUE_SIZE: u64 = 0x18;
const QUEUE_MSIX_VECTOR: u64 = 0x1a;
const QUEUE_ENABLE: u64 = 0x1c;
const QUEUE_NOTIFY_OFF: u64 = 0x1e;
const QUEUE_DESC: u64 = 0x20;
const QUEUE_DRIVER: u64 = 0x28;
const QUEUE_DEVICE: u64 = 0x30;

// Device status bits.
/// `ACKNOWLEDGE`.
pub const STATUS_ACKNOWLEDGE: u8 = 1;
/// `DRIVER`.
pub const STATUS_DRIVER: u8 = 2;
/// `DRIVER_OK`.
pub const STATUS_DRIVER_OK: u8 = 4;
/// `FEATURES_OK`.
pub const STATUS_FEATURES_OK: u8 = 8;
/// `DEVICE_NEEDS_RESET`.
pub const STATUS_NEEDS_RESET: u8 = 64;
/// `FAILED`.
pub const STATUS_FAILED: u8 = 128;

// Feature bits.
/// `VIRTIO_GPU_F_VIRGL`: 3D commands.
pub const F_VIRGL: u64 = 1 << 0;
/// `VIRTIO_GPU_F_EDID`.
pub const F_EDID: u64 = 1 << 1;
/// `VIRTIO_F_VERSION_1`.
pub const F_VERSION_1: u64 = 1 << 32;
/// `VIRTIO_F_ACCESS_PLATFORM`: DMA goes through the platform IOMMU.
pub const F_ACCESS_PLATFORM: u64 = 1 << 33;

/// `VIRTIO_MSI_NO_VECTOR`.
pub const NO_VECTOR: u16 = 0xffff;
/// Modern PCI device ID of VirtIO-GPU (`0x1040 + 16`).
pub const DEVICE_ID: u16 = 0x1050;
/// Control queue index.
pub const CONTROLQ: u16 = 0;

// Device configuration (§5.7.4).
const CFG_EVENTS_READ: u64 = 0;
const CFG_EVENTS_CLEAR: u64 = 4;
const CFG_NUM_SCANOUTS: u64 = 8;
const CFG_NUM_CAPSETS: u64 = 12;

/// Driver settings.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Control queue entries (power of two; capped by the device and
    /// [`crate::virtqueue::MAX_QUEUE_SIZE`]).
    pub queue_size: u16,
    /// Per-command timeout.
    pub timeout_ns: u64,
    /// Negotiate VirGL (3D) if offered.
    pub enable_3d: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self { queue_size: 64, timeout_ns: 5_000_000_000, enable_3d: false }
    }
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Commands submitted.
    pub commands: u64,
    /// Error responses.
    pub errors: u64,
    /// Commands whose completion was found after an interrupt-driven wait
    /// (rather than already there).
    pub waited: u64,
    /// Resources live on the device.
    pub resources: usize,
    /// Pages of buffer memory mapped for the device.
    pub mapped_pages: usize,
}

struct Resource {
    width: u32,
    height: u32,
    /// `(iova, pages)` of each backing chunk mapped for the device.
    backing: Vec<(u64, usize)>,
}

/// A running VirtIO-GPU.
pub struct VirtioGpu<T: Transport, D: Dma, P: Platform> {
    t: T,
    dma: D,
    platform: P,
    ctrl: Option<SplitQueue>,
    cmd_page: u64,
    resp_page: u64,
    features: u64,
    scanouts: u32,
    capsets: u32,
    msix: Option<u8>,
    timeout_ns: u64,
    broken: bool,
    next_resource: u32,
    next_ctx: u32,
    resources: BTreeMap<u32, Resource>,
    /// Pinned windows: IOVA -> pages.
    windows: BTreeMap<u64, usize>,
    stats: Stats,
}

impl<T: Transport, D: Dma, P: Platform> core::fmt::Debug for VirtioGpu<T, D, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioGpu")
            .field("features", &format_args!("{:#x}", self.features))
            .field("scanouts", &self.scanouts)
            .field("msix", &self.msix)
            .field("resources", &self.resources.len())
            .field("broken", &self.broken)
            .finish()
    }
}

/// Write a 64-bit queue address as two 32-bit halves (low first).
fn write_addr(t: &mut impl Transport, off: u64, v: u64) -> bool {
    t.write32(Window::Common, off, v as u32) && t.write32(Window::Common, off + 4, (v >> 32) as u32)
}

impl<T: Transport, D: Dma, P: Platform> VirtioGpu<T, D, P> {
    /// Bring the device up. On failure the device is reset (FAILED set) and
    /// the transport and DMA memory are handed back.
    #[allow(clippy::type_complexity)]
    pub fn init(
        t: T,
        dma: D,
        platform: P,
        router: &mut dyn InterruptRouter,
        cfg: Config,
    ) -> Result<Self, (GpuError, T, D)> {
        let mut g = Self {
            t,
            dma,
            platform,
            ctrl: None,
            cmd_page: 0,
            resp_page: 0,
            features: 0,
            scanouts: 0,
            capsets: 0,
            msix: None,
            timeout_ns: cfg.timeout_ns,
            broken: false,
            next_resource: 1,
            next_ctx: 1,
            resources: BTreeMap::new(),
            windows: BTreeMap::new(),
            stats: Stats::default(),
        };
        match g.bring_up(router, cfg) {
            Ok(()) => Ok(g),
            Err(e) => {
                let _ = g.t.write8(Window::Common, DEVICE_STATUS, STATUS_FAILED);
                let _ = g.reset();
                let (t, dma) = g.teardown();
                Err((e, t, dma))
            }
        }
    }

    fn status(&self) -> Result<u8, GpuError> {
        self.t.read8(Window::Common, DEVICE_STATUS).ok_or(GpuError::Mmio)
    }

    fn set_status(&mut self, bits: u8) -> Result<(), GpuError> {
        let s = self.status()?;
        self.t.write8(Window::Common, DEVICE_STATUS, s | bits).then_some(()).ok_or(GpuError::Mmio)
    }

    fn reset(&mut self) -> Result<(), GpuError> {
        if !self.t.write8(Window::Common, DEVICE_STATUS, 0) {
            return Err(GpuError::Mmio);
        }
        let deadline = self.platform.now_ns() + self.timeout_ns;
        while self.status()? != 0 {
            if self.platform.now_ns() > deadline {
                return Err(GpuError::Timeout);
            }
            core::hint::spin_loop();
        }
        Ok(())
    }

    fn bring_up(&mut self, router: &mut dyn InterruptRouter, cfg: Config) -> Result<(), GpuError> {
        self.reset()?;
        self.set_status(STATUS_ACKNOWLEDGE)?;
        self.set_status(STATUS_DRIVER)?;
        // Features.
        let mut offered = 0u64;
        for sel in 0..2u32 {
            if !self.t.write32(Window::Common, DEVICE_FEATURE_SELECT, sel) {
                return Err(GpuError::Mmio);
            }
            let w = self.t.read32(Window::Common, DEVICE_FEATURE).ok_or(GpuError::Mmio)?;
            offered |= u64::from(w) << (32 * sel);
        }
        if offered & F_VERSION_1 == 0 {
            return Err(GpuError::MissingFeature("VIRTIO_F_VERSION_1"));
        }
        if offered & F_ACCESS_PLATFORM == 0 {
            return Err(GpuError::MissingFeature("VIRTIO_F_ACCESS_PLATFORM (DMA would bypass the IOMMU)"));
        }
        let mut wanted = F_VERSION_1 | F_ACCESS_PLATFORM | (offered & F_EDID);
        if cfg.enable_3d {
            wanted |= offered & F_VIRGL;
        }
        for sel in 0..2u32 {
            let ok = self.t.write32(Window::Common, DRIVER_FEATURE_SELECT, sel)
                && self.t.write32(Window::Common, DRIVER_FEATURE, (wanted >> (32 * sel)) as u32);
            if !ok {
                return Err(GpuError::Mmio);
            }
        }
        self.set_status(STATUS_FEATURES_OK)?;
        if self.status()? & STATUS_FEATURES_OK == 0 {
            return Err(GpuError::DeviceFailed);
        }
        self.features = wanted;
        // Device configuration.
        self.scanouts = self.t.read32(Window::Device, CFG_NUM_SCANOUTS).ok_or(GpuError::Mmio)?;
        self.capsets = self.t.read32(Window::Device, CFG_NUM_CAPSETS).unwrap_or(0);
        if self.scanouts == 0 || self.scanouts as usize > proto::MAX_SCANOUTS {
            return Err(GpuError::NotSupported);
        }
        // No configuration-change interrupts.
        if !self.t.write16(Window::Common, MSIX_CONFIG, NO_VECTOR) {
            return Err(GpuError::Mmio);
        }
        if self.t.read16(Window::Common, NUM_QUEUES).ok_or(GpuError::Mmio)? < 1 {
            return Err(GpuError::NotSupported);
        }
        // Control queue.
        if !self.t.write16(Window::Common, QUEUE_SELECT, CONTROLQ) {
            return Err(GpuError::Mmio);
        }
        let max = self.t.read16(Window::Common, QUEUE_SIZE).ok_or(GpuError::Mmio)?;
        let want = cfg.queue_size.min(crate::virtqueue::MAX_QUEUE_SIZE).min(max);
        if want == 0 {
            return Err(GpuError::NotSupported);
        }
        let size = 1u16 << (15 - want.leading_zeros()); // largest power of two <= want
        let mut q = SplitQueue::new(&mut self.dma, CONTROLQ, size)?;
        let setup = self.t.write16(Window::Common, QUEUE_SIZE, size)
            && write_addr(&mut self.t, QUEUE_DESC, q.desc_addr())
            && write_addr(&mut self.t, QUEUE_DRIVER, q.avail_addr())
            && write_addr(&mut self.t, QUEUE_DEVICE, q.used_addr());
        if !setup {
            q.release(&mut self.dma);
            return Err(GpuError::Mmio);
        }
        // MSI-X entry 0 -> the control queue (polling if routing fails).
        if !self.t.write16(Window::Common, QUEUE_MSIX_VECTOR, NO_VECTOR) {
            q.release(&mut self.dma);
            return Err(GpuError::Mmio);
        }
        if let Some(vector) = router.route(0) {
            let ok = self.t.write16(Window::Common, QUEUE_MSIX_VECTOR, 0)
                && self.t.read16(Window::Common, QUEUE_MSIX_VECTOR) == Some(0);
            if ok {
                self.msix = Some(vector);
            } else {
                let _ = self.t.write16(Window::Common, QUEUE_MSIX_VECTOR, NO_VECTOR);
            }
        }
        q.set_notify_off(self.t.read16(Window::Common, QUEUE_NOTIFY_OFF).ok_or(GpuError::Mmio)?);
        if !self.t.write16(Window::Common, QUEUE_ENABLE, 1) {
            q.release(&mut self.dma);
            return Err(GpuError::Mmio);
        }
        self.ctrl = Some(q);
        self.cmd_page = self.dma.alloc_page().ok_or(GpuError::Dma)?;
        self.resp_page = self.dma.alloc_page().ok_or(GpuError::Dma)?;
        self.set_status(STATUS_DRIVER_OK)?;
        if self.status()? & (STATUS_NEEDS_RESET | STATUS_FAILED) != 0 {
            return Err(GpuError::DeviceFailed);
        }
        Ok(())
    }

    /// Negotiated features.
    pub fn features(&self) -> u64 {
        self.features
    }

    /// CPU vector of the control queue's MSI-X entry, if routed.
    pub fn msix_vector(&self) -> Option<u8> {
        self.msix
    }

    /// Scanouts the device has.
    pub fn scanouts(&self) -> u32 {
        self.scanouts
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        Stats {
            resources: self.resources.len(),
            mapped_pages: self.resources.values().flat_map(|r| r.backing.iter().map(|b| b.1)).sum(),
            ..self.stats
        }
    }

    /// Whether a command timed out (no more commands are sent).
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// The DMA memory (for diagnostics, e.g. the IOMMU domain).
    pub fn dma(&self) -> &D {
        &self.dma
    }

    /// Pending configuration events (display changes); clears them.
    pub fn take_events(&mut self) -> u32 {
        let ev = self.t.read32(Window::Device, CFG_EVENTS_READ).unwrap_or(0);
        if ev != 0 {
            let _ = self.t.write32(Window::Device, CFG_EVENTS_CLEAR, ev);
        }
        ev
    }

    /// Send `cmd` and wait for the device's response.
    pub fn submit(&mut self, cmd: &Command) -> Result<Response, GpuError> {
        if self.broken {
            return Err(GpuError::DeviceFailed);
        }
        let bytes = cmd.encode();
        let resp_len = cmd.response_len();
        if bytes.len() > PAGE as usize || resp_len > PAGE as usize {
            return Err(GpuError::Invalid);
        }
        let q = self.ctrl.as_mut().ok_or(GpuError::DeviceFailed)?;
        if !self.dma.write_bytes(self.cmd_page, 0, &bytes) || !self.dma.write_bytes(self.resp_page, 0, &[0u8; 24]) {
            return Err(GpuError::Dma);
        }
        let head = q.push(
            &mut self.dma,
            &[
                Buffer { addr: self.cmd_page, len: bytes.len() as u32, write: false },
                Buffer { addr: self.resp_page, len: resp_len as u32, write: true },
            ],
        )?;
        let notify_off = q.notify_off();
        if !self.t.notify(notify_off, CONTROLQ) {
            return Err(GpuError::Mmio);
        }
        self.stats.commands += 1;
        let deadline = self.platform.now_ns().saturating_add(self.timeout_ns);
        let (dma, platform) = (&self.dma, &mut self.platform);
        let q = self.ctrl.as_mut().ok_or(GpuError::DeviceFailed)?;
        if !q.has_used(dma) {
            self.stats.waited += 1;
            if !platform.wait(&mut || q.has_used(dma), deadline) {
                self.broken = true;
                return Err(GpuError::Timeout);
            }
        }
        let used = loop {
            match q.pop_used(dma) {
                Some(Ok(u)) if u.head == head => break u,
                // Not ours (cannot happen with one command in flight) or bogus: skip.
                Some(_) => continue,
                None => {
                    self.broken = true;
                    return Err(GpuError::BadResponse);
                }
            }
        };
        let mut resp = alloc::vec![0u8; resp_len];
        if !dma.read_bytes(self.resp_page, 0, &mut resp) {
            return Err(GpuError::Dma);
        }
        let r = Response::decode(&resp, (used.len as usize).min(resp_len))?;
        if let Response::Err(_) = r {
            self.stats.errors += 1;
        }
        Ok(r)
    }

    fn expect_ok(&mut self, cmd: &Command) -> Result<(), GpuError> {
        match self.submit(cmd)? {
            Response::Ok => Ok(()),
            Response::Err(t) => Err(GpuError::Response(t)),
            _ => Err(GpuError::BadResponse),
        }
    }

    /// GET_DISPLAY_INFO.
    pub fn display_info(&mut self) -> Result<Vec<Display>, GpuError> {
        match self.submit(&Command::GetDisplayInfo)? {
            Response::DisplayInfo(d) => Ok(d
                .into_iter()
                .take(self.scanouts as usize)
                .enumerate()
                .map(|(i, (r, enabled))| Display { scanout: i as u32, enabled, width: r.width, height: r.height })
                .collect()),
            Response::Err(t) => Err(GpuError::Response(t)),
            _ => Err(GpuError::BadResponse),
        }
    }

    /// GET_EDID (needs the EDID feature).
    pub fn edid(&mut self, scanout: u32) -> Result<Vec<u8>, GpuError> {
        if self.features & F_EDID == 0 {
            return Err(GpuError::NotSupported);
        }
        match self.submit(&Command::GetEdid { scanout })? {
            Response::Edid(e) => Ok(e),
            Response::Err(t) => Err(GpuError::Response(t)),
            _ => Err(GpuError::BadResponse),
        }
    }

    /// RESOURCE_CREATE_2D with a fresh resource ID.
    pub fn create_2d(&mut self, width: u32, height: u32, format: u32) -> Result<u32, GpuError> {
        let resource = self.next_resource;
        self.expect_ok(&Command::ResourceCreate2d { resource, format, width, height })?;
        self.next_resource = self.next_resource.wrapping_add(1).max(1);
        self.resources.insert(resource, Resource { width, height, backing: Vec::new() });
        Ok(resource)
    }

    /// Map `memory` for the device and RESOURCE_ATTACH_BACKING it.
    pub fn attach_backing(&mut self, resource: u32, memory: &[D::Memory]) -> Result<(), GpuError> {
        if !self.resources.get(&resource).is_some_and(|r| r.backing.is_empty()) {
            return Err(GpuError::Invalid);
        }
        let mut mapped: Vec<(u64, usize)> = Vec::new();
        for m in memory {
            match self.dma.map_memory(m, false) {
                Some(iova) => mapped.push((iova, m.pages())),
                None => {
                    self.unmap_all(&mapped);
                    return Err(GpuError::Dma);
                }
            }
        }
        let entries =
            mapped.iter().map(|&(addr, pages)| MemEntry { addr, length: (pages as u64 * PAGE) as u32 }).collect();
        if let Err(e) = self.expect_ok(&Command::ResourceAttachBacking { resource, entries }) {
            if !self.broken {
                self.unmap_all(&mapped);
            }
            return Err(e);
        }
        if let Some(r) = self.resources.get_mut(&resource) {
            r.backing = mapped;
        }
        Ok(())
    }

    fn unmap_all(&mut self, mapped: &[(u64, usize)]) {
        for &(iova, pages) in mapped {
            // On failure the DMA layer keeps (leaks) the mapping: never reused.
            let _ = self.dma.unmap_memory(iova, pages);
        }
    }

    /// RESOURCE_ATTACH_BACKING with arbitrary device addresses, without
    /// mapping anything: the IOMMU decides what the device can reach. Used
    /// by the self-tests to prove confinement (a "rogue" scatter list).
    pub fn attach_raw(&mut self, resource: u32, entries: Vec<MemEntry>) -> Result<Response, GpuError> {
        if !self.resources.contains_key(&resource) {
            return Err(GpuError::NoSuchResource);
        }
        self.submit(&Command::ResourceAttachBacking { resource, entries })
    }

    /// RESOURCE_DETACH_BACKING (then unmap the backing) and RESOURCE_UNREF.
    pub fn destroy(&mut self, resource: u32) -> Result<(), GpuError> {
        let r = self.resources.get(&resource).ok_or(GpuError::NoSuchResource)?;
        let had_backing = !r.backing.is_empty();
        if had_backing {
            self.expect_ok(&Command::ResourceDetachBacking { resource })?;
            // The device no longer uses the pages: take them out of its domain.
            if let Some(r) = self.resources.get_mut(&resource) {
                let backing = core::mem::take(&mut r.backing);
                self.unmap_all(&backing);
            }
        }
        self.expect_ok(&Command::ResourceUnref { resource })?;
        self.resources.remove(&resource);
        Ok(())
    }

    /// SET_SCANOUT (`None`: disable the scanout).
    pub fn set_scanout(&mut self, scanout: u32, target: Option<(u32, Rect)>) -> Result<(), GpuError> {
        if scanout >= self.scanouts {
            return Err(GpuError::Invalid);
        }
        let (resource, rect) = match target {
            Some((res, rect)) => {
                let r = self.resources.get(&res).ok_or(GpuError::NoSuchResource)?;
                if !rect.fits(r.width, r.height) || rect.is_empty() {
                    return Err(GpuError::Invalid);
                }
                (res, rect)
            }
            None => (0, Rect::default()),
        };
        self.expect_ok(&Command::SetScanout { rect, scanout, resource })
    }

    /// TRANSFER_TO_HOST_2D of `rect` (backing laid out with `pitch` bytes
    /// per line), then RESOURCE_FLUSH.
    pub fn flush(&mut self, resource: u32, rect: Rect, pitch: u32) -> Result<(), GpuError> {
        let r = self.resources.get(&resource).ok_or(GpuError::NoSuchResource)?;
        let rect = rect.clamp(r.width, r.height);
        if rect.is_empty() {
            return Ok(());
        }
        let offset = u64::from(rect.y) * u64::from(pitch) + u64::from(rect.x) * 4;
        self.expect_ok(&Command::TransferToHost2d { rect, offset, resource })?;
        self.expect_ok(&Command::ResourceFlush { rect, resource })
    }

    /// Reset the device and give back the transport and DMA memory (the
    /// rings, command pages and any backing still mapped are released; the
    /// caller drops the DMA domain last).
    pub fn shutdown(mut self) -> (T, D) {
        // Best effort: unbind scanouts, destroy resources.
        if !self.broken {
            for s in 0..self.scanouts {
                let _ = self.set_scanout(s, None);
            }
            let ids: Vec<u32> = self.resources.keys().copied().collect();
            for id in ids {
                let _ = self.destroy(id);
            }
        }
        let _ = self.reset();
        self.teardown()
    }

    /// Free the queue, command pages and remaining backing mappings. This
    /// is safe even if the device did not stop: the DMA layer takes every
    /// page out of the device's IOMMU domain (IOTLB invalidated) before it
    /// is reused, so a device that keeps going only faults.
    fn teardown(mut self) -> (T, D) {
        if let Some(q) = self.ctrl.take() {
            q.release(&mut self.dma);
        }
        for p in [self.cmd_page, self.resp_page] {
            if p != 0 {
                self.dma.free_page(p);
            }
        }
        let backing: Vec<(u64, usize)> =
            core::mem::take(&mut self.resources).into_values().flat_map(|r| r.backing).collect();
        self.unmap_all(&backing);
        (self.t, self.dma)
    }
}

impl<T: Transport, D: Dma, P: Platform> GpuDevice for VirtioGpu<T, D, P> {
    type Memory = D::Memory;

    fn info(&self) -> DeviceInfo {
        DeviceInfo {
            driver: String::from("virtio_gpu"),
            description: String::from("Aetherion VirtIO-GPU (IOMMU-confined)"),
            scanouts: self.scanouts,
            max_dimension: 8192,
            render: self.features & F_VIRGL != 0,
            fixed_mode: false,
        }
    }

    fn displays(&mut self) -> Result<Vec<Display>, GpuError> {
        self.display_info()
    }

    fn alloc(&mut self, bytes: u64) -> Result<Vec<D::Memory>, GpuError> {
        let mut pages = bytes.div_ceil(PAGE) as usize;
        let mut chunks = Vec::new();
        while pages > 0 {
            let n = pages.min(MAX_CHUNK_PAGES);
            chunks.push(self.dma.alloc_memory(n).ok_or(GpuError::NoMemory)?);
            pages -= n;
        }
        Ok(chunks)
    }

    fn create(&mut self, width: u32, height: u32, format: Format, memory: &[D::Memory]) -> Result<u32, GpuError> {
        let fmt = match format {
            Format::Xrgb8888 => proto::FORMAT_B8G8R8X8,
            Format::Argb8888 => proto::FORMAT_B8G8R8A8,
        };
        let res = self.create_2d(width, height, fmt)?;
        if let Err(e) = self.attach_backing(res, memory) {
            if !self.broken {
                let _ = self.destroy(res);
            }
            return Err(e);
        }
        Ok(res)
    }

    fn destroy(&mut self, resource: u32) -> Result<(), GpuError> {
        VirtioGpu::destroy(self, resource)
    }

    fn scanout(&mut self, scanout: u32, target: Option<(u32, Rect)>) -> Result<(), GpuError> {
        self.set_scanout(scanout, target)
    }

    fn flush(&mut self, resource: u32, rect: Rect, pitch: u32) -> Result<(), GpuError> {
        VirtioGpu::flush(self, resource, rect, pitch)
    }

    fn resources(&self) -> usize {
        self.resources.len()
    }

    fn render(&mut self) -> Option<&mut dyn RenderQueue> {
        if self.features & F_VIRGL != 0 { Some(self) } else { None }
    }

    fn map_window(&mut self, memory: &D::Memory) -> Result<u64, GpuError> {
        if self.broken {
            return Err(GpuError::DeviceFailed);
        }
        let iova = self.dma.map_memory(memory, true).ok_or(GpuError::Dma)?;
        self.windows.insert(iova, memory.pages());
        Ok(iova)
    }

    fn unmap_window(&mut self, window: u64, pages: usize) -> Result<(), GpuError> {
        if self.windows.get(&window) != Some(&pages) {
            return Err(GpuError::Invalid);
        }
        // On failure the domain keeps the pages (and its handle): the window
        // stays recorded as mapped.
        if !self.dma.unmap_memory(window, pages) {
            return Err(GpuError::Dma);
        }
        self.windows.remove(&window);
        Ok(())
    }

    fn window_pages(&self) -> usize {
        self.windows.values().sum()
    }
}

impl<T: Transport, D: Dma, P: Platform> RenderQueue for VirtioGpu<T, D, P> {
    fn create_context(&mut self, name: &[u8]) -> Result<u32, GpuError> {
        let ctx = self.next_ctx;
        self.expect_ok(&Command::CtxCreate { ctx, context_init: 0, name: name.to_vec() })?;
        self.next_ctx = self.next_ctx.wrapping_add(1).max(1);
        Ok(ctx)
    }

    fn destroy_context(&mut self, ctx: u32) -> Result<(), GpuError> {
        self.expect_ok(&Command::CtxDestroy { ctx })
    }

    fn submit_3d(&mut self, ctx: u32, commands: &[u8]) -> Result<(), GpuError> {
        if commands.len() > PAGE as usize - 32 {
            return Err(GpuError::Invalid);
        }
        self.expect_ok(&Command::Submit3d { ctx, commands: commands.to_vec() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::{Behaviour, SimDma, SimGpu, SimPlatform, SimRouter};
    use crate::soft::SoftMemory;

    type Gpu = VirtioGpu<SimGpu, SimDma, SimPlatform>;

    fn up(b: Behaviour, router: &mut SimRouter) -> (Result<Gpu, GpuError>, SimGpu, SimDma) {
        let dma = SimDma::default();
        let dev = SimGpu::new(&dma, &[(1280, 800)], b);
        let p = dev.platform();
        let r = VirtioGpu::init(dev.clone(), dma.clone(), p, router, Config::default()).map_err(|(e, _, _)| e);
        (r, dev, dma)
    }

    #[test]
    fn bring_up_negotiates_and_routes_msix() {
        let mut router = SimRouter::default();
        let (g, dev, dma) = up(Behaviour::default(), &mut router);
        let mut g = g.unwrap();
        assert_eq!(dev.status(), STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK);
        assert_eq!(dev.driver_features(), F_VERSION_1 | F_ACCESS_PLATFORM | F_EDID, "no VirGL unless asked");
        assert_eq!(g.msix_vector(), Some(0x50));
        assert_eq!(router.routed, [0]);
        assert_eq!(g.scanouts(), 1);
        let d = g.display_info().unwrap();
        assert_eq!(d, [Display { scanout: 0, enabled: true, width: 1280, height: 800 }]);
        assert_eq!(g.edid(0).unwrap()[..2], [0, 0xff]);
        assert!(dev.interrupts() >= 2, "completions raised the queue's MSI-X vector");
        assert_eq!(dma.pages(), 3, "ring + command + response pages");
        let (_t, dma) = g.shutdown();
        assert_eq!(dev.status(), 0, "reset on shutdown");
        assert_eq!(dma.pages(), 0, "every DMA page given back");
    }

    #[test]
    fn devices_that_would_bypass_the_iommu_are_refused() {
        let mut router = SimRouter::default();
        let b = Behaviour { features: F_VERSION_1, ..Behaviour::default() };
        let (g, dev, dma) = up(b, &mut router);
        assert_eq!(g.err(), Some(GpuError::MissingFeature("VIRTIO_F_ACCESS_PLATFORM (DMA would bypass the IOMMU)")));
        assert_eq!(dev.status(), 0, "reset after FAILED");
        assert_eq!(dma.pages(), 0);
        let b = Behaviour { features: F_ACCESS_PLATFORM, ..Behaviour::default() };
        assert_eq!(up(b, &mut router).0.err(), Some(GpuError::MissingFeature("VIRTIO_F_VERSION_1")));
        let b = Behaviour { accept_features: false, ..Behaviour::default() };
        assert_eq!(up(b, &mut router).0.err(), Some(GpuError::DeviceFailed));
    }

    #[test]
    fn resources_scanout_and_flush_show_the_backing() {
        let mut router = SimRouter::default();
        let (g, dev, dma) = up(Behaviour::default(), &mut router);
        let mut g = g.unwrap();
        // 1280 x 800 x 4 bytes = 1000 pages: two chunks.
        let mem = GpuDevice::alloc(&mut g, 1280 * 800 * 4).unwrap();
        assert_eq!(mem.iter().map(SoftMemory::pages).collect::<Vec<_>>(), [512, 488]);
        let px = |x: u32, y: u32| (x * 7) ^ (y << 12) ^ 0x00a0_0000;
        for y in [0u32, 1, 409, 410, 799] {
            for x in [0u32, 5, 1279] {
                assert!(crate::soft::write_pixel(&mem, u64::from(y * 5120 + x * 4), px(x, y)));
            }
        }
        let res = GpuDevice::create(&mut g, 1280, 800, Format::Xrgb8888, &mem).unwrap();
        assert_eq!(dma.mapped(), 1000, "backing mapped for the device");
        assert_eq!(g.set_scanout(0, Some((res, Rect::new(0, 0, 1281, 800)))), Err(GpuError::Invalid));
        assert_eq!(g.set_scanout(1, Some((res, Rect::new(0, 0, 1280, 800)))), Err(GpuError::Invalid));
        g.set_scanout(0, Some((res, Rect::new(0, 0, 1280, 800)))).unwrap();
        VirtioGpu::flush(&mut g, res, Rect::new(0, 0, 1280, 800), 5120).unwrap();
        for y in [0u32, 1, 409, 410, 799] {
            for x in [0u32, 5, 1279] {
                assert_eq!(dev.pixel(0, x, y), Some(px(x, y)), "({x}, {y}) crosses chunk boundaries");
            }
        }
        // A sub-rectangle flush uses the right offset.
        assert!(crate::soft::write_pixel(&mem, 100 * 5120 + 200 * 4, 0xdead));
        VirtioGpu::flush(&mut g, res, Rect::new(200, 100, 1, 1), 5120).unwrap();
        assert_eq!(dev.pixel(0, 200, 100), Some(0xdead));
        let log = dev.log();
        assert_eq!(
            &log[log.len() - 4..],
            [
                proto::CMD_TRANSFER_TO_HOST_2D,
                proto::CMD_RESOURCE_FLUSH,
                proto::CMD_TRANSFER_TO_HOST_2D,
                proto::CMD_RESOURCE_FLUSH
            ]
        );
        g.set_scanout(0, None).unwrap();
        VirtioGpu::destroy(&mut g, res).unwrap();
        assert_eq!((dev.resources(), dma.mapped(), g.stats().resources), (0, 0, 0));
        assert_eq!(VirtioGpu::destroy(&mut g, res), Err(GpuError::NoSuchResource));
        assert!(mem.iter().all(|m| m.handles() == 1), "driver dropped its handles");
        let (_t, dma) = g.shutdown();
        assert_eq!(dma.pages(), 0);
    }

    #[test]
    fn rogue_backing_is_refused_by_the_iommu_model() {
        let mut router = SimRouter::default();
        let (g, dev, dma) = up(Behaviour::default(), &mut router);
        let mut g = g.unwrap();
        let res = g.create_2d(64, 64, proto::FORMAT_B8G8R8X8).unwrap();
        // An address nothing is mapped at (e.g. a kernel frame's physical address).
        let r = g.attach_raw(res, alloc::vec![MemEntry { addr: 0x7_0000, length: 16384 }]).unwrap();
        assert_eq!(r, Response::Err(proto::RESP_ERR_UNSPEC));
        assert!(dma.faults() > 0, "the blocked access was recorded");
        assert_eq!(g.stats().errors, 1);
        assert_eq!(g.attach_raw(999, alloc::vec![]), Err(GpuError::NoSuchResource));
        VirtioGpu::destroy(&mut g, res).unwrap();
        assert_eq!(dev.resources(), 0);
        g.shutdown();
    }

    #[test]
    fn interrupt_driven_waits_and_timeouts() {
        // Completion only "after the interrupt": the driver must wait.
        let mut router = SimRouter::default();
        let b = Behaviour { immediate: false, ..Behaviour::default() };
        let (g, dev, _dma) = up(b, &mut router);
        let mut g = g.unwrap();
        g.display_info().unwrap();
        assert_eq!(g.stats().waited, 1);
        // A device that stops answering: timeout, then no more commands.
        dev.set(|b| b.dead = true);
        assert_eq!(g.display_info(), Err(GpuError::Timeout));
        assert!(g.is_broken());
        assert_eq!(g.display_info(), Err(GpuError::DeviceFailed));
        let (_t, dma) = g.shutdown();
        assert_eq!(dma.pages(), 0, "pages released (the IOMMU keeps the device out of them)");
    }

    #[test]
    fn polling_without_msix() {
        let mut router = SimRouter { refuse: true, ..Default::default() };
        let (g, dev, _dma) = up(Behaviour::default(), &mut router);
        let mut g = g.unwrap();
        assert_eq!(g.msix_vector(), None);
        g.display_info().unwrap();
        assert_eq!(dev.interrupts(), 0);
        g.shutdown();
    }

    #[test]
    fn kms_runs_on_the_virtio_driver() {
        use crate::kms::{FbRequest, Kms, Node};
        use cherub_cap::Rights;
        let mut router = SimRouter::default();
        let (g, dev, dma) = up(Behaviour::default(), &mut router);
        let mut k = Kms::new(g.unwrap()).unwrap();
        let c = k.open(Node::Primary, Rights::READ | Rights::WRITE).unwrap();
        let d = k.create_dumb(c, 320, 200, 32).unwrap();
        let mem = k.mmap(c, k.map_dumb(c, d.handle).unwrap(), d.size).unwrap();
        for y in 0..200u32 {
            for x in 0..320u32 {
                crate::soft::write_pixel(&mem, u64::from(y * d.pitch + x * 4), x << 16 | y);
            }
        }
        let fb = k
            .add_fb(
                c,
                FbRequest {
                    width: 320,
                    height: 200,
                    format: Format::Xrgb8888,
                    pitch: d.pitch,
                    offset: 0,
                    handle: d.handle,
                },
            )
            .unwrap();
        let mode = k.connector(c, crate::kms::CONNECTOR_BASE).unwrap().modes.into_iter().find(|m| m.hdisplay == 640);
        assert!(mode.is_some());
        let mode = crate::kms::ModeInfo::new(320, 200, false);
        k.set_crtc(c, crate::kms::CRTC_BASE, Some(fb), (0, 0), &[crate::kms::CONNECTOR_BASE], Some(mode)).unwrap();
        k.dirty_fb(c, fb, &[]).unwrap();
        assert_eq!(dev.pixel(0, 319, 199), Some(319 << 16 | 199));
        k.close(c);
        assert_eq!((dev.resources(), dma.mapped(), dev.shown(0)), (0, 0, None));
        let (_t, dma) = k.into_device().shutdown();
        assert_eq!(dma.pages(), 0);
    }
}
