//! VirtIO-Net driver (VirtIO 1.x modern device, §5.1).
//!
//! Bring-up follows §3.1.1: reset, ACKNOWLEDGE, DRIVER, feature negotiation,
//! FEATURES_OK (re-checked), queue setup, DRIVER_OK. The driver **requires**
//! `VIRTIO_F_VERSION_1` and `VIRTIO_F_ACCESS_PLATFORM` (refused otherwise:
//! the device would use physical addresses and bypass the IOMMU) and takes
//! `VIRTIO_NET_F_MAC` when offered; it negotiates no offloads, so every
//! buffer starts with the 12-byte `virtio_net_hdr` (all zero on transmit)
//! and holds one whole Ethernet frame.
//!
//! * Receive queue 0: the caller posts device-writable buffers
//!   ([`VirtioNet::post_rx`], each tagged with a token) — in the mesh these
//!   are slots of a NIC's receive area (posted `RX_FRAME - HDR_LEN` bytes in,
//!   so the header ends and the frame starts at the 16-byte-aligned
//!   [`lane::RX_FRAME`]), a shared memory region mapped rw-
//!   into the device's IOMMU domain, so a frame lands where the lane client
//!   reads it (zero-copy). Completions come back by token
//!   ([`VirtioNet::poll_rx`]); a completion naming a buffer that is not in
//!   flight is refused, never trusted.
//! * Transmit queue 1: frames are copied into driver-owned, device-readable
//!   DMA buffers ([`VirtioNet::send`]) — the exact bytes the Ring-0 policy
//!   judged — and reclaimed when the device completes them.
//! * MSI-X entry 0 signals receive, entry 1 transmit completions (polling
//!   when routing fails).

use alloc::vec;
use alloc::vec::Vec;

use crate::lane;
use crate::nic::{Link, NicDriver};
use crate::virtqueue::{Buffer, MAX_QUEUE_SIZE, SplitQueue};
use crate::{Dma, InterruptRouter, NetError, PAGE, Transport, Window};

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

/// `VIRTIO_NET_F_MAC`: the device has a MAC address in its configuration.
pub const F_MAC: u64 = 1 << 5;
/// `VIRTIO_F_VERSION_1`.
pub const F_VERSION_1: u64 = 1 << 32;
/// `VIRTIO_F_ACCESS_PLATFORM`: DMA goes through the platform IOMMU.
pub const F_ACCESS_PLATFORM: u64 = 1 << 33;
/// `VIRTIO_MSI_NO_VECTOR`.
pub const NO_VECTOR: u16 = 0xffff;
/// Modern PCI device ID of VirtIO-Net (`0x1040 + 1`).
pub const DEVICE_ID: u16 = 0x1041;
/// Receive queue index.
pub const RXQ: u16 = 0;
/// Transmit queue index.
pub const TXQ: u16 = 1;
/// `virtio_net_hdr` with `num_buffers` (always present with VERSION_1).
pub const HDR_LEN: usize = 12;
/// Largest Ethernet frame (no FCS, no VLAN tag).
pub const MAX_FRAME: usize = 1514;
/// Bytes of one buffer (transmit buffer or receive slot): header + frame.
pub const BUF_LEN: usize = 2048;

/// Driver settings.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Entries per queue (power of two; capped by the device and
    /// [`MAX_QUEUE_SIZE`]).
    pub queue_size: u16,
    /// MAC to use when the device offers none.
    pub fallback_mac: [u8; 6],
}

impl Default for Config {
    fn default() -> Self {
        Self { queue_size: 64, fallback_mac: [0x02, 0x50, 0x43, 0x4e, 0, 1] }
    }
}

/// Counters (the mesh's common driver counters).
pub use crate::nic::DriverStats as Stats;
/// A completed receive buffer.
pub use crate::nic::RxDone;

/// A running VirtIO-Net function.
pub struct VirtioNet<T: Transport, D: Dma> {
    t: T,
    dma: D,
    rx: Option<SplitQueue>,
    tx: Option<SplitQueue>,
    features: u64,
    mac: [u8; 6],
    msix: [Option<u8>; 2],
    /// Transmit buffers: page IOVAs (two buffers per page).
    tx_pages: Vec<u64>,
    tx_free: Vec<u32>,
    /// Transmit buffer of each in-flight head (indexed by head: fixed
    /// tables, so the heap footprint never depends on completion order).
    tx_inflight: Vec<Option<u32>>,
    /// `(token, length)` of each posted receive head.
    rx_posted: Vec<Option<(u64, u32)>>,
    stats: Stats,
}

impl<T: Transport, D: Dma> core::fmt::Debug for VirtioNet<T, D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioNet")
            .field("features", &format_args!("{:#x}", self.features))
            .field("mac", &self.mac)
            .field("msix", &self.msix)
            .field("stats", &self.stats)
            .finish()
    }
}

/// Write a 64-bit queue address as two 32-bit halves (low first).
fn write_addr(t: &mut impl Transport, off: u64, v: u64) -> bool {
    t.write32(Window::Common, off, v as u32) && t.write32(Window::Common, off + 4, (v >> 32) as u32)
}

impl<T: Transport, D: Dma> VirtioNet<T, D> {
    /// Bring the device up. On failure the device is reset (FAILED set) and
    /// the transport and DMA memory are handed back.
    #[allow(clippy::type_complexity)]
    pub fn init(t: T, dma: D, router: &mut dyn InterruptRouter, cfg: Config) -> Result<Self, (NetError, T, D)> {
        let mut n = Self {
            t,
            dma,
            rx: None,
            tx: None,
            features: 0,
            mac: cfg.fallback_mac,
            msix: [None; 2],
            tx_pages: Vec::new(),
            tx_free: Vec::new(),
            tx_inflight: Vec::new(),
            rx_posted: Vec::new(),
            stats: Stats::default(),
        };
        match n.bring_up(router, cfg) {
            Ok(()) => Ok(n),
            Err(e) => {
                let _ = n.t.write8(Window::Common, DEVICE_STATUS, STATUS_FAILED);
                let _ = n.reset();
                let (t, dma) = n.teardown();
                Err((e, t, dma))
            }
        }
    }

    fn status(&self) -> Result<u8, NetError> {
        self.t.read8(Window::Common, DEVICE_STATUS).ok_or(NetError::Mmio)
    }

    fn set_status(&mut self, bits: u8) -> Result<(), NetError> {
        let s = self.status()?;
        self.t.write8(Window::Common, DEVICE_STATUS, s | bits).then_some(()).ok_or(NetError::Mmio)
    }

    fn reset(&mut self) -> Result<(), NetError> {
        if !self.t.write8(Window::Common, DEVICE_STATUS, 0) {
            return Err(NetError::Mmio);
        }
        for _ in 0..1_000_000 {
            if self.status()? == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(NetError::DeviceFailed)
    }

    fn bring_up(&mut self, router: &mut dyn InterruptRouter, cfg: Config) -> Result<(), NetError> {
        self.reset()?;
        self.set_status(STATUS_ACKNOWLEDGE)?;
        self.set_status(STATUS_DRIVER)?;
        let mut offered = 0u64;
        for sel in 0..2u32 {
            if !self.t.write32(Window::Common, DEVICE_FEATURE_SELECT, sel) {
                return Err(NetError::Mmio);
            }
            let w = self.t.read32(Window::Common, DEVICE_FEATURE).ok_or(NetError::Mmio)?;
            offered |= u64::from(w) << (32 * sel);
        }
        if offered & F_VERSION_1 == 0 {
            return Err(NetError::MissingFeature("VIRTIO_F_VERSION_1"));
        }
        if offered & F_ACCESS_PLATFORM == 0 {
            return Err(NetError::MissingFeature("VIRTIO_F_ACCESS_PLATFORM (DMA would bypass the IOMMU)"));
        }
        let wanted = F_VERSION_1 | F_ACCESS_PLATFORM | (offered & F_MAC);
        for sel in 0..2u32 {
            let ok = self.t.write32(Window::Common, DRIVER_FEATURE_SELECT, sel)
                && self.t.write32(Window::Common, DRIVER_FEATURE, (wanted >> (32 * sel)) as u32);
            if !ok {
                return Err(NetError::Mmio);
            }
        }
        self.set_status(STATUS_FEATURES_OK)?;
        if self.status()? & STATUS_FEATURES_OK == 0 {
            return Err(NetError::DeviceFailed);
        }
        self.features = wanted;
        if wanted & F_MAC != 0 {
            for (i, b) in self.mac.iter_mut().enumerate() {
                *b = self.t.read8(Window::Device, i as u64).ok_or(NetError::Mmio)?;
            }
        }
        if !self.t.write16(Window::Common, MSIX_CONFIG, NO_VECTOR) {
            return Err(NetError::Mmio);
        }
        if self.t.read16(Window::Common, NUM_QUEUES).ok_or(NetError::Mmio)? < 2 {
            return Err(NetError::NotSupported);
        }
        let rx = self.setup_queue(RXQ, cfg.queue_size, router)?;
        self.rx_posted = vec![None; usize::from(rx.size())];
        self.rx = Some(rx);
        let tx = self.setup_queue(TXQ, cfg.queue_size, router)?;
        let buffers = u32::from(tx.size());
        self.tx_inflight = vec![None; usize::from(tx.size())];
        self.tx = Some(tx);
        let per_page = (PAGE as usize / BUF_LEN) as u32;
        for _ in 0..buffers.div_ceil(per_page) {
            let p = self.dma.alloc_page().ok_or(NetError::Dma)?;
            self.tx_pages.push(p);
        }
        self.tx_free = (0..buffers).rev().collect();
        self.set_status(STATUS_DRIVER_OK)?;
        if self.status()? & (STATUS_NEEDS_RESET | STATUS_FAILED) != 0 {
            return Err(NetError::DeviceFailed);
        }
        Ok(())
    }

    fn setup_queue(
        &mut self,
        index: u16,
        wanted: u16,
        router: &mut dyn InterruptRouter,
    ) -> Result<SplitQueue, NetError> {
        if !self.t.write16(Window::Common, QUEUE_SELECT, index) {
            return Err(NetError::Mmio);
        }
        let max = self.t.read16(Window::Common, QUEUE_SIZE).ok_or(NetError::Mmio)?;
        let want = wanted.min(MAX_QUEUE_SIZE).min(max);
        if want == 0 {
            return Err(NetError::NotSupported);
        }
        let size = 1u16 << (15 - want.leading_zeros()); // largest power of two <= want
        let mut q = SplitQueue::new(&mut self.dma, index, size)?;
        let ok = self.t.write16(Window::Common, QUEUE_SIZE, size)
            && write_addr(&mut self.t, QUEUE_DESC, q.desc_addr())
            && write_addr(&mut self.t, QUEUE_DRIVER, q.avail_addr())
            && write_addr(&mut self.t, QUEUE_DEVICE, q.used_addr())
            && self.t.write16(Window::Common, QUEUE_MSIX_VECTOR, NO_VECTOR);
        if !ok {
            q.release(&mut self.dma);
            return Err(NetError::Mmio);
        }
        // MSI-X entry `index` -> this queue (polling if routing fails).
        if let Some(vector) = router.route(index) {
            let ok = self.t.write16(Window::Common, QUEUE_MSIX_VECTOR, index)
                && self.t.read16(Window::Common, QUEUE_MSIX_VECTOR) == Some(index);
            if ok {
                self.msix[usize::from(index)] = Some(vector);
            } else {
                let _ = self.t.write16(Window::Common, QUEUE_MSIX_VECTOR, NO_VECTOR);
            }
        }
        let Some(off) = self.t.read16(Window::Common, QUEUE_NOTIFY_OFF) else {
            q.release(&mut self.dma);
            return Err(NetError::Mmio);
        };
        q.set_notify_off(off);
        if !self.t.write16(Window::Common, QUEUE_ENABLE, 1) {
            q.release(&mut self.dma);
            return Err(NetError::Mmio);
        }
        Ok(q)
    }

    /// The MAC address.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Negotiated features.
    pub fn features(&self) -> u64 {
        self.features
    }

    /// CPU vectors of the receive / transmit MSI-X entries, if routed.
    pub fn msix_vectors(&self) -> [Option<u8>; 2] {
        self.msix
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Receive-queue entries (how many receive buffers may be posted).
    pub fn rx_capacity(&self) -> usize {
        self.rx.as_ref().map_or(0, |q| usize::from(q.size()))
    }

    /// Receive buffers posted and not completed.
    pub fn rx_posted(&self) -> usize {
        self.rx_posted.iter().filter(|p| p.is_some()).count()
    }

    /// Transmit buffers in flight.
    pub fn tx_in_flight(&self) -> usize {
        self.tx_inflight.iter().filter(|p| p.is_some()).count()
    }

    /// The DMA memory (diagnostics: the IOMMU domain).
    pub fn dma(&self) -> &D {
        &self.dma
    }

    /// The DMA memory, mutably (to allocate and map shared areas).
    pub fn dma_mut(&mut self) -> &mut D {
        &mut self.dma
    }

    /// Post a device-writable receive buffer of `len` bytes at `iova`
    /// (room for the header and a full frame), tagged `token`.
    pub fn post_rx(&mut self, iova: u64, len: u32, token: u64) -> Result<(), NetError> {
        if (len as usize) < HDR_LEN + MAX_FRAME {
            return Err(NetError::Invalid);
        }
        let q = self.rx.as_mut().ok_or(NetError::DeviceFailed)?;
        let head = q.push(&mut self.dma, &[Buffer { addr: iova, len, write: true }])?;
        self.rx_posted[usize::from(head)] = Some((token, len));
        let off = q.notify_off();
        if !self.t.notify(off, RXQ) {
            return Err(NetError::Mmio);
        }
        Ok(())
    }

    /// Completed receive buffers. A completion the driver cannot match to a
    /// posted buffer is counted and dropped; a runt one is reported with
    /// length 0 (the caller re-posts its buffer).
    pub fn poll_rx(&mut self) -> Vec<RxDone> {
        let mut out = Vec::new();
        let Some(q) = self.rx.as_mut() else { return out };
        while let Some(r) = q.pop_used(&self.dma) {
            let Ok(u) = r else {
                self.stats.bad += 1;
                continue;
            };
            let Some((token, cap)) = self.rx_posted.get_mut(usize::from(u.head)).and_then(Option::take) else {
                self.stats.bad += 1;
                continue;
            };
            let len = u.len as usize;
            if len < HDR_LEN + 14 || len > cap as usize || len - HDR_LEN > MAX_FRAME {
                self.stats.bad += 1;
                out.push(RxDone { token, len: 0 });
                continue;
            }
            self.stats.rx_frames += 1;
            self.stats.rx_bytes += (len - HDR_LEN) as u64;
            out.push(RxDone { token, len: len - HDR_LEN });
        }
        out
    }

    /// Reclaim transmit buffers the device has finished with; returns how many.
    pub fn poll_tx(&mut self) -> usize {
        let Some(q) = self.tx.as_mut() else { return 0 };
        let mut n = 0;
        while let Some(r) = q.pop_used(&self.dma) {
            match r.ok().and_then(|u| self.tx_inflight.get_mut(usize::from(u.head)).and_then(Option::take)) {
                Some(buf) => {
                    self.tx_free.push(buf);
                    n += 1;
                }
                None => self.stats.bad += 1,
            }
        }
        n
    }

    /// Copy `frame` (a whole Ethernet frame) into a transmit buffer and hand
    /// it to the device.
    pub fn send(&mut self, frame: &[u8]) -> Result<(), NetError> {
        if frame.len() < 14 || frame.len() > MAX_FRAME {
            return Err(NetError::TooLarge);
        }
        if self.tx_free.is_empty() {
            self.poll_tx();
        }
        let Some(buf) = self.tx_free.pop() else {
            self.stats.tx_full += 1;
            return Err(NetError::QueueFull);
        };
        let per_page = PAGE as usize / BUF_LEN;
        let page = self.tx_pages[buf as usize / per_page];
        let off = (buf as usize % per_page * BUF_LEN) as u64;
        if !self.dma.write_bytes(page, off, &[0u8; HDR_LEN]) || !self.dma.write_bytes(page, off + HDR_LEN as u64, frame)
        {
            self.tx_free.push(buf);
            return Err(NetError::Dma);
        }
        let Some(q) = self.tx.as_mut() else {
            self.tx_free.push(buf);
            return Err(NetError::DeviceFailed);
        };
        let head = match q
            .push(&mut self.dma, &[Buffer { addr: page + off, len: (HDR_LEN + frame.len()) as u32, write: false }])
        {
            Ok(h) => h,
            Err(e) => {
                self.tx_free.push(buf);
                return Err(e);
            }
        };
        self.tx_inflight[usize::from(head)] = Some(buf);
        let notify_off = q.notify_off();
        if !self.t.notify(notify_off, TXQ) {
            return Err(NetError::Mmio);
        }
        self.stats.tx_frames += 1;
        self.stats.tx_bytes += frame.len() as u64;
        Ok(())
    }

    fn teardown(mut self) -> (T, D) {
        for q in [self.rx.take(), self.tx.take()].into_iter().flatten() {
            q.release(&mut self.dma);
        }
        for p in self.tx_pages.drain(..) {
            self.dma.free_page(p);
        }
        (self.t, self.dma)
    }

    /// Reset the device (it stops all DMA) and free the queue and transmit
    /// pages. Receive buffers the caller posted are its own to unmap.
    pub fn shutdown(mut self) -> (T, D) {
        let _ = self.reset();
        self.teardown()
    }
}

impl<T: Transport, D: Dma> NicDriver for VirtioNet<T, D> {
    type Dma = D;

    fn kind(&self) -> &'static str {
        "virtio-net"
    }
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn irq_vectors(&self) -> [Option<u8>; 2] {
        self.msix
    }
    fn stats(&self) -> Stats {
        self.stats
    }
    fn rx_capacity(&self) -> usize {
        VirtioNet::rx_capacity(self)
    }
    fn rx_posted(&self) -> usize {
        VirtioNet::rx_posted(self)
    }
    fn dma(&self) -> &D {
        &self.dma
    }
    fn dma_mut(&mut self) -> &mut D {
        &mut self.dma
    }
    fn post_slot(&mut self, slot_iova: u64, len: u32, token: u64) -> Result<(), NetError> {
        const SKIP: u32 = (lane::RX_FRAME - HDR_LEN) as u32;
        let len = len.checked_sub(SKIP).ok_or(NetError::Invalid)?;
        self.post_rx(slot_iova + u64::from(SKIP), len, token)
    }
    fn poll_rx(&mut self) -> Vec<RxDone> {
        VirtioNet::poll_rx(self)
    }
    fn poll_tx(&mut self) -> usize {
        VirtioNet::poll_tx(self)
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), NetError> {
        VirtioNet::send(self, frame)
    }
    /// Without `VIRTIO_NET_F_STATUS` (not negotiated) the link is always up;
    /// the device reports no speed.
    fn link(&self) -> Link {
        Link { up: true, mbps: 0, full_duplex: true }
    }
    fn quiesce(&mut self) {
        let _ = self.reset();
    }
}
