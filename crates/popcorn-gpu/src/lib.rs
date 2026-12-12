//! # popcorn-gpu
//!
//! Popcorn's GPU stack, in safe Rust:
//!
//! * [`kms`]: a **device-agnostic DRM/KMS core**. A [`GpuDevice`] (any
//!   driver: VirtIO-GPU today, native Rust GPU drivers later) exposes
//!   displays, buffer memory, 2D resources, scanout and flush, plus an
//!   optional [`RenderQueue`] for 3D command submission (VirGL, Vulkan WSI).
//!   [`kms::Kms`] turns that into DRM's object model (CRTCs, encoders,
//!   connectors, framebuffers, dumb buffers / GEM handles) with per-client
//!   rights derived from `popcorn-cap` capabilities. The Linux personality's
//!   `/dev/dri/*` ioctls are a thin ABI layer over it.
//! * [`virtio_gpu`]: the VirtIO-GPU driver (VirtIO 1.x modern PCI, split
//!   virtqueues, controlq commands, 2D now and 3D-ready), generic over a
//!   [`Transport`], [`Dma`] memory and a [`Platform`] (clock + interrupt
//!   wait), host-tested against a simulated device.
//! * [`hw`]: the binding to `popcorn-frame`: VirtIO PCI capability windows
//!   (`frame::virtio`), an IOMMU-enforced DMA domain (`popcorn-iommu`) and
//!   MSI-X. It keeps the DMA-firewall order: refuse without an enforcing
//!   IOMMU, attach to a fresh domain, *then* bus mastering, *then* queues.
//! * [`soft`]: a memory-only [`GpuDevice`] for host tests of everything
//!   above the driver.
//!
//! All raw hardware access (MMIO, DMA page memory, IOMMU tables, MSI-X
//! programming) stays in `popcorn-frame`; this crate is `forbid(unsafe_code)`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod gop;
pub mod hw;
pub mod kms;
pub mod proto;
#[cfg(test)]
mod sim;
pub mod soft;
pub mod virtio_gpu;
pub mod virtqueue;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use kms::{GpuDevice, Kms, RenderQueue};

/// Bytes per page of buffer and DMA memory.
pub const PAGE: u64 = 4096;
/// Most pages one buffer [`Memory`] chunk holds (frame `SharedMemory` limit).
pub const MAX_CHUNK_PAGES: usize = 512;

/// Driver failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuError {
    /// No enforcing IOMMU covers the device: refused before touching it.
    NoIommu,
    /// Not a supported device (vendor/device ID, VirtIO structures).
    NotSupported,
    /// The device lacks a feature the driver requires (e.g. VirtIO 1.0, or
    /// `ACCESS_PLATFORM`: without it the device would bypass the IOMMU).
    MissingFeature(&'static str),
    /// The device refused the negotiated features or set `NEEDS_RESET`.
    DeviceFailed,
    /// A register access was refused (out of the window).
    Mmio,
    /// DMA memory could not be allocated, mapped or accessed.
    Dma,
    /// Out of memory for buffers.
    NoMemory,
    /// The queue has no free descriptors.
    QueueFull,
    /// No completion before the deadline.
    Timeout,
    /// The device answered with an error response.
    Response(u32),
    /// The device answered with something malformed.
    BadResponse,
    /// Argument out of range (scanout, size, resource).
    Invalid,
    /// The resource / object does not exist.
    NoSuchResource,
}

impl fmt::Display for GpuError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoIommu => f.write_str("no enforcing IOMMU covers the device"),
            Self::NotSupported => f.write_str("unsupported device"),
            Self::MissingFeature(n) => write!(f, "device lacks required feature {n}"),
            Self::DeviceFailed => f.write_str("device failed (FEATURES_OK refused or NEEDS_RESET)"),
            Self::Mmio => f.write_str("register access refused"),
            Self::Dma => f.write_str("DMA memory error"),
            Self::NoMemory => f.write_str("out of memory"),
            Self::QueueFull => f.write_str("virtqueue full"),
            Self::Timeout => f.write_str("command timed out"),
            Self::Response(t) => write!(f, "device error response {}", proto::response_name(*t)),
            Self::BadResponse => f.write_str("malformed response"),
            Self::Invalid => f.write_str("invalid argument"),
            Self::NoSuchResource => f.write_str("no such resource"),
        }
    }
}

/// A rectangle in pixels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    /// Left.
    pub x: u32,
    /// Top.
    pub y: u32,
    /// Width.
    pub width: u32,
    /// Height.
    pub height: u32,
}

impl Rect {
    /// `(x, y, w, h)`.
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self { x, y, width, height }
    }

    /// Whether the rectangle lies inside a `w x h` area.
    pub fn fits(&self, w: u32, h: u32) -> bool {
        self.x.checked_add(self.width).is_some_and(|r| r <= w)
            && self.y.checked_add(self.height).is_some_and(|b| b <= h)
    }

    /// Intersection with `[0, w) x [0, h)`.
    pub fn clamp(&self, w: u32, h: u32) -> Rect {
        let x = self.x.min(w);
        let y = self.y.min(h);
        Rect { x, y, width: self.width.min(w - x), height: self.height.min(h - y) }
    }

    /// Whether it covers nothing.
    pub fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }
}

/// One display output as the device reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Display {
    /// Scanout index.
    pub scanout: u32,
    /// A monitor is attached and enabled.
    pub enabled: bool,
    /// Preferred resolution.
    pub width: u32,
    /// Preferred resolution.
    pub height: u32,
}

/// Static facts about a GPU device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Short driver name (DRM `name`, e.g. `virtio_gpu`).
    pub driver: String,
    /// Description (DRM `desc`).
    pub description: String,
    /// Scanouts (display outputs).
    pub scanouts: u32,
    /// Largest buffer dimension.
    pub max_dimension: u32,
    /// 3D (VirGL) command submission is available.
    pub render: bool,
    /// The display runs one fixed mode (firmware framebuffers): KMS offers
    /// only the native resolution.
    pub fixed_mode: bool,
}

/// Pixel formats the 2D path supports (DRM fourcc names).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// `XR24`: 32 bpp, B, G, R, X in memory (little-endian `0xXXRRGGBB`).
    Xrgb8888,
    /// `AR24`: 32 bpp, B, G, R, A in memory.
    Argb8888,
}

impl Format {
    /// DRM fourcc code.
    pub const fn fourcc(self) -> u32 {
        match self {
            Format::Xrgb8888 => u32::from_le_bytes(*b"XR24"),
            Format::Argb8888 => u32::from_le_bytes(*b"AR24"),
        }
    }

    /// From a DRM fourcc code.
    pub fn from_fourcc(code: u32) -> Option<Self> {
        [Format::Xrgb8888, Format::Argb8888].into_iter().find(|f| f.fourcc() == code)
    }

    /// Bytes per pixel.
    pub const fn bytes_per_pixel(self) -> u32 {
        4
    }
}

/// Buffer memory a device can scan out and user space can map: a handle
/// that keeps the pages alive while cloned (kernel: `frame::shm::SharedMemory`,
/// exposed to the kernel only as atomics and mapped into Ring 3 rw- NX).
pub trait Memory: Clone + Send + Sync + 'static {
    /// Pages in this chunk (1..=[`MAX_CHUNK_PAGES`]).
    fn pages(&self) -> usize;
    /// Identity shared by clones.
    fn id(&self) -> u64;
    /// The memory as 64-bit atomic words (`pages * 512` of them): how the
    /// kernel reads and writes memory that Ring 3 has mapped too (ring lanes).
    fn words(&self) -> &[core::sync::atomic::AtomicU64];
}

/// Register access to a VirtIO PCI function's configuration windows.
pub trait Transport {
    /// 8-bit read in `w` at `off`.
    fn read8(&self, w: Window, off: u64) -> Option<u8>;
    /// 16-bit read.
    fn read16(&self, w: Window, off: u64) -> Option<u16>;
    /// 32-bit read.
    fn read32(&self, w: Window, off: u64) -> Option<u32>;
    /// 8-bit write; `false` if refused.
    fn write8(&mut self, w: Window, off: u64, v: u8) -> bool;
    /// 16-bit write.
    fn write16(&mut self, w: Window, off: u64, v: u16) -> bool;
    /// 32-bit write.
    fn write32(&mut self, w: Window, off: u64, v: u32) -> bool;
    /// Ring the doorbell of `queue` (whose `queue_notify_off` is `notify_off`).
    fn notify(&mut self, notify_off: u16, queue: u16) -> bool;
}

/// The VirtIO configuration structures (mirrors `popcorn_frame::virtio::Window`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    /// Common configuration.
    Common,
    /// Device-specific configuration.
    Device,
    /// ISR status.
    Isr,
}

/// Device-visible memory: DMA pages for queues and commands, plus buffer
/// memory mapped for the device.
pub trait Dma {
    /// Buffer memory type.
    type Memory: Memory;
    /// A zeroed, device-visible page; returns its IOVA.
    fn alloc_page(&mut self) -> Option<u64>;
    /// Give a page back (after the device can no longer reach it).
    fn free_page(&mut self, iova: u64);
    /// Naturally aligned reads/writes inside the page at `iova`.
    fn read_u16(&self, iova: u64, off: u64) -> Option<u16>;
    /// See [`read_u16`](Self::read_u16).
    fn read_u32(&self, iova: u64, off: u64) -> Option<u32>;
    /// See [`read_u16`](Self::read_u16).
    fn write_u16(&mut self, iova: u64, off: u64, v: u16) -> bool;
    /// See [`read_u16`](Self::read_u16).
    fn write_u32(&mut self, iova: u64, off: u64, v: u32) -> bool;
    /// See [`read_u16`](Self::read_u16).
    fn write_u64(&mut self, iova: u64, off: u64, v: u64) -> bool;
    /// Copy out of the page at `iova`.
    fn read_bytes(&self, iova: u64, off: u64, out: &mut [u8]) -> bool;
    /// Copy into the page at `iova`.
    fn write_bytes(&mut self, iova: u64, off: u64, data: &[u8]) -> bool;
    /// Fresh zeroed buffer memory of `pages` pages (one chunk).
    fn alloc_memory(&mut self, pages: usize) -> Option<Self::Memory>;
    /// Make `mem` device-visible (read-only for the device unless
    /// `writable`); returns the IOVA of its first page (contiguous).
    fn map_memory(&mut self, mem: &Self::Memory, writable: bool) -> Option<u64>;
    /// Undo [`map_memory`](Self::map_memory); the device can no longer reach
    /// the pages when it returns `true`.
    fn unmap_memory(&mut self, iova: u64, pages: usize) -> bool;
}

/// Time and interrupt waiting.
pub trait Platform {
    /// Monotonic nanoseconds.
    fn now_ns(&self) -> u64;
    /// Wait (sleeping if possible) until `ready()` holds or `deadline_ns`
    /// passes; the device's completion interrupt ends the wait early.
    /// Returns whether `ready()` held.
    fn wait(&mut self, ready: &mut dyn FnMut() -> bool, deadline_ns: u64) -> bool;
}

/// MSI-X routing for a device's interrupt entries.
pub trait InterruptRouter {
    /// Route MSI-X `entry` to some CPU; returns the CPU vector.
    fn route(&mut self, entry: u16) -> Option<u8>;
    /// Mask and free everything routed.
    fn release(&mut self);
}

/// A router that routes nothing (polling only).
#[derive(Debug, Default)]
pub struct NoInterrupts;

impl InterruptRouter for NoInterrupts {
    fn route(&mut self, _entry: u16) -> Option<u8> {
        None
    }
    fn release(&mut self) {}
}

/// Helper: little-endian field reads from a byte slice.
pub(crate) fn le32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Helper: append little-endian fields.
pub(crate) fn put32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// Helper: append a little-endian `u64`.
pub(crate) fn put64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}
