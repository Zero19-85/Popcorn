//! # popcorn-net-mesh
//!
//! Popcorn's low-latency streaming mesh, in safe Rust:
//!
//! * [`nic`]: the [`NicDriver`] interface the mesh runs on (receive slots
//!   with the frame at a fixed offset, copy-once transmit, link state).
//! * [`virtio_net`]: a VirtIO-Net 1.x driver (modern PCI, split virtqueues,
//!   receive queue 0 / transmit queue 1, one MSI-X entry each) generic over a
//!   [`Transport`], [`Dma`] memory and an [`InterruptRouter`]. It **requires**
//!   `VIRTIO_F_VERSION_1` and `VIRTIO_F_ACCESS_PLATFORM` (without the latter
//!   the device would DMA by physical address, around the IOMMU).
//! * [`rtl8125`]: a Realtek RTL8125 2.5GbE driver (10ec:8125) generic over
//!   its [`rtl8125::Regs`] and [`Dma`]: soft reset, MAC from the backup
//!   registers, 64-bit descriptor rings (fixed per-index tables, wrap at
//!   `RingEnd`), one MSI-X / MSI vector, PHY link status 10..2500 Mbit/s.
//! * [`hw`]: the binding to `popcorn-frame`: VirtIO PCI windows, an
//!   IOMMU-enforced `DmaSpace` (a fresh default-deny domain the function is
//!   attached to *before* bus mastering is turned on) and MSI-X.
//! * [`proto`]: Ethernet II / IPv4 / UDP encoding and strict parsing.
//! * [`policy`]: the Ring-0 **telemetry blackhole**: a first-match rule
//!   table over direction, remote prefix, ports, protocol and payload
//!   patterns, with built-in rules for well-known telemetry sinks.
//! * [`stream`]: framed, TSC-stamped stream packets (magic, stream id,
//!   sequence number, monotonic timestamp, kind) with an ML-KEM-768 session
//!   handshake carried in-band and keyed-BLAKE3 encrypt-then-MAC.
//! * [`lane`]: the bypass-lane protocol over a `popcorn-ring` [`IoRing`]
//!   (send / recycle submissions, sent / received completions) and the slot
//!   layout of the lane's shared areas.
//! * [`mesh`]: the data plane tying them together: NICs with their receive
//!   areas, streams with their lanes, the policy table, and the split
//!   prepare / filter / commit pipeline that lets the kernel run the
//!   `popcorn-ext` filter hook with no mesh lock held.
//! * [`service`]: the capability-gated `net.status`, `net.policy` and
//!   `net.stream` intents and their audit records.
//!
//! All raw hardware access (MMIO, DMA page memory, IOMMU tables, MSI-X
//! programming) stays in `popcorn-frame`; this crate is `forbid(unsafe_code)`.
//!
//! [`IoRing`]: popcorn_ring::IoRing

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod hw;
pub mod lane;
pub mod mesh;
pub mod nic;
pub mod policy;
pub mod proto;
pub mod rtl8125;
#[cfg(test)]
mod rtl_tests;
pub mod service;
#[cfg(test)]
mod sim;
pub mod stream;
#[cfg(test)]
mod tests;
pub mod virtio_net;
pub mod virtqueue;

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

pub use nic::{DriverStats, Link, NicDriver, RxDone};

/// Bytes per page of DMA memory.
pub const PAGE: u64 = 4096;

/// Driver and data-plane failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetError {
    /// No enforcing IOMMU covers the device: refused before touching it.
    NoIommu,
    /// Not a supported device (IDs, VirtIO structures, queue count).
    NotSupported,
    /// The device lacks a feature the driver requires.
    MissingFeature(&'static str),
    /// The device refused the negotiated features or set `NEEDS_RESET`.
    DeviceFailed,
    /// A register access was refused (out of the window).
    Mmio,
    /// DMA memory could not be allocated, mapped or accessed.
    Dma,
    /// Out of memory.
    NoMemory,
    /// No free descriptor or transmit buffer (backpressure).
    QueueFull,
    /// The device answered with something malformed.
    BadResponse,
    /// Argument out of range.
    Invalid,
    /// A frame does not fit the MTU.
    TooLarge,
    /// No such NIC or stream.
    NotFound,
    /// The port is taken (or the NIC already has a receiving stream).
    Busy,
    /// The stream's session handshake has not completed.
    NotReady,
}

impl NetError {
    /// The positive errno the intents and lanes report.
    pub fn errno(self) -> i64 {
        match self {
            Self::NoIommu | Self::NotSupported | Self::MissingFeature(_) => 19, // ENODEV
            Self::DeviceFailed | Self::Mmio | Self::Dma | Self::BadResponse => 5, // EIO
            Self::NoMemory => 12,                                               // ENOMEM
            Self::QueueFull | Self::NotReady => 11,                             // EAGAIN
            Self::Invalid => 22,                                                // EINVAL
            Self::TooLarge => 90,                                               // EMSGSIZE
            Self::NotFound => 2,                                                // ENOENT
            Self::Busy => 16,                                                   // EBUSY
        }
    }
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoIommu => f.write_str("no enforcing IOMMU covers the device"),
            Self::NotSupported => f.write_str("unsupported device"),
            Self::MissingFeature(n) => write!(f, "device lacks required feature {n}"),
            Self::DeviceFailed => f.write_str("device failed (FEATURES_OK refused or NEEDS_RESET)"),
            Self::Mmio => f.write_str("register access refused"),
            Self::Dma => f.write_str("DMA memory error"),
            Self::NoMemory => f.write_str("out of memory"),
            Self::QueueFull => f.write_str("queue full"),
            Self::BadResponse => f.write_str("malformed completion"),
            Self::Invalid => f.write_str("invalid argument"),
            Self::TooLarge => f.write_str("frame too large"),
            Self::NotFound => f.write_str("no such NIC or stream"),
            Self::Busy => f.write_str("busy"),
            Self::NotReady => f.write_str("session not established"),
        }
    }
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

/// Memory shared between the kernel, a lane client and (for receive areas)
/// the device: exposed only as 64-bit atomics (kernel: a frame
/// `SharedMemory`).
pub trait Area: Clone + Send + Sync + 'static {
    /// Pages (1..=512).
    fn pages(&self) -> usize;
    /// The memory as atomic words (`pages * 512`).
    fn words(&self) -> &[AtomicU64];
}

/// Device-visible memory: DMA pages for queues and transmit buffers, plus
/// shared areas mapped for the device.
pub trait Dma {
    /// Shared memory type.
    type Area: Area;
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
    /// Copy into the page at `iova`.
    fn write_bytes(&mut self, iova: u64, off: u64, data: &[u8]) -> bool;
    /// Fresh zeroed shared memory of `pages` pages.
    fn alloc_area(&mut self, pages: usize) -> Option<Self::Area>;
    /// Make `area` device-visible (read-only for the device unless
    /// `writable`); returns the IOVA of its first page (contiguous).
    fn map_area(&mut self, area: &Self::Area, writable: bool) -> Option<u64>;
    /// Undo [`map_area`](Self::map_area); the device can no longer reach
    /// the pages when it returns `true`.
    fn unmap_area(&mut self, iova: u64, pages: usize) -> bool;
    /// IOVA pages mapped now (owned pages + shared areas).
    fn mapped_pages(&self) -> usize;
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

/// Copy `out.len()` bytes at byte offset `off` out of `words`.
pub fn read_area(words: &[AtomicU64], off: usize, out: &mut [u8]) -> bool {
    let Some(end) = off.checked_add(out.len()) else { return false };
    if end > words.len() * 8 {
        return false;
    }
    let mut i = 0;
    while i < out.len() {
        let at = off + i;
        let w = words[at / 8].load(Ordering::Acquire).to_le_bytes();
        let start = at % 8;
        let n = (8 - start).min(out.len() - i);
        out[i..i + n].copy_from_slice(&w[start..start + n]);
        i += n;
    }
    true
}

/// Copy `data` into `words` at byte offset `off` (whole words are stored,
/// partial ones merged byte-wise).
pub fn write_area(words: &[AtomicU64], off: usize, data: &[u8]) -> bool {
    let Some(end) = off.checked_add(data.len()) else { return false };
    if end > words.len() * 8 {
        return false;
    }
    let mut i = 0;
    while i < data.len() {
        let at = off + i;
        let start = at % 8;
        let n = (8 - start).min(data.len() - i);
        let w = &words[at / 8];
        if n == 8 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[i..i + 8]);
            w.store(u64::from_le_bytes(b), Ordering::Release);
        } else {
            let mut mask = 0u64;
            let mut val = 0u64;
            for k in 0..n {
                mask |= 0xff << (8 * (start + k));
                val |= u64::from(data[i + k]) << (8 * (start + k));
            }
            let _ = w.try_update(Ordering::AcqRel, Ordering::Acquire, |x| Some((x & !mask) | val));
        }
        i += n;
    }
    true
}

/// Zero `len` bytes of `words` at byte offset `off`.
pub fn zero_area(words: &[AtomicU64], off: usize, len: usize) -> bool {
    const ZERO: [u8; 256] = [0; 256];
    let mut done = 0;
    while done < len {
        let n = (len - done).min(ZERO.len());
        if !write_area(words, off + done, &ZERO[..n]) {
            return false;
        }
        done += n;
    }
    true
}
