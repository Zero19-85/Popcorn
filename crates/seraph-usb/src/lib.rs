//! Aetherion's USB stack, in safe Rust.
//!
//! * [`xhci`]: an xHCI 1.x host controller driver. It takes the controller
//!   from the firmware (USB Legacy Support handoff, SMIs off), resets it,
//!   gives it a device-context array, scratchpads, a command ring and one
//!   event ring (interrupter 0, MSI-X or MSI), and enumerates devices on the
//!   USB2 and USB3 root ports its Supported Protocol capabilities describe
//!   and behind USB 2.0 hubs (route strings up to five tiers, transaction
//!   translators for low- and full-speed devices, Single- and Multi-TT,
//!   hot plug through each hub's status-change endpoint). USB3 hubs are
//!   listed only; their USB2 half is enumerated like any USB2 hub.
//! * [`hid`]: the boot protocol of HID keyboards (8-byte reports, diffed
//!   into Linux key codes + an ASCII echo) and mice (buttons, relative
//!   motion, wheel), read from interrupt-IN endpoints. The kernel stamps
//!   each event with the TSC on arrival and feeds it to the attestor.
//! * [`msc`]: USB mass storage over Bulk-Only Transport with SCSI
//!   commands, **read-only**: the driver reads disks (INQUIRY, READ
//!   CAPACITY, READ) when [`xhci::Config::storage`] asks for it, and has no
//!   write command at all.
//! * [`report`]: a bounded HID report-descriptor parser that finds the
//!   Consumer page keys of report-protocol interfaces (the assistant key and
//!   media keys), which [`hid::Consumer`] decodes.
//! * [`ring`]: producer rings (command + transfer, Link TRB with toggle
//!   cycle) and the event ring (ERST, consumer cycle state, ERDP + EHB).
//! * [`spec`]: register offsets, TRB / context / descriptor encodings.
//! * [`hw`]: the frame binding: BAR 0 as an `MmioRegion`, an IOMMU
//!   `DmaSpace` below 4 GiB (controllers without 64-bit addressing), MSI-X
//!   entry 0 or MSI.
//!
//! The driver is generic over [`Regs`], [`Dma`], [`Platform`] and
//! [`InterruptRouter`], and host-tested against `sim`, a simulated xHCI
//! with keyboards, mice, Bulk-Only mass-storage sticks and full-, high- and
//! super-speed hubs (nested, Single- and Multi-TT) behind an IOMMU model
//! that enforces route strings and TT fields. Every wait is bounded by the platform clock; a controller that
//! misbehaves is reported and left alone, never a panic.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod hid;
pub mod hw;
pub mod msc;
pub mod report;
pub mod ring;
#[cfg(test)]
mod sim;
pub mod spec;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_hub;
#[cfg(test)]
mod tests_mouse;
#[cfg(test)]
mod tests_msc;
pub mod xhci;

use core::fmt;

/// Bytes per page of DMA memory (the only xHCI page size used).
pub const PAGE: u64 = 4096;

/// The controller's register BAR. Every access is a 32-bit one; 64-bit
/// registers are written low dword first.
pub trait Regs {
    /// 32-bit read at byte offset `off`.
    fn read32(&self, off: u64) -> Option<u32>;
    /// 32-bit write; `false` if refused.
    fn write32(&mut self, off: u64, v: u32) -> bool;
    /// 64-bit read as two 32-bit reads, low first.
    fn read64(&self, off: u64) -> Option<u64> {
        let lo = self.read32(off)?;
        let hi = self.read32(off + 4)?;
        Some(u64::from(lo) | (u64::from(hi) << 32))
    }
    /// 64-bit write, low dword first.
    fn write64(&mut self, off: u64, v: u64) -> bool {
        self.write32(off, v as u32) && self.write32(off + 4, (v >> 32) as u32)
    }
}

/// Memory the controller may reach, in zeroed 4 KiB pages named by I/O
/// virtual address. Contents are only ever copied in and out.
pub trait Dma {
    /// A zeroed page the device may read and write; returns its IOVA.
    fn alloc_page(&mut self) -> Option<u64>;
    /// Give a page back (after the device can no longer use it).
    fn free_page(&mut self, iova: u64);
    /// Naturally aligned read inside page `iova`.
    fn read_u32(&self, iova: u64, off: u64) -> Option<u32>;
    /// See [`read_u32`](Self::read_u32).
    fn read_u64(&self, iova: u64, off: u64) -> Option<u64>;
    /// Naturally aligned write inside page `iova`.
    fn write_u32(&mut self, iova: u64, off: u64, v: u32) -> bool;
    /// See [`write_u32`](Self::write_u32).
    fn write_u64(&mut self, iova: u64, off: u64, v: u64) -> bool;
    /// Copy out of page `iova`.
    fn read_bytes(&self, iova: u64, off: u64, out: &mut [u8]) -> bool;
    /// Copy into page `iova`.
    fn write_bytes(&mut self, iova: u64, off: u64, data: &[u8]) -> bool;
    /// IOVA pages mapped now.
    fn mapped_pages(&self) -> usize;
}

/// Clock for every bounded wait.
pub trait Platform {
    /// Monotonic nanoseconds.
    fn now_ns(&self) -> u64;
}

/// MSI-X (or MSI) routing for the controller's interrupter 0.
pub trait InterruptRouter {
    /// Route entry `entry`; returns the CPU vector.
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

/// Driver failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbError {
    /// No enforcing IOMMU covers the controller: refused before touching it.
    NoIommu,
    /// Not an xHCI, or one this driver cannot drive (page size, version).
    NotSupported(&'static str),
    /// A register access was refused (BAR too small, hole).
    Mmio,
    /// No DMA page, or a DMA page access failed.
    Dma,
    /// A bounded wait ran out.
    Timeout(&'static str),
    /// The controller reported a host system / controller error.
    HostError,
    /// A command completed with this completion code.
    Command(u8),
    /// A transfer completed with this completion code.
    Transfer(u8),
    /// A device answered with something malformed.
    BadDescriptor(&'static str),
    /// No free slot / endpoint / table entry.
    Exhausted,
    /// No such device.
    NoDevice,
    /// A hub at the last tier a route string can describe: nothing behind
    /// it can be addressed.
    TooDeep,
    /// A disk command failed; the sense data says why.
    Scsi(msc::Sense),
    /// A disk broke the Bulk-Only protocol (bad CSW, phase error, short
    /// data): it is given up.
    Storage(&'static str),
    /// A block range outside the disk, or a buffer that is not a whole
    /// number of blocks.
    OutOfRange,
    /// A write outside the [`xhci::WriteWindow`] given (or for another
    /// disk): refused before anything was sent.
    NotWritable,
}

impl fmt::Display for UsbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UsbError::NoIommu => write!(f, "no enforcing IOMMU"),
            UsbError::NotSupported(w) => write!(f, "not supported: {w}"),
            UsbError::Mmio => write!(f, "register access refused"),
            UsbError::Dma => write!(f, "DMA memory"),
            UsbError::Timeout(w) => write!(f, "timeout: {w}"),
            UsbError::HostError => write!(f, "host controller error"),
            UsbError::Command(c) => write!(f, "command failed: {}", spec::completion_name(*c)),
            UsbError::Transfer(c) => write!(f, "transfer failed: {}", spec::completion_name(*c)),
            UsbError::BadDescriptor(w) => write!(f, "bad descriptor: {w}"),
            UsbError::Exhausted => write!(f, "out of slots"),
            UsbError::NoDevice => write!(f, "no such device"),
            UsbError::TooDeep => write!(f, "hub beyond the 5-tier route string"),
            UsbError::Scsi(s) => write!(f, "SCSI sense {:x}/{:02x}/{:02x}", s.key, s.asc, s.ascq),
            UsbError::Storage(w) => write!(f, "mass storage: {w}"),
            UsbError::OutOfRange => write!(f, "block range outside the disk"),
            UsbError::NotWritable => write!(f, "write outside the write window refused"),
        }
    }
}
