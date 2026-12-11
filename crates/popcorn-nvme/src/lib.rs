//! Popcorn multi-queue NVMe driver (safe Rust only).
//!
//! The driver core ([`Controller`]) is written against two small traits,
//! [`Registers`] (BAR0 MMIO) and [`DmaMemory`] (pages a device may DMA to,
//! named by I/O virtual address), so it runs unchanged on hardware and
//! against a simulated controller in the host tests. [`hw`] binds it to the
//! frame:
//!
//! * the controller is found by class code 01/08/02 in the ECAM enumeration
//!   (`popcorn_hal::pci::find_class`) and its BAR0 is mapped through
//!   `pci::map_bar` (uncached; the MSI-X table and PBA are holes);
//! * before bus mastering is switched on, the function is attached to its
//!   own IOMMU domain (`popcorn_iommu::DmaSpace`); every queue, PRP list and
//!   bounce buffer is a page of that domain, so the controller can reach
//!   nothing else in RAM;
//! * completions raise MSI-X interrupts: entry 0 (admin queue) on CPU 0 and
//!   entry *q* (I/O queue *q*) on CPU `(q - 1) % cpus`, composed by the frame
//!   for vectors the driver allocated.
//!
//! Each I/O queue pair has its own lock, buffers and MSI-X vector, so CPUs
//! submit to their own queues in parallel. A command is submitted, then its
//! completion is reaped by polling the phase tag (the source of truth); the
//! queue's interrupt is counted per vector and CPU ([`irqstat`]).
//!
//! [`direct`] is the zero-copy path for bypass lanes: batches of commands
//! whose PRPs point straight into a caller's IOMMU-mapped region, one
//! doorbell per batch.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

mod controller;
pub mod direct;
pub mod hw;
pub mod irqstat;
mod queue;
#[cfg(test)]
mod sim;
pub mod spec;

pub use controller::{Config, Controller, ControllerInfo, NamespaceInfo, QueueStats};
pub use direct::{DirectIo, DirectOp, DirectRegion};

/// Page size the driver programs (CC.MPS = 0) and the unit of every DMA buffer.
pub const PAGE: usize = 4096;
/// Bounce-buffer pages per I/O queue: the largest single transfer is
/// `MAX_TRANSFER_PAGES * 4 KiB` (further capped by the controller's MDTS).
pub const MAX_TRANSFER_PAGES: usize = 16;
/// Entries per queue (each queue fits one page: 64 x 64-byte SQEs).
pub const MAX_QUEUE_DEPTH: u16 = 64;

/// BAR0 register access (bounds-checked by the implementation).
pub trait Registers {
    /// 32-bit read at byte offset `off`.
    fn read32(&self, off: u64) -> Option<u32>;
    /// 32-bit write; `false` if refused.
    fn write32(&self, off: u64, value: u32) -> bool;
    /// 64-bit read (as two 32-bit reads, low first, which every controller accepts).
    fn read64(&self, off: u64) -> Option<u64> {
        let lo = self.read32(off)?;
        let hi = self.read32(off + 4)?;
        Some(u64::from(lo) | (u64::from(hi) << 32))
    }
    /// 64-bit write (low dword first).
    fn write64(&self, off: u64, value: u64) -> bool {
        self.write32(off, value as u32) && self.write32(off + 4, (value >> 32) as u32)
    }
}

/// Memory the controller may DMA to, in 4 KiB pages named by I/O virtual
/// address. Contents are only ever copied in and out.
pub trait DmaMemory {
    /// A zeroed page the device may read and write; returns its IOVA.
    fn alloc_page(&mut self) -> Option<u64>;
    /// Give a page back (after the device is done with it).
    fn free_page(&mut self, iova: u64);
    /// Read the `u64` at byte `off` of page `iova`.
    fn read_u64(&self, iova: u64, off: u64) -> Option<u64>;
    /// Write the `u64` at byte `off` of page `iova`.
    fn write_u64(&self, iova: u64, off: u64, value: u64) -> bool;
    /// Copy out of page `iova` from byte `off`.
    fn read_bytes(&self, iova: u64, off: u64, out: &mut [u8]) -> bool;
    /// Copy into page `iova` at byte `off`.
    fn write_bytes(&self, iova: u64, off: u64, data: &[u8]) -> bool;
}

/// Routes MSI-X entries to CPUs (allocating vectors). Implemented by
/// [`hw::MsixRouter`]; [`NoInterrupts`] polls only.
pub trait InterruptRouter {
    /// Route MSI-X `entry` to `cpu`; returns the vector, or `None` if the
    /// entry stays unrouted (the queue is then polled without interrupts).
    fn route(&mut self, entry: u16, cpu: usize) -> Option<u8>;
    /// Undo every route.
    fn release(&mut self);
}

/// An [`InterruptRouter`] that routes nothing.
#[derive(Debug, Default)]
pub struct NoInterrupts;

impl InterruptRouter for NoInterrupts {
    fn route(&mut self, _entry: u16, _cpu: usize) -> Option<u8> {
        None
    }
    fn release(&mut self) {}
}

/// Driver failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvmeError {
    /// A register access was refused (BAR too small / hole).
    Mmio,
    /// No DMA page available, or a DMA page access failed.
    Dma,
    /// The controller did not respond in time (what we were waiting for).
    Timeout(&'static str),
    /// CSTS.CFS: the controller reported a fatal error.
    Fatal,
    /// The controller lacks something the driver needs.
    Unsupported(&'static str),
    /// A command completed with an error status.
    Status {
        /// Status code type.
        sct: u8,
        /// Status code.
        sc: u8,
    },
    /// A completion did not match the outstanding command.
    BadCompletion,
    /// No such (active) namespace.
    BadNamespace,
    /// Buffer length is not a whole number of blocks, or exceeds the transfer limit.
    BadLength,
    /// No such I/O queue.
    NoQueue,
    /// Bus mastering refused: no enforcing IOMMU covers the controller.
    NoIommu,
    /// The IOMMU refused the domain or attachment.
    Iommu(popcorn_iommu::DmaError),
    /// A PCI operation failed.
    Pci(popcorn_frame::pci::PciError),
}

impl NvmeError {
    /// Short description of a completion status.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Status { sct: 0, sc } => match sc {
                0x01 => "invalid command opcode",
                0x02 => "invalid field in command",
                0x04 => "data transfer error",
                0x06 => "internal error",
                0x0b => "invalid namespace or format",
                0x80 => "LBA out of range",
                0x81 => "capacity exceeded",
                _ => "generic command status",
            },
            Self::Status { sct: 1, sc } => match sc {
                0x00 => "completion queue invalid",
                0x01 => "invalid queue identifier",
                0x02 => "invalid queue size",
                0x08 => "invalid interrupt vector",
                _ => "command specific status",
            },
            Self::Status { sct: 2, .. } => "media or data integrity error",
            Self::Status { .. } => "vendor/path status",
            Self::Mmio => "register access refused",
            Self::Dma => "DMA memory unavailable",
            Self::Timeout(_) => "timeout",
            Self::Fatal => "controller fatal status",
            Self::Unsupported(_) => "unsupported controller",
            Self::BadCompletion => "mismatched completion",
            Self::BadNamespace => "no such namespace",
            Self::BadLength => "bad transfer length",
            Self::NoQueue => "no such queue",
            Self::NoIommu => "no enforcing IOMMU",
            Self::Iommu(_) => "IOMMU refused",
            Self::Pci(_) => "PCI error",
        }
    }
}
