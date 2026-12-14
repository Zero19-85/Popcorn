//! # seraph-hv
//!
//! Aetherion's Type-1 hypervisor, in safe Rust.
//!
//! * [`mem`]: a guest's physical address space: RAM regions (r--, rw- or
//!   r-x, **never rwx**) below 4 GiB, never overlapping, never in the MSI
//!   window, plus trap-and-forward MMIO windows. The nested page tables
//!   (AMD NPT / Intel EPT) are planned from it ([`mem::GuestMemory::nested_plan`]),
//!   so a guest reaches exactly its own pages.
//! * [`x86`]: a deterministic interpreter for a 32-bit protected-mode subset
//!   of x86. It is the emulated vCPU ([`vcpu::Emulated`]) *and* the exit
//!   handler: every backend stops at the trapping instruction and
//!   [`vm::Vm::handle_vmexit`] decodes and emulates it (port I/O, MMIO
//!   forwarding, `CPUID`, hypercalls), checking the decoded instruction
//!   against what the hardware reported.
//! * [`exit`]: backend-neutral exit reasons decoded from AMD-V `#VMEXIT`
//!   codes and Intel VT-x exit reasons.
//! * [`vm`]: the `Vm` / vCPU lifecycle (create, map guest RAM, run,
//!   handle VM-exits, destroy) over a [`vcpu::VcpuBackend`], and VFIO-style
//!   passthrough: a PCIe function behind its *own* IOMMU domain that maps
//!   only the guest's RAM (IOVA = guest physical address; read-only regions
//!   read-only to the device), refused without an enforcing IOMMU, bus
//!   mastering only after the domain is attached, BAR accesses forwarded.
//! * [`hw`]: the frame binding: the SVM backend (`frame::svm`: VMCB, nested
//!   paging, `VMRUN`) and the IOMMU-confined PCIe function
//!   (`frame::iommu::Domain`, `frame::pci`).
//! * [`service`]: the capability-gated `hv.create` / `hv.run` /
//!   `hv.destroy` intents and the VM table.
//! * [`guest`]: a tiny assembler for guest programs and the sample guests
//!   the tests and self-tests run.
//!
//! All hardware access (VMRUN, VMCBs, nested tables, IOMMU tables, BARs)
//! stays in `seraph-frame`; this crate is `forbid(unsafe_code)`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod exit;
pub mod guest;
pub mod hw;
pub mod mem;
pub mod service;
pub mod vcpu;
pub mod vm;
pub mod x86;

#[cfg(test)]
mod tests;

use core::sync::atomic::AtomicU64;

/// Guest page size.
pub const PAGE: u64 = 4096;
/// Highest guest physical address (exclusive): guests are 32-bit.
pub const GPA_LIMIT: u64 = 1 << 32;
/// Guest physical addresses that may never hold RAM: the MSI window (a
/// device DMA there would be an interrupt, not a memory write).
pub const GPA_RESERVED: (u64, u64) = (0xFEE0_0000, 0xFF00_0000);
/// Where `hv.create` loads guest code (one r-x page; entry point).
pub const CODE_GPA: u64 = 0x10_0000;
/// Where `hv.create` puts guest data (rw-; the stack grows down from its end).
pub const DATA_GPA: u64 = 0x20_0000;
/// Where a passthrough device's BAR window appears (trap-and-forward).
pub const MMIO_GPA: u64 = 0xC000_0000;
/// Size of the BAR window a guest sees.
pub const MMIO_LEN: u64 = 0x1000;
/// Most data pages one VM gets.
pub const MAX_DATA_PAGES: u64 = 256;
/// Most bytes of guest code (one page).
pub const MAX_CODE_BYTES: usize = PAGE as usize;

/// Memory that backs a guest RAM region: whole pages of 64-bit words (the
/// frame's `SharedMemory`, or a vector in host tests).
pub trait Backing {
    /// Pages.
    fn pages(&self) -> usize;
    /// The words, `pages() * 512` of them.
    fn words(&self) -> &[AtomicU64];
}

/// Hypervisor failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HvError {
    /// No usable virtualization hardware for this backend.
    Unsupported,
    /// Out of memory or frames.
    NoMemory,
    /// A region or window is unaligned, too large, overlapping, above 4 GiB
    /// or in the reserved MSI window.
    BadLayout,
    /// Passthrough refused: no enforcing IOMMU guards the device.
    NoIommu,
    /// The device is already assigned (or the VM already has one).
    Busy,
    /// The IOMMU or the device refused an operation.
    Device,
}

impl HvError {
    /// Positive errno for the bus.
    pub fn errno(self) -> i64 {
        match self {
            HvError::Unsupported => 95, // EOPNOTSUPP
            HvError::NoMemory => 12,    // ENOMEM
            HvError::BadLayout => 22,   // EINVAL
            HvError::NoIommu => 1,      // EPERM
            HvError::Busy => 16,        // EBUSY
            HvError::Device => 5,       // EIO
        }
    }
}
