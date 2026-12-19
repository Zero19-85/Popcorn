//! # seraph-frame
//!
//! The *frame* of the Aetherion framekernel: the **only** crate in the workspace
//! that may contain `unsafe` code. Everything that touches raw hardware or CPU
//! state (boot protocol structures, port I/O, control instructions, MMIO
//! mappings) lives here and is exported through **safe, sound** APIs.
//!
//! Every other crate compiles with `#![forbid(unsafe_code)]`. If a service
//! needs a new hardware capability, the primitive is added here, kept as small
//! as possible, and given a safe interface whose soundness does not depend on
//! the caller's behaviour.
//!
//! Rules for code in this crate (enforced by lints and review):
//! * every `unsafe` block carries a `// SAFETY:` comment;
//! * every `unsafe fn` documents its contract under `# Safety`;
//! * no `unsafe fn` is exported unless unavoidable; prefer safe wrappers.

#![cfg_attr(not(test), no_std)]
// Boot-only code paths are compiled out on the host (unit tests).
#![cfg_attr(not(target_os = "none"), allow(dead_code))]
// `allow_internal_unsafe` powers `entry_point!` (see below). It is an internal
// compiler feature; we accept that deliberately and pin the toolchain.
#![allow(internal_features)]
#![feature(allow_internal_unsafe)]

extern crate alloc;

pub mod acpi;
pub mod addr;
pub mod apic;
pub mod boot;
pub mod cpu;
pub mod framebuffer;
pub mod gdt;
pub mod heap;
pub mod hpet;
pub mod idt;
pub mod ioapic;
pub mod iommu;
pub mod irq;
pub mod mem;
pub mod mmio;
pub mod paging;
pub mod pci;
pub mod pmtimer;
mod port;
pub mod power;
pub mod pte;
pub mod rtc;
pub mod seg;
#[cfg(feature = "selftest")]
pub mod selftest;
pub mod serial;
pub mod shm;
pub mod signal;
pub mod smp;
pub mod stack;
pub mod svm;
pub mod sync;
pub mod task;
pub mod tpm;
pub mod trap;
pub mod user;
pub mod virtio;
pub mod vmx;

#[cfg(target_os = "none")]
mod entry;

pub use boot::BootInfo;

/// Declare the kernel's entry function.
///
/// The frame owns the real ELF entry point (`_start`). After it has parsed the
/// Limine responses it calls the function registered here exactly once:
///
/// ```ignore
/// seraph_frame::entry_point!(kmain);
/// fn kmain(boot: &'static seraph_frame::BootInfo) -> ! { /* ... */ }
/// ```
///
/// The symbol export needs an unsafe attribute; `allow_internal_unsafe` lets
/// this one audited expansion compile inside crates that
/// `#![forbid(unsafe_code)]`. This macro is the only sanctioned use of that
/// mechanism in the workspace.
#[macro_export]
#[allow_internal_unsafe]
macro_rules! entry_point {
    ($main:path) => {
        const _: () = {
            #[doc(hidden)]
            #[unsafe(export_name = "__aetherion_kernel_main")]
            extern "Rust" fn __aetherion_kernel_main(boot: &'static $crate::boot::BootInfo) -> ! {
                let main: fn(&'static $crate::boot::BootInfo) -> ! = $main;
                main(boot)
            }
        };
    };
}
