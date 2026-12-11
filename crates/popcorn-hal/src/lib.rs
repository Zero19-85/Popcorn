//! Safe hardware-facing services for Popcorn. No `unsafe` permitted: all raw
//! access goes through `popcorn-frame`.
//!
//! * `fbcon`/`font`: lock-free framebuffer text console;
//! * `acpi`: ACPI table parsers over the frame's validated copies;
//! * `topology`: CPUID cache/core topology and grouping;
//! * `time`: clock calibration policy (CPUID, TSC, ACPI PM timer);
//! * `pci`: PCI bus enumeration over the frame's ECAM access.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod acpi;
pub mod fbcon;
#[rustfmt::skip]
pub mod font;
pub mod pci;
pub mod time;
pub mod topology;
