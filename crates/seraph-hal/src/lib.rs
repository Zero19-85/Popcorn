//! Safe hardware-facing services for Aetherion. No `unsafe` permitted: all raw
//! access goes through `seraph-frame`.
//!
//! * `fbcon`/`font`: lock-free framebuffer text console;
//! * `acpi`: ACPI table parsers over the frame's validated copies;
//! * `topology`: CPUID cache/core topology and grouping;
//! * `time`: clock calibration policy (CPUID, TSC, ACPI PM timer, HPET);
//! * `hpet`: the HPET main counter (calibration fallback);
//! * `rtc`: CMOS wall-clock decoding (BCD/binary, 12/24 h, century);
//! * `inventory`: compact hardware-summary formatting (vendor names, PCI
//!   device kinds, pixel-format names);
//! * `pci`: PCI bus enumeration over the frame's ECAM access;
//! * `gpt`: GUID Partition Table validation (read-only) and boot-disk
//!   identification by GPT GUIDs;
//! * `hid`: hardware input sources (simulated under QEMU) and their TSC
//!   timestamping for signed input provenance.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod acpi;
pub mod datapart;
pub mod fat;
pub mod fbcon;
#[rustfmt::skip]
pub mod font;
pub mod gpt;
pub mod hid;
pub mod hpet;
pub mod inventory;
pub mod logpart;
pub mod pci;
pub mod rtc;
pub mod time;
pub mod topology;
