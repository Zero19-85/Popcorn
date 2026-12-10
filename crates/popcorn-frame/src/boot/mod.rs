//! Boot information handed from the bootloader to the kernel.
//!
//! All data is *copied* out of bootloader memory into frame-owned storage, so
//! it stays valid after bootloader-reclaimable memory is recycled by `mm`.

use core::cell::UnsafeCell;
use core::fmt;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::framebuffer::Framebuffer;

#[cfg(target_os = "none")]
pub(crate) mod limine;

/// Maximum number of memory-map entries retained.
pub const MAX_MEMORY_REGIONS: usize = 256;

/// Classification of a physical memory range (Limine memory map types).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryKind {
    /// Free RAM.
    Usable,
    /// Reserved by firmware or hardware.
    Reserved,
    /// ACPI tables; reclaimable once parsed.
    AcpiReclaimable,
    /// ACPI non-volatile storage; never reclaimable.
    AcpiNvs,
    /// Defective RAM.
    BadMemory,
    /// Bootloader structures (page tables, responses); reclaimable later.
    BootloaderReclaimable,
    /// The kernel image and loaded modules.
    KernelAndModules,
    /// The linear framebuffer.
    Framebuffer,
    /// A type this frame version does not know about.
    Unknown(u64),
}

impl MemoryKind {
    /// Short human-readable name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Usable => "usable",
            Self::Reserved => "reserved",
            Self::AcpiReclaimable => "acpi-reclaim",
            Self::AcpiNvs => "acpi-nvs",
            Self::BadMemory => "bad",
            Self::BootloaderReclaimable => "boot-reclaim",
            Self::KernelAndModules => "kernel",
            Self::Framebuffer => "framebuffer",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// A physical memory range `[base, base + len)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryRegion {
    /// Physical start address.
    pub base: u64,
    /// Length in bytes.
    pub len: u64,
    /// What the range is used for.
    pub kind: MemoryKind,
}

impl MemoryRegion {
    /// An empty placeholder region.
    pub const EMPTY: Self = Self { base: 0, len: 0, kind: MemoryKind::Reserved };

    /// Exclusive physical end address (saturating).
    pub const fn end(&self) -> u64 {
        self.base.saturating_add(self.len)
    }
}

const NAME_CAP: usize = 64;

/// Everything the frame learned from the bootloader.
pub struct BootInfo {
    pub(crate) hhdm_offset: u64,
    pub(crate) regions: [MemoryRegion; MAX_MEMORY_REGIONS],
    pub(crate) region_count: usize,
    pub(crate) regions_truncated: bool,
    pub(crate) framebuffer: Option<Framebuffer>,
    pub(crate) bootloader: [u8; NAME_CAP],
    pub(crate) bootloader_len: usize,
}

impl BootInfo {
    #[cfg_attr(not(target_os = "none"), allow(dead_code))]
    pub(crate) const fn empty() -> Self {
        Self {
            hhdm_offset: 0,
            regions: [MemoryRegion::EMPTY; MAX_MEMORY_REGIONS],
            region_count: 0,
            regions_truncated: false,
            framebuffer: None,
            bootloader: [0; NAME_CAP],
            bootloader_len: 0,
        }
    }

    /// Virtual offset of the Higher-Half Direct Map: physical address `p` is
    /// mapped at virtual `p + hhdm_offset`.
    pub fn hhdm_offset(&self) -> u64 {
        self.hhdm_offset
    }

    /// The physical memory map, sorted by base address (Limine guarantee).
    pub fn memory_map(&self) -> &[MemoryRegion] {
        &self.regions[..self.region_count]
    }

    /// `true` if the firmware map had more than [`MAX_MEMORY_REGIONS`] entries.
    pub fn memory_map_truncated(&self) -> bool {
        self.regions_truncated
    }

    /// The primary GOP linear framebuffer, if one was provided and is 32 bpp RGB.
    pub fn framebuffer(&self) -> Option<Framebuffer> {
        self.framebuffer
    }

    /// Bootloader name and version, e.g. `"Limine 8.7.0"`.
    pub fn bootloader(&self) -> &str {
        core::str::from_utf8(&self.bootloader[..self.bootloader_len]).unwrap_or("?")
    }

    #[cfg_attr(not(target_os = "none"), allow(dead_code))]
    pub(crate) fn push_bootloader_str(&mut self, s: &[u8]) {
        for &b in s {
            if self.bootloader_len == NAME_CAP {
                break;
            }
            // Keep the stored string valid UTF-8 (printable ASCII only).
            self.bootloader[self.bootloader_len] = if (0x20..0x7f).contains(&b) { b } else { b'?' };
            self.bootloader_len += 1;
        }
    }
}

impl fmt::Debug for BootInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootInfo")
            .field("bootloader", &self.bootloader())
            .field("hhdm_offset", &format_args!("{:#x}", self.hhdm_offset))
            .field("regions", &self.region_count)
            .field("framebuffer", &self.framebuffer)
            .finish()
    }
}

/// Write-once global slot for [`BootInfo`].
struct BootSlot {
    claimed: AtomicBool,
    ready: AtomicBool,
    info: UnsafeCell<MaybeUninit<BootInfo>>,
}

// SAFETY: `info` is written exactly once by the thread that wins the `claimed`
// swap, before `ready` is published with Release ordering; afterwards it is
// only ever read through shared references obtained after an Acquire load of
// `ready`. There is therefore never a concurrent write and read.
unsafe impl Sync for BootSlot {}

static BOOT: BootSlot = BootSlot {
    claimed: AtomicBool::new(false),
    ready: AtomicBool::new(false),
    info: UnsafeCell::new(MaybeUninit::uninit()),
};

/// Publish boot info. Fails if called more than once.
#[cfg_attr(not(target_os = "none"), allow(dead_code))]
pub(crate) fn publish(info: BootInfo) -> Result<&'static BootInfo, &'static str> {
    if BOOT.claimed.swap(true, Ordering::AcqRel) {
        return Err("boot info published twice");
    }
    // SAFETY: we won the `claimed` swap, so no other writer exists, and no
    // reader can hold a reference because `ready` is still false.
    let slot = unsafe { &mut *BOOT.info.get() };
    let info: &'static BootInfo = slot.write(info);
    BOOT.ready.store(true, Ordering::Release);
    Ok(info)
}

/// Boot info, once the frame has published it (always true inside the kernel
/// entry function and anything it calls).
pub fn info() -> Option<&'static BootInfo> {
    if !BOOT.ready.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: `ready` is only set after the value was fully initialised, and it
    // is never written again (see `publish`).
    Some(unsafe { (*BOOT.info.get()).assume_init_ref() })
}
