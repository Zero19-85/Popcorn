//! Boot information handed from the bootloader to the kernel.
//!
//! All data is *copied* out of bootloader memory into frame-owned storage, so
//! it stays valid after bootloader-reclaimable memory is recycled by `mm`.

use core::cell::UnsafeCell;
use core::fmt;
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

/// Most boot modules recorded (`module_path:` entries in `limine.conf`).
pub const MAX_MODULES: usize = 8;
/// Longest module path kept (longer paths are cut).
const MODULE_PATH_CAP: usize = 128;

/// A file the bootloader loaded next to the kernel (`module_path:` in
/// `limine.conf`), e.g. a root volume image.
///
/// Its bytes stay where the bootloader put them: a range of
/// [`MemoryKind::KernelAndModules`] memory, mapped read-only in the HHDM and
/// never handed out as RAM. Safe code reads them only by copy
/// ([`Module::read`]); nothing can write them.
#[derive(Clone, Copy)]
pub struct Module {
    /// Physical start.
    pa: u64,
    /// Its HHDM address (`hhdm + pa`).
    va: u64,
    len: u64,
    path: [u8; MODULE_PATH_CAP],
    path_len: usize,
}

impl Module {
    #[cfg_attr(not(target_os = "none"), allow(dead_code))]
    const EMPTY: Self = Self { pa: 0, va: 0, len: 0, path: [0; MODULE_PATH_CAP], path_len: 0 };

    /// A module at physical `[pa, pa + len)`, or `None` unless that range is
    /// non-empty and covered, without gaps, by `KernelAndModules` regions of
    /// `regions` (so it is mapped read-only in the HHDM and is never RAM
    /// that the frame hands out).
    #[cfg_attr(not(target_os = "none"), allow(dead_code))]
    pub(crate) fn new(regions: &[MemoryRegion], hhdm: u64, pa: u64, len: u64, path: &[u8]) -> Option<Self> {
        let end = pa.checked_add(len)?;
        hhdm.checked_add(end)?;
        if len == 0 {
            return None;
        }
        let mut at = pa;
        while at < end {
            let r = regions.iter().find(|r| r.base <= at && at < r.end())?;
            if r.kind != MemoryKind::KernelAndModules {
                return None;
            }
            at = r.end();
        }
        let mut m = Self { pa, va: hhdm + pa, len, ..Self::EMPTY };
        for &b in path.iter().take(MODULE_PATH_CAP) {
            // Printable ASCII only, so `path()` is always valid UTF-8.
            m.path[m.path_len] = if (0x20..0x7f).contains(&b) { b } else { b'?' };
            m.path_len += 1;
        }
        Some(m)
    }

    /// The path it was loaded from, as the bootloader reports it (e.g.
    /// `/boot/rootfs.img`).
    pub fn path(&self) -> &str {
        core::str::from_utf8(&self.path[..self.path_len]).unwrap_or("?")
    }

    /// Size in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Never true: empty modules are not recorded.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Physical start address (for logs).
    pub fn phys(&self) -> u64 {
        self.pa
    }

    /// Copy the `out.len()` bytes at `offset` into `out`. `false` (and
    /// nothing copied) if that range is not inside the module.
    pub fn read(&self, offset: u64, out: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(out.len() as u64) else { return false };
        if end > self.len {
            return false;
        }
        if out.is_empty() {
            return true;
        }
        #[cfg(target_os = "none")]
        {
            // SAFETY: `new` checked that `[pa, pa + len)` lies in
            // KernelAndModules regions, which `paging` maps read-only in the
            // HHDM at `va` and `mem` never hands out, so the source is mapped,
            // initialised and never written while the kernel runs; `end <=
            // len` keeps the copy inside it; `out` is a distinct, writable
            // buffer of exactly the copied length.
            unsafe {
                core::ptr::copy_nonoverlapping((self.va + offset) as *const u8, out.as_mut_ptr(), out.len());
            }
            true
        }
        #[cfg(not(target_os = "none"))]
        {
            // Host builds never record a module (no bootloader).
            let _ = self.va;
            false
        }
    }
}

impl fmt::Debug for Module {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Module")
            .field("path", &self.path())
            .field("phys", &format_args!("{:#x}", self.pa))
            .field("len", &self.len)
            .finish()
    }
}

/// The kind of medium the bootloader read the kernel from (Limine's
/// `media_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaKind {
    /// A disk (USB stick, NVMe, SATA): partition and GPT GUIDs are given.
    Generic,
    /// A CD/DVD (the ISO).
    Optical,
    /// Network boot.
    Tftp,
    /// A value this frame does not know.
    Unknown(u32),
}

impl MediaKind {
    /// Short name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Generic => "disk",
            Self::Optical => "optical",
            Self::Tftp => "tftp",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Where the bootloader found the kernel file: the medium, the partition
/// and, on a GPT disk, its disk and partition GUIDs (GPT on-disk byte
/// order, all zero when unknown). Copied out of bootloader memory.
///
/// These name the boot disk, so policy can tell it apart from every other
/// disk by its partition table alone (`seraph_hal::gpt::find_boot_disk`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootMedium {
    /// The medium.
    pub kind: MediaKind,
    /// 1-based partition number; 0 = the whole medium (no partition).
    pub partition: u32,
    /// MBR disk signature (0 if none or a GPT disk).
    pub mbr_disk_id: u32,
    /// GPT disk GUID.
    pub gpt_disk: [u8; 16],
    /// GPT unique partition GUID of the partition holding the kernel.
    pub gpt_part: [u8; 16],
    /// Filesystem UUID of that partition, if its filesystem has one.
    pub fs_uuid: [u8; 16],
}

/// Everything the frame learned from the bootloader.
pub struct BootInfo {
    pub(crate) hhdm_offset: u64,
    pub(crate) regions: [MemoryRegion; MAX_MEMORY_REGIONS],
    pub(crate) region_count: usize,
    pub(crate) regions_truncated: bool,
    pub(crate) framebuffer: Option<Framebuffer>,
    pub(crate) bootloader: [u8; NAME_CAP],
    pub(crate) bootloader_len: usize,
    pub(crate) modules: [Module; MAX_MODULES],
    pub(crate) module_count: usize,
    /// Modules the bootloader reported but the frame refused (outside
    /// KernelAndModules memory, empty, or beyond [`MAX_MODULES`]).
    pub(crate) modules_refused: usize,
    pub(crate) boot_medium: Option<BootMedium>,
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
            modules: [Module::EMPTY; MAX_MODULES],
            module_count: 0,
            modules_refused: 0,
            boot_medium: None,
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

    /// Files loaded next to the kernel (`module_path:`), in `limine.conf`
    /// order.
    pub fn modules(&self) -> &[Module] {
        &self.modules[..self.module_count]
    }

    /// Modules reported by the bootloader but refused (see [`Module`]).
    pub fn modules_refused(&self) -> usize {
        self.modules_refused
    }

    /// Where the kernel file was loaded from, if the bootloader said.
    pub fn boot_medium(&self) -> Option<BootMedium> {
        self.boot_medium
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
            .field("modules", &self.modules())
            .field("boot_medium", &self.boot_medium)
            .finish()
    }
}

/// Write-once global slot for [`BootInfo`]. It starts as
/// [`BootInfo::empty`] and is filled in place: a `BootInfo` (the memory map
/// alone is 6 KiB) is never built on the boot stack and copied.
struct BootSlot {
    claimed: AtomicBool,
    ready: AtomicBool,
    info: UnsafeCell<BootInfo>,
}

// SAFETY: `info` is mutated only by the thread that wins the `claimed` swap,
// before `ready` is published with Release ordering; afterwards it is only
// ever read through shared references obtained after an Acquire load of
// `ready`. There is therefore never a concurrent write and read.
unsafe impl Sync for BootSlot {}

static BOOT: BootSlot = BootSlot {
    claimed: AtomicBool::new(false),
    ready: AtomicBool::new(false),
    info: UnsafeCell::new(BootInfo::empty()),
};

/// Fill the boot info in place with `fill` and publish it. Fails if called
/// more than once, or with `fill`'s error (the info then stays unpublished).
#[cfg_attr(not(target_os = "none"), allow(dead_code))]
pub(crate) fn publish(
    fill: impl FnOnce(&mut BootInfo) -> Result<(), &'static str>,
) -> Result<&'static BootInfo, &'static str> {
    if BOOT.claimed.swap(true, Ordering::AcqRel) {
        return Err("boot info published twice");
    }
    // SAFETY: we won the `claimed` swap, so no other writer exists, and no
    // reader can hold a reference because `ready` is still false (and stays
    // false if `fill` fails).
    let slot = unsafe { &mut *BOOT.info.get() };
    fill(slot)?;
    BOOT.ready.store(true, Ordering::Release);
    Ok(slot)
}

/// Boot info, once the frame has published it (always true inside the kernel
/// entry function and anything it calls).
pub fn info() -> Option<&'static BootInfo> {
    if !BOOT.ready.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: `ready` is only set after the value was filled, and it is never
    // written again (see `publish`).
    Some(unsafe { &*BOOT.info.get() })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HHDM: u64 = 0xffff_8000_0000_0000;

    fn map() -> [MemoryRegion; 4] {
        [
            MemoryRegion { base: 0x10_0000, len: 0x70_0000, kind: MemoryKind::Usable },
            MemoryRegion { base: 0x80_0000, len: 0x20_0000, kind: MemoryKind::KernelAndModules },
            MemoryRegion { base: 0xa0_0000, len: 0x40_0000, kind: MemoryKind::KernelAndModules },
            MemoryRegion { base: 0xe0_0000, len: 0x10_0000, kind: MemoryKind::BootloaderReclaimable },
        ]
    }

    #[test]
    fn modules_must_lie_in_kernel_and_modules_memory() {
        let map = map();
        let m = Module::new(&map, HHDM, 0x90_0000, 0x20_0000, b"/boot/rootfs.img").expect("spans two regions");
        assert_eq!((m.phys(), m.len(), m.path()), (0x90_0000, 0x20_0000, "/boot/rootfs.img"));
        assert!(!m.is_empty());
        assert!(Module::new(&map, HHDM, 0x80_0000, 0x60_0000, b"x").is_some(), "exactly both regions");
        assert!(Module::new(&map, HHDM, 0x80_0000, 0x60_0001, b"x").is_none(), "one byte into bootloader memory");
        assert!(Module::new(&map, HHDM, 0x7f_f000, 0x2000, b"x").is_none(), "starts in usable RAM");
        assert!(Module::new(&map, HHDM, 0x80_0000, 0, b"x").is_none(), "empty");
        assert!(Module::new(&map, HHDM, 0x200_0000, 0x1000, b"x").is_none(), "outside the map");
        assert!(Module::new(&map, HHDM, u64::MAX - 0xfff, 0x2000, b"x").is_none(), "wraps");
        assert!(Module::new(&map, u64::MAX - 0x10_0000, 0x80_0000, 0x1000, b"x").is_none(), "HHDM address wraps");
        let odd = Module::new(&map, HHDM, 0x80_0000, 0x1000, b"/a\x01\xffb").expect("module");
        assert_eq!(odd.path(), "/a??b", "non-printable bytes replaced");
        let long = [b'a'; 300];
        assert_eq!(Module::new(&map, HHDM, 0x80_0000, 0x1000, &long).expect("module").path().len(), MODULE_PATH_CAP);
        // Bounds of a read (host builds copy nothing, but refuse the same).
        let mut buf = [0u8; 16];
        assert!(!m.read(0x20_0000 - 8, &mut buf), "past the end");
        assert!(!m.read(u64::MAX - 4, &mut buf), "offset overflow");
        assert!(m.read(0x20_0000, &mut []), "empty read at the end");
    }
}
