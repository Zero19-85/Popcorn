//! Popcorn memory management (safe policy layer).
//!
//! * memory-map validation and accounting,
//! * the lock-free physical frame allocator ([`FrameAllocator`]), which also
//!   feeds popcorn-frame's page-table code through `FrameSource`.
//!
//! Ownership of physical memory and all page-table writes stay in
//! popcorn-frame; this crate decides *which* frames and *where*.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

pub use popcorn_frame::boot::{MemoryKind, MemoryRegion};
use popcorn_frame::sync::InitOnce;

pub mod frame_alloc;

pub use frame_alloc::{BitmapAllocator, FrameAllocator};

static FRAMES: InitOnce<FrameAllocator> = InitOnce::new(FrameAllocator::empty());

/// Build the global frame allocator from popcorn-frame's view of free RAM.
/// Call once, after boot; returns the allocator.
pub fn init() -> Result<&'static FrameAllocator, &'static str> {
    let words = popcorn_frame::mem::max_pfn().div_ceil(64) as usize;
    // Allocate the bitmap first so its own frames are already owned when the
    // free ranges are read.
    let storage = popcorn_frame::mem::boot_alloc_atomics(words).ok_or("no memory for the frame bitmap")?;
    let frames = FRAMES.init(|a| *a = FrameAllocator::new(storage)).ok_or("frame allocator initialised twice")?;
    popcorn_frame::mem::for_each_free_range(|start, end| {
        frames.bitmap().add_free_range(start, end);
    });
    Ok(frames)
}

/// The global frame allocator, once [`init`] has run.
pub fn frames() -> Option<&'static FrameAllocator> {
    FRAMES.get()
}

/// Base page size.
pub const PAGE_SIZE: u64 = 4096;

/// Byte totals per memory category.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryStats {
    /// Free RAM available now.
    pub usable: u64,
    /// Bootloader memory that becomes usable once boot data is no longer needed.
    pub bootloader_reclaimable: u64,
    /// ACPI tables, reclaimable after parsing.
    pub acpi_reclaimable: u64,
    /// Kernel image and modules.
    pub kernel: u64,
    /// Framebuffer memory.
    pub framebuffer: u64,
    /// Reserved, ACPI NVS, bad and unknown ranges.
    pub reserved: u64,
    /// Exclusive end of the highest usable or reclaimable range.
    pub top_of_ram: u64,
    /// Number of map entries.
    pub regions: usize,
}

impl MemoryStats {
    /// Tally a memory map.
    pub fn from_map(map: &[MemoryRegion]) -> Self {
        let mut s = Self { regions: map.len(), ..Self::default() };
        for r in map {
            let bucket = match r.kind {
                MemoryKind::Usable => &mut s.usable,
                MemoryKind::BootloaderReclaimable => &mut s.bootloader_reclaimable,
                MemoryKind::AcpiReclaimable => &mut s.acpi_reclaimable,
                MemoryKind::KernelAndModules => &mut s.kernel,
                MemoryKind::Framebuffer => &mut s.framebuffer,
                MemoryKind::Reserved | MemoryKind::AcpiNvs | MemoryKind::BadMemory | MemoryKind::Unknown(_) => {
                    &mut s.reserved
                }
            };
            *bucket = bucket.saturating_add(r.len);
            if matches!(r.kind, MemoryKind::Usable | MemoryKind::BootloaderReclaimable) {
                s.top_of_ram = s.top_of_ram.max(r.end());
            }
        }
        s
    }

    /// RAM the kernel can eventually own: usable + all reclaimable kinds.
    pub fn eventually_usable(&self) -> u64 {
        self.usable.saturating_add(self.bootloader_reclaimable).saturating_add(self.acpi_reclaimable)
    }
}

/// A violated memory-map invariant (Limine protocol guarantees).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// Entry `index` starts below entry `index - 1`.
    Unsorted { index: usize },
    /// A usable/reclaimable entry at `index` overlaps its predecessor.
    Overlap { index: usize },
    /// A usable/reclaimable entry at `index` is not page-aligned.
    Misaligned { index: usize },
}

fn is_allocatable(kind: MemoryKind) -> bool {
    matches!(kind, MemoryKind::Usable | MemoryKind::BootloaderReclaimable)
}

/// Check the invariants the physical allocator will rely on: sorted by base;
/// usable and bootloader-reclaimable entries page-aligned and non-overlapping.
pub fn validate(map: &[MemoryRegion]) -> Result<(), MapError> {
    for (index, r) in map.iter().enumerate() {
        if is_allocatable(r.kind) && (r.base % PAGE_SIZE != 0 || r.len % PAGE_SIZE != 0) {
            return Err(MapError::Misaligned { index });
        }
        if let Some(prev) = index.checked_sub(1).map(|i| &map[i]) {
            if r.base < prev.base {
                return Err(MapError::Unsorted { index });
            }
            if (is_allocatable(r.kind) || is_allocatable(prev.kind)) && r.base < prev.end() {
                return Err(MapError::Overlap { index });
            }
        }
    }
    Ok(())
}

/// Human-readable byte count (binary units, one decimal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bytes(pub u64);

impl fmt::Display for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
        let mut unit = 0;
        let mut scale: u64 = 1;
        while unit + 1 < UNITS.len() && self.0 / scale >= 1024 {
            scale *= 1024;
            unit += 1;
        }
        if unit == 0 {
            return write!(f, "{} B", self.0);
        }
        let tenths = (u128::from(self.0) * 10 / u128::from(scale)) as u64;
        write!(f, "{}.{} {}", tenths / 10, tenths % 10, UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn r(base: u64, len: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion { base, len, kind }
    }

    #[test]
    fn stats_and_validation() {
        let map = [
            r(0x0, 0x9f000, MemoryKind::Usable),
            r(0x9f000, 0x1000, MemoryKind::Reserved),
            r(0x100000, 0x7f00000, MemoryKind::Usable),
            r(0x8000000, 0x10000, MemoryKind::BootloaderReclaimable),
            r(0x8010000, 0x200000, MemoryKind::KernelAndModules),
            r(0xfd000000, 0x300000, MemoryKind::Framebuffer),
        ];
        assert_eq!(validate(&map), Ok(()));
        let s = MemoryStats::from_map(&map);
        assert_eq!(s.usable, 0x9f000 + 0x7f00000);
        assert_eq!(s.top_of_ram, 0x8010000);
        assert_eq!(s.regions, 6);
    }

    #[test]
    fn rejects_bad_maps() {
        let misaligned = [r(0x1001, 0x1000, MemoryKind::Usable)];
        assert_eq!(validate(&misaligned), Err(MapError::Misaligned { index: 0 }));
        let overlap = [r(0, 0x2000, MemoryKind::Usable), r(0x1000, 0x1000, MemoryKind::Reserved)];
        assert_eq!(validate(&overlap), Err(MapError::Overlap { index: 1 }));
        let unsorted = [r(0x2000, 0x10, MemoryKind::Reserved), r(0x1000, 0x10, MemoryKind::Reserved)];
        assert_eq!(validate(&unsorted), Err(MapError::Unsorted { index: 1 }));
    }

    #[test]
    fn bytes_display() {
        assert_eq!(std::format!("{}", Bytes(512)), "512 B");
        assert_eq!(std::format!("{}", Bytes(1536)), "1.5 KiB");
        assert_eq!(std::format!("{}", Bytes(512 << 20)), "512.0 MiB");
    }
}
