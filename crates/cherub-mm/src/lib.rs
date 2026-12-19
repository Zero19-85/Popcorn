//! Aetherion memory management (safe policy layer).
//!
//! * memory-map validation and accounting,
//! * the lock-free physical frame allocator ([`FrameAllocator`]), which also
//!   feeds seraph-frame's page-table, heap and stack code through `FrameSource`,
//! * the kernel heap policy ([`heap::Heap`]: slabs + page runs) behind
//!   `#[global_allocator]`.
//!
//! Ownership of physical memory, heap granules and all page-table writes stay
//! in seraph-frame; this crate decides *which* frames, *which* addresses and
//! *when* to grow or shrink.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

pub use seraph_frame::boot::{MemoryKind, MemoryRegion};
use seraph_frame::sync::InitOnce;

pub mod frame_alloc;
pub mod heap;

pub use frame_alloc::{BitmapAllocator, FrameAllocator};
pub use heap::{Heap, HeapStats};

static FRAMES: InitOnce<FrameAllocator> = InitOnce::new(FrameAllocator::empty());
static HEAP: InitOnce<Option<Heap>> = InitOnce::new(None);

/// Build the global frame allocator from seraph-frame's view of free RAM.
/// Call once, after boot; returns the allocator.
pub fn init() -> Result<&'static FrameAllocator, &'static str> {
    let words = seraph_frame::mem::max_pfn().div_ceil(64) as usize;
    // Allocate the bitmap first so its own frames are already owned when the
    // free ranges are read.
    let storage = seraph_frame::mem::boot_alloc_atomics(words).ok_or("no memory for the frame bitmap")?;
    let frames = FRAMES.init(|a| *a = FrameAllocator::new(storage)).ok_or("frame allocator initialised twice")?;
    seraph_frame::mem::for_each_free_range(|start, end| {
        frames.bitmap().add_free_range(start, end);
    });
    Ok(frames)
}

/// The global frame allocator, once [`init`] has run.
pub fn frames() -> Option<&'static FrameAllocator> {
    FRAMES.get()
}

/// Kernel heap pages come from the frame allocator and are mapped by the frame.
struct KernelPages;

impl heap::PageProvider for KernelPages {
    fn provide(&self, _arena: &seraph_frame::heap::Arena, page: u64) -> bool {
        let Some(frames) = frames() else { return false };
        let Some(frame) = frames.alloc(seraph_frame::addr::PageSize::Size4K) else { return false };
        match seraph_frame::heap::grow(page, frame) {
            Ok(()) => true,
            Err((_, frame)) => {
                frames.free(frame);
                false
            }
        }
    }

    fn retire(&self, _arena: &seraph_frame::heap::Arena, page: u64) -> bool {
        let (Some(frames), Ok(frame)) = (frames(), seraph_frame::heap::shrink(page)) else { return false };
        frames.free(frame);
        true
    }
}

static KERNEL_PAGES: KernelPages = KernelPages;

/// Heap address-space size: a quarter of free RAM, 4 MiB .. 64 GiB, in 2 MiB steps.
pub fn heap_capacity_pages(free_frames: u64) -> u64 {
    let max = seraph_frame::heap::MAX_HEAP_BYTES / heap::PAGE;
    (free_frames / 4 / 512 * 512).clamp(1024, max)
}

/// Frames user memory may never take (PUI-43): 1/32 of the usable RAM,
/// 8 MiB .. 256 MiB, so Ring-3 pages can never starve the kernel heap,
/// page tables or device queues. User page allocations are refused (`ENOMEM`)
/// once fewer frames than this are free.
pub fn user_reserve_frames(ram_bytes: u64) -> u64 {
    (ram_bytes / 32).clamp(8 << 20, 256 << 20) / PAGE_SIZE
}

/// Bring up the kernel heap (after paging is active) and register it as the
/// global allocator's policy. Pages are backed on demand.
pub fn init_heap() -> Result<&'static Heap, &'static str> {
    let frames = frames().ok_or("frame allocator not initialised")?;
    let pages = heap_capacity_pages(frames.bitmap().free_frames());
    let arena = seraph_frame::heap::init(pages).map_err(|_| "frame refused to set up the heap arena")?;
    let meta = seraph_frame::mem::boot_alloc_atomics(pages as usize * heap::META_WORDS_PER_PAGE)
        .ok_or("no memory for heap metadata")?;
    let in_use =
        seraph_frame::mem::boot_alloc_atomics(pages.div_ceil(64) as usize).ok_or("no memory for heap bitmap")?;
    // The arena bitmaps and this metadata were taken from frames the
    // allocator still lists as free: drop them so it never offers them.
    frames.reconcile();
    let policy = Heap::new(arena, &KERNEL_PAGES, meta, in_use).ok_or("heap metadata too small")?;
    let heap = HEAP.init(|h| *h = Some(policy)).and_then(Option::as_ref).ok_or("heap initialised twice")?;
    if !seraph_frame::heap::set_policy(heap) {
        return Err("heap policy already registered");
    }
    Ok(heap)
}

/// The kernel heap policy, once [`init_heap`] has run.
pub fn heap() -> Option<&'static Heap> {
    HEAP.get().and_then(Option::as_ref)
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

    /// RAM the system reports as its total (`MemTotal`, `sysinfo`'s
    /// `totalram`): the usable ranges, as Linux's `totalram_pages`. Holes,
    /// firmware and ACPI ranges, the kernel image and bootloader memory
    /// (not reclaimed) are not RAM the system can hand out, and the frame
    /// bitmap's span up to [`top_of_ram`](Self::top_of_ram) counts them.
    pub fn ram_total(&self) -> u64 {
        self.usable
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

    /// #37: a QEMU `-m 4G` q35 map (2 GiB below the PCI hole, 2 GiB above
    /// 4 GiB, firmware ranges between): the total is the usable RAM, never
    /// the span up to the top of RAM.
    #[test]
    fn ram_total_leaves_out_the_hole_below_4g() {
        let map = [
            r(0x0, 0xa0000, MemoryKind::Usable),
            r(0xf0000, 0x10000, MemoryKind::Reserved),
            r(0x100000, 0x7fe00000 - 0x100000, MemoryKind::Usable),
            r(0x7fe00000, 0x100000, MemoryKind::BootloaderReclaimable),
            r(0x7ff00000, 0x80000, MemoryKind::AcpiNvs),
            r(0x7ff80000, 0x80000, MemoryKind::Reserved),
            r(0xb0000000, 0x10000000, MemoryKind::Reserved), // ECAM
            r(0xfd000000, 0x300000, MemoryKind::Framebuffer),
            r(0x1_0000_0000, 0x8000_0000, MemoryKind::Usable),
        ];
        assert_eq!(validate(&map), Ok(()));
        let s = MemoryStats::from_map(&map);
        assert_eq!(s.top_of_ram, 0x1_8000_0000, "the bitmap spans 6 GiB");
        assert_eq!(s.ram_total(), 0xa0000 + 0x7fe00000 - 0x100000 + 0x8000_0000);
        assert!(s.ram_total() <= 4 << 30, "never more than the machine has");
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
    fn user_reserve_policy() {
        assert_eq!(user_reserve_frames(0), (8 << 20) / 4096, "8 MiB floor");
        assert_eq!(user_reserve_frames(4 << 30), (128 << 20) / 4096, "1/32 of 4 GiB");
        assert_eq!(user_reserve_frames(64 << 30), (256 << 20) / 4096, "256 MiB cap");
    }

    #[test]
    fn heap_capacity_policy() {
        assert_eq!(heap_capacity_pages(0), 1024, "4 MiB floor");
        assert_eq!(heap_capacity_pages(126_000), 31_232, "quarter of RAM, 2 MiB steps");
        assert_eq!(heap_capacity_pages(u64::MAX / 2), (64 << 30) / 4096, "64 GiB cap");
    }

    #[test]
    fn bytes_display() {
        assert_eq!(std::format!("{}", Bytes(512)), "512 B");
        assert_eq!(std::format!("{}", Bytes(1536)), "1.5 KiB");
        assert_eq!(std::format!("{}", Bytes(512 << 20)), "512.0 MiB");
    }
}
