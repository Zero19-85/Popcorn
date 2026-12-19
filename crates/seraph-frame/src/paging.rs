//! 4-level and 5-level (LA57) page tables over the HHDM.
//!
//! * [`init_kernel_space`] builds Aetherion's own kernel root: the kernel image
//!   with W^X per section (guard pages left unmapped), the HHDM with huge
//!   pages, and the framebuffer write-combining; then programs PAT, EFER.NXE
//!   and CR0.WP and switches CR3.
//! * The only safe way to create further mappings is [`map_frame`]: an owned
//!   [`PhysFrame`] into the dynamic window (one top-level slot), never
//!   executable. [`unmap`] consumes the [`KernelMapping`] and gives the frame
//!   back, so a mapping can never outlive its handle or alias a page table.
//!   Window addresses are recycled, and page tables that become empty are
//!   freed (except those hanging directly off the root, see below).
//! * Two more frame-managed regions get their own top-level slots: the kernel
//!   heap ([`HEAP_SLOT`], grown by `frame::heap`) and kernel thread stacks
//!   ([`STACK_SLOT`], `frame::stack::KernelStack`). Both are rw- NX only.
//! * [`AddressSpace`]: per-process roots sharing the kernel half. Every
//!   kernel top-level entry is created by [`init_kernel_space`] and frozen
//!   afterwards, so copies of the kernel half never go stale.
//!
//! Page-table frames come from the [`FrameSource`] registered at init
//! (cherub-mm's allocator); they become frame-owned on use and go back to it
//! when freed.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::fmt;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::addr::{PageSize, PagingMode, best_page_size, table_index};
use crate::cpu;
use crate::mem::{self, PhysFrame};
use crate::pte::{self, CacheMode, PageFlags, bits};
use crate::sync::SpinLock;

/// Supplies physical frames (e.g. `cherub_mm::FrameAllocator`). Registered
/// once by [`init_kernel_space`]; the frame uses it for page tables, heap
/// pages and thread stacks, and gives frames back through it.
pub trait FrameSource: Sync {
    /// Allocate a block of `size`.
    fn allocate_frame(&self, size: PageSize) -> Option<PhysFrame>;
    /// Take back a block the frame no longer needs.
    fn release_frame(&self, frame: PhysFrame);
}

/// Mapping failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// Virtual address is not canonical for the active paging mode.
    NotCanonical,
    /// The top page of the user half ([`user_top`]..[`user_limit`]) is
    /// never mapped.
    Reserved,
    /// Address not aligned to the page size.
    Misaligned,
    /// A leaf (or table) already occupies the slot.
    AlreadyMapped,
    /// A huge page sits where a table is needed (or vice versa).
    HugePageConflict,
    /// Nothing mapped at that address.
    NotMapped,
    /// The frame source is empty.
    OutOfFrames,
    /// The dynamic window has no room left.
    WindowExhausted,
    /// Aetherion's page tables are not active yet.
    NotActive,
    /// `init_kernel_space` already ran.
    AlreadyActive,
    /// Unsupported configuration.
    Unsupported(&'static str),
}

/// Top-level slot reserved for dynamic kernel mappings (in both modes:
/// 4-level `0xffff_e000_0000_0000`, 5-level `0xffc0_0000_0000_0000`).
pub const WINDOW_SLOT: usize = 448;
/// Top-level slot of the kernel heap.
pub const HEAP_SLOT: usize = 449;
/// Top-level slot of kernel thread stacks.
pub const STACK_SLOT: usize = 450;

/// Window layout (offsets inside [`WINDOW_SLOT`]): one sub-area per page size,
/// each a recycled array of naturally aligned slots.
const WINDOW_AREAS: [(PageSize, u64, usize); 3] = [
    (PageSize::Size4K, 0, 1 << 18),        // 1 GiB of 4 KiB slots
    (PageSize::Size2M, 64 << 30, 1 << 15), // 64 GiB of 2 MiB slots
    (PageSize::Size1G, 128 << 30, 64),     // 64 GiB of 1 GiB slots
];
/// Shared-memory regions (`shm::SharedMemory`): 2 MiB VA slots (up to 512
/// pages each), recycled. 32 GiB starting right after the 4 KiB area.
const SHM_AREA: (u64, usize) = (1 << 30, 1 << 14);
/// VA span of one shared-memory slot.
pub(crate) const SHM_SLOT_BYTES: u64 = 2 << 20;
/// Most pages in one shared-memory region.
pub const MAX_SHARED_PAGES: usize = (SHM_SLOT_BYTES / 4096) as usize;
/// Frame-internal MMIO mappings (uncached, never recycled): 64 GiB.
const MMIO_AREA: (u64, u64) = (192 << 30, 256 << 30);
/// Bytes of [`WINDOW_SLOT`] in use by the areas.
const WINDOW_SPAN: u64 = 256 << 30;

/// Thread stack slots: 128 KiB apart, 4096 of them.
pub(crate) const STACK_SLOT_BYTES: u64 = 128 << 10;
const STACK_SLOTS: usize = 4096;

/// Page-table frames freed because they became empty.
static TABLES_FREED: AtomicU64 = AtomicU64::new(0);
/// Aetherion's kernel root, once active (0 before).
static KERNEL_ROOT: AtomicU64 = AtomicU64::new(0);

/// Paging mode currently active on this CPU (CR4.LA57).
pub fn current_mode() -> PagingMode {
    if cpu::read_cr4() & cpu::CR4_LA57 != 0 { PagingMode::Level5 } else { PagingMode::Level4 }
}

/// Lowest user virtual address Aetherion maps (page 0 stays unmapped).
pub const USER_MIN: u64 = 0x1000;

/// First address above the user half (`1 << 47`, or `1 << 56` with LA57).
pub fn user_limit() -> u64 {
    1 << (current_mode().virt_bits() - 1)
}

/// First user address that is never mapped: the top page of the user half
/// is reserved, as Linux reserves it (`TASK_SIZE_MAX = 2^47 - 4096`). No
/// user mapping ends at the canonical boundary, so no instruction can end
/// there: a `SYSCALL` can never leave RCX = [`user_limit`] (non-canonical),
/// and a fetch that runs off the last mapped page faults below the boundary.
pub fn user_top() -> u64 {
    user_limit() - 4096
}

/// Effective translation of one virtual address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Translation {
    /// Physical address of `va` itself (not the page base).
    pub pa: u64,
    /// Size of the page that maps it.
    pub size: PageSize,
    /// Writable at every level.
    pub writable: bool,
    /// Executable (NX clear at every level).
    pub executable: bool,
    /// User-accessible.
    pub user: bool,
    /// Memory type, if one Aetherion uses.
    pub cache: Option<CacheMode>,
}

/// Page counts by size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct MapStats {
    pub pages_4k: u64,
    pub pages_2m: u64,
    pub pages_1g: u64,
    /// Page-table frames allocated while mapping.
    pub table_frames: u64,
}

impl MapStats {
    fn add(&mut self, size: PageSize) {
        match size {
            PageSize::Size4K => self.pages_4k += 1,
            PageSize::Size2M => self.pages_2m += 1,
            PageSize::Size1G => self.pages_1g += 1,
        }
    }

    /// Bytes mapped.
    pub fn bytes(&self) -> u64 {
        self.pages_4k * PageSize::Size4K.bytes()
            + self.pages_2m * PageSize::Size2M.bytes()
            + self.pages_1g * PageSize::Size1G.bytes()
    }
}

impl fmt::Display for MapStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "1G x{} 2M x{} 4K x{}", self.pages_1g, self.pages_2m, self.pages_4k)
    }
}

/// Page tables rooted at `root`, edited through the HHDM.
///
/// Invariant (upheld by every constructor in this module): `root` and every
/// table reachable from it are page-table frames, mapped writable at
/// `hhdm + pa`, that no Rust object references, i.e. either the bootloader's
/// live tables or frames in the frame's PAGE_TABLE state.
struct Tables {
    root: u64,
    mode: PagingMode,
    hhdm: u64,
    /// Refuse to create new top-level entries (set once the kernel half is built).
    frozen: bool,
}

struct Walk {
    size: PageSize,
    entry: u64,
    writable: bool,
    executable: bool,
}

impl Tables {
    fn current(hhdm: u64) -> Self {
        Self { root: cpu::read_cr3() & bits::ADDR, mode: current_mode(), hhdm, frozen: false }
    }

    fn slot(&self, table: u64, index: usize) -> *mut u64 {
        (self.hhdm + table + index as u64 * 8) as *mut u64
    }

    fn read(&self, table: u64, index: usize) -> u64 {
        // SAFETY: type invariant: `table` is a page table mapped at hhdm + pa;
        // `index < 512` keeps the access inside it; entries are 8-byte aligned.
        unsafe { ptr::read_volatile(self.slot(table, index)) }
    }

    fn write(&self, table: u64, index: usize, value: u64) {
        debug_assert!(index < 512);
        // SAFETY: as for `read`. Writing an entry changes translations only;
        // every caller in this module maps exclusively owned frames or fixed
        // kernel ranges and invalidates the TLB when removing a translation.
        unsafe { ptr::write_volatile(self.slot(table, index), value) }
    }

    fn walk(&self, va: u64) -> Option<Walk> {
        if !self.mode.is_canonical(va) {
            return None;
        }
        let (mut table, mut writable, mut executable) = (self.root, true, true);
        for level in (1..=self.mode.levels()).rev() {
            let index = table_index(va, level);
            let entry = self.read(table, index);
            if entry & bits::PRESENT == 0 {
                return None;
            }
            writable &= entry & bits::WRITABLE != 0;
            executable &= entry & bits::NO_EXECUTE == 0;
            let leaf = level == 1 || (level <= 3 && entry & bits::HUGE != 0);
            if leaf {
                let size = PageSize::from_leaf_level(level)?;
                return Some(Walk { size, entry, writable, executable });
            }
            table = entry & bits::ADDR;
        }
        None
    }

    fn translate(&self, va: u64) -> Option<Translation> {
        let w = self.walk(va)?;
        let leaf = pte::decode_leaf(w.entry, w.size);
        Some(Translation {
            pa: leaf.pa + (va & (w.size.bytes() - 1)),
            size: w.size,
            writable: w.writable,
            executable: w.executable,
            user: leaf.user,
            cache: leaf.cache,
        })
    }

    fn map(
        &self,
        va: u64,
        pa: u64,
        size: PageSize,
        flags: PageFlags,
        src: &dyn FrameSource,
        stats: &mut MapStats,
    ) -> Result<(), MapError> {
        self.map_leaf(va, pa, size, flags, false, src, stats)
    }

    /// Like `map`; with `user`, the leaf and every table on its path carry
    /// the USER bit (callers guarantee `va` is in the user half).
    #[allow(clippy::too_many_arguments)]
    fn map_leaf(
        &self,
        va: u64,
        pa: u64,
        size: PageSize,
        flags: PageFlags,
        user: bool,
        src: &dyn FrameSource,
        stats: &mut MapStats,
    ) -> Result<(), MapError> {
        self.map_leaf_as(va, pa, size, flags, user, None, src, stats)
    }

    /// [`map_leaf`](Self::map_leaf); `rwx` = `Some(true)` maps a user RWX
    /// leaf instead of `flags` (only [`AddressSpace::map_user_frame`] asks,
    /// for a space that enabled it).
    #[allow(clippy::too_many_arguments)]
    fn map_leaf_as(
        &self,
        va: u64,
        pa: u64,
        size: PageSize,
        flags: PageFlags,
        user: bool,
        rwx: Option<bool>,
        src: &dyn FrameSource,
        stats: &mut MapStats,
    ) -> Result<(), MapError> {
        let user_bit = if user { bits::USER } else { 0 };
        if !self.mode.is_canonical(va) {
            return Err(MapError::NotCanonical);
        }
        if !size.is_aligned(va) || !size.is_aligned(pa) {
            return Err(MapError::Misaligned);
        }
        let mut table = self.root;
        for level in (size.leaf_level() + 1..=self.mode.levels()).rev() {
            let index = table_index(va, level);
            let entry = self.read(table, index);
            if entry & bits::PRESENT == 0 {
                if self.frozen && level == self.mode.levels() {
                    return Err(MapError::Unsupported("new kernel top-level entry after init"));
                }
                let frame = src.allocate_frame(PageSize::Size4K).ok_or(MapError::OutOfFrames)?;
                let next = frame.into_page_table().ok_or(MapError::Unsupported("page-table frame not owned"))?;
                self.write(table, index, pte::encode_table(next) | user_bit);
                stats.table_frames += 1;
                table = next;
            } else if level <= 3 && entry & bits::HUGE != 0 {
                return Err(MapError::HugePageConflict);
            } else if entry & bits::USER != user_bit {
                return Err(MapError::Unsupported("user/supervisor table mismatch"));
            } else {
                table = entry & bits::ADDR;
            }
        }
        let index = table_index(va, size.leaf_level());
        if self.read(table, index) & bits::PRESENT != 0 {
            return Err(MapError::AlreadyMapped);
        }
        let leaf = match rwx {
            // A user RWX leaf (PUI-42): 4 KiB, USER, never through `PageFlags`.
            Some(true) if user && matches!(size, PageSize::Size4K) => pte::encode_user_rwx_leaf(pa),
            Some(true) => return Err(MapError::Unsupported("W+X is user-only, 4 KiB")),
            _ => pte::encode_leaf(pa, size, flags) | user_bit,
        };
        self.write(table, index, leaf);
        stats.add(size);
        Ok(())
    }

    /// Remove the `size` leaf at `va`; returns its physical base.
    ///
    /// With `src`, page tables left empty are unlinked and given back, except
    /// the root and the tables directly under it (shared kernel-half entries
    /// must never change once address spaces have copied them).
    ///
    /// Every other online CPU drops the translation (TLB shootdown) before
    /// this returns and before any emptied table is released, so neither the
    /// page nor a freed table can be reached through a stale TLB or
    /// paging-structure-cache entry once its frame is reused.
    fn unmap(&self, va: u64, size: PageSize, src: Option<&dyn FrameSource>) -> Result<u64, MapError> {
        if !self.mode.is_canonical(va) {
            return Err(MapError::NotMapped);
        }
        let top = self.mode.levels();
        // path[l - 1] = (table at level l, index used in it)
        let mut path = [(0u64, 0usize); 5];
        let mut table = self.root;
        for level in (1..=top).rev() {
            let index = table_index(va, level);
            let entry = self.read(table, index);
            path[usize::from(level) - 1] = (table, index);
            if entry & bits::PRESENT == 0 {
                return Err(MapError::NotMapped);
            }
            if level == 1 || (level <= 3 && entry & bits::HUGE != 0) {
                let found = PageSize::from_leaf_level(level).ok_or(MapError::NotMapped)?;
                if found != size || !size.is_aligned(va) {
                    return Err(MapError::HugePageConflict);
                }
                self.write(table, index, 0);
                cpu::invlpg(va);
                let freed =
                    if src.is_some() { self.prune(&path, usize::from(level), usize::from(top), va) } else { [0; 4] };
                crate::smp::shootdown(Some(va));
                if let Some(src) = src {
                    for t in freed.into_iter().filter(|&t| t != 0) {
                        if let Some(frame) = mem::from_page_table(t) {
                            src.release_frame(frame);
                            TABLES_FREED.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                return Ok(pte::decode_leaf(entry, found).pa);
            }
            table = entry & bits::ADDR;
        }
        Err(MapError::NotMapped)
    }

    /// Unlink empty tables from `level` upwards, stopping below the root's
    /// children. Returns the unlinked tables; the caller frees them after
    /// the shootdown.
    fn prune(&self, path: &[(u64, usize); 5], level: usize, top: usize, va: u64) -> [u64; 4] {
        let mut freed = [0; 4];
        for l in level..top.saturating_sub(1) {
            let (t, _) = path[l - 1];
            if (0..512).any(|i| self.read(t, i) != 0) {
                break;
            }
            let (parent, index) = path[l];
            self.write(parent, index, 0);
            // INVLPG also drops every paging-structure-cache entry, so no
            // stale pointer to `t` survives on this CPU.
            cpu::invlpg(va);
            freed[l - level] = t;
        }
        freed
    }

    /// Map `[va, va+len) -> [pa, pa+len)` with the largest fitting pages up to
    /// `max`. Slots already mapped (shared boundary pages between adjacent
    /// ranges) are split down to 4 KiB and then skipped.
    #[allow(clippy::too_many_arguments)]
    fn map_range(
        &self,
        va: u64,
        pa: u64,
        len: u64,
        flags: PageFlags,
        max: PageSize,
        src: &dyn FrameSource,
        stats: &mut MapStats,
    ) -> Result<(), MapError> {
        let mut off = 0;
        while off < len {
            let size = best_page_size(va + off, pa + off, len - off, max == PageSize::Size1G).min(max);
            match self.map(va + off, pa + off, size, flags, src, stats) {
                Ok(()) => {}
                Err(MapError::AlreadyMapped | MapError::HugePageConflict) if size != PageSize::Size4K => {
                    let smaller = if size == PageSize::Size1G { PageSize::Size2M } else { PageSize::Size4K };
                    self.map_range(va + off, pa + off, size.bytes(), flags, smaller, src, stats)?;
                }
                Err(MapError::AlreadyMapped) => {}
                Err(e) => return Err(e),
            }
            off += size.bytes();
        }
        Ok(())
    }
}

/// Fixed-capacity slot allocator (1 bit per slot, 1 = in use), first fit
/// from a rotating hint. Used under the VM lock.
#[derive(Debug)]
pub(crate) struct SlotBitmap<const W: usize> {
    words: [u64; W],
    limit: usize,
    hint: usize,
    used: usize,
}

impl<const W: usize> SlotBitmap<W> {
    pub(crate) const fn new(limit: usize) -> Self {
        assert!(limit <= W * 64);
        Self { words: [0; W], limit, hint: 0, used: 0 }
    }

    pub(crate) fn alloc(&mut self) -> Option<usize> {
        let words = self.limit.div_ceil(64);
        for k in 0..words {
            let i = (self.hint + k) % words;
            let free = !self.words[i];
            if free == 0 {
                continue;
            }
            let slot = i * 64 + free.trailing_zeros() as usize;
            if slot >= self.limit {
                continue;
            }
            self.words[i] |= 1 << (slot % 64);
            self.hint = i;
            self.used += 1;
            return Some(slot);
        }
        None
    }

    /// `false` if the slot was not in use.
    pub(crate) fn free(&mut self, slot: usize) -> bool {
        if slot >= self.limit {
            return false;
        }
        let (w, b) = (slot / 64, 1u64 << (slot % 64));
        if self.words[w] & b == 0 {
            return false;
        }
        self.words[w] &= !b;
        self.used -= 1;
        true
    }

    pub(crate) fn used(&self) -> usize {
        self.used
    }
}

struct Vm {
    tables: Option<Tables>,
    src: Option<&'static dyn FrameSource>,
    win_4k: SlotBitmap<4096>,
    win_2m: SlotBitmap<512>,
    win_1g: SlotBitmap<1>,
    stacks: SlotBitmap<{ STACK_SLOTS / 64 }>,
    shm: SlotBitmap<{ SHM_AREA.1 / 64 }>,
    /// Next free offset in the MMIO area.
    mmio_next: u64,
}

impl Vm {
    fn area(&mut self, size: PageSize) -> (u64, &mut dyn SlotAlloc) {
        let offset = WINDOW_AREAS.iter().find(|a| a.0 == size).map_or(0, |a| a.1);
        match size {
            PageSize::Size4K => (offset, &mut self.win_4k),
            PageSize::Size2M => (offset, &mut self.win_2m),
            PageSize::Size1G => (offset, &mut self.win_1g),
        }
    }
}

trait SlotAlloc {
    fn alloc(&mut self) -> Option<usize>;
    fn free(&mut self, slot: usize) -> bool;
}

impl<const W: usize> SlotAlloc for SlotBitmap<W> {
    fn alloc(&mut self) -> Option<usize> {
        SlotBitmap::alloc(self)
    }
    fn free(&mut self, slot: usize) -> bool {
        SlotBitmap::free(self, slot)
    }
}

/// The kernel's paging state. Lock order: a process's `regions` lock, then
/// `VM`; the heap lock (growing / shrinking the heap) is taken *before* `VM`,
/// so code holding `VM` must never allocate or free heap memory.
static VM: SpinLock<Vm> = SpinLock::new(Vm {
    tables: None,
    src: None,
    win_4k: SlotBitmap::new(WINDOW_AREAS[0].2),
    win_2m: SlotBitmap::new(WINDOW_AREAS[1].2),
    win_1g: SlotBitmap::new(WINDOW_AREAS[2].2),
    stacks: SlotBitmap::new(STACK_SLOTS),
    shm: SlotBitmap::new(SHM_AREA.1),
    mmio_next: MMIO_AREA.0,
});

/// Map owned 4 KiB `frames` contiguously, rw- NX, into a fresh shared-memory
/// slot of the window; returns the base VA. The caller keeps the tokens (and
/// with them the frames) until [`unmap_shared`].
pub(crate) fn map_shared(frames: &[PhysFrame]) -> Result<u64, MapError> {
    if frames.is_empty() || frames.len() > MAX_SHARED_PAGES || frames.iter().any(|f| f.size() != PageSize::Size4K) {
        return Err(MapError::Unsupported("shared region must be 1..=512 4 KiB frames"));
    }
    let mut vm = VM.lock();
    let (Some(mode), Some(src)) = (vm.tables.as_ref().map(|t| t.mode), vm.src) else { return Err(MapError::NotActive) };
    let slot = vm.shm.alloc().ok_or(MapError::WindowExhausted)?;
    let base = mode.top_slot_base(WINDOW_SLOT) + SHM_AREA.0 + slot as u64 * SHM_SLOT_BYTES;
    let tables = vm.tables.as_ref().expect("checked above");
    for (i, f) in frames.iter().enumerate() {
        let va = base + i as u64 * PageSize::Size4K.bytes();
        if let Err(e) =
            tables.map(va, f.start(), PageSize::Size4K, PageFlags::READ_WRITE, src, &mut MapStats::default())
        {
            for j in 0..i {
                let _ = tables.unmap(base + j as u64 * PageSize::Size4K.bytes(), PageSize::Size4K, Some(src));
            }
            vm.shm.free(slot);
            return Err(e);
        }
    }
    Ok(base)
}

/// Remove a region mapped by [`map_shared`] (all CPUs' TLBs included) and
/// recycle its slot. Afterwards its frames may be released.
pub(crate) fn unmap_shared(base: u64, pages: usize) -> Result<(), MapError> {
    let mut vm = VM.lock();
    let (Some(mode), src) = (vm.tables.as_ref().map(|t| t.mode), vm.src) else { return Err(MapError::NotActive) };
    let tables = vm.tables.as_ref().expect("checked above");
    for i in 0..pages {
        tables.unmap(base + i as u64 * PageSize::Size4K.bytes(), PageSize::Size4K, src)?;
    }
    let slot = (base - mode.top_slot_base(WINDOW_SLOT) - SHM_AREA.0) / SHM_SLOT_BYTES;
    vm.shm.free(slot as usize);
    Ok(())
}

/// Map the physical MMIO range `[pa, pa + len)` uncached, rw-, NX into the
/// window's MMIO area (2 MiB pages where possible); returns the VA of `pa`.
/// Frame-internal: the caller has validated that the range is device
/// memory it owns (see `mmio`), never RAM. VA is not recycled.
pub(crate) fn map_mmio(pa: u64, len: u64) -> Result<u64, MapError> {
    use crate::addr::{align_down, align_up};
    let mut vm = VM.lock();
    let (Some(mode), Some(src)) = (vm.tables.as_ref().map(|t| t.mode), vm.src) else { return Err(MapError::NotActive) };
    let (start, end) = (align_down(pa, 4096), align_up(pa.checked_add(len).ok_or(MapError::Misaligned)?, 4096));
    let two_m = PageSize::Size2M.bytes();
    // Keep VA and PA congruent modulo 2 MiB so large ranges can use 2M pages.
    let off = align_up(vm.mmio_next, two_m) + start % two_m;
    if off + (end - start) > MMIO_AREA.1 {
        return Err(MapError::WindowExhausted);
    }
    vm.mmio_next = off + (end - start);
    let va0 = mode.top_slot_base(WINDOW_SLOT) + off;
    let tables = vm.tables.as_ref().expect("checked above");
    let flags = PageFlags::READ_WRITE.with_cache(CacheMode::Uncached);
    let mut done = 0;
    while done < end - start {
        let size = best_page_size(va0 + done, start + done, end - start - done, false);
        tables.map(va0 + done, start + done, size, flags, src, &mut MapStats::default())?;
        done += size.bytes();
    }
    Ok(va0 + (pa - start))
}

/// Remove an MMIO mapping made by [`map_mmio`] (same `pa`/`len`/returned
/// `va`). Afterwards no CPU can reach the device through it.
pub(crate) fn unmap_mmio(va: u64, pa: u64, len: u64) {
    use crate::addr::{align_down, align_up};
    let vm = VM.lock();
    let Some(tables) = vm.tables.as_ref() else { return };
    let (start, end) = (align_down(pa, 4096), align_up(pa + len, 4096));
    let va0 = va - (pa - start);
    let mut done = 0;
    while done < end - start {
        let size = best_page_size(va0 + done, start + done, end - start - done, false);
        let _ = tables.unmap(va0 + done, size, vm.src);
        done += size.bytes();
    }
}

/// Whether Aetherion's own page tables are active.
pub fn is_active() -> bool {
    KERNEL_ROOT.load(Ordering::Acquire) != 0
}

/// Physical address of Aetherion's root table, once active.
pub fn kernel_root() -> Option<u64> {
    Some(KERNEL_ROOT.load(Ordering::Acquire)).filter(|&r| r != 0)
}

/// `[start, end)` of the dynamic mapping window, once active.
pub fn window() -> Option<(u64, u64)> {
    let vm = VM.lock();
    vm.tables.as_ref().map(|t| {
        let base = t.mode.top_slot_base(WINDOW_SLOT);
        (base, base + WINDOW_SPAN)
    })
}

/// Usage of the frame-managed kernel regions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegionStats {
    /// Live window mappings per size (4K, 2M, 1G).
    pub window: [usize; 3],
    /// Thread stack slots in use.
    pub stacks: usize,
    /// Shared-memory regions mapped.
    pub shared: usize,
    /// Page-table frames freed because they became empty (cumulative).
    pub tables_freed: u64,
}

/// Current usage of the window and stack regions.
pub fn region_stats() -> RegionStats {
    let vm = VM.lock();
    RegionStats {
        window: [vm.win_4k.used(), vm.win_2m.used(), vm.win_1g.used()],
        stacks: vm.stacks.used(),
        shared: vm.shm.used(),
        tables_freed: TABLES_FREED.load(Ordering::Relaxed),
    }
}

/// The registered frame source, once paging is active.
pub(crate) fn frame_source() -> Option<&'static dyn FrameSource> {
    VM.lock().src
}

/// Base VA of a frame-managed top-level slot in the active mode.
pub(crate) fn slot_base(slot: usize) -> u64 {
    current_mode().top_slot_base(slot)
}

/// Map one owned 4 KiB frame rw- NX at `va` inside the heap or stack slot.
/// The frame becomes region-owned (no token) until [`unmap_region_page`].
pub(crate) fn map_region_page(va: u64, frame: PhysFrame) -> Result<(), (MapError, PhysFrame)> {
    let vm = VM.lock();
    let (Some(tables), Some(src)) = (vm.tables.as_ref(), vm.src) else { return Err((MapError::NotActive, frame)) };
    let slot = table_index(va, tables.mode.levels());
    if (slot != HEAP_SLOT && slot != STACK_SLOT) || frame.size() != PageSize::Size4K {
        return Err((MapError::Unsupported("not a region page"), frame));
    }
    if let Err(e) =
        tables.map(va, frame.start(), PageSize::Size4K, PageFlags::READ_WRITE, src, &mut MapStats::default())
    {
        return Err((e, frame));
    }
    // A live token is always OWNED, so this cannot fail.
    frame.into_kernel().expect("owned frame refused region ownership");
    Ok(())
}

/// Unmap a region page mapped by [`map_region_page`] and mint its frame again.
///
/// Callers guarantee nothing will access `va` any more (heap pages whose
/// granules are all reserved, stacks no context runs on).
pub(crate) fn unmap_region_page(va: u64) -> Result<PhysFrame, MapError> {
    let vm = VM.lock();
    let (Some(tables), Some(src)) = (vm.tables.as_ref(), vm.src) else { return Err(MapError::NotActive) };
    let slot = table_index(va, tables.mode.levels());
    if slot != HEAP_SLOT && slot != STACK_SLOT {
        return Err(MapError::Unsupported("not a region page"));
    }
    let pa = tables.unmap(va, PageSize::Size4K, Some(src))?;
    mem::from_kernel(pa).ok_or(MapError::Unsupported("region page not kernel-owned"))
}

/// Reserve a thread-stack slot; returns its base VA.
pub(crate) fn alloc_stack_slot() -> Result<u64, MapError> {
    let mut vm = VM.lock();
    let mode = vm.tables.as_ref().ok_or(MapError::NotActive)?.mode;
    let slot = vm.stacks.alloc().ok_or(MapError::WindowExhausted)?;
    Ok(mode.top_slot_base(STACK_SLOT) + slot as u64 * STACK_SLOT_BYTES)
}

/// Return a thread-stack slot (all its pages already unmapped).
pub(crate) fn free_stack_slot(base: u64) {
    let mut vm = VM.lock();
    let Some(mode) = vm.tables.as_ref().map(|t| t.mode) else { return };
    let slot = (base - mode.top_slot_base(STACK_SLOT)) / STACK_SLOT_BYTES;
    vm.stacks.free(slot as usize);
}

/// Result of [`audit_kernel_wx`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WxAudit {
    /// Kernel-half leaf mappings visited.
    pub leaves: u64,
    /// Leaves both writable and executable (W^X violations; must be 0).
    pub writable_executable: u64,
    /// Kernel-half leaves with the USER bit (must be 0).
    pub user: u64,
}

impl Tables {
    /// Visit every present leaf under `table` (level `level`), with the
    /// effective permissions of the path. Read-only.
    fn audit(&self, table: u64, level: u8, range: core::ops::Range<usize>, wx: (bool, bool), out: &mut WxAudit) {
        for i in range {
            let e = self.read(table, i);
            if e & bits::PRESENT == 0 {
                continue;
            }
            let w = wx.0 && e & bits::WRITABLE != 0;
            let x = wx.1 && e & bits::NO_EXECUTE == 0;
            if level == 1 || (level <= 3 && e & bits::HUGE != 0) {
                out.leaves += 1;
                out.writable_executable += u64::from(w && x);
                out.user += u64::from(e & bits::USER != 0);
            } else {
                self.audit(e & bits::ADDR, level - 1, 0..512, (w, x), out);
            }
        }
    }
}

/// Walk the kernel half of Aetherion's live page tables and count leaf
/// mappings that are writable *and* executable (W^X holds by construction;
/// this checks it at run time, for the attestation measurement). Holds the
/// paging lock for the walk; allocates nothing. `None` before
/// [`init_kernel_space`].
pub fn audit_kernel_wx() -> Option<WxAudit> {
    let vm = VM.lock();
    let t = vm.tables.as_ref()?;
    let mut out = WxAudit::default();
    t.audit(t.root, t.mode.levels(), 256..512, (true, true), &mut out);
    Some(out)
}

/// The kernel image's text and read-only data as loaded (what PCR 8
/// measures). Empty on the host.
pub fn kernel_image() -> &'static [u8] {
    #[cfg(target_os = "none")]
    {
        let l = layout::kernel_layout();
        let len = (l.rodata_end - l.text_start) as usize;
        // SAFETY: [__text_start, __rodata_end) is the kernel's own text and
        // rodata, mapped r-x / r-- for the kernel's whole lifetime (never
        // unmapped, never writable: W^X), so a shared 'static view of it is
        // never aliased by a writer.
        unsafe { core::slice::from_raw_parts(l.text_start as *const u8, len) }
    }
    #[cfg(not(target_os = "none"))]
    {
        &[]
    }
}

/// Translate `va` through the page tables currently loaded in CR3.
pub fn translate(va: u64) -> Option<Translation> {
    let hhdm = crate::boot::info()?.hhdm_offset();
    Tables::current(hhdm).translate(va)
}

/// Unmap one 4 KiB page of the kernel image in the live (bootloader) tables.
/// Used before Aetherion's tables exist to arm the stack guard pages early.
///
/// # Safety
/// `va` must be a page that no code will access afterwards, and no other CPU
/// may be running.
#[cfg(target_os = "none")]
pub(crate) unsafe fn unmap_boot_page(hhdm: u64, va: u64) -> Result<(), MapError> {
    Tables::current(hhdm).unmap(va, PageSize::Size4K, None).map(|_| ())
}

/// Summary of the kernel address space built by [`init_kernel_space`].
#[derive(Clone, Copy, Debug)]
pub struct KernelSpaceReport {
    /// Paging depth.
    pub mode: PagingMode,
    /// Physical address of the new root table.
    pub root: u64,
    /// CPU supports 1 GiB pages (used for the HHDM if so).
    pub huge_1g: bool,
    /// Kernel image pages: text (r-x), rodata (r--), data/bss/stacks (rw-).
    pub kernel_text: u64,
    #[allow(missing_docs)]
    pub kernel_rodata: u64,
    #[allow(missing_docs)]
    pub kernel_data: u64,
    /// Stack guard pages deliberately left unmapped.
    pub guard_pages: u64,
    /// Direct-map pages.
    pub hhdm: MapStats,
    /// Framebuffer pages (write-combining).
    pub framebuffer: MapStats,
    /// Total page-table frames used.
    pub table_frames: u64,
    /// IA32_PAT before Aetherion reprogrammed it.
    pub pat_before: u64,
    /// Dynamic mapping window base.
    pub window_base: u64,
}

#[cfg(target_os = "none")]
mod layout {
    unsafe extern "C" {
        static __kernel_start: u8;
        static __text_start: u8;
        static __text_end: u8;
        static __rodata_end: u8;
        static __kernel_end: u8;
    }

    pub(super) struct KernelLayout {
        pub start: u64,
        pub text_start: u64,
        pub text_end: u64,
        pub rodata_end: u64,
        pub end: u64,
    }

    pub(super) fn kernel_layout() -> KernelLayout {
        KernelLayout {
            start: (&raw const __kernel_start) as u64,
            text_start: (&raw const __text_start) as u64,
            text_end: (&raw const __text_end) as u64,
            rodata_end: (&raw const __rodata_end) as u64,
            end: (&raw const __kernel_end) as u64,
        }
    }
}

/// Build Aetherion's kernel page tables and switch CR3 to them. Once only.
/// `src` is kept for all later page-table, heap and stack frames.
#[cfg(target_os = "none")]
pub fn init_kernel_space(src: &'static dyn FrameSource) -> Result<KernelSpaceReport, MapError> {
    use crate::addr::{PAGE_SIZE, align_down, align_up};
    use crate::boot::MemoryKind;
    use crate::{boot, stack};

    let mut vm = VM.lock();
    if vm.tables.is_some() {
        return Err(MapError::AlreadyActive);
    }
    let info = boot::info().ok_or(MapError::Unsupported("boot info not published"))?;
    let hhdm = info.hhdm_offset();
    let mode = current_mode();
    let huge_1g = cpu::has_1g_pages();
    let max_huge = if huge_1g { PageSize::Size1G } else { PageSize::Size2M };

    let root = src
        .allocate_frame(PageSize::Size4K)
        .ok_or(MapError::OutOfFrames)?
        .into_page_table()
        .ok_or(MapError::Unsupported("root frame not owned"))?;
    let mut new = Tables { root, mode, hhdm, frozen: false };
    let old = Tables::current(hhdm);

    let window_base = mode.top_slot_base(WINDOW_SLOT);
    let mut report = KernelSpaceReport {
        mode,
        root,
        huge_1g,
        kernel_text: 0,
        kernel_rodata: 0,
        kernel_data: 0,
        guard_pages: 0,
        hhdm: MapStats::default(),
        framebuffer: MapStats::default(),
        table_frames: 1,
        pat_before: cpu::read_pat(),
        window_base,
    };
    let mut kstats = MapStats::default();

    // 1. Kernel image: 4 KiB pages, W^X per section. Physical addresses come
    //    from the live tables (the image is wherever Limine put it).
    let k = layout::kernel_layout();
    let mut va = k.start;
    while va < k.end {
        if stack::guard_hit(va).is_some() {
            report.guard_pages += 1;
        } else if let Some(t) = old.translate(va) {
            let (flags, counter) = if va < k.text_start {
                (PageFlags::READ_WRITE, &mut report.kernel_data) // Limine request block
            } else if va < k.text_end {
                (PageFlags::READ_EXECUTE, &mut report.kernel_text)
            } else if va < k.rodata_end {
                (PageFlags::READ_ONLY, &mut report.kernel_rodata)
            } else {
                (PageFlags::READ_WRITE, &mut report.kernel_data)
            };
            new.map(va, align_down(t.pa, PAGE_SIZE), PageSize::Size4K, flags, src, &mut kstats)?;
            *counter += 1;
        }
        va += PAGE_SIZE;
    }

    // 2. HHDM: RAM-like regions, coalesced, huge pages where aligned. The
    //    kernel's own frames are aliased read-only so W^X can't be bypassed.
    let attrs = |kind: MemoryKind| match kind {
        MemoryKind::Usable | MemoryKind::BootloaderReclaimable | MemoryKind::AcpiReclaimable | MemoryKind::AcpiNvs => {
            Some(PageFlags::READ_WRITE)
        }
        MemoryKind::KernelAndModules => Some(PageFlags::READ_ONLY),
        _ => None, // framebuffer mapped below; reserved/MMIO/bad left unmapped
    };
    let mut pending: Option<(u64, u64, PageFlags)> = None;
    let flush = |range: Option<(u64, u64, PageFlags)>, stats: &mut MapStats| -> Result<(), MapError> {
        if let Some((s, e, f)) = range {
            new.map_range(hhdm + s, s, e - s, f, max_huge, src, stats)?;
        }
        Ok(())
    };
    for r in info.memory_map() {
        let Some(flags) = attrs(r.kind) else { continue };
        let (s, e) = (align_down(r.base, PAGE_SIZE), align_up(r.end(), PAGE_SIZE));
        match pending {
            Some((ps, pe, pf)) if pf == flags && s <= pe => pending = Some((ps, pe.max(e), pf)),
            _ => {
                flush(pending.take(), &mut report.hhdm)?;
                pending = Some((s, e, flags));
            }
        }
    }
    flush(pending, &mut report.hhdm)?;
    if hhdm + crate::mem::max_pfn() * PAGE_SIZE > window_base {
        return Err(MapError::Unsupported("HHDM overlaps the dynamic window"));
    }

    // 3. Framebuffer at its existing HHDM address, write-combining.
    if let Some(fb) = info.framebuffer() {
        let (fva, flen) = fb.mapping();
        let (va, end) = (align_down(fva, PAGE_SIZE), align_up(fva + flen, PAGE_SIZE));
        let wc = PageFlags::READ_WRITE.with_cache(CacheMode::WriteCombining);
        new.map_range(va, va - hhdm, end - va, wc, max_huge, src, &mut report.framebuffer)?;
    }
    // 4. Frame-managed regions: create their top-level entries now, so the
    //    kernel half is complete and can be frozen and shared.
    let mut region_tables = 0;
    for slot in [WINDOW_SLOT, HEAP_SLOT, STACK_SLOT] {
        if new.read(root, slot) != 0 {
            return Err(MapError::Unsupported("region slot already in use"));
        }
        let table = src
            .allocate_frame(PageSize::Size4K)
            .ok_or(MapError::OutOfFrames)?
            .into_page_table()
            .ok_or(MapError::Unsupported("table frame not owned"))?;
        new.write(root, slot, pte::encode_table(table));
        region_tables += 1;
    }
    new.frozen = true;
    report.table_frames +=
        kstats.table_frames + report.hhdm.table_frames + report.framebuffer.table_frames + region_tables;

    // 5. Switch.
    // SAFETY: the new tables map, at unchanged virtual addresses, the entire
    // kernel image (code, rodata, data, bss, all stacks except their unused
    // guard pages, GDT/IDT/TSS), the HHDM over all RAM (page tables, frame
    // metadata, boot allocations) and the framebuffer. PAT keeps PA0 = WB and
    // adds WC at PA5 before any mapping uses it; NXE must be on before NX
    // leaves are live; WP makes ring 0 honour read-only pages.
    unsafe {
        cpu::write_msr(cpu::MSR_PAT, pte::PAT_VALUE);
        cpu::write_msr(cpu::MSR_EFER, cpu::read_efer() | cpu::EFER_NXE);
        cpu::write_cr0(cpu::read_cr0() | cpu::CR0_WP);
        cpu::write_cr3(root);
    }
    cpu::flush_tlb_all();
    // Ring 3 support on the BSP (APs do it in `smp::ap_main`): SYSCALL MSRs,
    // SMEP/SMAP. Safe now that no page the kernel uses has the USER bit.
    crate::user::init_cpu();

    vm.tables = Some(new);
    vm.src = Some(src);
    KERNEL_ROOT.store(root, Ordering::Release);
    Ok(report)
}

/// Host builds have no kernel image to map.
#[cfg(not(target_os = "none"))]
pub fn init_kernel_space(_src: &'static dyn FrameSource) -> Result<KernelSpaceReport, MapError> {
    Err(MapError::Unsupported("not running on bare metal"))
}

/// An owned frame mapped into the dynamic window. Dropping it leaks the
/// mapping and the frame; give it back with [`unmap`].
#[must_use = "dropping a KernelMapping leaks it; pass it to paging::unmap"]
pub struct KernelMapping {
    va: u64,
    writable: bool,
    frame: PhysFrame,
}

impl KernelMapping {
    /// Virtual address of the mapping.
    pub fn va(&self) -> u64 {
        self.va
    }

    /// Mapping size.
    pub fn size(&self) -> PageSize {
        self.frame.size()
    }

    /// Physical address of the mapped frame.
    pub fn pa(&self) -> u64 {
        self.frame.start()
    }

    fn ptr(&self, offset: u64) -> Option<*mut u64> {
        (offset % 8 == 0 && offset < self.size().bytes()).then_some((self.va + offset) as *mut u64)
    }

    /// Read through the mapping.
    pub fn read_u64(&self, offset: u64) -> Option<u64> {
        let p = self.ptr(offset)?;
        // SAFETY: while this handle exists the page is mapped (only `unmap`,
        // which consumes the handle, removes it); in-bounds and aligned; the
        // frame is owned RAM accessed by copy only.
        Some(unsafe { ptr::read_volatile(p) })
    }

    /// Write through the mapping; `false` if read-only or out of bounds.
    pub fn write_u64(&self, offset: u64, value: u64) -> bool {
        let Some(p) = self.ptr(offset) else { return false };
        if !self.writable {
            return false;
        }
        // SAFETY: as for `read_u64`, and the mapping is writable.
        unsafe { ptr::write_volatile(p, value) };
        true
    }
}

impl fmt::Debug for KernelMapping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KernelMapping({:#x} -> {:?})", self.va, self.frame)
    }
}

/// Map an owned frame into the dynamic window (never executable). On failure
/// the frame is handed back. Window addresses are recycled after [`unmap`].
pub fn map_frame(frame: PhysFrame, writable: bool) -> Result<KernelMapping, (MapError, PhysFrame)> {
    let mut vm = VM.lock();
    let (Some(mode), Some(src)) = (vm.tables.as_ref().map(|t| t.mode), vm.src) else {
        return Err((MapError::NotActive, frame));
    };
    let size = frame.size();
    let (offset, area) = vm.area(size);
    let Some(slot) = area.alloc() else { return Err((MapError::WindowExhausted, frame)) };
    let va = mode.top_slot_base(WINDOW_SLOT) + offset + slot as u64 * size.bytes();
    let flags = if writable { PageFlags::READ_WRITE } else { PageFlags::READ_ONLY };
    let tables = vm.tables.as_ref().expect("checked above");
    if let Err(e) = tables.map(va, frame.start(), size, flags, src, &mut MapStats::default()) {
        vm.area(size).1.free(slot);
        return Err((e, frame));
    }
    Ok(KernelMapping { va, writable, frame })
}

/// Remove a dynamic mapping and return its frame. The window slot is
/// recycled and page tables left empty are freed.
pub fn unmap(mapping: KernelMapping) -> PhysFrame {
    let mut vm = VM.lock();
    let tables = vm.tables.as_ref().expect("KernelMapping exists without active tables");
    let size = mapping.frame.size();
    // A handle's page is only ever removed here, so this cannot fail; if it
    // did, returning the frame while still mapped would be unsound.
    tables.unmap(mapping.va, size, vm.src).expect("dynamic mapping vanished");
    let base = tables.mode.top_slot_base(WINDOW_SLOT);
    let (offset, area) = vm.area(size);
    area.free(((mapping.va - base - offset) / size.bytes()) as usize);
    mapping.frame
}

/// A page-table root: the kernel's own, or a per-process root that shares
/// the kernel half (top-level entries 256..512, frozen at init) and owns its
/// user half. Cheap to clone; a process root is freed with its last handle
/// (never while loaded: the running context, or `user::run`, holds a handle).
///
/// User pages are mapped only through this type: owned frames
/// ([`map_user_frame`](Self::map_user_frame), the space keeps the token) and
/// shared regions ([`map_user_shared`](Self::map_user_shared), the space keeps
/// a handle). Their leaves and tables carry the USER bit; kernel-half entries
/// never do. Dropping the last handle unmaps everything, gives the frames
/// back and frees the user-half tables.
#[derive(Clone)]
pub struct AddressSpace(Option<Arc<ProcessRoot>>);

/// Permissions of a user page (W^X: no writable + executable variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserAccess {
    /// r--
    ReadOnly,
    /// rw-
    ReadWrite,
    /// r-x
    ReadExecute,
    /// rwx: only in a space that called
    /// [`AddressSpace::enable_user_wx`] (PUI-42, the WoW64 compatibility
    /// hatch); refused everywhere else. Never shared, never in the kernel.
    ReadWriteExecute,
}

impl UserAccess {
    /// The leaf permissions; `ReadWriteExecute` has none (it is encoded
    /// apart, `pte::encode_user_rwx_leaf`).
    fn flags(self) -> PageFlags {
        match self {
            Self::ReadOnly => PageFlags::READ_ONLY,
            Self::ReadWrite | Self::ReadWriteExecute => PageFlags::READ_WRITE,
            Self::ReadExecute => PageFlags::READ_EXECUTE,
        }
    }

    /// Writable by user code (and by [`AddressSpace::write_user`]).
    pub const fn writable(self) -> bool {
        matches!(self, Self::ReadWrite | Self::ReadWriteExecute)
    }
}

enum UserBacking {
    Private(PhysFrame),
    Shared(crate::shm::SharedMemory),
}

struct UserRegion {
    pages: usize,
    access: UserAccess,
    backing: UserBacking,
}

/// A user-memory copy touched a page that is not mapped with the needed
/// access ([`AddressSpace::read_user`] / [`AddressSpace::write_user`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserFault {
    /// First faulting address.
    pub addr: u64,
    /// The copy wanted to write.
    pub write: bool,
}

/// Why [`AddressSpace::rmw_user_u32`] changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserRmwError {
    /// The word is not in a private page mapped rw- (or is misaligned).
    Fault(UserFault),
    /// Other CPUs kept storing to it ([`crate::mem::RMW_ATTEMPTS`]).
    Contended,
}

struct ProcessRoot {
    root: u64,
    regions: SpinLock<BTreeMap<u64, UserRegion>>,
    /// The process LDT (`modify_ldt`); a leaf lock.
    ldt: SpinLock<Ldt>,
    /// W+X user pages allowed (PUI-42; set once, never cleared).
    user_wx: AtomicBool,
}

/// A process LDT: validated descriptors ([`crate::seg::Descriptor`]) and a
/// key that is fresh whenever an entry changes, so `user::run` copies it into
/// the entering CPU's LDT only when that CPU holds another version.
#[derive(Default)]
struct Ldt {
    /// 0 = empty (no LDT at all); otherwise unique to these contents.
    key: u64,
    /// Entries `0..len` (the rest are empty).
    entries: Option<alloc::boxed::Box<[u64; crate::seg::LDT_ENTRIES]>>,
    len: usize,
}

/// Source of LDT keys (0 is "no LDT").
static LDT_KEYS: AtomicU64 = AtomicU64::new(1);

/// Process tables for `root`, using the kernel tables' mode and HHDM.
fn process_tables(vm: &Vm, root: u64) -> Option<Tables> {
    vm.tables.as_ref().map(|k| Tables { root, mode: k.mode, hhdm: k.hhdm, frozen: false })
}

/// Free every table below the user half of `t.root` (all leaves must be
/// gone). Returns false, freeing nothing further, if a leaf is still present.
fn free_user_tables(t: &Tables, src: &dyn FrameSource) -> bool {
    fn subtree(t: &Tables, table: u64, level: u8, src: &dyn FrameSource) -> bool {
        for i in 0..512 {
            let e = t.read(table, i);
            if e & bits::PRESENT == 0 {
                continue;
            }
            if level == 1 || e & bits::HUGE != 0 || !subtree(t, e & bits::ADDR, level - 1, src) {
                return false;
            }
            t.write(table, i, 0);
        }
        if let Some(frame) = mem::from_page_table(table) {
            src.release_frame(frame);
            TABLES_FREED.fetch_add(1, Ordering::Relaxed);
        }
        true
    }
    for i in 0..256 {
        let e = t.read(t.root, i);
        if e & bits::PRESENT != 0 {
            if !subtree(t, e & bits::ADDR, t.mode.levels() - 1, src) {
                return false;
            }
            t.write(t.root, i, 0);
        }
    }
    true
}

impl Drop for ProcessRoot {
    fn drop(&mut self) {
        // No CPU has this root loaded (every loader holds a handle), and
        // switching CR3 away flushed its TLB and paging-structure caches.
        // No heap allocation or deallocation may happen under the VM lock:
        // growing or shrinking the heap takes it (heap lock -> VM lock), so
        // everything is moved into vectors sized up front, and they are
        // freed only after the lock is dropped.
        let mut regions: alloc::vec::Vec<(u64, UserRegion)> =
            core::mem::take(&mut *self.regions.lock()).into_iter().collect();
        let mut release = alloc::vec::Vec::with_capacity(regions.len());
        let mut shared = alloc::vec::Vec::with_capacity(regions.len());
        let vm = VM.lock();
        let (Some(t), Some(src)) = (process_tables(&vm, self.root), vm.src) else {
            drop(vm);
            // Cannot prove anything is unmapped: leak it all (a dropped
            // `PhysFrame` stays OWNED; shared regions must not be unmapped).
            for (_, r) in regions.drain(..) {
                if let UserBacking::Shared(s) = r.backing {
                    core::mem::forget(s);
                }
            }
            return;
        };
        let mut clean = true;
        for (va, r) in regions.drain(..) {
            let ok = (0..r.pages).all(|i| t.unmap(va + i as u64 * 4096, PageSize::Size4K, Some(src)).is_ok());
            clean &= ok;
            match r.backing {
                UserBacking::Private(f) if ok => release.push(f),
                // Possibly still mapped: dropping the handle leaks the frame.
                UserBacking::Private(_) => {}
                UserBacking::Shared(s) if ok => shared.push(s),
                UserBacking::Shared(s) => core::mem::forget(s),
            }
        }
        if clean
            && free_user_tables(&t, src)
            && let Some(frame) = mem::from_page_table(self.root)
        {
            src.release_frame(frame);
        }
        drop(vm);
        drop(regions);
        for f in release {
            src.release_frame(f);
        }
        drop(shared); // may unmap regions from the window: needs the VM lock
    }
}

impl AddressSpace {
    /// The kernel's own address space.
    pub fn kernel() -> Self {
        Self(None)
    }

    /// A new process address space (kernel half shared, user half empty).
    pub fn new() -> Result<Self, MapError> {
        let vm = VM.lock();
        let (Some(tables), Some(src)) = (vm.tables.as_ref(), vm.src) else { return Err(MapError::NotActive) };
        let root = src
            .allocate_frame(PageSize::Size4K)
            .ok_or(MapError::OutOfFrames)?
            .into_page_table()
            .ok_or(MapError::Unsupported("root frame not owned"))?;
        for i in 256..512 {
            tables.write(root, i, tables.read(tables.root, i));
        }
        drop(vm);
        Ok(Self(Some(Arc::new(ProcessRoot {
            root,
            regions: SpinLock::new(BTreeMap::new()),
            ldt: SpinLock::new(Ldt::default()),
            user_wx: AtomicBool::new(false),
        }))))
    }

    /// Physical address of the root table (what CR3 holds while it is active).
    pub fn root(&self) -> u64 {
        match &self.0 {
            Some(p) => p.root,
            None => KERNEL_ROOT.load(Ordering::Acquire),
        }
    }

    /// Whether this is the kernel's own space.
    pub fn is_kernel(&self) -> bool {
        self.0.is_none()
    }

    /// Set LDT entry `index` (`modify_ldt` write). Threads of the process
    /// see it on their next entry into Ring 3 (the frame then copies the LDT
    /// into the entering CPU's own). The kernel space has no LDT.
    pub fn set_ldt_entry(&self, index: usize, d: crate::seg::Descriptor) -> Result<(), MapError> {
        let p = self.0.as_deref().ok_or(MapError::Unsupported("the kernel space has no LDT"))?;
        if index >= crate::seg::LDT_ENTRIES {
            return Err(MapError::Unsupported("LDT index out of range"));
        }
        // Allocate (or drop) the table outside the lock: retry if another
        // thread emptied the LDT in between.
        let mut fresh = None;
        let mut old = None;
        loop {
            let mut ldt = p.ldt.lock();
            if ldt.entries.is_none() {
                if d.is_empty() {
                    return Ok(());
                }
                if fresh.is_none() {
                    drop(ldt);
                    fresh = Some(alloc::boxed::Box::new([0u64; crate::seg::LDT_ENTRIES]));
                    continue;
                }
                ldt.entries = fresh.take();
            }
            let Some(entries) = ldt.entries.as_mut() else { continue };
            entries[index] = d.raw();
            let len = (0..crate::seg::LDT_ENTRIES).rev().find(|&i| entries[i] != 0).map_or(0, |i| i + 1);
            ldt.len = len;
            if len == 0 {
                old = ldt.entries.take();
                ldt.key = 0;
            } else {
                ldt.key = LDT_KEYS.fetch_add(1, Ordering::Relaxed);
            }
            break;
        }
        drop(old);
        drop(fresh);
        Ok(())
    }

    /// Copy the LDT's raw entries into `out` (`modify_ldt` read); returns
    /// how many entries the LDT has (entries past the last non-empty one are
    /// not counted).
    pub fn ldt_entries(&self, out: &mut [u64]) -> usize {
        let Some(p) = self.0.as_deref() else { return 0 };
        let ldt = p.ldt.lock();
        if let Some(e) = ldt.entries.as_deref() {
            let n = out.len().min(ldt.len);
            out[..n].copy_from_slice(&e[..n]);
        }
        ldt.len
    }

    /// Give this space a copy of `other`'s LDT (fork).
    pub fn copy_ldt_from(&self, other: &AddressSpace) -> Result<(), MapError> {
        let mut buf = alloc::vec![0u64; crate::seg::LDT_ENTRIES];
        let n = other.ldt_entries(&mut buf);
        for (i, &raw) in buf[..n].iter().enumerate() {
            if raw != 0 {
                // Entries of an LDT are always valid descriptors.
                self.set_ldt_entry(i, crate::seg::Descriptor::from_raw_ldt(raw))?;
            }
        }
        Ok(())
    }

    /// Make the calling CPU's LDT hold this space's (interrupts must be off,
    /// so only this CPU writes its copy). Returns the LDT key (0: none).
    #[cfg_attr(not(target_os = "none"), allow(dead_code))]
    pub(crate) fn sync_ldt(&self, cpu: &crate::smp::PerCpu) -> u64 {
        let Some(p) = self.0.as_deref() else { return 0 };
        let ldt = p.ldt.lock();
        if cpu.ldt_key.load(Ordering::Relaxed) == ldt.key {
            return ldt.key;
        }
        let stale = cpu.ldt_len.load(Ordering::Relaxed);
        let n = ldt.len;
        if let Some(e) = ldt.entries.as_deref() {
            for (slot, &v) in cpu.ldt.iter().zip(&e[..n]) {
                slot.store(v, Ordering::Relaxed);
            }
        }
        for slot in cpu.ldt.iter().take(stale).skip(n) {
            slot.store(0, Ordering::Relaxed);
        }
        cpu.ldt_len.store(n, Ordering::Relaxed);
        cpu.ldt_key.store(ldt.key, Ordering::Relaxed);
        ldt.key
    }

    fn user_root(&self, va: u64, pages: usize) -> Result<&ProcessRoot, MapError> {
        let p = self.0.as_deref().ok_or(MapError::Unsupported("the kernel space has no user half"))?;
        let len = (pages as u64).checked_mul(4096).ok_or(MapError::NotCanonical)?;
        if !va.is_multiple_of(4096) {
            return Err(MapError::Misaligned);
        }
        let end = va.checked_add(len).filter(|_| va >= USER_MIN && pages > 0).ok_or(MapError::NotCanonical)?;
        if end > user_limit() {
            return Err(MapError::NotCanonical);
        }
        if end > user_top() {
            return Err(MapError::Reserved);
        }
        Ok(p)
    }

    /// Map one owned 4 KiB frame at user address `va`. The space keeps the
    /// frame until [`unmap_user`](Self::unmap_user) (or its last handle drops).
    pub fn map_user_frame(&self, va: u64, frame: PhysFrame, access: UserAccess) -> Result<(), (MapError, PhysFrame)> {
        if frame.size() != PageSize::Size4K {
            return Err((MapError::Unsupported("user pages are 4 KiB"), frame));
        }
        let p = match self.user_root(va, 1) {
            Ok(p) => p,
            Err(e) => return Err((e, frame)),
        };
        let mut regions = p.regions.lock();
        let vm = VM.lock();
        let (Some(t), Some(src)) = (process_tables(&vm, p.root), vm.src) else {
            return Err((MapError::NotActive, frame));
        };
        let rwx = access == UserAccess::ReadWriteExecute;
        if rwx && !p.user_wx.load(Ordering::Acquire) {
            return Err((MapError::Unsupported("W+X user page without the W^X compatibility opt-in"), frame));
        }
        let stats = &mut MapStats::default();
        if let Err(e) = t.map_leaf_as(va, frame.start(), PageSize::Size4K, access.flags(), true, Some(rwx), src, stats)
        {
            return Err((e, frame));
        }
        drop(vm);
        regions.insert(va, UserRegion { pages: 1, access, backing: UserBacking::Private(frame) });
        Ok(())
    }

    /// Map every page of `shm` contiguously at user address `va` (rw- or
    /// r--, never executable). The space keeps a handle to the region.
    pub fn map_user_shared(&self, va: u64, shm: &crate::shm::SharedMemory, writable: bool) -> Result<(), MapError> {
        let p = self.user_root(va, shm.pages())?;
        let flags = if writable { PageFlags::READ_WRITE } else { PageFlags::READ_ONLY };
        let mut regions = p.regions.lock();
        let vm = VM.lock();
        let (Some(t), Some(src)) = (process_tables(&vm, p.root), vm.src) else { return Err(MapError::NotActive) };
        for i in 0..shm.pages() {
            let page_va = va + i as u64 * 4096;
            if let Err(e) =
                t.map_leaf(page_va, shm.page_pa(i), PageSize::Size4K, flags, true, src, &mut MapStats::default())
            {
                for j in 0..i {
                    let _ = t.unmap(va + j as u64 * 4096, PageSize::Size4K, Some(src));
                }
                return Err(e);
            }
        }
        drop(vm);
        let access = if writable { UserAccess::ReadWrite } else { UserAccess::ReadOnly };
        regions.insert(va, UserRegion { pages: shm.pages(), access, backing: UserBacking::Shared(shm.clone()) });
        Ok(())
    }

    /// Remove the user mapping that starts at `va` (every CPU stops seeing
    /// it first). Returns the frame of a private page; a shared region's
    /// handle is dropped.
    pub fn unmap_user(&self, va: u64) -> Result<Option<PhysFrame>, MapError> {
        let p = self.user_root(va, 1)?;
        let mut regions = p.regions.lock();
        let region = regions.remove(&va).ok_or(MapError::NotMapped)?;
        let vm = VM.lock();
        let (Some(t), Some(src)) = (process_tables(&vm, p.root), vm.src) else { return Err(MapError::NotActive) };
        for i in 0..region.pages {
            // Only this type edits user leaves, and the region was recorded
            // as mapped: a failure here would leave a page the user can still
            // reach, so it must not be released.
            t.unmap(va + i as u64 * 4096, PageSize::Size4K, Some(src)).expect("recorded user page vanished");
        }
        drop(vm);
        drop(regions);
        Ok(match region.backing {
            UserBacking::Private(f) => Some(f),
            UserBacking::Shared(_) => None,
        })
    }

    /// Copy user memory at `va` into `buf`, as user code would read it:
    /// every byte must lie in a page mapped in this space (any access
    /// allows reading). Copies nothing on failure. Private pages are read
    /// through their owned frame; shared regions refuse (they are exposed
    /// to the kernel as atomics only).
    pub fn read_user(&self, va: u64, buf: &mut [u8]) -> Result<(), UserFault> {
        self.copy_user(va, buf.len(), false, |frame, off, at, len| frame.read_bytes(off, &mut buf[at..at + len]))
    }

    /// Copy `data` into user memory at `va`, as user code would write it:
    /// every byte must lie in a private page mapped rw-. Writes nothing on
    /// failure.
    pub fn write_user(&self, va: u64, data: &[u8]) -> Result<(), UserFault> {
        self.copy_user(va, data.len(), true, |frame, off, at, len| frame.write_bytes(off, &data[at..at + len]))
    }

    /// The user-atomic primitive: one locked read-modify-write of the `u32`
    /// at user address `va` (4-byte aligned) through its owned frame
    /// ([`PhysFrame::rmw_u32`]), so user threads running on other CPUs see a
    /// single atomic update and none of theirs is lost (what `FUTEX_WAKE_OP`
    /// needs). The page must be a private page mapped rw-, as for
    /// [`write_user`](Self::write_user); it is checked and the update done
    /// under the regions lock, so it cannot be unmapped in between. Returns
    /// the old value; a misaligned `va` is a fault.
    pub fn rmw_user_u32(&self, va: u64, op: crate::mem::Rmw) -> Result<u32, UserRmwError> {
        let fault = UserRmwError::Fault(UserFault { addr: va, write: true });
        if !va.is_multiple_of(4) {
            return Err(fault);
        }
        let mut out = Err(fault);
        self.copy_user(va, 4, true, |frame, off, _, _| {
            out = frame.rmw_u32(off, op).map_err(|e| match e {
                crate::mem::RmwError::Contended => UserRmwError::Contended,
                crate::mem::RmwError::Bounds => fault,
            });
            out != Err(fault)
        })
        .map_err(UserRmwError::Fault)?;
        out
    }

    /// Check every page of `[va, va + len)` first, then copy page by page
    /// with the regions lock held (so no page can be unmapped and released
    /// in between).
    fn copy_user(
        &self,
        va: u64,
        len: usize,
        write: bool,
        mut copy: impl FnMut(&PhysFrame, u64, usize, usize) -> bool,
    ) -> Result<(), UserFault> {
        let fault = |addr| UserFault { addr, write };
        let p = self.0.as_deref().ok_or(fault(va))?;
        if len == 0 {
            return Ok(());
        }
        let end = va.checked_add(len as u64).filter(|&e| e <= user_top()).ok_or(fault(va))?;
        let regions = p.regions.lock();
        let frame_at = |page: u64| -> Option<&PhysFrame> {
            let (start, r) = regions.range(..=page).next_back()?;
            let inside = page < start + r.pages as u64 * 4096;
            let allowed = !write || r.access.writable();
            match &r.backing {
                UserBacking::Private(f) if inside && allowed => Some(f),
                _ => None,
            }
        };
        let mut page = va & !0xfff;
        while page < end {
            if frame_at(page).is_none() {
                return Err(fault(page.max(va)));
            }
            page += 4096;
        }
        let mut at = 0usize;
        let mut cur = va;
        while cur < end {
            let page = cur & !0xfff;
            let n = ((page + 4096).min(end) - cur) as usize;
            let frame = frame_at(page).ok_or(fault(cur))?;
            if !copy(frame, cur - page, at, n) {
                return Err(fault(cur));
            }
            at += n;
            cur += n as u64;
        }
        Ok(())
    }

    /// PUI-42: let this space map W+X user pages
    /// ([`UserAccess::ReadWriteExecute`], private 4 KiB frames only). One
    /// way: a space never loses it (the personality starts a fresh space at
    /// `execve`). The kernel half is untouched: kernel W^X stays absolute
    /// (`audit_kernel_wx`), and SMEP keeps Ring 0 from running user pages.
    pub fn enable_user_wx(&self) -> Result<(), MapError> {
        let p = self.0.as_deref().ok_or(MapError::Unsupported("the kernel space never holds W+X pages"))?;
        p.user_wx.store(true, Ordering::Release);
        Ok(())
    }

    /// Whether [`enable_user_wx`](Self::enable_user_wx) was called.
    pub fn user_wx(&self) -> bool {
        self.0.as_deref().is_some_and(|p| p.user_wx.load(Ordering::Acquire))
    }

    /// Access of the user page mapped at `va` (page-aligned), if any.
    pub fn user_access(&self, va: u64) -> Option<UserAccess> {
        let p = self.0.as_deref()?;
        let regions = p.regions.lock();
        let (start, r) = regions.range(..=va).next_back()?;
        (va < start + r.pages as u64 * 4096).then_some(r.access)
    }

    /// Translate a user address through this space's tables.
    pub fn translate_user(&self, va: u64) -> Option<Translation> {
        let p = self.0.as_deref()?;
        let vm = VM.lock();
        process_tables(&vm, p.root)?.translate(va)
    }

    /// Number of user regions mapped.
    pub fn user_regions(&self) -> usize {
        self.0.as_deref().map_or(0, |p| p.regions.lock().len())
    }
}

impl fmt::Debug for AddressSpace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_kernel() { write!(f, "AddressSpace(kernel)") } else { write!(f, "AddressSpace({:#x})", self.root()) }
    }
}

impl PartialEq for AddressSpace {
    fn eq(&self, other: &Self) -> bool {
        self.root() == other.root()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_bitmap_reuses_and_bounds() {
        let mut b = SlotBitmap::<2>::new(70);
        let slots: std::vec::Vec<_> = core::iter::from_fn(|| b.alloc()).collect();
        assert_eq!(slots.len(), 70, "limit respected");
        assert_eq!(b.used(), 70);
        assert!(b.alloc().is_none());
        assert!(b.free(33));
        assert!(!b.free(33), "double free refused");
        assert!(!b.free(70), "out of range refused");
        assert_eq!(b.alloc(), Some(33), "freed slot is reused");
    }

    #[test]
    fn window_areas_are_aligned_and_disjoint() {
        let mut end = 0;
        for (size, offset, slots) in WINDOW_AREAS {
            assert!(size.is_aligned(offset), "{} area misaligned", size.label());
            assert!(offset >= end, "areas overlap");
            end = offset + slots as u64 * size.bytes();
        }
        assert!(end <= MMIO_AREA.0 && MMIO_AREA.1 <= WINDOW_SPAN, "MMIO area overlaps the slot areas");
        let shm_end = SHM_AREA.0 + SHM_AREA.1 as u64 * SHM_SLOT_BYTES;
        assert!(SHM_AREA.0 >= WINDOW_AREAS[0].1 + WINDOW_AREAS[0].2 as u64 * 4096, "shm overlaps the 4K area");
        assert!(shm_end <= WINDOW_AREAS[1].1, "shm overlaps the 2M area");
        assert_eq!(MAX_SHARED_PAGES, 512);
        assert!(end <= WINDOW_SPAN);
        assert!(WINDOW_SPAN <= PagingMode::Level4.top_slot_size());
        assert!(STACK_SLOTS as u64 * STACK_SLOT_BYTES <= PagingMode::Level4.top_slot_size());
    }
}
