//! 4-level and 5-level (LA57) page tables over the HHDM.
//!
//! * [`init_kernel_space`] builds Popcorn's own kernel root: the kernel image
//!   with W^X per section (guard pages left unmapped), the HHDM with huge
//!   pages, and the framebuffer write-combining; then programs PAT, EFER.NXE
//!   and CR0.WP and switches CR3.
//! * The only safe way to create further mappings is [`map_frame`]: an owned
//!   [`PhysFrame`] into the dynamic window (one top-level slot), never
//!   executable. [`unmap`] consumes the [`KernelMapping`] and gives the frame
//!   back, so a mapping can never outlive its handle or alias a page table.
//!
//! Page-table frames come from a [`FrameSource`] (popcorn-mm's allocator) and
//! become frame-owned on use.

use core::fmt;
use core::ptr;

use crate::addr::{PageSize, PagingMode, align_up, best_page_size, table_index};
use crate::cpu;
use crate::mem::PhysFrame;
use crate::pte::{self, CacheMode, PageFlags, bits};
use crate::sync::SpinLock;

/// Supplies physical frames (e.g. `popcorn_mm::FrameAllocator`).
pub trait FrameSource {
    /// Allocate a block of `size`.
    fn allocate_frame(&self, size: PageSize) -> Option<PhysFrame>;
}

/// Mapping failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// Virtual address is not canonical for the active paging mode.
    NotCanonical,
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
    /// Popcorn's page tables are not active yet.
    NotActive,
    /// `init_kernel_space` already ran.
    AlreadyActive,
    /// Unsupported configuration.
    Unsupported(&'static str),
}

/// Top-level slot reserved for dynamic kernel mappings (in both modes:
/// 4-level `0xffff_e000_0000_0000`, 5-level `0xffc0_0000_0000_0000`).
pub const WINDOW_SLOT: usize = 448;

/// Paging mode currently active on this CPU (CR4.LA57).
pub fn current_mode() -> PagingMode {
    if cpu::read_cr4() & cpu::CR4_LA57 != 0 { PagingMode::Level5 } else { PagingMode::Level4 }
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
    /// Memory type, if one Popcorn uses.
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
}

struct Walk {
    table: u64,
    index: usize,
    size: PageSize,
    entry: u64,
    writable: bool,
    executable: bool,
}

impl Tables {
    fn current(hhdm: u64) -> Self {
        Self { root: cpu::read_cr3() & bits::ADDR, mode: current_mode(), hhdm }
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
                return Some(Walk { table, index, size, entry, writable, executable });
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
                let frame = src.allocate_frame(PageSize::Size4K).ok_or(MapError::OutOfFrames)?;
                let next = frame.into_page_table().ok_or(MapError::Unsupported("page-table frame not owned"))?;
                self.write(table, index, pte::encode_table(next));
                stats.table_frames += 1;
                table = next;
            } else if level <= 3 && entry & bits::HUGE != 0 {
                return Err(MapError::HugePageConflict);
            } else {
                table = entry & bits::ADDR;
            }
        }
        let index = table_index(va, size.leaf_level());
        if self.read(table, index) & bits::PRESENT != 0 {
            return Err(MapError::AlreadyMapped);
        }
        self.write(table, index, pte::encode_leaf(pa, size, flags));
        stats.add(size);
        Ok(())
    }

    /// Remove the `size` leaf at `va`; returns its physical base.
    fn unmap(&self, va: u64, size: PageSize) -> Result<u64, MapError> {
        let w = self.walk(va).ok_or(MapError::NotMapped)?;
        if w.size != size || !size.is_aligned(va) {
            return Err(MapError::HugePageConflict);
        }
        self.write(w.table, w.index, 0);
        cpu::invlpg(va);
        Ok(pte::decode_leaf(w.entry, w.size).pa)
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

struct Vm {
    tables: Option<Tables>,
    window_next: u64,
    window_end: u64,
}

static VM: SpinLock<Vm> = SpinLock::new(Vm { tables: None, window_next: 0, window_end: 0 });

/// Whether Popcorn's own page tables are active.
pub fn is_active() -> bool {
    VM.lock().tables.is_some()
}

/// Physical address of Popcorn's root table, once active.
pub fn kernel_root() -> Option<u64> {
    VM.lock().tables.as_ref().map(|t| t.root)
}

/// `[start, end)` of the dynamic mapping window, once active.
pub fn window() -> Option<(u64, u64)> {
    let vm = VM.lock();
    vm.tables.as_ref().map(|t| (t.mode.top_slot_base(WINDOW_SLOT), vm.window_end))
}

/// Translate `va` through the page tables currently loaded in CR3.
pub fn translate(va: u64) -> Option<Translation> {
    let hhdm = crate::boot::info()?.hhdm_offset();
    Tables::current(hhdm).translate(va)
}

/// Unmap one 4 KiB page of the kernel image in the live (bootloader) tables.
/// Used before Popcorn's tables exist to arm the stack guard pages early.
///
/// # Safety
/// `va` must be a page that no code will access afterwards, and no other CPU
/// may be running.
#[cfg(target_os = "none")]
pub(crate) unsafe fn unmap_boot_page(hhdm: u64, va: u64) -> Result<(), MapError> {
    Tables::current(hhdm).unmap(va, PageSize::Size4K).map(|_| ())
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
    /// IA32_PAT before Popcorn reprogrammed it.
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

/// Build Popcorn's kernel page tables and switch CR3 to them. Once only.
#[cfg(target_os = "none")]
pub fn init_kernel_space(src: &dyn FrameSource) -> Result<KernelSpaceReport, MapError> {
    use crate::addr::{PAGE_SIZE, align_down};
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
    let new = Tables { root, mode, hhdm };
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
    report.table_frames += kstats.table_frames + report.hhdm.table_frames + report.framebuffer.table_frames;

    // 4. Switch.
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

    vm.window_next = window_base;
    vm.window_end = window_base + mode.top_slot_size();
    vm.tables = Some(new);
    Ok(report)
}

/// Host builds have no kernel image to map.
#[cfg(not(target_os = "none"))]
pub fn init_kernel_space(_src: &dyn FrameSource) -> Result<KernelSpaceReport, MapError> {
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
/// the frame is handed back.
pub fn map_frame(
    frame: PhysFrame,
    writable: bool,
    src: &dyn FrameSource,
) -> Result<KernelMapping, (MapError, PhysFrame)> {
    let mut vm = VM.lock();
    let Some(tables) = vm.tables.as_ref() else { return Err((MapError::NotActive, frame)) };
    let size = frame.size();
    let va = align_up(vm.window_next, size.bytes());
    if va.checked_add(size.bytes()).is_none_or(|end| end > vm.window_end) {
        return Err((MapError::WindowExhausted, frame));
    }
    let flags = if writable { PageFlags::READ_WRITE } else { PageFlags::READ_ONLY };
    let mut stats = MapStats::default();
    if let Err(e) = tables.map(va, frame.start(), size, flags, src, &mut stats) {
        return Err((e, frame));
    }
    vm.window_next = va + size.bytes();
    Ok(KernelMapping { va, writable, frame })
}

/// Remove a dynamic mapping and return its frame.
pub fn unmap(mapping: KernelMapping) -> PhysFrame {
    let vm = VM.lock();
    let tables = vm.tables.as_ref().expect("KernelMapping exists without active tables");
    // A handle's page is only ever removed here, so this cannot fail; if it
    // did, returning the frame while still mapped would be unsound.
    tables.unmap(mapping.va, mapping.frame.size()).expect("dynamic mapping vanished");
    mapping.frame
}
