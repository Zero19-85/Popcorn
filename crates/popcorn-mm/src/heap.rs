//! Kernel heap *policy* over `popcorn_frame::heap::Arena`.
//!
//! * Small requests (size and alignment <= 2 KiB) come from **slab pages**:
//!   each 4 KiB page serves one power-of-two size class (16 B .. 2 KiB);
//!   partially used pages of a class form a doubly linked list (indices in
//!   per-page metadata), and a free slot is found from the frame's bitmap
//!   snapshot of the page.
//! * Larger requests get a **page run**: first fit over a 1-bit-per-page
//!   in-use bitmap, honouring alignment in pages.
//! * Pages are **provided** (backed by a frame and mapped) on first use, and
//!   **retired** (unmapped, frame returned) when a large run is freed or on
//!   [`Heap::trim`].
//!
//! Every block is claimed from the frame, which re-checks it; nothing here can
//! make the kernel hand out overlapping or unmapped memory. All metadata lives
//! outside the heap (frame boot allocations), so the policy never allocates.

use core::alloc::Layout;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use popcorn_frame::heap::{Arena, GRANULE, HeapBlock, HeapPolicy, WORDS_PER_PAGE};
use popcorn_frame::sync::SpinLock;

/// Heap page size.
pub const PAGE: u64 = 4096;
/// Slab size classes (bytes); also their slot alignment.
pub const CLASSES: [u64; 8] = [16, 32, 64, 128, 256, 512, 1024, 2048];
/// Freeing a large run of at least this many pages returns them to the
/// frame allocator immediately.
pub const RETIRE_RUN_PAGES: u64 = 16;
/// Metadata words per page.
pub const META_WORDS_PER_PAGE: usize = 2;

const NONE: u32 = u32::MAX;

/// Backs and un-backs heap pages (frame allocator + `heap::grow`/`shrink`
/// in the kernel; plain `Arena::provide`/`retire` in tests).
pub trait PageProvider: Sync {
    /// Make `page` available in `arena`.
    fn provide(&self, arena: &Arena, page: u64) -> bool;
    /// Make the (fully free) `page` unavailable and give its memory back.
    fn retire(&self, arena: &Arena, page: u64) -> bool;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Free,
    Slab { class: usize, used: u32 },
    Large { pages: u32 },
    Tail,
}

/// Unpacked per-page metadata (word 0: kind/class/used/flags; word 1: links
/// or run length).
#[derive(Clone, Copy, Debug)]
struct PageMeta {
    kind: Kind,
    provided: bool,
    prev: u32,
    next: u32,
}

impl PageMeta {
    fn unpack(w0: u64, w1: u64) -> Self {
        let kind = match w0 & 0xff {
            1 => Kind::Slab { class: ((w0 >> 8) & 0xff) as usize, used: (w0 >> 32) as u32 },
            2 => Kind::Large { pages: (w0 >> 32) as u32 },
            3 => Kind::Tail,
            _ => Kind::Free,
        };
        Self { kind, provided: w0 & (1 << 16) != 0, prev: w1 as u32, next: (w1 >> 32) as u32 }
    }

    fn pack(self) -> (u64, u64) {
        let (tag, class, n) = match self.kind {
            Kind::Free => (0, 0, 0),
            Kind::Slab { class, used } => (1, class as u64, u64::from(used)),
            Kind::Large { pages } => (2, 0, u64::from(pages)),
            Kind::Tail => (3, 0, 0),
        };
        let w0 = tag | (class << 8) | (u64::from(self.provided) << 16) | (n << 32);
        (w0, u64::from(self.prev) | (u64::from(self.next) << 32))
    }
}

struct State {
    meta: &'static [AtomicU64],
    in_use: &'static [AtomicU64],
    partial: [u32; CLASSES.len()],
    /// No page below this is free (first-fit start).
    first_free: u64,
}

// Metadata is only touched under the heap lock; atomics are just cells here.
impl State {
    fn get(&self, page: u64) -> PageMeta {
        let i = page as usize * META_WORDS_PER_PAGE;
        PageMeta::unpack(self.meta[i].load(Ordering::Relaxed), self.meta[i + 1].load(Ordering::Relaxed))
    }

    fn set(&self, page: u64, m: PageMeta) {
        let i = page as usize * META_WORDS_PER_PAGE;
        let (w0, w1) = m.pack();
        self.meta[i].store(w0, Ordering::Relaxed);
        self.meta[i + 1].store(w1, Ordering::Relaxed);
    }

    fn update(&self, page: u64, f: impl FnOnce(&mut PageMeta)) {
        let mut m = self.get(page);
        f(&mut m);
        self.set(page, m);
    }

    fn is_used(&self, page: u64) -> bool {
        self.in_use[(page / 64) as usize].load(Ordering::Relaxed) & (1 << (page % 64)) != 0
    }

    fn set_used(&mut self, page: u64, used: bool) {
        let (w, b) = (&self.in_use[(page / 64) as usize], 1u64 << (page % 64));
        if used {
            w.fetch_or(b, Ordering::Relaxed);
        } else {
            w.fetch_and(!b, Ordering::Relaxed);
            self.first_free = self.first_free.min(page);
        }
    }

    fn link(&mut self, class: usize, page: u64) {
        let head = self.partial[class];
        self.update(page, |m| {
            m.prev = NONE;
            m.next = head;
        });
        if head != NONE {
            self.update(u64::from(head), |m| m.prev = page as u32);
        }
        self.partial[class] = page as u32;
    }

    fn unlink(&mut self, class: usize, page: u64) {
        let m = self.get(page);
        if m.prev == NONE {
            if self.partial[class] == page as u32 {
                self.partial[class] = m.next;
            }
        } else {
            self.update(u64::from(m.prev), |p| p.next = m.next);
        }
        if m.next != NONE {
            self.update(u64::from(m.next), |n| n.prev = m.prev);
        }
        self.update(page, |x| {
            x.prev = NONE;
            x.next = NONE;
        });
    }
}

/// Heap counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapStats {
    /// Arena capacity in pages.
    pub capacity_pages: u64,
    /// Pages currently backed by RAM.
    pub provided_pages: u64,
    /// Pages in slabs or runs.
    pub used_pages: u64,
    /// Bytes claimed from the frame (including slab/page rounding).
    pub claimed_bytes: u64,
    /// Successful allocations / frees.
    pub allocs: u64,
    #[allow(missing_docs)]
    pub frees: u64,
    /// Allocations that could not be satisfied.
    pub failures: u64,
    /// Pages retired back to the frame allocator (cumulative).
    pub retired_pages: u64,
    /// Policy/frame disagreements (should stay 0).
    pub inconsistencies: u64,
}

#[derive(Default)]
struct Counters {
    allocs: AtomicU64,
    frees: AtomicU64,
    failures: AtomicU64,
    retired: AtomicU64,
    inconsistencies: AtomicU64,
}

/// Slab + page-run heap policy over one arena.
pub struct Heap {
    arena: &'static Arena,
    provider: &'static dyn PageProvider,
    state: SpinLock<State>,
    counters: Counters,
}

impl fmt::Debug for Heap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Heap").field("arena", self.arena).field("stats", &self.stats()).finish()
    }
}

/// Size class index for a small request, if it fits a slab.
pub fn class_for(layout: Layout) -> Option<usize> {
    let need = (layout.size() as u64).max(layout.align() as u64).max(GRANULE);
    CLASSES.iter().position(|&c| c >= need)
}

impl Heap {
    /// A heap over `arena`; `meta` needs [`META_WORDS_PER_PAGE`] words per
    /// arena page and `in_use` one bit per page.
    pub fn new(
        arena: &'static Arena,
        provider: &'static dyn PageProvider,
        meta: &'static [AtomicU64],
        in_use: &'static [AtomicU64],
    ) -> Option<Self> {
        let pages = arena.pages();
        if (meta.len() as u64) < pages * META_WORDS_PER_PAGE as u64 || (in_use.len() as u64) < pages.div_ceil(64) {
            return None;
        }
        if pages >= u64::from(NONE) {
            return None;
        }
        let state = State { meta, in_use, partial: [NONE; CLASSES.len()], first_free: 0 };
        for p in 0..pages {
            state.set(p, PageMeta { kind: Kind::Free, provided: false, prev: NONE, next: NONE });
        }
        for w in in_use {
            w.store(0, Ordering::Relaxed);
        }
        Some(Self { arena, provider, state: SpinLock::new(state), counters: Counters::default() })
    }

    /// The arena this heap manages.
    pub fn arena(&self) -> &'static Arena {
        self.arena
    }

    fn page_addr(&self, page: u64) -> u64 {
        self.arena.base() + page * PAGE
    }

    /// First fit for `n` free pages aligned to `align` pages; provides them.
    fn alloc_run(&self, st: &mut State, n: u64, align: u64) -> Option<u64> {
        let total = self.arena.pages();
        let mut start = st.first_free.div_ceil(align) * align;
        while start + n <= total {
            if let Some(used) = (start..start + n).find(|&p| st.is_used(p)) {
                start = (used + 1).div_ceil(align) * align;
                continue;
            }
            for p in start..start + n {
                if !st.get(p).provided {
                    if !self.provider.provide(self.arena, p) {
                        return None; // pages provided so far stay provided (and free)
                    }
                    st.update(p, |m| m.provided = true);
                }
            }
            for p in start..start + n {
                st.set_used(p, true);
            }
            if start == st.first_free {
                st.first_free = start + n;
            }
            return Some(start);
        }
        None
    }

    fn free_run(&self, st: &mut State, page: u64, n: u64, retire: bool) {
        for p in page..page + n {
            st.update(p, |m| m.kind = Kind::Free);
            st.set_used(p, false);
            if retire && self.provider.retire(self.arena, p) {
                st.update(p, |m| m.provided = false);
                self.counters.retired.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn alloc_small(&self, st: &mut State, class: usize) -> Option<HeapBlock> {
        let size = CLASSES[class];
        let slots = (PAGE / size) as u32;
        let g = size / GRANULE;
        loop {
            let page = if st.partial[class] != NONE {
                u64::from(st.partial[class])
            } else {
                let p = self.alloc_run(st, 1, 1)?;
                st.update(p, |m| m.kind = Kind::Slab { class, used: 0 });
                st.link(class, p);
                p
            };
            let bits = self.arena.page_bits(page)?;
            let Some(slot) = find_free_slot(&bits, g) else {
                // Metadata says partial but the frame says full: resync.
                self.counters.inconsistencies.fetch_add(1, Ordering::Relaxed);
                st.unlink(class, page);
                continue;
            };
            let block = self.arena.claim(self.page_addr(page) + slot * size, size).ok()?;
            let mut full = false;
            st.update(page, |m| {
                if let Kind::Slab { used, .. } = &mut m.kind {
                    *used += 1;
                    full = *used == slots;
                }
            });
            if full {
                st.unlink(class, page);
            }
            return Some(block);
        }
    }

    fn alloc_large(&self, st: &mut State, layout: Layout) -> Option<HeapBlock> {
        let n = (layout.size() as u64).div_ceil(PAGE).max(1);
        let align = (layout.align() as u64).div_ceil(PAGE).max(1);
        let pages = u32::try_from(n).ok()?;
        let page = self.alloc_run(st, n, align)?;
        st.update(page, |m| m.kind = Kind::Large { pages });
        for p in page + 1..page + n {
            st.update(p, |m| m.kind = Kind::Tail);
        }
        match self.arena.claim(self.page_addr(page), n * PAGE) {
            Ok(b) => Some(b),
            Err(_) => {
                self.counters.inconsistencies.fetch_add(1, Ordering::Relaxed);
                self.free_run(st, page, n, false);
                None
            }
        }
    }

    /// Allocate (also used directly by tests; the kernel goes through `GlobalAlloc`).
    pub fn allocate(&self, layout: Layout) -> Option<HeapBlock> {
        let mut st = self.state.lock();
        let block = match class_for(layout) {
            Some(class) => self.alloc_small(&mut st, class),
            None => self.alloc_large(&mut st, layout),
        };
        let counter = if block.is_some() { &self.counters.allocs } else { &self.counters.failures };
        counter.fetch_add(1, Ordering::Relaxed);
        block
    }

    /// Free a block of this heap's arena.
    pub fn deallocate(&self, block: HeapBlock) {
        let (addr, size) = (block.addr(), block.size());
        let Some(page) = addr.checked_sub(self.arena.base()).map(|o| o / PAGE) else {
            self.counters.inconsistencies.fetch_add(1, Ordering::Relaxed);
            drop(block); // leaks the range: never reused
            return;
        };
        let mut st = self.state.lock();
        if let Err(b) = self.arena.release(block) {
            self.counters.inconsistencies.fetch_add(1, Ordering::Relaxed);
            drop(b); // foreign block: leak it
            return;
        }
        self.counters.frees.fetch_add(1, Ordering::Relaxed);
        match st.get(page).kind {
            Kind::Slab { class, used } if CLASSES[class] == size && used > 0 => {
                let slots = (PAGE / CLASSES[class]) as u32;
                st.update(page, |m| m.kind = Kind::Slab { class, used: used - 1 });
                if used == slots {
                    st.link(class, page); // was full
                }
                if used == 1 {
                    st.unlink(class, page);
                    self.free_run(&mut st, page, 1, false);
                }
            }
            Kind::Large { pages } if u64::from(pages) * PAGE == size => {
                let n = u64::from(pages);
                self.free_run(&mut st, page, n, n >= RETIRE_RUN_PAGES);
            }
            _ => {
                self.counters.inconsistencies.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Retire every provided page that is not in use, keeping the lowest
    /// `keep` of them. Returns pages retired.
    pub fn trim(&self, keep: u64) -> u64 {
        let st = self.state.lock();
        let (mut kept, mut retired) = (0, 0);
        for p in 0..self.arena.pages() {
            let m = st.get(p);
            if !m.provided || st.is_used(p) {
                continue;
            }
            if kept < keep {
                kept += 1;
            } else if self.provider.retire(self.arena, p) {
                st.update(p, |m| m.provided = false);
                retired += 1;
            }
        }
        self.counters.retired.fetch_add(retired, Ordering::Relaxed);
        retired
    }

    /// Current counters.
    pub fn stats(&self) -> HeapStats {
        let st = self.state.lock();
        let (mut provided, mut used) = (0, 0);
        for p in 0..self.arena.pages() {
            provided += u64::from(st.get(p).provided);
            used += u64::from(st.is_used(p));
        }
        let c = &self.counters;
        HeapStats {
            capacity_pages: self.arena.pages(),
            provided_pages: provided,
            used_pages: used,
            claimed_bytes: self.arena.claimed_bytes(),
            allocs: c.allocs.load(Ordering::Relaxed),
            frees: c.frees.load(Ordering::Relaxed),
            failures: c.failures.load(Ordering::Relaxed),
            retired_pages: c.retired.load(Ordering::Relaxed),
            inconsistencies: c.inconsistencies.load(Ordering::Relaxed),
        }
    }
}

impl HeapPolicy for Heap {
    fn alloc(&self, layout: Layout) -> Option<HeapBlock> {
        self.allocate(layout)
    }

    fn free(&self, block: HeapBlock) {
        self.deallocate(block)
    }
}

/// First slot of `g` granules (slot-aligned) whose bits are all clear.
fn find_free_slot(bits: &[u64; WORDS_PER_PAGE], g: u64) -> Option<u64> {
    if g > 64 {
        let words = (g / 64) as usize;
        return bits.chunks(words).position(|c| c.iter().all(|&w| w == 0)).map(|i| i as u64);
    }
    let mask = if g == 64 { u64::MAX } else { (1u64 << g) - 1 };
    let per_word = 64 / g;
    for (w, &word) in bits.iter().enumerate() {
        if word == u64::MAX {
            continue;
        }
        for k in 0..per_word {
            if word & (mask << (k * g)) == 0 {
                return Some(w as u64 * per_word + k);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    struct TestPages;
    impl PageProvider for TestPages {
        fn provide(&self, arena: &Arena, page: u64) -> bool {
            arena.provide(page).is_ok()
        }
        fn retire(&self, arena: &Arena, page: u64) -> bool {
            arena.retire(page).is_ok()
        }
    }
    static PAGES: TestPages = TestPages;

    const BASE: u64 = 0x4000_0000;

    fn words(n: usize) -> &'static [AtomicU64] {
        Box::leak((0..n).map(|_| AtomicU64::new(0)).collect::<Vec<_>>().into_boxed_slice())
    }

    fn heap(pages: usize) -> Heap {
        let arena = Box::leak(Box::new(
            Arena::detached(BASE, words(pages * WORDS_PER_PAGE), words(pages * WORDS_PER_PAGE)).unwrap(),
        ));
        Heap::new(arena, &PAGES, words(pages * META_WORDS_PER_PAGE), words(pages.div_ceil(64))).unwrap()
    }

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    #[test]
    fn size_classes() {
        assert_eq!(class_for(layout(1, 1)), Some(0));
        assert_eq!(class_for(layout(17, 8)), Some(1));
        assert_eq!(class_for(layout(8, 64)), Some(2), "alignment picks the class");
        assert_eq!(class_for(layout(2048, 8)), Some(7));
        assert_eq!(class_for(layout(2049, 8)), None);
        assert_eq!(class_for(layout(8, 4096)), None);
    }

    #[test]
    fn find_slot_respects_slot_alignment() {
        let mut bits = [0u64; WORDS_PER_PAGE];
        bits[0] = 0b0110; // granules 1,2 busy
        assert_eq!(find_free_slot(&bits, 1), Some(0));
        assert_eq!(find_free_slot(&bits, 2), Some(2), "slot 0 (granules 0-1) and 1 (2-3) busy");
        bits = [u64::MAX, 1, 0, 0];
        assert_eq!(find_free_slot(&bits, 128), Some(1));
        assert_eq!(find_free_slot(&bits, 64), Some(2));
        assert_eq!(find_free_slot(&[u64::MAX; 4], 1), None);
    }

    #[test]
    fn small_allocations_are_aligned_distinct_and_reused() {
        let h = heap(16);
        let mut blocks = Vec::new();
        for &c in &CLASSES {
            for _ in 0..3 {
                let b = h.allocate(layout(c as usize, c as usize)).unwrap();
                assert_eq!(b.addr() % c, 0, "class {c} slot misaligned");
                assert_eq!(b.size(), c);
                blocks.push(b);
            }
        }
        let st = h.stats();
        // One slab page per class, plus a second for the third 2 KiB block.
        assert_eq!(st.used_pages, CLASSES.len() as u64 + 1);
        assert_eq!(st.claimed_bytes, CLASSES.iter().sum::<u64>() * 3);
        let first_block = blocks.remove(0);
        let first = first_block.addr();
        h.deallocate(first_block);
        h.deallocate(h.allocate(layout(1, 1)).unwrap()); // churn
        for b in blocks {
            h.deallocate(b);
        }
        let again = h.allocate(layout(16, 16)).unwrap();
        assert_eq!(again.addr(), first, "freed slot reused");
        h.deallocate(again);
        let st = h.stats();
        assert_eq!((st.used_pages, st.claimed_bytes, st.inconsistencies), (0, 0, 0), "empty slabs released");
        assert_eq!(st.provided_pages, CLASSES.len() as u64 + 1, "pages stay provided until trimmed");
    }

    #[test]
    fn full_slab_pages_leave_and_rejoin_the_partial_list() {
        let h = heap(4);
        let per_page = (PAGE / 2048) as usize;
        let blocks: Vec<_> = (0..per_page * 2).map(|_| h.allocate(layout(2000, 8)).unwrap()).collect();
        assert_eq!(h.stats().used_pages, 2);
        let pages: std::collections::BTreeSet<_> = blocks.iter().map(|b| (b.addr() - BASE) / PAGE).collect();
        assert_eq!(pages.len(), 2);
        let mut it = blocks.into_iter();
        let freed = it.next().unwrap();
        let addr = freed.addr();
        h.deallocate(freed);
        let again = h.allocate(layout(2048, 8)).unwrap();
        assert_eq!(again.addr(), addr, "full page came back to the list");
        assert_eq!(h.stats().used_pages, 2, "no third page needed");
        it.chain([again]).for_each(|b| h.deallocate(b));
        assert_eq!(h.stats().used_pages, 0);
    }

    #[test]
    fn large_runs_are_page_aligned_and_honour_alignment() {
        let h = heap(64);
        let a = h.allocate(layout(5000, 8)).unwrap();
        assert_eq!((a.addr() % PAGE, a.size()), (0, 2 * PAGE));
        let b = h.allocate(layout(PAGE as usize, 16 * PAGE as usize)).unwrap();
        assert_eq!((b.addr() - BASE) % (16 * PAGE), 0, "64 KiB alignment");
        let s = h.allocate(layout(8, 8)).unwrap();
        assert!(s.addr() < b.addr(), "first fit fills the gap below the aligned run");
        for x in [a, b, s] {
            h.deallocate(x);
        }
        assert_eq!(h.stats().used_pages, 0);
    }

    #[test]
    fn big_runs_retire_and_trim_reclaims() {
        let h = heap(64);
        let big = h.allocate(layout((RETIRE_RUN_PAGES * PAGE) as usize, 8)).unwrap();
        assert_eq!(h.stats().provided_pages, RETIRE_RUN_PAGES);
        h.deallocate(big);
        let st = h.stats();
        assert_eq!((st.provided_pages, st.retired_pages), (0, RETIRE_RUN_PAGES), "big run given back at once");
        assert_eq!(h.arena().available_pages(), 0);

        let small: Vec<_> = (0..10).map(|_| h.allocate(layout(3 * PAGE as usize, 8)).unwrap()).collect();
        small.into_iter().for_each(|b| h.deallocate(b));
        assert_eq!(h.stats().provided_pages, 30, "small runs stay provided");
        assert_eq!(h.trim(4), 26);
        assert_eq!(h.stats().provided_pages, 4);
        // Retired pages are provided again on demand.
        let again = h.allocate(layout(10 * PAGE as usize, 8)).unwrap();
        assert_eq!(again.addr(), BASE, "first fit from page 0");
        assert_eq!(h.stats().provided_pages, 10, "4 kept + 6 provided again");
        h.deallocate(again);
    }

    #[test]
    fn exhaustion_fails_cleanly_and_recovers() {
        let h = heap(4);
        let blocks: Vec<_> = core::iter::from_fn(|| h.allocate(layout(PAGE as usize, 8))).collect();
        assert_eq!(blocks.len(), 4);
        assert!(h.allocate(layout(8, 8)).is_none());
        assert!(h.stats().failures >= 1);
        blocks.into_iter().for_each(|b| h.deallocate(b));
        assert!(h.allocate(layout(8, 8)).is_some());
        assert_eq!(h.stats().inconsistencies, 0);
    }

    #[test]
    fn random_workload_matches_a_shadow_model() {
        let h = heap(1024);
        let mut live: BTreeMap<u64, (HeapBlock, Layout)> = BTreeMap::new();
        let mut x: u64 = 0x1234_5678;
        for step in 0..20_000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            if live.len() < 400 && (x >> 33) % 3 != 0 {
                let size = match (x >> 20) % 10 {
                    0 => ((x >> 40) % 40_000 + 1) as usize,
                    _ => ((x >> 40) % 2048 + 1) as usize,
                };
                let align = 1usize << ((x >> 8) % 7);
                let l = layout(size, align);
                let b = h.allocate(l).unwrap_or_else(|| panic!("step {step}: {l:?} failed"));
                assert_eq!(b.addr() % align as u64, 0);
                assert!(b.size() >= size as u64);
                if let Some((&prev, (pb, _))) = live.range(..b.addr()).next_back() {
                    assert!(prev + pb.size() <= b.addr(), "overlap with {prev:#x}");
                }
                if let Some((&next, _)) = live.range(b.addr()..).next() {
                    assert!(b.addr() + b.size() <= next, "overlap with {next:#x}");
                }
                live.insert(b.addr(), (b, l));
            } else if let Some(&k) = live.keys().nth(((x >> 12) as usize) % live.len().max(1)) {
                h.deallocate(live.remove(&k).unwrap().0);
            }
        }
        let claimed: u64 = live.values().map(|(b, _)| b.size()).sum();
        assert_eq!(h.stats().claimed_bytes, claimed);
        live.into_values().for_each(|(b, _)| h.deallocate(b));
        let st = h.stats();
        assert_eq!((st.used_pages, st.claimed_bytes, st.inconsistencies), (0, 0, 0));
    }
}
