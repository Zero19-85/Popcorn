//! Kernel heap *mechanism*: the frame validates, `popcorn-mm` decides.
//!
//! The heap lives in its own top-level slot ([`paging::HEAP_SLOT`]), mapped
//! rw- NX one 4 KiB page at a time. An [`Arena`] tracks it with two bits per
//! 16-byte granule:
//!
//! * `alloc` = 1 if the granule belongs to a claimed block, *or* the page is
//!   not available (unmapped pages are all-ones, so nothing can be claimed
//!   there);
//! * `end` = 1 on the last granule of each claimed block, so the frame can
//!   recover a block's extent from its address alone.
//!
//! Placement policy (size classes, slabs, page runs, when to grow or shrink)
//! is supplied by a safe [`HeapPolicy`] registered with [`set_policy`]. The
//! policy never sees a pointer: it names an address range and asks
//! [`Arena::claim`] for it; the frame atomically marks the granules and only
//! then mints an unforgeable [`HeapBlock`]. The `GlobalAlloc` bridge (the only
//! code here that creates heap pointers) hands memory to Rust only as such a
//! block, checked for arena, alignment and size. A buggy policy can therefore
//! fail allocations or leak, but never hand out overlapping or unmapped memory.

use core::alloc::Layout;
use core::fmt;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::addr::PAGE_SIZE;
use crate::mem::PhysFrame;
use crate::paging::{self, MapError};
use crate::sync::InitOnce;

/// Allocation granule (and minimum alignment) in bytes.
pub const GRANULE: u64 = 16;
const GRANULES_PER_PAGE: u64 = PAGE_SIZE / GRANULE;
/// Bitmap words per heap page (per bitmap).
pub const WORDS_PER_PAGE: usize = (GRANULES_PER_PAGE / 64) as usize;
/// Largest heap the frame will reserve address space for.
pub const MAX_HEAP_BYTES: u64 = 64 << 30;

const GLOBAL_ID: u32 = 0;
static NEXT_ARENA_ID: AtomicU32 = AtomicU32::new(GLOBAL_ID + 1);

/// Heap operation failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeapError {
    /// Address or size not granule-aligned, or zero size.
    Misaligned,
    /// Outside the arena.
    OutOfRange,
    /// A covered granule is claimed or its page is unavailable.
    Busy,
    /// The operation is reserved for the frame on the global arena.
    GlobalArena,
    /// Heap not initialised, or initialised twice.
    NotReady,
    /// Backing storage could not be allocated.
    NoMemory,
    /// Mapping the page failed.
    Map(MapError),
}

/// Exclusive claim on `[addr, addr + size)` of an arena: allocated in the
/// frame's bitmap but not (or no longer) in use by any Rust object. Only the
/// frame creates these; not `Clone`. Dropping one leaks the range.
#[must_use = "dropping a HeapBlock leaks it; give it back with Arena::release"]
pub struct HeapBlock {
    arena: u32,
    addr: u64,
    size: u64,
}

impl HeapBlock {
    /// Start address.
    pub fn addr(&self) -> u64 {
        self.addr
    }

    /// Size in bytes (a multiple of [`GRANULE`]).
    pub fn size(&self) -> u64 {
        self.size
    }
}

impl fmt::Debug for HeapBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HeapBlock({:#x}+{:#x})", self.addr, self.size)
    }
}

/// Granule bookkeeping for one heap address range.
pub struct Arena {
    id: u32,
    base: u64,
    pages: u64,
    alloc: &'static [AtomicU64],
    end: &'static [AtomicU64],
    claimed: AtomicU64,
    available: AtomicU64,
}

impl fmt::Debug for Arena {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Arena")
            .field("id", &self.id)
            .field("base", &format_args!("{:#x}", self.base))
            .field("pages", &self.pages)
            .field("available", &self.available_pages())
            .field("claimed_bytes", &self.claimed_bytes())
            .finish()
    }
}

impl Arena {
    fn with_storage(
        id: u32,
        base: u64,
        alloc: &'static [AtomicU64],
        end: &'static [AtomicU64],
    ) -> Result<Self, HeapError> {
        if alloc.len() != end.len() || alloc.is_empty() || !alloc.len().is_multiple_of(WORDS_PER_PAGE) {
            return Err(HeapError::NoMemory);
        }
        if !base.is_multiple_of(PAGE_SIZE) {
            return Err(HeapError::Misaligned);
        }
        for w in alloc {
            w.store(u64::MAX, Ordering::Relaxed); // every page starts unavailable
        }
        for w in end {
            w.store(0, Ordering::Relaxed);
        }
        let pages = (alloc.len() / WORDS_PER_PAGE) as u64;
        Ok(Self { id, base, pages, alloc, end, claimed: AtomicU64::new(0), available: AtomicU64::new(0) })
    }

    /// A bookkeeping-only arena (nothing is mapped; blocks from it are never
    /// accepted by the global allocator). For testing heap policies.
    /// `alloc` and `end` need [`WORDS_PER_PAGE`] words per page.
    pub fn detached(base: u64, alloc: &'static [AtomicU64], end: &'static [AtomicU64]) -> Result<Self, HeapError> {
        Self::with_storage(NEXT_ARENA_ID.fetch_add(1, Ordering::Relaxed), base, alloc, end)
    }

    /// First address.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Capacity in 4 KiB pages.
    pub fn pages(&self) -> u64 {
        self.pages
    }

    /// Whether this is the kernel heap.
    pub fn is_global(&self) -> bool {
        self.id == GLOBAL_ID
    }

    /// Bytes currently claimed.
    pub fn claimed_bytes(&self) -> u64 {
        self.claimed.load(Ordering::Relaxed) * GRANULE
    }

    /// Pages currently available (mapped, for the global arena).
    pub fn available_pages(&self) -> u64 {
        self.available.load(Ordering::Relaxed)
    }

    fn granules(&self) -> u64 {
        self.pages * GRANULES_PER_PAGE
    }

    fn granule(&self, addr: u64) -> Option<u64> {
        let off = addr.checked_sub(self.base)?;
        (off.is_multiple_of(GRANULE) && off / GRANULE < self.granules()).then_some(off / GRANULE)
    }

    /// Apply `f(word, mask) -> ok` to the granule range `[from, to)`, word by word;
    /// stops at the first failure and returns the granule reached.
    fn for_words(&self, from: u64, to: u64, mut f: impl FnMut(&AtomicU64, u64) -> bool) -> Result<(), u64> {
        let mut g = from;
        while g < to {
            let (w, first) = ((g / 64) as usize, g % 64);
            let n = (64 - first).min(to - g);
            let mask = if n == 64 { u64::MAX } else { ((1u64 << n) - 1) << first };
            if !f(&self.alloc[w], mask) {
                return Err(g);
            }
            g += n;
        }
        Ok(())
    }

    fn clear_alloc(&self, from: u64, to: u64) {
        let _ = self.for_words(from, to, |w, mask| {
            w.fetch_and(!mask, Ordering::Release);
            true
        });
    }

    /// Atomically claim `[addr, addr + size)`. Fails if any granule is claimed,
    /// unavailable or outside the arena; on failure nothing changes.
    pub fn claim(&self, addr: u64, size: u64) -> Result<HeapBlock, HeapError> {
        if size == 0 || !size.is_multiple_of(GRANULE) || !addr.is_multiple_of(GRANULE) {
            return Err(HeapError::Misaligned);
        }
        let g0 = self.granule(addr).ok_or(HeapError::OutOfRange)?;
        let n = size / GRANULE;
        let end = g0.checked_add(n).filter(|&e| e <= self.granules()).ok_or(HeapError::OutOfRange)?;
        let taken = self.for_words(g0, end, |w, mask| {
            w.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| (cur & mask == 0).then_some(cur | mask)).is_ok()
        });
        if let Err(reached) = taken {
            self.clear_alloc(g0, reached);
            return Err(HeapError::Busy);
        }
        let last = end - 1;
        self.end[(last / 64) as usize].fetch_or(1 << (last % 64), Ordering::Release);
        self.claimed.fetch_add(n, Ordering::Relaxed);
        Ok(HeapBlock { arena: self.id, addr, size })
    }

    /// Give a block back. A block from another arena is returned unchanged.
    pub fn release(&self, block: HeapBlock) -> Result<(), HeapBlock> {
        if block.arena != self.id {
            return Err(block);
        }
        let Some(g0) = self.granule(block.addr) else { return Err(block) };
        let n = block.size / GRANULE;
        let last = g0 + n - 1;
        // End bit first: once the alloc bits clear, a new claim may set its own
        // end bit in the same word.
        self.end[(last / 64) as usize].fetch_and(!(1 << (last % 64)), Ordering::AcqRel);
        self.clear_alloc(g0, g0 + n);
        self.claimed.fetch_sub(n, Ordering::Relaxed);
        Ok(())
    }

    /// Snapshot of a page's `alloc` bits (bit i = granule i busy or unavailable).
    pub fn page_bits(&self, page: u64) -> Option<[u64; WORDS_PER_PAGE]> {
        if page >= self.pages {
            return None;
        }
        let w0 = page as usize * WORDS_PER_PAGE;
        Some(core::array::from_fn(|i| self.alloc[w0 + i].load(Ordering::Acquire)))
    }

    fn page_words(&self, page: u64) -> &[AtomicU64] {
        let w0 = page as usize * WORDS_PER_PAGE;
        &self.alloc[w0..w0 + WORDS_PER_PAGE]
    }

    /// Make a free page unavailable (all granules reserved). Fails if any
    /// granule is claimed.
    fn reserve_page(&self, page: u64) -> Result<(), HeapError> {
        if page >= self.pages {
            return Err(HeapError::OutOfRange);
        }
        let words = self.page_words(page);
        for (i, w) in words.iter().enumerate() {
            if w.compare_exchange(0, u64::MAX, Ordering::AcqRel, Ordering::Relaxed).is_err() {
                // Words we took were all-zero and nothing else can change an
                // all-ones word, so restoring zero is exact.
                for taken in &words[..i] {
                    taken.store(0, Ordering::Release);
                }
                return Err(HeapError::Busy);
            }
        }
        self.available.fetch_sub(1, Ordering::Relaxed);
        Ok(())
    }

    /// Make an unavailable page available. Fails if it already is.
    fn unreserve_page(&self, page: u64) -> Result<(), HeapError> {
        if page >= self.pages {
            return Err(HeapError::OutOfRange);
        }
        let words = self.page_words(page);
        if words.iter().any(|w| w.load(Ordering::Acquire) != u64::MAX) {
            return Err(HeapError::Busy);
        }
        for w in words {
            w.store(0, Ordering::Release);
        }
        self.available.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Detached arenas only: make `page` available.
    pub fn provide(&self, page: u64) -> Result<(), HeapError> {
        if self.is_global() {
            return Err(HeapError::GlobalArena);
        }
        self.unreserve_page(page)
    }

    /// Detached arenas only: make a fully free `page` unavailable again.
    pub fn retire(&self, page: u64) -> Result<(), HeapError> {
        if self.is_global() {
            return Err(HeapError::GlobalArena);
        }
        self.reserve_page(page)
    }

    /// The block that starts at `addr`, recovered from the bitmaps.
    /// Frame-private: minting a token for a live allocation would let safe
    /// code free memory that is still referenced.
    fn block_at(&self, addr: u64) -> Option<HeapBlock> {
        let g0 = self.granule(addr)?;
        if self.alloc[(g0 / 64) as usize].load(Ordering::Acquire) & (1 << (g0 % 64)) == 0 {
            return None;
        }
        let mut g = g0;
        while g < self.granules() {
            let bits = self.end[(g / 64) as usize].load(Ordering::Acquire) >> (g % 64);
            if bits != 0 {
                let last = g + u64::from(bits.trailing_zeros());
                return Some(HeapBlock { arena: self.id, addr, size: (last - g0 + 1) * GRANULE });
            }
            g = (g / 64 + 1) * 64;
        }
        None
    }
}

/// Heap placement policy (implemented by `popcorn-mm`). Both methods must not
/// allocate from the heap themselves.
pub trait HeapPolicy: Sync {
    /// Claim a block for `layout` (aligned, at least `layout.size()` bytes).
    fn alloc(&self, layout: Layout) -> Option<HeapBlock>;
    /// Take back a block Rust no longer uses (release it to the arena).
    fn free(&self, block: HeapBlock);
}

static GLOBAL: InitOnce<Option<Arena>> = InitOnce::new(None);
static POLICY: InitOnce<Option<&'static dyn HeapPolicy>> = InitOnce::new(None);

/// Reserve the kernel heap's address space (`pages` 4 KiB pages, all
/// initially unavailable) and its bitmaps. Once only, after paging is active.
pub fn init(pages: u64) -> Result<&'static Arena, HeapError> {
    if !paging::is_active() {
        return Err(HeapError::NotReady);
    }
    if pages == 0 || pages * PAGE_SIZE > MAX_HEAP_BYTES {
        return Err(HeapError::OutOfRange);
    }
    let words = pages as usize * WORDS_PER_PAGE;
    let alloc = crate::mem::boot_alloc_atomics(words).ok_or(HeapError::NoMemory)?;
    let end = crate::mem::boot_alloc_atomics(words).ok_or(HeapError::NoMemory)?;
    let arena = Arena::with_storage(GLOBAL_ID, paging::slot_base(paging::HEAP_SLOT), alloc, end)?;
    GLOBAL.init(|g| *g = Some(arena)).and_then(Option::as_ref).ok_or(HeapError::NotReady)
}

/// The kernel heap arena, once [`init`] has run.
pub fn arena() -> Option<&'static Arena> {
    GLOBAL.get().and_then(Option::as_ref)
}

/// Register the heap policy (once). Until then every allocation fails.
pub fn set_policy(policy: &'static dyn HeapPolicy) -> bool {
    POLICY.init(|p| *p = Some(policy)).is_some()
}

fn policy() -> Option<&'static dyn HeapPolicy> {
    POLICY.get().copied().flatten()
}

/// Back heap page `page` with `frame` (rw- NX) and make it available.
pub fn grow(page: u64, frame: PhysFrame) -> Result<(), (HeapError, PhysFrame)> {
    let Some(arena) = arena() else { return Err((HeapError::NotReady, frame)) };
    if page >= arena.pages {
        return Err((HeapError::OutOfRange, frame));
    }
    paging::map_region_page(arena.base + page * PAGE_SIZE, frame).map_err(|(e, f)| (HeapError::Map(e), f))?;
    // Unmapped pages are always fully reserved, and only `grow` (after a
    // successful map) un-reserves, so this cannot fail.
    arena.unreserve_page(page).expect("freshly mapped heap page was available");
    Ok(())
}

/// Take a fully free heap page out of service, unmap it and return its frame.
pub fn shrink(page: u64) -> Result<PhysFrame, HeapError> {
    let arena = arena().ok_or(HeapError::NotReady)?;
    arena.reserve_page(page)?;
    // Reserved: no claim can succeed on it and no live block touches it.
    paging::unmap_region_page(arena.base + page * PAGE_SIZE).map_err(HeapError::Map)
}

#[cfg(target_os = "none")]
mod bridge {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ptr;

    use super::{arena, policy};

    struct FrameHeap;

    // SAFETY: `alloc` returns a pointer only for a `HeapBlock` of the global
    // arena (so: claimed in the frame's bitmap, hence exclusive, inside
    // available = mapped rw- pages) whose address satisfies `layout.align()`
    // and whose size covers `layout.size()`. The block stays claimed until
    // `dealloc` (whose caller guarantees the memory is no longer used)
    // recovers the same block from the bitmaps and gives it to the policy.
    // Pages are only unmapped once every granule is free and reserved.
    unsafe impl GlobalAlloc for FrameHeap {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let (Some(arena), Some(policy)) = (arena(), policy()) else { return ptr::null_mut() };
            let Some(block) = policy.alloc(layout) else { return ptr::null_mut() };
            if block.arena != arena.id
                || !block.addr.is_multiple_of(layout.align() as u64)
                || block.size < layout.size() as u64
            {
                policy.free(block);
                return ptr::null_mut();
            }
            block.addr as *mut u8
        }

        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            let (Some(arena), Some(policy)) = (arena(), policy()) else { return };
            // Caller contract: `ptr` came from `alloc` and is no longer used,
            // so the block starting there is exactly the one we handed out.
            if let Some(block) = arena.block_at(ptr as u64) {
                policy.free(block);
            }
        }
    }

    #[global_allocator]
    static FRAME_HEAP: FrameHeap = FrameHeap;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::vec::Vec;

    fn arena(pages: usize) -> Arena {
        let words = || -> &'static [AtomicU64] {
            Box::leak((0..pages * WORDS_PER_PAGE).map(|_| AtomicU64::new(0)).collect::<Vec<_>>().into_boxed_slice())
        };
        Arena::detached(0x10_0000, words(), words()).unwrap()
    }

    #[test]
    fn unavailable_pages_refuse_claims() {
        let a = arena(2);
        assert_eq!(a.claim(0x10_0000, 16).unwrap_err(), HeapError::Busy);
        a.provide(0).unwrap();
        assert!(a.claim(0x10_0000, 16).is_ok());
        assert_eq!(a.claim(0x10_1000, 16).unwrap_err(), HeapError::Busy, "page 1 not provided");
        assert_eq!(a.provide(0), Err(HeapError::Busy), "already available");
    }

    #[test]
    fn claims_are_exclusive_and_validated() {
        let a = arena(2);
        a.provide(0).unwrap();
        a.provide(1).unwrap();
        let b = a.claim(0x10_0010, 0x40).unwrap();
        assert_eq!(a.claim(0x10_0040, 0x10).unwrap_err(), HeapError::Busy, "overlap refused");
        assert_eq!(a.claim(0x10_0008, 0x10).unwrap_err(), HeapError::Misaligned);
        assert_eq!(a.claim(0x10_0000, 0).unwrap_err(), HeapError::Misaligned);
        assert_eq!(a.claim(0x10_2000, 0x10).unwrap_err(), HeapError::OutOfRange);
        assert_eq!(a.claim(0x10_1ff0, 0x20).unwrap_err(), HeapError::OutOfRange);
        // A failed multi-word claim rolls back: 0x0..0x10 and 0x50.. stay free.
        assert_eq!(a.claim(0x10_0000, 0x400).unwrap_err(), HeapError::Busy);
        assert!(a.claim(0x10_0000, 0x10).is_ok());
        assert!(a.claim(0x10_0050, 0x400).is_ok());
        assert_eq!(a.claimed_bytes(), 0x40 + 0x10 + 0x400);
        a.release(b).unwrap();
        assert!(a.claim(0x10_0010, 0x40).is_ok(), "released range reusable");
    }

    #[test]
    fn extent_is_recovered_from_end_bits() {
        let a = arena(3);
        (0..3).for_each(|p| a.provide(p).unwrap());
        // Adjacent blocks, including one spanning pages and bitmap words.
        let x = a.claim(0x10_0000, 0x30).unwrap();
        let y = a.claim(0x10_0030, 0x1fd0).unwrap();
        let z = a.claim(0x10_2000, 0x10).unwrap();
        for b in [&x, &y, &z] {
            let r = a.block_at(b.addr()).unwrap();
            assert_eq!((r.addr(), r.size()), (b.addr(), b.size()));
        }
        assert!(a.block_at(0x10_2010).is_none(), "free granule has no block");
        a.release(y).unwrap();
        assert!(a.block_at(0x10_0030).is_none());
        assert_eq!(a.block_at(0x10_0000).unwrap().size(), 0x30, "neighbour unaffected");
    }

    #[test]
    fn retire_needs_a_fully_free_page() {
        let a = arena(1);
        a.provide(0).unwrap();
        let b = a.claim(0x10_0ff0, 0x10).unwrap();
        assert_eq!(a.retire(0), Err(HeapError::Busy));
        assert!(a.claim(0x10_0000, 0x10).is_ok(), "failed retire rolled back");
        a.release(b).unwrap();
        let first = a.block_at(0x10_0000).unwrap();
        a.release(first).unwrap();
        assert_eq!(a.retire(0), Ok(()));
        assert_eq!(a.available_pages(), 0);
        assert_eq!(a.claim(0x10_0000, 0x10).unwrap_err(), HeapError::Busy);
    }

    #[test]
    fn foreign_blocks_are_refused() {
        let (a, b) = (arena(1), arena(1));
        a.provide(0).unwrap();
        let blk = a.claim(0x10_0000, 0x10).unwrap();
        let blk = b.release(blk).unwrap_err();
        assert!(a.release(blk).is_ok());
        assert!(!a.is_global() && !b.is_global());
    }

    #[test]
    fn concurrent_claims_never_overlap() {
        let a = Arc::new(arena(16));
        (0..16).for_each(|p| a.provide(p).unwrap());
        let threads: Vec<_> = (0..8u64)
            .map(|t| {
                let a = Arc::clone(&a);
                std::thread::spawn(move || {
                    let mut got = Vec::new();
                    let mut x = t * 7919 + 1;
                    for _ in 0..4000 {
                        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                        let size = ((x >> 40) % 8 + 1) * GRANULE;
                        let addr = 0x10_0000 + ((x >> 20) % (16 * 256)) * GRANULE;
                        if let Ok(b) = a.claim(addr, size) {
                            got.push((b.addr(), b.size()));
                            drop(b); // keep the claim (leak) for the overlap check
                        }
                    }
                    got
                })
            })
            .collect();
        let mut owned = std::collections::HashSet::new();
        for t in threads {
            for (addr, size) in t.join().unwrap() {
                for g in (addr..addr + size).step_by(GRANULE as usize) {
                    assert!(owned.insert(g), "granule {g:#x} claimed twice");
                }
            }
        }
        assert_eq!(a.claimed_bytes(), owned.len() as u64 * GRANULE);
    }
}
