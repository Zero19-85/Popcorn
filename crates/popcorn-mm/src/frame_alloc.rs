//! Lock-free physical frame allocator.
//!
//! [`BitmapAllocator`] is pure policy over frame numbers (host-testable): one
//! bit per 4 KiB frame (1 = free) in `AtomicU64` words. Allocation is a CAS
//! on a word, never a lock:
//!
//! * 4 KiB: find a non-zero word from a rotating hint, clear its lowest bit.
//! * 2 MiB: find 8 consecutive all-ones words starting on an 8-word boundary
//!   (512 frames, 2 MiB-aligned), CAS each to zero, roll back on contention.
//! * 1 GiB: same with 4096-word groups (262144 frames, 1 GiB-aligned).
//!
//! The hints are per size class and are the natural place to make the
//! allocator per-CPU later (one hint set per CPU, shared bitmap).
//!
//! [`FrameAllocator`] wraps it with popcorn-frame's ownership check: every
//! candidate is `claim`ed, so a policy bug can never produce aliased memory.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use popcorn_frame::addr::PageSize;
use popcorn_frame::mem::{self, PhysFrame};
use popcorn_frame::paging::FrameSource;

const BITS: u64 = 64;

/// Words per block of `size` (1 for 4 KiB handled separately).
const fn words_per(size: PageSize) -> usize {
    (size.frames() / BITS) as usize
}

const fn class(size: PageSize) -> usize {
    match size {
        PageSize::Size4K => 0,
        PageSize::Size2M => 1,
        PageSize::Size1G => 2,
    }
}

/// Lock-free bitmap over frame numbers `[0, capacity)`.
#[derive(Debug)]
pub struct BitmapAllocator {
    words: &'static [AtomicU64],
    free: AtomicU64,
    hints: [AtomicUsize; 3],
}

impl BitmapAllocator {
    /// An allocator with no memory.
    pub const fn empty() -> Self {
        Self::new(&[])
    }

    /// An allocator over `words` (all frames initially *used*; add memory
    /// with [`add_free_range`](Self::add_free_range)).
    pub const fn new(words: &'static [AtomicU64]) -> Self {
        Self { words, free: AtomicU64::new(0), hints: [const { AtomicUsize::new(0) }; 3] }
    }

    /// Frames tracked.
    pub fn capacity(&self) -> u64 {
        self.words.len() as u64 * BITS
    }

    /// Free 4 KiB frames.
    pub fn free_frames(&self) -> u64 {
        self.free.load(Ordering::Relaxed)
    }

    /// Mark `[start, end)` free (clipped to capacity). Returns frames added.
    pub fn add_free_range(&self, start: u64, end: u64) -> u64 {
        let end = end.min(self.capacity());
        let mut added = 0;
        let mut pfn = start;
        while pfn < end {
            let word = (pfn / BITS) as usize;
            let first = pfn % BITS;
            let n = (BITS - first).min(end - pfn);
            let mask = if n == BITS { u64::MAX } else { ((1u64 << n) - 1) << first };
            let prev = self.words[word].fetch_or(mask, Ordering::Release);
            added += u64::from((mask & !prev).count_ones());
            pfn += n;
        }
        self.free.fetch_add(added, Ordering::Relaxed);
        added
    }

    /// Mark `[start, end)` used (clipped to capacity). Returns frames removed.
    pub fn remove_range(&self, start: u64, end: u64) -> u64 {
        let end = end.min(self.capacity());
        let mut removed = 0;
        let mut pfn = start;
        while pfn < end {
            let word = (pfn / BITS) as usize;
            let first = pfn % BITS;
            let n = (BITS - first).min(end - pfn);
            let mask = if n == BITS { u64::MAX } else { ((1u64 << n) - 1) << first };
            let prev = self.words[word].fetch_and(!mask, Ordering::Acquire);
            removed += u64::from((mask & prev).count_ones());
            pfn += n;
        }
        self.free.fetch_sub(removed, Ordering::Relaxed);
        removed
    }

    /// Allocate a naturally aligned block; returns its first frame number.
    pub fn alloc(&self, size: PageSize) -> Option<u64> {
        let pfn = match size {
            PageSize::Size4K => self.alloc_small(),
            _ => self.alloc_block(size),
        }?;
        self.free.fetch_sub(size.frames(), Ordering::Relaxed);
        Some(pfn)
    }

    fn alloc_small(&self) -> Option<u64> {
        let n = self.words.len();
        if n == 0 {
            return None;
        }
        let start = self.hints[0].load(Ordering::Relaxed) % n;
        for i in (start..n).chain(0..start) {
            let w = &self.words[i];
            let mut cur = w.load(Ordering::Relaxed);
            while cur != 0 {
                let bit = cur.trailing_zeros();
                match w.compare_exchange_weak(cur, cur & !(1 << bit), Ordering::Acquire, Ordering::Relaxed) {
                    Ok(_) => {
                        self.hints[0].store(i, Ordering::Relaxed);
                        return Some(i as u64 * BITS + u64::from(bit));
                    }
                    Err(actual) => cur = actual,
                }
            }
        }
        None
    }

    fn alloc_block(&self, size: PageSize) -> Option<u64> {
        let per = words_per(size);
        let groups = self.words.len() / per;
        if groups == 0 {
            return None;
        }
        let hint = &self.hints[class(size)];
        let start = hint.load(Ordering::Relaxed) % groups;
        for g in (start..groups).chain(0..start) {
            let ws = &self.words[g * per..(g + 1) * per];
            if !ws.iter().all(|w| w.load(Ordering::Relaxed) == u64::MAX) {
                continue;
            }
            if Self::take_all(ws) {
                hint.store(g, Ordering::Relaxed);
                return Some((g * per) as u64 * BITS);
            }
        }
        None
    }

    /// CAS every word all-ones -> 0; on contention restore the ones taken.
    fn take_all(ws: &[AtomicU64]) -> bool {
        for (i, w) in ws.iter().enumerate() {
            if w.compare_exchange(u64::MAX, 0, Ordering::Acquire, Ordering::Relaxed).is_err() {
                for taken in &ws[..i] {
                    taken.fetch_or(u64::MAX, Ordering::Release);
                }
                return false;
            }
        }
        true
    }

    /// Return a block. Returns `false` (and changes nothing further) if any
    /// frame was already free, i.e. a double free.
    pub fn free(&self, pfn: u64, size: PageSize) -> bool {
        if !pfn.is_multiple_of(size.frames()) || pfn + size.frames() > self.capacity() {
            return false;
        }
        let (first_word, nwords) = ((pfn / BITS) as usize, words_per(size));
        let ok = if size == PageSize::Size4K {
            let bit = 1u64 << (pfn % BITS);
            self.words[first_word].fetch_or(bit, Ordering::Release) & bit == 0
        } else {
            let mut ok = true;
            for w in &self.words[first_word..first_word + nwords] {
                ok &= w.swap(u64::MAX, Ordering::Release) == 0;
            }
            ok
        };
        self.free.fetch_add(size.frames(), Ordering::Relaxed);
        ok
    }
}

/// The kernel's physical frame allocator: bitmap policy + frame ownership.
#[derive(Debug)]
pub struct FrameAllocator {
    bitmap: BitmapAllocator,
    claim_conflicts: AtomicU64,
}

impl FrameAllocator {
    /// An empty allocator.
    pub const fn empty() -> Self {
        Self { bitmap: BitmapAllocator::empty(), claim_conflicts: AtomicU64::new(0) }
    }

    /// Allocator over `words`.
    pub const fn new(words: &'static [AtomicU64]) -> Self {
        Self { bitmap: BitmapAllocator::new(words), claim_conflicts: AtomicU64::new(0) }
    }

    /// The policy layer.
    pub fn bitmap(&self) -> &BitmapAllocator {
        &self.bitmap
    }

    /// Times popcorn-frame refused a frame the bitmap offered (should be 0).
    pub fn claim_conflicts(&self) -> u64 {
        self.claim_conflicts.load(Ordering::Relaxed)
    }

    /// Allocate an owned, naturally aligned block.
    pub fn alloc(&self, size: PageSize) -> Option<PhysFrame> {
        loop {
            let pfn = self.bitmap.alloc(size)?;
            match mem::claim(pfn, size) {
                Ok(frame) => return Some(frame),
                // The frame layer disagrees (memory it reserved itself, or a
                // policy bug). Leave the bits cleared so it is never offered
                // again, count it, and keep looking.
                Err(_) => {
                    self.claim_conflicts.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Drop every frame popcorn-frame no longer considers FREE (e.g. its own
    /// boot allocations made after [`crate::init`]) from the bitmap. Returns
    /// frames removed.
    pub fn reconcile(&self) -> u64 {
        let (mut removed, mut prev_end) = (0, 0);
        mem::for_each_free_range(|start, end| {
            removed += self.bitmap.remove_range(prev_end, start);
            prev_end = end;
        });
        removed + self.bitmap.remove_range(prev_end, self.bitmap.capacity())
    }

    /// Return a block to the allocator.
    pub fn free(&self, frame: PhysFrame) {
        let (pfn, size) = mem::release(frame);
        if !self.bitmap.free(pfn, size) {
            self.claim_conflicts.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl FrameSource for FrameAllocator {
    fn allocate_frame(&self, size: PageSize) -> Option<PhysFrame> {
        self.alloc(size)
    }

    fn release_frame(&self, frame: PhysFrame) {
        self.free(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::vec::Vec;

    fn bitmap(frames: u64) -> BitmapAllocator {
        let words: Vec<AtomicU64> = (0..frames.div_ceil(BITS)).map(|_| AtomicU64::new(0)).collect();
        BitmapAllocator::new(Box::leak(words.into_boxed_slice()))
    }

    #[test]
    fn small_frames_are_unique_and_exhaust() {
        let b = bitmap(1024);
        assert_eq!(b.add_free_range(10, 210), 200);
        assert_eq!(b.free_frames(), 200);
        let mut seen = HashSet::new();
        while let Some(p) = b.alloc(PageSize::Size4K) {
            assert!((10..210).contains(&p), "{p} outside the free range");
            assert!(seen.insert(p), "{p} handed out twice");
        }
        assert_eq!(seen.len(), 200);
        assert_eq!(b.free_frames(), 0);
        assert!(b.free(42, PageSize::Size4K));
        assert!(!b.free(42, PageSize::Size4K), "double free detected");
        assert_eq!(b.alloc(PageSize::Size4K), Some(42));
    }

    #[test]
    fn add_free_range_is_idempotent_and_clipped() {
        let b = bitmap(128);
        assert_eq!(b.add_free_range(0, 100), 100);
        assert_eq!(b.add_free_range(50, 1000), 28, "overlap not double-counted, clipped to capacity");
        assert_eq!(b.free_frames(), 128);
    }

    #[test]
    fn two_mib_blocks_are_aligned_and_need_a_fully_free_chunk() {
        let b = bitmap(4 * 512);
        // Chunk 0 partially free, chunk 1 fully free, chunk 2 missing one frame.
        b.add_free_range(100, 512);
        b.add_free_range(512, 1024);
        b.add_free_range(1024, 1535);
        let p = b.alloc(PageSize::Size2M).expect("chunk 1 is free");
        assert_eq!(p, 512);
        assert_eq!(p % 512, 0);
        assert_eq!(b.alloc(PageSize::Size2M), None, "no other fully free aligned chunk");
        // Small allocations still work in the fragmented chunks.
        assert!(b.alloc(PageSize::Size4K).is_some());
        assert!(b.free(512, PageSize::Size2M));
        assert_eq!(b.alloc(PageSize::Size2M), Some(512));
    }

    #[test]
    fn one_gib_blocks_are_aligned() {
        let per = PageSize::Size1G.frames();
        let b = bitmap(3 * per);
        b.add_free_range(5, 3 * per); // first GiB is missing frames 0..5
        let p = b.alloc(PageSize::Size1G).unwrap();
        assert_eq!(p % per, 0);
        assert_eq!(p, per);
        assert_eq!(b.alloc(PageSize::Size1G), Some(2 * per));
        assert_eq!(b.alloc(PageSize::Size1G), None);
        assert_eq!(b.free_frames(), 3 * per - 5 - 2 * per);
        // A 2 MiB block can still come from the first GiB.
        let m = b.alloc(PageSize::Size2M).unwrap();
        assert_eq!(m % 512, 0);
        assert!(m < per);
    }

    #[test]
    fn remove_range_takes_frames_out() {
        let b = bitmap(256);
        b.add_free_range(0, 256);
        assert_eq!(b.remove_range(60, 140), 80);
        assert_eq!(b.remove_range(100, 200), 60, "already-removed frames not double-counted");
        assert_eq!(b.free_frames(), 256 - 140);
        let mut got = std::collections::HashSet::new();
        while let Some(p) = b.alloc(PageSize::Size4K) {
            assert!(!(60..200).contains(&p), "removed frame {p} handed out");
            got.insert(p);
        }
        assert_eq!(got.len(), 116);
    }

    #[test]
    fn small_allocation_breaks_huge_availability() {
        let b = bitmap(512);
        b.add_free_range(0, 512);
        let p = b.alloc(PageSize::Size4K).unwrap();
        assert_eq!(b.alloc(PageSize::Size2M), None);
        b.free(p, PageSize::Size4K);
        assert_eq!(b.alloc(PageSize::Size2M), Some(0));
    }

    #[test]
    fn concurrent_allocations_never_collide() {
        let b = Arc::new(bitmap(64 * 1024));
        b.add_free_range(0, 64 * 1024);
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let b = Arc::clone(&b);
                std::thread::spawn(move || {
                    let mut got = Vec::new();
                    for i in 0..600 {
                        let size = if (i + t) % 50 == 0 { PageSize::Size2M } else { PageSize::Size4K };
                        if let Some(p) = b.alloc(size) {
                            got.push((p, size));
                        }
                    }
                    got
                })
            })
            .collect();
        let mut owned = HashSet::new();
        for t in threads {
            for (p, size) in t.join().unwrap() {
                if size == PageSize::Size2M {
                    assert_eq!(p % 512, 0);
                }
                for f in p..p + size.frames() {
                    assert!(owned.insert(f), "frame {f} allocated twice");
                }
            }
        }
        assert_eq!(b.free_frames() + owned.len() as u64, 64 * 1024);
    }
}
