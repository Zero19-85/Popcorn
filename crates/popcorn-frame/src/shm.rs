//! Shared memory regions: zeroed RAM pages mapped contiguously into the
//! kernel window and exposed to safe code **only as atomics**, so that the
//! same pages can also be mapped into user address spaces
//! ([`AddressSpace::map_user_shared`](crate::paging::AddressSpace::map_user_shared))
//! and used by several CPUs and Ring-3 code at once without data races.
//!
//! This is the raw material of zero-copy IPC: rings and message arenas live
//! in a [`SharedMemory`], producers and consumers on different CPUs (or in
//! user space) read and write it in place.
//!
//! A region is reference counted: every clone and every user mapping keeps
//! it alive. Only when the last one is gone is it unmapped from the window
//! (with a TLB shootdown) and are its frames given back.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::addr::PageSize;
use crate::mem::PhysFrame;
use crate::paging::{self, MAX_SHARED_PAGES, MapError};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// 64-bit words per 4 KiB page.
pub const WORDS_PER_PAGE: usize = 512;

struct Inner {
    id: u64,
    va: u64,
    frames: Vec<PhysFrame>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let frames = core::mem::take(&mut self.frames);
        if paging::unmap_shared(self.va, frames.len()).is_err() {
            // Still mapped somewhere we could not remove: never reuse the frames.
            core::mem::forget(frames);
            return;
        }
        match paging::frame_source() {
            Some(src) => frames.into_iter().for_each(|f| src.release_frame(f)),
            None => core::mem::forget(frames),
        }
    }
}

/// A shared, zero-initialised memory region of 1..=512 pages.
#[derive(Clone)]
pub struct SharedMemory(Arc<Inner>);

impl SharedMemory {
    /// Allocate `pages` zeroed frames and map them into the kernel window.
    pub fn new(pages: usize) -> Result<Self, MapError> {
        if pages == 0 || pages > MAX_SHARED_PAGES {
            return Err(MapError::Unsupported("shared region must be 1..=512 pages"));
        }
        let src = paging::frame_source().ok_or(MapError::NotActive)?;
        let mut frames = Vec::with_capacity(pages);
        for _ in 0..pages {
            match src.allocate_frame(PageSize::Size4K) {
                Some(f) => {
                    f.zero();
                    frames.push(f);
                }
                None => {
                    frames.into_iter().for_each(|f| src.release_frame(f));
                    return Err(MapError::OutOfFrames);
                }
            }
        }
        match paging::map_shared(&frames) {
            Ok(va) => Ok(Self(Arc::new(Inner { id: NEXT_ID.fetch_add(1, Ordering::Relaxed), va, frames }))),
            Err(e) => {
                frames.into_iter().for_each(|f| src.release_frame(f));
                Err(e)
            }
        }
    }

    /// The region as 64-bit atomic words (`pages * 512` of them).
    pub fn words(&self) -> &[AtomicU64] {
        let len = self.0.frames.len() * WORDS_PER_PAGE;
        // SAFETY: `[va, va + len * 8)` maps this region's frames rw- in the
        // kernel window for as long as `Inner` lives (only `Inner::drop`
        // unmaps it), and `&self` keeps `Inner` alive for the borrow. The
        // frames are owned by this region (tokens held in `Inner`) and were
        // zeroed, so every word is a valid `AtomicU64` (same layout as `u64`,
        // page alignment covers its alignment). No Rust code accesses them
        // other than through these atomics; Ring-3 mappings of the same frames
        // are accessed by user code outside the Rust abstract machine, like
        // device memory.
        unsafe { core::slice::from_raw_parts(self.0.va as *const AtomicU64, len) }
    }

    /// Number of pages.
    pub fn pages(&self) -> usize {
        self.0.frames.len()
    }

    /// Size in bytes.
    pub fn bytes(&self) -> u64 {
        self.pages() as u64 * 4096
    }

    /// Unique identity of the region (shared by its clones).
    pub fn id(&self) -> u64 {
        self.0.id
    }

    /// Kernel virtual address of the first word.
    pub fn kernel_va(&self) -> u64 {
        self.0.va
    }

    /// Physical address of page `index` (diagnostics, and for mapping it).
    pub fn page_pa(&self, index: usize) -> u64 {
        self.0.frames[index].start()
    }

    /// Handles to this region (clones plus user mappings).
    pub fn handles(&self) -> usize {
        Arc::strong_count(&self.0)
    }
}

impl fmt::Debug for SharedMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SharedMemory(#{} {} pages at {:#x})", self.0.id, self.pages(), self.0.va)
    }
}
