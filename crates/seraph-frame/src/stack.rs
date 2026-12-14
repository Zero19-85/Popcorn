//! Frame-owned kernel stacks, each with an unmapped guard page beneath it.
//!
//! The kernel switches off the bootloader's stack at `_start` onto
//! [`BOOT_STACK`]. Overflowing any of these stacks touches the guard page and
//! raises #PF; the CPU then cannot push the #PF frame onto the same exhausted
//! stack, escalates to #DF, and #DF runs on its own IST stack. Result: a
//! diagnosable #DF dump instead of silent corruption or a triple fault.

use core::cell::UnsafeCell;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::addr::PageSize;
use crate::paging::{self, MapError, STACK_SLOT_BYTES};

/// Page size used for stacks and guards.
pub const PAGE_SIZE: usize = 4096;

/// A stack of `PAGES` pages; page 0 is the guard (unmapped at boot).
#[repr(C, align(4096))]
pub(crate) struct GuardedStack<const PAGES: usize>(UnsafeCell<[[u8; PAGE_SIZE]; PAGES]>);

// SAFETY: Rust code never forms references into the stack memory; it is used
// only as raw CPU stack space (RSP) by exactly one execution context each.
unsafe impl<const PAGES: usize> Sync for GuardedStack<PAGES> {}

impl<const PAGES: usize> GuardedStack<PAGES> {
    const fn new() -> Self {
        assert!(PAGES >= 2, "need a guard page plus at least one stack page");
        Self(UnsafeCell::new([[0; PAGE_SIZE]; PAGES]))
    }

    /// Address of the guard page (lowest page).
    pub(crate) fn guard(&self) -> u64 {
        self.0.get() as u64
    }

    /// Initial RSP: one past the highest byte (16-byte aligned).
    pub(crate) fn top(&self) -> u64 {
        self.guard() + (PAGES * PAGE_SIZE) as u64
    }

    /// Usable bytes (excluding the guard page).
    pub(crate) const fn usable_bytes() -> usize {
        (PAGES - 1) * PAGE_SIZE
    }
}

/// Usable pages of the boot (BSP kernel) stack.
pub const BOOT_STACK_PAGES: usize = 32;
/// Usable pages of each IST stack.
pub const IST_STACK_PAGES: usize = 4;

pub(crate) static BOOT_STACK: GuardedStack<{ BOOT_STACK_PAGES + 1 }> = GuardedStack::new();
pub(crate) static IST_DOUBLE_FAULT: GuardedStack<{ IST_STACK_PAGES + 1 }> = GuardedStack::new();
pub(crate) static IST_NMI: GuardedStack<{ IST_STACK_PAGES + 1 }> = GuardedStack::new();
pub(crate) static IST_MACHINE_CHECK: GuardedStack<{ IST_STACK_PAGES + 1 }> = GuardedStack::new();

/// Byte size of the boot stack, for the `_start` stack switch.
pub(crate) const BOOT_STACK_BYTES: usize = (BOOT_STACK_PAGES + 1) * PAGE_SIZE;

static GUARDS_ACTIVE: AtomicBool = AtomicBool::new(false);

fn guards() -> [(&'static str, u64); 4] {
    [
        ("boot", BOOT_STACK.guard()),
        ("#DF IST", IST_DOUBLE_FAULT.guard()),
        ("NMI IST", IST_NMI.guard()),
        ("#MC IST", IST_MACHINE_CHECK.guard()),
    ]
}

/// Unmap every guard page. Called once by the frame after boot info is known.
#[cfg(target_os = "none")]
pub(crate) fn install_guards(hhdm_offset: u64) -> Result<(), &'static str> {
    for (_, page) in guards() {
        // SAFETY: each guard is the first page of a frame-owned, page-aligned
        // stack static that no Rust code dereferences and no RSP points into.
        unsafe { crate::paging::unmap_boot_page(hhdm_offset, page) }.map_err(|e| match e {
            crate::paging::MapError::HugePageConflict => "guard page is inside a huge page",
            crate::paging::MapError::NotMapped => "guard page not mapped",
            _ => "guard page could not be unmapped",
        })?;
    }
    GUARDS_ACTIVE.store(true, Ordering::Release);
    Ok(())
}

/// `true` once all guard pages are unmapped.
pub fn guards_active() -> bool {
    GUARDS_ACTIVE.load(Ordering::Acquire)
}

/// If `addr` lies in a stack guard page, the name of that stack.
pub fn guard_hit(addr: u64) -> Option<&'static str> {
    if let Some(name) = guards().into_iter().find(|&(_, g)| (g..g + PAGE_SIZE as u64).contains(&addr)).map(|(n, _)| n) {
        return Some(name);
    }
    let base = crate::paging::slot_base(crate::paging::STACK_SLOT);
    let off = addr.checked_sub(base)?;
    (off < crate::paging::current_mode().top_slot_size() && off % STACK_SLOT_BYTES < THREAD_GUARD_BYTES)
        .then_some("kernel thread")
}

/// Address of the boot stack's guard page.
pub fn boot_stack_guard() -> u64 {
    BOOT_STACK.guard()
}

/// Usable size of the boot stack in bytes.
pub const fn boot_stack_size() -> usize {
    GuardedStack::<{ BOOT_STACK_PAGES + 1 }>::usable_bytes()
}

/// Usable size of each IST stack in bytes.
pub const fn ist_stack_size() -> usize {
    GuardedStack::<{ IST_STACK_PAGES + 1 }>::usable_bytes()
}

/// Usable pages of each kernel thread stack.
pub const THREAD_STACK_PAGES: u64 = 16;
/// Unmapped bytes below each thread stack (the rest of its 128 KiB slot).
const THREAD_GUARD_BYTES: u64 = STACK_SLOT_BYTES - THREAD_STACK_PAGES * PAGE_SIZE as u64;

/// A kernel thread stack in the frame's stack region: [`THREAD_STACK_PAGES`]
/// rw- NX pages at the top of a 128 KiB slot, with the 64 KiB below it left
/// unmapped as a guard, so an overflow faults (#PF -> #DF on IST1).
///
/// Dropping a `KernelStack` unmaps it and frees its frames. A stack inside a
/// suspended `task::Task` is never dropped that way (see `task`).
pub struct KernelStack {
    base: u64,
}

impl KernelStack {
    /// Map a fresh stack. Needs paging to be active.
    pub fn new() -> Result<Self, MapError> {
        let src = paging::frame_source().ok_or(MapError::NotActive)?;
        let base = paging::alloc_stack_slot()?;
        let stack = Self { base };
        for i in 0..THREAD_STACK_PAGES {
            let frame = src.allocate_frame(PageSize::Size4K).ok_or(MapError::OutOfFrames)?;
            if let Err((e, frame)) = paging::map_region_page(stack.page(i), frame) {
                src.release_frame(frame);
                return Err(e); // `stack` drops: unmaps the pages mapped so far
            }
        }
        Ok(stack)
    }

    /// Address of the i-th page from the top.
    fn page(&self, i: u64) -> u64 {
        self.top() - (i + 1) * PAGE_SIZE as u64
    }

    /// Initial stack pointer (one past the highest byte).
    pub fn top(&self) -> u64 {
        self.base + STACK_SLOT_BYTES
    }

    /// Lowest mapped address.
    pub fn bottom(&self) -> u64 {
        self.top() - Self::bytes()
    }

    /// The unmapped page directly below the stack.
    pub fn guard(&self) -> u64 {
        self.bottom() - PAGE_SIZE as u64
    }

    /// Usable bytes.
    pub const fn bytes() -> u64 {
        THREAD_STACK_PAGES * PAGE_SIZE as u64
    }

    /// Write a word on the stack (frame-internal: initial context frames).
    pub(crate) fn write_word(&self, va: u64, value: u64) {
        assert!(va >= self.bottom() && va + 8 <= self.top() && va.is_multiple_of(8));
        // SAFETY: in bounds of this stack's mapped rw- pages (checked), which
        // only this owner uses; no context runs on a stack being prepared.
        unsafe { core::ptr::write_volatile(va as *mut u64, value) }
    }
}

impl Drop for KernelStack {
    fn drop(&mut self) {
        let src = paging::frame_source();
        for i in 0..THREAD_STACK_PAGES {
            // Pages not mapped (partial construction) just report NotMapped.
            if let (Ok(frame), Some(src)) = (paging::unmap_region_page(self.page(i)), src) {
                src.release_frame(frame);
            }
        }
        paging::free_stack_slot(self.base);
    }
}

impl fmt::Debug for KernelStack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KernelStack({:#x}..{:#x}, guard {:#x})", self.bottom(), self.top(), self.guard())
    }
}
