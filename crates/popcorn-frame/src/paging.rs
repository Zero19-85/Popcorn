//! Just enough page-table walking to unmap frame-owned guard pages in the
//! bootloader's 4-level tables. A real VMM arrives with popcorn-mm (Phase 2).

use core::arch::asm;
use core::ptr;

use crate::cpu;

const PRESENT: u64 = 1 << 0;
const HUGE: u64 = 1 << 7;
const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
const CR4_LA57: u64 = 1 << 12;

/// Pointer to entry `index` of the table at physical `table`, via the HHDM.
fn entry(hhdm: u64, table: u64, index: u64) -> *mut u64 {
    (hhdm + table + index * 8) as *mut u64
}

/// Clear the PRESENT bit of the 4 KiB mapping of `va` and flush it from the TLB.
///
/// # Safety
/// `va` must be the page-aligned address of a page owned exclusively by the
/// frame that no code will legitimately access afterwards; no other CPU may be
/// running (no TLB shootdown is done). `hhdm` must be the bootloader's HHDM
/// offset, through which the active page tables are mapped writable.
pub(crate) unsafe fn unmap_kernel_page(hhdm: u64, va: u64) -> Result<(), &'static str> {
    if va % 4096 != 0 {
        return Err("guard page not page-aligned");
    }
    if cpu::read_cr4() & CR4_LA57 != 0 {
        return Err("5-level paging not supported yet");
    }
    let mut table = cpu::read_cr3() & ADDR_MASK;
    for (level, shift) in [(4, 39), (3, 30), (2, 21)] {
        let p = entry(hhdm, table, (va >> shift) & 0x1ff);
        // SAFETY: `p` points into a live page table (reached from CR3) mapped
        // through the HHDM, and is 8-byte aligned.
        let e = unsafe { ptr::read_volatile(p) };
        if e & PRESENT == 0 {
            return Err("guard page not mapped");
        }
        if level != 4 && e & HUGE != 0 {
            return Err("guard page is inside a huge page");
        }
        table = e & ADDR_MASK;
    }
    let pte = entry(hhdm, table, (va >> 12) & 0x1ff);
    // SAFETY: as above, `pte` is the live, aligned leaf entry for `va`.
    let e = unsafe { ptr::read_volatile(pte) };
    if e & PRESENT == 0 {
        return Err("guard page not mapped");
    }
    // SAFETY: the caller guarantees nothing uses `va`; clearing PRESENT only
    // makes future accesses fault. `invlpg` drops the stale translation.
    unsafe {
        ptr::write_volatile(pte, e & !PRESENT);
        asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
    }
    Ok(())
}
