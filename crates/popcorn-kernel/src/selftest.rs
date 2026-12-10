//! Boot self-tests (cargo features `selftest-*`). Each fatal test raises one
//! CPU exception; the trap handler dumps it and exits QEMU, which
//! `cargo xtask selftest` checks.

// Each feature uses a different subset of the imports.
#![allow(unused_imports)]

use popcorn_frame::{selftest, stack};
use popcorn_mm::Bytes;

use crate::kprintln;

#[allow(unreachable_code)]
pub fn run() {
    kprintln!();
    kprintln!("\x1b[96mselftest: begin\x1b[0m");

    #[cfg(feature = "selftest-bp")]
    {
        kprintln!("selftest: int3 round trip");
        if !selftest::breakpoint_round_trip() {
            panic!("selftest: registers corrupted across #BP");
        }
        kprintln!("selftest: #BP resumed with all registers preserved");
    }

    #[cfg(feature = "selftest-de")]
    {
        kprintln!("selftest: dividing by zero");
        selftest::divide_error();
    }

    #[cfg(feature = "selftest-ud")]
    {
        kprintln!("selftest: ud2 with sentinel registers {:#x}+n", selftest::sentinel(0));
        selftest::invalid_opcode();
    }

    #[cfg(feature = "selftest-gp")]
    {
        kprintln!("selftest: non-canonical load");
        selftest::general_protection();
    }

    #[cfg(any(feature = "selftest-pf", feature = "selftest-stack-overflow"))]
    if !stack::guards_active() {
        panic!("selftest: stack guard pages are not active");
    }

    #[cfg(feature = "selftest-pf")]
    {
        kprintln!("selftest: expected fault address {:#018x}", stack::boot_stack_guard());
        selftest::page_fault();
    }

    #[cfg(feature = "selftest-stack-overflow")]
    {
        kprintln!("selftest: unbounded recursion on the {} boot stack", Bytes(stack::boot_stack_size() as u64));
        let depth = recurse(0);
        kprintln!("selftest: recursion returned?! depth {}", depth);
    }

    #[cfg(feature = "selftest-paging")]
    paging::run();

    #[cfg(feature = "selftest-wx-rodata")]
    {
        kprintln!("selftest: storing to .rodata");
        selftest::write_rodata(announce_fault);
    }

    #[cfg(feature = "selftest-wx-stack-exec")]
    {
        kprintln!("selftest: executing from the stack");
        selftest::execute_stack(announce_fault);
    }

    #[cfg(feature = "selftest-vm-unmap-fault")]
    {
        let va = paging::map_then_unmap();
        kprintln!("selftest: touching unmapped window page");
        announce_fault(va);
        selftest::read_and_halt(va);
    }

    kprintln!("\x1b[96mselftest: end\x1b[0m");
}

/// The xtask harness checks that the dump's CR2 equals this address.
#[allow(dead_code)]
fn announce_fault(va: u64) {
    kprintln!("selftest: expected fault address {:#018x}", va);
}

#[cfg(any(feature = "selftest-paging", feature = "selftest-vm-unmap-fault"))]
mod paging {
    // Shared by several self-test features, each using a subset.
    #![allow(dead_code)]

    use core::sync::atomic::{AtomicU64, Ordering};

    use popcorn_frame::addr::PageSize;
    use popcorn_frame::paging::{self, KernelMapping};
    use popcorn_frame::pte::{CacheMode, bits};
    use popcorn_frame::{boot, cpu, mem, stack};
    use popcorn_mm::FrameAllocator;

    use crate::kprintln;

    static RODATA_PROBE: u64 = 0x5eed_5eed;
    static DATA_PROBE: AtomicU64 = AtomicU64::new(0);

    fn frames() -> &'static FrameAllocator {
        popcorn_mm::frames().expect("frame allocator not initialised")
    }

    fn expect(name: &str, va: u64, writable: bool, executable: bool) {
        let t = paging::translate(va).unwrap_or_else(|| panic!("selftest: {} {:#x} is not mapped", name, va));
        kprintln!(
            "selftest: {:<11} {:#018x} -> {:#014x} {} w={} x={}",
            name,
            va,
            t.pa,
            t.size.label(),
            t.writable,
            t.executable
        );
        assert_eq!((t.writable, t.executable), (writable, executable), "selftest: wrong permissions for {}", name);
    }

    fn map(size: PageSize, writable: bool) -> KernelMapping {
        let frame = frames().alloc(size).unwrap_or_else(|| panic!("selftest: no free {} frame", size.label()));
        paging::map_frame(frame, writable, frames()).unwrap_or_else(|(e, _)| panic!("selftest: map {:?}", e))
    }

    /// Map a block, prove the mapping and the HHDM alias hit the same RAM,
    /// unmap it and prove it is gone.
    fn round_trip(frame: popcorn_frame::mem::PhysFrame) {
        let size = frame.size();
        let last = size.bytes() - 8;
        assert!(frame.write_u64(0, 0xfeed_face_0000_0001) && frame.write_u64(last, 0xfeed_face_0000_0002));
        let m = paging::map_frame(frame, true, frames()).unwrap_or_else(|(e, _)| panic!("selftest: map {:?}", e));
        let va = m.va();
        let t = paging::translate(va).expect("selftest: fresh mapping not present");
        assert_eq!((t.pa, t.size, t.writable, t.executable), (m.pa(), size, true, false));
        assert!(size.is_aligned(va) && size.is_aligned(m.pa()), "selftest: misaligned {} mapping", size.label());
        assert_eq!(m.read_u64(0), Some(0xfeed_face_0000_0001), "selftest: mapping and HHDM disagree");
        assert_eq!(m.read_u64(last), Some(0xfeed_face_0000_0002));
        assert!(m.write_u64(8, 0xc0ff_ee00));
        let frame = paging::unmap(m);
        assert!(paging::translate(va).is_none(), "selftest: {:#x} still mapped after unmap", va);
        assert_eq!(frame.read_u64(8), Some(0xc0ff_ee00), "selftest: write through mapping lost");
        kprintln!("selftest: {} page mapped at {:#x} -> {:#x}, verified, unmapped", size.label(), va, frame.start());
        frames().free(frame);
    }

    pub fn run() {
        let mode = paging::current_mode();
        let root = paging::kernel_root().expect("selftest: Popcorn page tables not active");
        assert_eq!(cpu::read_cr3() & bits::ADDR, root, "selftest: CR3 is not Popcorn's root");
        kprintln!("selftest: CR3 = {:#x} ({}-level)", root, mode.levels());

        // W^X layout of the kernel image and friends.
        expect("text", crate::kmain as fn(&'static boot::BootInfo) -> ! as usize as u64, false, true);
        expect("rodata", &raw const RODATA_PROBE as u64, false, false);
        expect("data", &raw const DATA_PROBE as u64, true, false);
        DATA_PROBE.store(1, Ordering::Relaxed);
        let local = core::hint::black_box(0u64);
        expect("stack", &raw const local as u64, true, false);
        assert!(paging::translate(stack::boot_stack_guard()).is_none(), "selftest: stack guard page is mapped");
        kprintln!("selftest: boot stack guard {:#x} not present", stack::boot_stack_guard());
        let info = boot::info().expect("boot info");
        let ram = info.memory_map().iter().find(|r| r.kind == boot::MemoryKind::Usable && r.base > 0).expect("RAM");
        expect("hhdm", info.hhdm_offset() + ram.base, true, false);
        if let Some(fb) = info.framebuffer() {
            let row = fb.row(0).expect("row 0");
            let va = row.as_ptr() as u64;
            expect("framebuffer", va, true, false);
            assert_eq!(paging::translate(va).and_then(|t| t.cache), Some(CacheMode::WriteCombining));
        }

        // Dynamic mappings.
        let pt_before = mem::census().page_tables;
        let free_before = frames().bitmap().free_frames();

        let ro = map(PageSize::Size4K, false);
        assert!(!ro.write_u64(0, 1), "selftest: read-only mapping accepted a write");
        assert!(!paging::translate(ro.va()).expect("ro mapped").writable);
        frames().free(paging::unmap(ro));

        for size in [PageSize::Size4K, PageSize::Size2M] {
            round_trip(frames().alloc(size).expect("selftest: frame"));
        }
        match frames().alloc(PageSize::Size1G) {
            Some(f) => {
                round_trip(f);
                kprintln!("selftest: 1 GiB page mapped and unmapped");
            }
            None => kprintln!("selftest: 1 GiB page skipped (no free 1 GiB-aligned RAM)"),
        }

        let new_tables = mem::census().page_tables - pt_before;
        let consumed = free_before - frames().bitmap().free_frames();
        assert_eq!(consumed, new_tables, "selftest: frames leaked (beyond {} new page tables)", new_tables);
        assert_eq!(frames().claim_conflicts(), 0, "selftest: allocator/frame ownership conflicts");
        kprintln!("selftest: {} new page-table frames, no leaks, no ownership conflicts", new_tables);
        kprintln!("selftest: paging OK ({}-level)", mode.levels());
    }

    /// Map and unmap a page; return the now-unmapped address.
    pub fn map_then_unmap() -> u64 {
        let m = map(PageSize::Size4K, true);
        let va = m.va();
        frames().free(paging::unmap(m));
        va
    }
}

/// Burns ~512 bytes of stack per level until it hits the guard page.
#[cfg(feature = "selftest-stack-overflow")]
#[inline(never)]
fn recurse(depth: u64) -> u64 {
    let frame = core::hint::black_box([depth; 64]);
    if frame[0] == u64::MAX {
        return depth;
    }
    recurse(depth + 1).wrapping_add(frame[63])
}
