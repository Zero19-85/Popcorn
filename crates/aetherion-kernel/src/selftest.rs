//! Boot self-tests (cargo features `selftest-*`). Each fatal test raises one
//! CPU exception; the trap handler dumps it and exits QEMU, which
//! `cargo xtask selftest` checks.

// Each feature uses a different subset of the imports.
#![allow(unused_imports)]

use cherub_mm::Bytes;
use seraph_frame::{selftest, stack};

use crate::kprintln;

/// Threads alive when the self-tests start: boot-lifetime kernel services
/// (`attest_keeper`, and `kv-governor` / `accel` when they run).
static SERVICE_THREADS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Wait until every thread started since the self-tests began has exited
/// (Ring-3 threads unwind after their process became a zombie).
#[allow(dead_code)] // used by the Ring-3 self-tests only
pub fn wait_threads_gone() {
    let base = SERVICE_THREADS.load(core::sync::atomic::Ordering::Acquire);
    ophanim_agent::sched::wait_until(|| ophanim_agent::sched::live_threads() <= base);
}

#[allow(unreachable_code)]
pub fn run() {
    SERVICE_THREADS.store(ophanim_agent::sched::live_threads(), core::sync::atomic::Ordering::Release);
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

    #[cfg(feature = "selftest-heap")]
    heap::run();

    #[cfg(feature = "selftest-agents")]
    agents::run();

    #[cfg(feature = "selftest-smp")]
    crate::hwtest::smp();

    #[cfg(feature = "selftest-iommu")]
    crate::hwtest::iommu();

    #[cfg(feature = "selftest-irq-remap")]
    crate::hwtest::irq_remap();

    #[cfg(feature = "selftest-ring")]
    crate::ipctest::ring();

    #[cfg(feature = "selftest-bus")]
    crate::ipctest::bus();

    #[cfg(feature = "selftest-user")]
    crate::usertest::user();

    #[cfg(feature = "selftest-nvme")]
    crate::storagetest::run();

    #[cfg(feature = "selftest-linux")]
    crate::linuxtest::run();

    #[cfg(feature = "selftest-ramroot")]
    crate::linuxtest::ramroot();

    #[cfg(feature = "selftest-compat")]
    crate::linuxtest::compat();

    #[cfg(feature = "selftest-gpu")]
    crate::gputest::run();

    #[cfg(feature = "selftest-win")]
    crate::wintest::run();

    #[cfg(feature = "selftest-kv")]
    crate::kvtest::run();

    #[cfg(feature = "selftest-attest")]
    crate::attesttest::run();
    #[cfg(feature = "selftest-ext")]
    crate::exttest::run();
    #[cfg(feature = "selftest-snap")]
    crate::snaptest::run();
    #[cfg(feature = "selftest-adapt")]
    crate::adapttest::run();
    #[cfg(feature = "selftest-hv")]
    crate::hvtest::run();
    #[cfg(feature = "selftest-mesh")]
    crate::meshtest::run();
    #[cfg(feature = "selftest-netraw")]
    crate::nettest::run();
    #[cfg(feature = "selftest-usb")]
    crate::bringuptest::run();
    #[cfg(feature = "selftest-xhci")]
    crate::usbtest::run();
    #[cfg(feature = "selftest-hub")]
    crate::hubtest::run();
    #[cfg(feature = "selftest-desktop")]
    crate::desktoptest::run();
    #[cfg(feature = "selftest-reboot")]
    crate::desktoptest::reboot();

    #[cfg(feature = "selftest-thread-stack-overflow")]
    {
        let mut p = ophanim_agent::Process::kernel("overflow");
        let tid = p
            .spawn("recurse", None, || {
                let depth = recurse(0);
                kprintln!("selftest: recursion returned?! depth {}", depth);
            })
            .expect("selftest: spawn");
        let info = ophanim_agent::sched::thread(tid).expect("thread");
        kprintln!(
            "selftest: thread {} stack {:#x}..{:#x}, guard {:#x}; recursing",
            tid.0,
            info.stack.1,
            info.stack.2,
            info.stack.0
        );
        ophanim_agent::sched::yield_now();
        kprintln!("selftest: overflowing thread returned control?!");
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

    use cherub_mm::FrameAllocator;
    use seraph_frame::addr::PageSize;
    use seraph_frame::paging::{self, KernelMapping};
    use seraph_frame::pte::{CacheMode, bits};
    use seraph_frame::{boot, cpu, mem, stack};

    use crate::kprintln;

    static RODATA_PROBE: u64 = 0x5eed_5eed;
    static DATA_PROBE: AtomicU64 = AtomicU64::new(0);

    fn frames() -> &'static FrameAllocator {
        cherub_mm::frames().expect("frame allocator not initialised")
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
        paging::map_frame(frame, writable).unwrap_or_else(|(e, _)| panic!("selftest: map {:?}", e))
    }

    /// Map a block, prove the mapping and the HHDM alias hit the same RAM,
    /// unmap it and prove it is gone.
    fn round_trip(frame: seraph_frame::mem::PhysFrame) {
        let size = frame.size();
        let last = size.bytes() - 8;
        assert!(frame.write_u64(0, 0xfeed_face_0000_0001) && frame.write_u64(last, 0xfeed_face_0000_0002));
        let m = paging::map_frame(frame, true).unwrap_or_else(|(e, _)| panic!("selftest: map {:?}", e));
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
        let root = paging::kernel_root().expect("selftest: Aetherion page tables not active");
        assert_eq!(cpu::read_cr3() & bits::ADDR, root, "selftest: CR3 is not Aetherion's root");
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

        scrub();

        // Dynamic mappings.
        let freed_before = paging::region_stats().tables_freed;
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

        // Window slots are recycled: the same VA comes back every time.
        let first = map_then_unmap();
        for _ in 0..1000 {
            assert_eq!(map_then_unmap(), first, "selftest: window slot not reused");
        }
        kprintln!("selftest: window slot {:#x} reused 1000x", first);

        // Every intermediate table created for the window was freed again.
        let stats = paging::region_stats();
        assert_eq!(stats.window, [0, 0, 0], "selftest: window mappings left behind");
        assert_eq!(mem::census().page_tables, pt_before, "selftest: page tables leaked");
        assert_eq!(frames().bitmap().free_frames(), free_before, "selftest: frames leaked");
        assert_eq!(frames().claim_conflicts(), 0, "selftest: allocator/frame ownership conflicts");
        kprintln!(
            "selftest: {} empty page tables freed, no leaks, no ownership conflicts",
            stats.tables_freed - freed_before
        );
        kprintln!("selftest: paging OK ({}-level)", mode.levels());
    }

    /// Whether every byte of `f` is zero (a 1 GiB block: the first and last
    /// words of every 4 KiB frame).
    fn all_zero(f: &mem::PhysFrame) -> bool {
        let mut buf = [0u8; 4096];
        (0..f.size().bytes() / 4096).all(|i| {
            if f.size() == PageSize::Size1G {
                f.read_u64(i * 4096) == Some(0) && f.read_u64(i * 4096 + 4088) == Some(0)
            } else {
                f.read_bytes(i * 4096, &mut buf) && buf.iter().all(|&b| b == 0)
            }
        })
    }

    /// Frame scrubbing: a claimed block is zero (boot RAM starts DIRTY and
    /// is zeroed on its first claim), and a released frame is zeroed before
    /// anyone can claim it again.
    fn scrub() {
        let before = mem::census();
        let t0 = cpu::rdtsc();
        let mut blocks = 0;
        // One 1 GiB block: zeroing it (on claim and again on release) is
        // the expensive part.
        for (size, n) in [(PageSize::Size4K, 4), (PageSize::Size2M, 4), (PageSize::Size1G, 1)] {
            for _ in 0..n {
                let Some(f) = frames().alloc(size) else { break };
                assert!(all_zero(&f), "selftest: a claimed {} block at {:#x} is not zero", size.label(), f.start());
                frames().free(f);
                blocks += 1;
            }
        }
        // Write a pattern, give the frame back to the frame layer only (the
        // allocator's bitmap keeps it, so nothing else can take it), claim
        // the same frame again: the pattern must be gone.
        let f = frames().alloc(PageSize::Size4K).expect("selftest: frame");
        let pfn = f.pfn();
        assert!(f.write_bytes(0, &[0xA5; 4096]));
        let (back, _) = mem::release(f);
        assert_eq!(back, pfn);
        let again = mem::claim(pfn, PageSize::Size4K).expect("selftest: reclaim the released frame");
        assert!(all_zero(&again), "selftest: released frame {:#x} kept its contents", pfn << 12);
        frames().free(again);
        let after = mem::census();
        assert!(after.dirty <= before.dirty, "selftest: frames became dirty again");
        kprintln!(
            "selftest: scrub: {} fresh 4K/2M/1G blocks read zero, a released frame came back zeroed; {} frames still dirty (boot RAM never claimed), {} free and zero ({} cycles)",
            blocks,
            after.dirty,
            after.free,
            cpu::rdtsc() - t0
        );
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
#[cfg(any(feature = "selftest-stack-overflow", feature = "selftest-thread-stack-overflow"))]
#[inline(never)]
fn recurse(depth: u64) -> u64 {
    let frame = core::hint::black_box([depth; 64]);
    if frame[0] == u64::MAX {
        return depth;
    }
    recurse(depth + 1).wrapping_add(frame[63])
}

#[cfg(feature = "selftest-heap")]
mod heap {
    use alloc::boxed::Box;
    use alloc::collections::BTreeMap;
    use alloc::format;
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;

    use cherub_mm::Bytes;
    use seraph_frame::{mem, paging};

    use crate::kprintln;

    #[repr(align(4096))]
    struct PageAligned([u8; 4096]);

    #[repr(align(64))]
    struct CacheLine([u64; 8]);

    fn in_heap(addr: u64) -> bool {
        let a = seraph_frame::heap::arena().expect("heap arena");
        (a.base()..a.base() + a.pages() * 4096).contains(&addr)
    }

    pub fn run() {
        let heap = cherub_mm::heap().expect("selftest: heap not initialised");
        let frames = cherub_mm::frames().expect("frames");
        heap.trim(0);
        let base = heap.stats();
        let (free0, pt0) = (frames.bitmap().free_frames(), mem::census().page_tables);
        kprintln!(
            "selftest: heap baseline {} claimed, {} pages backed",
            Bytes(base.claimed_bytes),
            base.provided_pages
        );

        // 1. A growing Vec: many reallocations, small slabs up to multi-MiB page runs.
        let mut v: Vec<u64> = Vec::new();
        for i in 0..200_000u64 {
            v.push(i.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        }
        assert!(v.iter().enumerate().all(|(i, &x)| x == (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)));
        let va = v.as_ptr() as u64;
        let t = paging::translate(va).expect("selftest: Vec buffer not mapped");
        assert!(in_heap(va) && t.writable && !t.executable, "selftest: Vec buffer is not heap rw- NX");
        let peak = heap.stats();
        kprintln!(
            "selftest: Vec<u64> x{} ({}) at {:#x}: rw- NX, values verified; {} pages backed",
            v.len(),
            Bytes(v.capacity() as u64 * 8),
            va,
            peak.provided_pages
        );
        drop(v);

        // 2. Thousands of mixed-size boxes, each filled with its own pattern.
        let fill = |i: usize| vec![i as u8; 1 + (i * 37) % 700].into_boxed_slice();
        let mut boxes: Vec<Box<[u8]>> = (0..3000).map(fill).collect();
        for i in (0..boxes.len()).step_by(2) {
            boxes[i] = fill(i + 7); // free + reallocate half of them
        }
        for (i, b) in boxes.iter().enumerate() {
            let want = if i % 2 == 0 { (i + 7) as u8 } else { i as u8 };
            assert!(b.iter().all(|&x| x == want), "selftest: box {} corrupted (overlapping allocation?)", i);
        }
        kprintln!("selftest: 3000 mixed boxes (1..700 B) churned, no corruption");
        drop(boxes);

        // 3. Alignment beyond the size class.
        let page = Box::new(PageAligned([0x5a; 4096]));
        let line = Box::new(CacheLine([7; 8]));
        let (pa, la) = (&raw const *page as u64, &raw const *line as u64);
        assert_eq!(pa % 4096, 0, "selftest: 4096-aligned box misaligned");
        assert_eq!(la % 64, 0, "selftest: 64-aligned box misaligned");
        assert!(page.0.iter().all(|&b| b == 0x5a) && line.0 == [7; 8]);
        kprintln!("selftest: Box<align 4096> at {:#x}, Box<align 64> at {:#x}", pa, la);
        drop((page, line));

        // 4. Collections and shared ownership.
        let mut map: BTreeMap<u64, String> = BTreeMap::new();
        for i in 0..2000 {
            map.insert(i, format!("agent-{i}"));
        }
        assert_eq!(map.get(&1234).map(String::as_str), Some("agent-1234"));
        let shared = Arc::new(map);
        let clones: Vec<_> = (0..64).map(|_| Arc::clone(&shared)).collect();
        assert_eq!(Arc::strong_count(&shared), 65);
        drop(clones);
        assert_eq!(Arc::strong_count(&shared), 1);
        kprintln!("selftest: BTreeMap<u64, String> x{} behind Arc x65", shared.len());
        drop(shared);

        // 5. Everything freed: accounting returns to baseline, pages go back.
        let end = heap.stats();
        assert_eq!(end.claimed_bytes, base.claimed_bytes, "selftest: heap bytes leaked");
        assert_eq!(end.used_pages, base.used_pages, "selftest: heap pages leaked");
        assert_eq!((end.failures, end.inconsistencies), (0, 0), "selftest: heap policy errors");
        let retired = heap.trim(0);
        assert_eq!(heap.stats().provided_pages, base.provided_pages);
        assert_eq!(frames.bitmap().free_frames(), free0, "selftest: frames not returned by trim");
        assert_eq!(mem::census().page_tables, pt0, "selftest: heap page tables not freed");
        assert_eq!(frames.claim_conflicts(), 0, "selftest: allocator/frame ownership conflicts");
        kprintln!(
            "selftest: {} allocs / {} frees, {} pages retired ({} by trim), all frames returned",
            end.allocs - base.allocs,
            end.frees - base.frees,
            heap.stats().retired_pages - base.retired_pages,
            retired
        );
        kprintln!("selftest: heap OK");
    }
}

#[cfg(feature = "selftest-agents")]
mod agents {
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU32, Ordering};

    use cherub_cap::{CapError, Rights};
    use ophanim_agent::audit::AuditKind;
    use ophanim_agent::{AgentError, AgentId, Budget, Object, Process, Resource, sched, with_registry};
    use seraph_frame::pte::bits;
    use seraph_frame::sync::SpinLock;
    use seraph_frame::{cpu, mem, paging, selftest, task};

    use crate::kprintln;

    /// (agent, step, cr3, denied)
    static TRACE: SpinLock<Vec<(u64, u32, u64, bool)>> = SpinLock::new(Vec::new());
    static REGS_OK: AtomicU32 = AtomicU32::new(0);

    fn worker(agent: AgentId, steps: u32) {
        for i in 0..steps {
            let charged = with_registry(|r| r.charge(agent, Resource::CpuSlices, 1));
            TRACE.lock().push((agent.get(), i, cpu::read_cr3() & bits::ADDR, charged.is_err()));
            if charged.is_err() {
                return;
            }
            if i == 0 {
                // Salted per agent: the other thread's register values can't pass for ours.
                if selftest::callee_saved_round_trip(sched::yield_c, agent.get() << 32) {
                    REGS_OK.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                sched::yield_now();
            }
        }
    }

    pub fn run() {
        let kernel_root = paging::kernel_root().expect("paging active");
        let switches0 = task::switch_count();
        // APs own their idle + IST stacks for good; only count ours.
        let stacks0 = paging::region_stats().stacks;
        assert_eq!(
            task::raw_switch_round_trip(0xabcd << 32),
            Ok(true),
            "selftest: raw_switch lost callee-saved registers"
        );
        kprintln!("selftest: raw context switch round trip preserved rbx/rbp/r12-r15");

        // Capabilities: init spawns two agents with carved-out budgets.
        let (init, alpha, beta, to_alpha, mem_cap, alpha_mem) = with_registry(|r| {
            let init = r.agents().find(|a| a.name() == "init").expect("init agent").id();
            let auth = r.agent(init).unwrap().self_cap();
            let rights = Rights::READ | Rights::EXECUTE;
            let (alpha, to_alpha) = r.spawn(init, auth, "alpha", Budget::new(4, 1000, 64 << 10, 0), rights).unwrap();
            let (beta, _) = r.spawn(init, auth, "beta", Budget::new(2, 1000, 64 << 10, 0), rights).unwrap();
            let mem_cap = r.grant_original(init, Object::Memory { bytes: 4096 }, Rights::ALL).unwrap();
            let alpha_mem = r.delegate(init, mem_cap, to_alpha, Rights::READ).unwrap();
            (init, alpha, beta, to_alpha, mem_cap, alpha_mem)
        });
        with_registry(|r| {
            assert_eq!(r.lookup(alpha, alpha_mem, Rights::READ), Ok(Object::Memory { bytes: 4096 }));
            assert!(matches!(
                r.lookup(alpha, alpha_mem, Rights::WRITE),
                Err(AgentError::Cap(CapError::MissingRights { .. }))
            ));
        });
        kprintln!("selftest: init spawned {} (cpu 4) and {} (cpu 2); {} got memory cap r-- only", alpha, beta, alpha);

        // Two processes, two address spaces, one thread each.
        let mut pa = Process::new("alpha").expect("process alpha");
        let mut pb = Process::new("beta").expect("process beta");
        let (ra, rb) = (pa.space().root(), pb.space().root());
        assert!(ra != rb && ra != kernel_root && rb != kernel_root, "selftest: roots not distinct");
        let ta = pa.spawn("alpha-main", Some(alpha), move || worker(alpha, 4)).expect("spawn alpha");
        let tb = pb.spawn("beta-main", Some(beta), move || worker(beta, 4)).expect("spawn beta");
        let stacks = [ta, tb].map(|t| sched::thread(t).expect("thread").stack);
        for (guard, bottom, top) in stacks {
            assert!(paging::translate(guard).is_none(), "selftest: thread guard page mapped");
            let t = paging::translate(top - 8).expect("thread stack mapped");
            assert!(t.writable && !t.executable && paging::translate(bottom).is_some());
        }
        kprintln!(
            "selftest: threads {} (pid {}, cr3 {:#x}) and {} (pid {}, cr3 {:#x}); stacks guarded",
            ta.0,
            pa.pid().0,
            ra,
            tb.0,
            pb.pid().0,
            rb
        );

        let yields = sched::run_until_idle();
        assert_eq!(cpu::read_cr3() & bits::ADDR, kernel_root, "selftest: boot context not back on the kernel root");

        let trace = core::mem::take(&mut *TRACE.lock());
        for &(agent, step, cr3, denied) in &trace {
            kprintln!(
                "selftest:   {} step {} cr3 {:#x}{}",
                if agent == alpha.get() { "alpha" } else { "beta " },
                step,
                cr3,
                if denied { " DENIED (cpu budget exhausted)" } else { "" }
            );
            let root = if agent == alpha.get() { ra } else { rb };
            assert_eq!(cr3, root, "selftest: thread ran with the wrong CR3");
        }
        let of = |id: AgentId, denied: bool| trace.iter().filter(|t| t.0 == id.get() && t.3 == denied).count();
        assert_eq!((of(alpha, false), of(alpha, true)), (4, 0), "selftest: alpha should run 4 steps");
        assert_eq!((of(beta, false), of(beta, true)), (2, 1), "selftest: beta should be stopped by its budget");
        let order: Vec<u64> = trace.iter().take(4).map(|t| t.0).collect();
        assert_eq!(order, [alpha.get(), beta.get(), alpha.get(), beta.get()], "selftest: not round-robin");
        assert_eq!(REGS_OK.load(Ordering::Relaxed), 2, "selftest: callee-saved registers lost across a switch");
        let switches = task::switch_count() - switches0;
        kprintln!(
            "selftest: {} context switches ({} boot yields), CR3 switched per process, rbx/rbp/r12-r15 preserved",
            switches,
            yields
        );

        // Budgets, audit, revocation, checkpoint/resume.
        with_registry(|r| {
            let b = r.agent(beta).unwrap();
            assert_eq!(b.budget().used(Resource::CpuSlices), 2);
            assert_eq!(b.audit().count(AuditKind::BudgetExceeded), 1);
            assert!(b.audit().verify() && r.agent(alpha).unwrap().audit().verify(), "selftest: audit chain broken");
            let beta_entries = b.audit().total();
            assert_eq!(r.revoke(init, mem_cap), Ok(1));
            assert_eq!(r.lookup(alpha, alpha_mem, Rights::NONE), Err(AgentError::Cap(CapError::Stale)));
            let cp = r.suspend(init, to_alpha).unwrap();
            r.resume(init, to_alpha, &cp).unwrap();
            assert_eq!(r.agent(alpha).unwrap().epoch(), 1);
            kprintln!(
                "selftest: beta audit {} entries (1 budget denial, chain ok); revoked alpha's cap -> stale; alpha checkpointed + resumed (epoch 1)",
                beta_entries
            );
            r.exit(alpha).unwrap();
            r.exit(beta).unwrap();
        });

        // Teardown: exited threads' stacks were freed on the switch away;
        // process roots go with their last handle.
        for (_, _, top) in stacks {
            assert!(paging::translate(top - 8).is_none(), "selftest: exited thread's stack still mapped");
        }
        assert_eq!(paging::region_stats().stacks, stacks0, "selftest: stack slots leaked");
        assert_eq!(sched::reap(), 2);
        let pt = mem::census().page_tables;
        drop((pa, pb));
        assert_eq!(mem::census().page_tables, pt - 2, "selftest: process roots not freed");
        kprintln!("selftest: thread stacks unmapped, stack slots and process roots freed");
        kprintln!("selftest: agents OK");
    }
}
