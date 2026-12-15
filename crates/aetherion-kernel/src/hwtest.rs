//! Platform self-tests: SMP bring-up, per-CPU tables, LAPIC (x2APIC or
//! xAPIC MMIO) timer + IPIs,
//! cross-CPU TLB shootdown, IRQ-safe locks, topology, and the IOMMU DMA
//! firewall (features `selftest-smp` / `selftest-iommu`), and AMD-Vi
//! interrupt remapping (`selftest-irq-remap`).

#![allow(dead_code, unused_imports)]

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use cherub_mm::FrameAllocator;
use seraph_frame::addr::PageSize;
use seraph_frame::iommu::{self, Fault};
use seraph_frame::mem::PhysFrame;
use seraph_frame::mmio::MmioRegion;
use seraph_frame::paging::{self, KernelMapping};
use seraph_frame::pci::{self, PciAddress, PciError};
use seraph_frame::sync::SpinLock;
use seraph_frame::{apic, irq, smp};
use seraph_hal::pci::find;

use crate::{kprintln, platform};

const MAX_CPUS: usize = 64;

fn frames() -> &'static FrameAllocator {
    cherub_mm::frames().expect("frame allocator")
}

/// Spin until `f` holds or `ms` milliseconds pass.
fn wait_until(ms: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = platform::now_ns() + ms * 1_000_000;
    loop {
        if f() {
            return true;
        }
        if platform::now_ns() > end {
            return false;
        }
        core::hint::spin_loop();
    }
}

// ---------------------------------------------------------------------------
// SMP
// ---------------------------------------------------------------------------

static GS_SEEN: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static IPI_HITS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static PEEKED: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static WINDOW: SpinLock<Option<KernelMapping>> = SpinLock::new(None);
static COUNTER: SpinLock<u64> = SpinLock::new(0);
static TICK_LOCKS: AtomicU64 = AtomicU64::new(0);
const HAMMER: u64 = 400_000;

fn record_gs(_: usize) {
    GS_SEEN[smp::cpu_index()].store(smp::read_gs_base(), Ordering::Relaxed);
}

fn count_ipi(_vector: u8, cpu: usize) {
    IPI_HITS[cpu].fetch_add(1, Ordering::Relaxed);
}

fn peek(_: usize) {
    let v = WINDOW.lock().as_ref().and_then(|m| m.read_u64(0)).unwrap_or(0);
    PEEKED[smp::cpu_index()].store(v, Ordering::Relaxed);
}

fn tick_takes_lock(_cpu: usize, _ticks: u64) {
    *COUNTER.lock() += 1;
    TICK_LOCKS.fetch_add(1, Ordering::Relaxed);
}

fn tick_idle(_cpu: usize, _ticks: u64) {}

fn hammer(_: usize) {
    for _ in 0..HAMMER {
        *COUNTER.lock() += 1;
    }
}

fn distinct(values: impl Iterator<Item = u64>) -> bool {
    let mut v: Vec<u64> = values.collect();
    let n = v.len();
    v.sort_unstable();
    v.dedup();
    v.len() == n
}

pub fn smp() {
    let n = smp::cpu_count();
    assert!(n >= 2, "selftest: needs -smp >= 2 (got {n})");
    assert!(n <= MAX_CPUS);
    assert_eq!(smp::online_count(), n, "selftest: not every CPU came online");

    // Per-CPU GDT / TSS / GS base, read back on each CPU itself.
    for c in 0..n {
        smp::run_on(c, record_gs, 0).expect("selftest: run_on");
    }
    let cpus: Vec<_> = smp::cpus().collect();
    for c in &cpus {
        kprintln!(
            "selftest: cpu{} apic {} gdt {:#x} tss {:#x} gs {:#x} rsp0 {:#x}",
            c.index,
            c.apic_id,
            c.gdt,
            c.tss,
            c.gs_base,
            c.rsp0
        );
        assert_eq!(GS_SEEN[c.index].load(Ordering::Relaxed), c.gs_base, "selftest: GS base mismatch");
        assert_ne!(c.rsp0, 0, "selftest: RSP0 not set");
    }
    assert!(distinct(cpus.iter().map(|c| c.gdt)), "selftest: shared GDT");
    assert!(distinct(cpus.iter().map(|c| c.tss)), "selftest: shared TSS");
    assert!(distinct(cpus.iter().map(|c| c.gs_base)), "selftest: shared GS base");
    assert!(distinct(cpus.iter().map(|c| c.rsp0)), "selftest: shared RSP0");
    assert!(distinct(cpus.iter().map(|c| u64::from(c.apic_id))), "selftest: duplicate APIC IDs");
    kprintln!("selftest: {} CPUs online, each with its own GDT, TSS (RSP0 + IST1-3) and GS base", n);

    // LAPIC timer on every CPU (x2APIC MSRs or the xAPIC MMIO page).
    let mode = apic::mode().expect("selftest: APIC mode");
    let before: Vec<u64> = smp::cpus().map(|c| c.ticks).collect();
    let ok = wait_until(2000, || smp::cpus().zip(&before).all(|(c, b)| c.ticks >= b + 20));
    let after: Vec<u64> = smp::cpus().map(|c| c.ticks - before[c.index]).collect();
    assert!(ok, "selftest: timer ticks missing: {after:?}");
    kprintln!("selftest: {} timer ticking on every CPU ({} Hz, +{:?} ticks)", mode.name(), platform::TICK_HZ, after);

    // IPIs and shootdowns three times: the third run must leave every count
    // as the second did.
    let mut second = None;
    for run in 1..=3 {
        ipis(n);
        tlb_shootdown(n);
        let u = usage();
        match run {
            2 => second = Some(u),
            3 => assert_eq!(Some(u), second, "selftest: IPI/shootdown run 3 changed the counts"),
            _ => {}
        }
    }
    let u = second.expect("run 2");
    kprintln!(
        "selftest: {} IPIs + TLB shootdowns: 3 runs, the third left every count as the second ({} owned frames, {} page tables, {} heap blocks): zero leaks",
        mode.name(),
        u.0,
        u.1,
        u.2
    );
    if let apic::Mode::XApic { base } = mode {
        assert_eq!(apic::icr_timeouts(), 0, "selftest: xAPIC ICR stayed busy");
        assert!(
            seraph_frame::mmio::claims()
                .iter()
                .any(|&(s, e, o)| s == base && e == base + 4096 && o == seraph_frame::mmio::Owner::LocalApic),
            "selftest: xAPIC page not claimed"
        );
        kprintln!(
            "selftest: xAPIC MMIO page {:#x} claimed by the frame (UC, rw-, NX); every ICR send completed (delivery status clear), {} IPIs sent",
            base,
            apic::ipis_sent()
        );
    }

    irq_safe_lock(n);
    bus_master_needs_iommu();

    let t = platform::topology().expect("selftest: topology");
    assert_eq!(t.cpus.len(), n);
    let pairs = t.cpus.iter().filter(|c| !c.siblings.is_empty()).count();
    kprintln!(
        "selftest: topology {} package(s), {} core(s), {} thread(s)/core, {} L3 domain(s), {} CPUs with SMT siblings",
        t.packages,
        t.cores,
        t.threads_per_core(),
        t.l3.len(),
        pairs
    );
    kprintln!("selftest: smp OK");
}

/// IPIs on an allocated vector, to every CPU including the sender. One
/// round at a time: a fixed IPI to a vector that is still pending in the
/// target's IRR merges with it (one IRR bit per vector).
fn ipis(n: usize) {
    for hits in IPI_HITS.iter().take(n) {
        hits.store(0, Ordering::Relaxed);
    }
    let v = irq::alloc_vector(count_ipi).expect("selftest: vector");
    for round in 1..=10 {
        for c in 0..n {
            apic::send_ipi(c, v).expect("selftest: send_ipi");
        }
        let ok = wait_until(2000, || (0..n).all(|c| IPI_HITS[c].load(Ordering::Relaxed) == round));
        let hits: Vec<u64> = (0..n).map(|c| IPI_HITS[c].load(Ordering::Relaxed)).collect();
        assert!(ok, "selftest: IPIs lost in round {round}: {hits:?}");
    }
    assert_eq!(apic::send_ipi(1, 14), Err(apic::ApicError::BadVector), "selftest: exception vector accepted");
    assert_eq!(apic::send_ipi(1, 0xf0), Err(apic::ApicError::BadVector), "selftest: frame vector accepted");
    assert!(irq::free_vector(v));
    kprintln!("selftest: IPIs delivered: 10 per CPU on vector {:#x}; exception/frame vectors refused", v);
}

/// (owned frames, page tables, live heap blocks) after a heap trim.
fn usage() -> (u64, u64, u64) {
    if let Some(h) = cherub_mm::heap() {
        h.trim(0);
    }
    let census = seraph_frame::mem::census();
    let h = cherub_mm::heap().map(|h| h.stats()).unwrap_or_default();
    (census.owned, census.page_tables, h.allocs - h.frees)
}

/// A stale-translation check that only passes if `paging::unmap` shoots
/// down the other CPUs' TLBs: every AP caches window VA -> frame A, the BSP
/// unmaps it and maps frame B at the same VA, and every AP must then read B.
fn tlb_shootdown(n: usize) {
    const A: u64 = 0xaaaa_aaaa_0000_0001;
    const B: u64 = 0xbbbb_bbbb_0000_0002;
    let fa = frames().alloc(PageSize::Size4K).expect("selftest: frame");
    fa.write_u64(0, A);
    let ma = paging::map_frame(fa, false).map_err(|(e, _)| e).expect("selftest: map A");
    let va = ma.va();
    *WINDOW.lock() = Some(ma);
    for (c, peeked) in PEEKED.iter().enumerate().take(n).skip(1) {
        smp::run_on(c, peek, 0).expect("selftest: run_on");
        assert_eq!(peeked.load(Ordering::Relaxed), A, "selftest: cpu{c} did not see A");
    }
    let issued = smp::shootdowns_issued();
    let per_cpu: Vec<u64> = smp::cpus().map(|c| c.shootdowns).collect();

    let ma = WINDOW.lock().take().expect("mapping");
    let fa = paging::unmap(ma);
    let fb = frames().alloc(PageSize::Size4K).expect("selftest: frame");
    fb.write_u64(0, B);
    let mb = paging::map_frame(fb, false).map_err(|(e, _)| e).expect("selftest: map B");
    assert_eq!(mb.va(), va, "selftest: window VA not recycled; test would be vacuous");
    *WINDOW.lock() = Some(mb);
    for (c, peeked) in PEEKED.iter().enumerate().take(n).skip(1) {
        smp::run_on(c, peek, 0).expect("selftest: run_on");
        let seen = peeked.load(Ordering::Relaxed);
        assert_eq!(seen, B, "selftest: cpu{c} read {seen:#x} through a stale TLB entry for {va:#x}");
    }
    let ipis = smp::shootdowns_issued() - issued;
    assert!(ipis >= 1, "selftest: no shootdown issued");
    for c in smp::cpus().skip(1) {
        assert!(c.shootdowns > per_cpu[c.index], "selftest: cpu{} serviced no shootdown", c.index);
    }
    let mb = WINDOW.lock().take().expect("mapping");
    frames().free(paging::unmap(mb));
    frames().free(fa);
    kprintln!(
        "selftest: TLB shootdown: {} AP(s) dropped the stale translation of {:#x} (A -> B), {} shootdown(s)",
        n - 1,
        va,
        ipis
    );
}

/// Every CPU hammers one IRQ-safe lock while the timer handler takes the
/// same lock: a lock that left interrupts on would deadlock here.
fn irq_safe_lock(n: usize) {
    *COUNTER.lock() = 0;
    TICK_LOCKS.store(0, Ordering::Relaxed);
    irq::set_tick_handler(tick_takes_lock);
    let tickets: Vec<_> = (1..n).map(|c| smp::post(c, hammer, 0).expect("selftest: post")).collect();
    hammer(0);
    for t in tickets {
        assert!(smp::wait(t), "selftest: hammer did not finish");
    }
    // Let the ticks that are in flight finish before switching the hook off.
    let ticks_seen = TICK_LOCKS.load(Ordering::Relaxed);
    wait_until(100, || TICK_LOCKS.load(Ordering::Relaxed) > ticks_seen + n as u64);
    irq::set_tick_handler(tick_idle);
    wait_until(50, || false);
    crate::platform::install_tick_handler();
    let total = *COUNTER.lock();
    let ticks = TICK_LOCKS.load(Ordering::Relaxed);
    assert_eq!(total, HAMMER * n as u64 + ticks, "selftest: lost updates under contention");
    assert!(ticks > 0, "selftest: timer never took the lock");
    kprintln!(
        "selftest: IRQ-safe spinlock: {} CPUs x {} increments + {} timer-IRQ increments = {}, no deadlock",
        n,
        HAMMER,
        ticks,
        total
    );
}

/// Without an IOMMU, no device may master the bus.
fn bus_master_needs_iommu() {
    let Some(edu) = find(platform::devices(), 0x1234, 0x11e8) else { return };
    if platform::firewall().is_enforcing() {
        return;
    }
    assert_eq!(pci::set_bus_master(edu.addr, true), Err(PciError::NoIommu));
    assert_eq!(pci::command(edu.addr).unwrap_or(0) & 4, 0, "selftest: bus master bit set anyway");
    kprintln!("selftest: no IOMMU: bus mastering for edu {} refused", edu.addr);
}

// ---------------------------------------------------------------------------
// IOMMU
// ---------------------------------------------------------------------------

const EDU_ID: u32 = 0x0100_00ed;
const EDU_BUF: u64 = 0x40000;
const EDU_DMA_MASK: u64 = (1 << 28) - 1;

static MSI_HITS: AtomicU64 = AtomicU64::new(0);
static MSI_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);
static MSIX_HITS: AtomicU64 = AtomicU64::new(0);
static MSIX_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);

fn on_msi(_v: u8, cpu: usize) {
    MSI_CPU.store(cpu, Ordering::Relaxed);
    MSI_HITS.fetch_add(1, Ordering::Release);
}

fn on_msix(_v: u8, cpu: usize) {
    MSIX_CPU.store(cpu, Ordering::Relaxed);
    MSIX_HITS.fetch_add(1, Ordering::Release);
}

/// Run one edu DMA of `len` bytes between `ram` (an IOVA / bus address) and
/// the device's buffer. Returns once the device reports completion.
fn edu_dma(bar: &MmioRegion, ram: u64, to_ram: bool, len: u64) {
    let (src, dst) = if to_ram { (EDU_BUF, ram) } else { (ram, EDU_BUF) };
    assert!(bar.write64(0x80, src) && bar.write64(0x88, dst) && bar.write64(0x90, len));
    assert!(bar.write64(0x98, 1 | if to_ram { 2 } else { 0 }));
    assert!(wait_until(5000, || bar.read64(0x98).is_some_and(|c| c & 1 == 0)), "selftest: edu DMA never completed");
}

fn faults_of(addr: PciAddress) -> Vec<Fault> {
    // VT-d may post the record just after the device finishes.
    let mut out = Vec::new();
    wait_until(200, || {
        out.extend(iommu::drain_faults().into_iter().filter(|f| f.source == addr.bdf()));
        !out.is_empty()
    });
    out
}

/// Whether the fault's read/write direction can be trusted. QEMU's AMD-Vi
/// model logs the direction in event bits 48/49 instead of the spec's RW flag
/// (bit 53, which the frame decodes), so only VT-d direction is checked.
fn direction_reported() -> bool {
    kind() == iommu::Kind::IntelVtd
}

fn describe(f: &Fault) -> &'static str {
    power_iommu::describe(kind(), f.reason)
}

fn kind() -> iommu::Kind {
    iommu::units().first().map_or(iommu::Kind::IntelVtd, |u| u.kind)
}

/// A 4 KiB frame the edu device can address (below its 28-bit DMA mask).
fn low_frame() -> PhysFrame {
    let mut rejected = Vec::new();
    let found = loop {
        let f = frames().alloc(PageSize::Size4K).expect("selftest: frame");
        if f.start() < EDU_DMA_MASK {
            break f;
        }
        rejected.push(f);
        assert!(rejected.len() < 4096, "selftest: no frame below 256 MiB");
    };
    for f in rejected {
        frames().free(f);
    }
    found
}

fn fill(f: &PhysFrame, base: u64) {
    for i in 0..8 {
        f.write_u64(i * 8, base + i);
    }
}

fn holds(f: &PhysFrame, base: u64) -> bool {
    (0..8).all(|i| f.read_u64(i * 8) == Some(base + i))
}

pub fn iommu() {
    let fw = platform::firewall();
    assert!(fw.is_enforcing(), "selftest: IOMMU not enforcing ({fw})");

    let edu = find(platform::devices(), 0x1234, 0x11e8).expect("selftest: needs -device edu").addr;
    let bar = pci::map_bar(edu, 0).expect("selftest: map edu BAR0");
    assert_eq!(bar.read32(0), Some(EDU_ID), "selftest: edu ID");
    assert!(bar.write32(4, 0x1234_5678));
    assert_eq!(bar.read32(4), Some(!0x1234_5678), "selftest: edu liveness");
    kprintln!("selftest: edu {} BAR0 {:#x}+{:#x} mapped uncached, ID {:#x}", edu, bar.pa(), bar.len(), EDU_ID);

    pci::set_bus_master(edu, true).expect("selftest: bus master behind an enforcing IOMMU");
    let _ = iommu::drain_faults();
    // Every VT-d unit QEMU emulates offers QI: none may fall back to
    // register invalidation.
    let vtd = iommu::units().iter().filter(|u| u.kind == iommu::Kind::IntelVtd).count();
    let (qi_units, qi_waits0) = iommu::queued_invalidations();
    assert_eq!(qi_units, vtd, "selftest: a VT-d unit without queued invalidation");

    // 1. Default deny: unattached device, physical address of owned RAM.
    let victim = low_frame();
    fill(&victim, 0x5a5a_0000);
    edu_dma(&bar, victim.start(), true, 64);
    let f = faults_of(edu);
    assert!(holds(&victim, 0x5a5a_0000), "selftest: DMA write reached RAM despite default deny");
    let w = f.first().copied().expect("selftest: no fault logged for the blocked DMA write");
    assert!(w.write || !direction_reported(), "selftest: fault not marked as a write");
    kprintln!(
        "selftest: default deny: edu DMA write to RAM {:#x} blocked ({}), RAM unchanged",
        victim.start(),
        describe(&w)
    );
    edu_dma(&bar, victim.start(), false, 64);
    let f = faults_of(edu);
    let r = f.first().copied().expect("selftest: no fault logged for the blocked DMA read");
    assert!(!r.write || !direction_reported(), "selftest: fault not marked as a read");
    kprintln!("selftest: default deny: edu DMA read of RAM {:#x} blocked ({})", victim.start(), describe(&r));
    frames().free(victim);

    // 2. A domain opens exactly the pages it maps.
    let mut space = power_iommu::DmaSpace::new(0x10_0000, EDU_DMA_MASK + 1).expect("selftest: domain");
    let src = space.alloc_page(frames(), false).expect("selftest: src page");
    let dst = space.alloc_page(frames(), true).expect("selftest: dst page");
    for i in 0..8 {
        space.write_u64(src, i * 8, 0xc0ff_ee00 + i);
    }
    space.attach(edu).expect("selftest: attach");
    edu_dma(&bar, src, false, 64);
    edu_dma(&bar, dst, true, 64);
    let copied = (0..8).all(|i| space.read_u64(dst, i * 8) == Some(0xc0ff_ee00 + i));
    let stray = iommu::drain_faults().into_iter().filter(|f| f.source == edu.bdf()).count();
    assert!(copied, "selftest: DMA through the domain did not copy the data");
    assert_eq!(stray, 0, "selftest: faults while attached");
    kprintln!(
        "selftest: attached edu to domain {}: IOVA {:#x} -> device -> IOVA {:#x}, 64 bytes copied, 0 faults",
        space.domain().id(),
        src,
        dst
    );

    // 3. Read-only IOVA: device writes are refused. (A fresh page, so the
    // walk, not a cached read translation, decides and logs the fault.)
    let ro = space.alloc_page(frames(), false).expect("selftest: read-only page");
    for i in 0..8 {
        space.write_u64(ro, i * 8, 0x1111_0000 + i);
    }
    edu_dma(&bar, ro, true, 64);
    let f = faults_of(edu);
    assert!((0..8).all(|i| space.read_u64(ro, i * 8) == Some(0x1111_0000 + i)), "selftest: read-only page modified");
    let rf = f.first().copied().expect("selftest: no fault for write to read-only IOVA");
    assert!(rf.write || !direction_reported(), "selftest: read-only fault not a write");
    kprintln!("selftest: read-only IOVA {:#x}: device write blocked ({}), page unchanged", ro, describe(&rf));
    space.free_page(frames(), ro).expect("selftest: free ro");

    // 4. Detach: back to default deny.
    for i in 0..8 {
        space.write_u64(dst, i * 8, 0);
    }
    space.detach(edu).expect("selftest: detach");
    edu_dma(&bar, dst, true, 64);
    let f = faults_of(edu);
    let d = f.first().copied().expect("selftest: no fault after detach");
    assert!((0..8).all(|i| space.read_u64(dst, i * 8) == Some(0)), "selftest: DMA after detach reached RAM");
    kprintln!("selftest: detached: DMA to IOVA {:#x} blocked again ({})", dst, describe(&d));
    space.free_page(frames(), src).expect("selftest: free src");
    space.free_page(frames(), dst).expect("selftest: free dst");
    drop(space);

    // 5. MSI routed by the frame to an AP.
    let target = smp::cpu_count() - 1;
    let v = irq::alloc_vector(on_msi).expect("selftest: vector");
    assert_eq!(pci::enable_msi(edu, target, 14), Err(PciError::BadVector), "selftest: exception vector accepted");
    assert_eq!(pci::enable_msi(edu, 999, v), Err(PciError::BadCpu));
    pci::enable_msi(edu, target, v).expect("selftest: enable MSI");
    assert!(bar.write32(0x60, 0x1));
    let ok = wait_until(2000, || MSI_HITS.load(Ordering::Acquire) >= 1);
    assert!(ok, "selftest: edu MSI never arrived");
    assert_eq!(MSI_CPU.load(Ordering::Relaxed), target, "selftest: MSI landed on the wrong CPU");
    bar.write32(0x64, 0x1);
    let _ = pci::disable_msi(edu);
    kprintln!("selftest: edu MSI vector {:#x} delivered to cpu{} (x2APIC id {})", v, target, cpu_apic(target));

    // 6. MSI-X on the e1000e NIC, its table a hole in the driver's BAR view.
    if let Some(nic) = find(platform::devices(), 0x8086, 0x10d3).map(|d| d.addr) {
        msix(nic, target);
    }
    pci::set_bus_master(edu, false).expect("selftest: bus master off");
    let total = iommu::faults_seen();
    kprintln!("selftest: {} DMA faults decoded in total", total);
    if vtd > 0 {
        let (_, qi_waits) = iommu::queued_invalidations();
        // Attach, unmap and detach above each invalidated.
        assert!(qi_waits > qi_waits0, "selftest: no queued invalidation completed during the run");
        kprintln!(
            "selftest: iommu invalidation: queued (VT-d QI) on {} unit(s), {} wait descriptor(s) completed in this run, {} since boot",
            vtd,
            qi_waits - qi_waits0,
            qi_waits
        );
    } else {
        kprintln!("selftest: iommu invalidation: AMD-Vi command buffer");
    }
    kprintln!("selftest: iommu OK");
}

fn cpu_apic(cpu: usize) -> u32 {
    smp::cpu_info(cpu).map_or(u32::MAX, |c| c.apic_id)
}

fn msix(nic: PciAddress, target: usize) {
    let table_bar = pci::map_bar(nic, 3).expect("selftest: map e1000e BAR3");
    assert_eq!(table_bar.read32(0), None, "selftest: MSI-X table readable by a driver");
    assert!(!table_bar.write32(0, 0), "selftest: MSI-X table writable by a driver");
    assert_eq!(table_bar.read32(0x2000), None, "selftest: PBA readable by a driver");
    drop(table_bar);
    let regs = pci::map_bar(nic, 0).expect("selftest: map e1000e BAR0");
    pci::set_bus_master(nic, true).expect("selftest: bus master");
    let v = irq::alloc_vector(on_msix).expect("selftest: vector");
    pci::enable_msix(nic, 0, target, v).expect("selftest: enable MSI-X");
    let remapped = iommu::remap_stats().units > 0;
    if remapped {
        assert_eq!(iommu::remap_entries(nic), 1, "selftest: MSI-X entry 0 has no remapping entry");
    }
    const IVAR: u64 = 0xe4;
    const IMS: u64 = 0xd0;
    const IMC: u64 = 0xd8;
    const ICS: u64 = 0xc8;
    const ICR: u64 = 0xc0;
    const OTHER: u32 = 1 << 24;
    regs.write32(IVAR, 0x8 << 16); // OTHER cause -> MSI-X entry 0, valid
    regs.write32(IMS, OTHER);
    regs.write32(ICS, OTHER);
    let ok = wait_until(2000, || MSIX_HITS.load(Ordering::Acquire) >= 1);
    regs.write32(IMC, u32::MAX);
    let _ = regs.read32(ICR);
    let _ = pci::mask_msix(nic, 0);
    let _ = pci::set_bus_master(nic, false);
    assert_eq!(iommu::remap_entries(nic), 0, "selftest: masked MSI-X entry still remapped");
    assert!(ok, "selftest: e1000e MSI-X never arrived");
    assert_eq!(MSIX_CPU.load(Ordering::Relaxed), target, "selftest: MSI-X landed on the wrong CPU");
    kprintln!(
        "selftest: e1000e {} MSI-X entry 0 -> vector {:#x} on cpu{}; table/PBA are holes in the driver BAR view",
        nic,
        v,
        target
    );
}

// ---------------------------------------------------------------------------
// AMD-Vi interrupt remapping
// ---------------------------------------------------------------------------

static VICTIM_HITS: AtomicU64 = AtomicU64::new(0);

fn on_victim(_v: u8, _cpu: usize) {
    VICTIM_HITS.fetch_add(1, Ordering::Release);
}

/// MSI data delivery modes (bits 10:8).
const DM_LOWEST: u32 = 1 << 8;
const DM_NMI: u32 = 4 << 8;
const DM_INIT: u32 = 5 << 8;
const DM_EXTINT: u32 = 7 << 8;

/// Make edu write `data` (4 bytes) to `msi`, an address in the MSI window,
/// by DMA: the payload goes RAM -> device buffer through `space` (where
/// `page` is mapped), then device buffer -> `msi`. Without interrupt
/// remapping that write *is* an interrupt.
fn forge(bar: &MmioRegion, space: &power_iommu::DmaSpace, page: u64, msi: u64, data: u32) {
    assert!(space.write_u64(page, 0, u64::from(data)), "selftest: payload");
    edu_dma(bar, page, false, 4);
    edu_dma(bar, msi, true, 4);
}

/// The MSI message in `addr`'s capability: (address, data).
fn msi_message(addr: PciAddress) -> (u64, u32) {
    let cap = pci::find_capability(addr, 0x05).expect("selftest: MSI capability");
    let control = pci::read32(addr, cap).unwrap_or(0) >> 16;
    let lo = u64::from(pci::read32(addr, cap + 4).unwrap_or(0));
    if control & (1 << 7) != 0 {
        let hi = u64::from(pci::read32(addr, cap + 8).unwrap_or(0));
        (lo | (hi << 32), pci::read32(addr, cap + 12).unwrap_or(0))
    } else {
        (lo, pci::read32(addr, cap + 8).unwrap_or(0))
    }
}

/// AMD-Vi interrupt remapping: every device's interrupts are aborted by
/// default, so DMA writes of forged MSIs (fixed, lowest priority, NMI, INIT,
/// ExtINT) into the MSI window reach no CPU; a device's own MSI is delivered
/// only through the entry the frame wrote into its remapping table (data =
/// index, address 0xFEE00000), to the CPU and vector the frame chose; a
/// disabled MSI / masked MSI-X entry takes its entry (and the last one the
/// table) away; 3 runs leave no frame behind. Under QEMU a device's DMA write
/// into the MSI window carries no requester ID, so the unit judges it by the
/// I/O APIC's entry (00:14.0, aborted as well) and logs nothing; hardware
/// judges it by the device's own entry (a forged index hits an empty IRTE)
/// and logs it.
pub fn irq_remap() {
    let fw = platform::firewall();
    assert!(fw.is_enforcing(), "selftest: IOMMU not enforcing ({fw})");
    let st = iommu::remap_stats();
    assert!(st.units >= 1, "selftest: no unit remaps interrupts (amd-iommu needs intremap=on, the IVRS an I/O APIC)");
    assert_eq!((st.tables, st.entries), (0, 0), "selftest: remapping entries before any driver ran");
    kprintln!(
        "selftest: irq remap: AMD-Vi interrupt remapping on {} unit(s), 32-bit xAPIC entries, every device's interrupts aborted by default",
        st.units
    );

    let edu = find(platform::devices(), 0x1234, 0x11e8).expect("selftest: needs -device edu").addr;
    let bar = pci::map_bar(edu, 0).expect("selftest: map edu BAR0");
    assert_eq!(bar.read32(0), Some(EDU_ID), "selftest: edu ID");
    pci::set_bus_master(edu, true).expect("selftest: bus master behind an enforcing IOMMU");
    let _ = iommu::drain_faults();
    let faults0 = iommu::faults_seen();

    let mut space = power_iommu::DmaSpace::new(0x10_0000, 1 << 32).expect("selftest: domain");
    let page = space.alloc_page(frames(), false).expect("selftest: payload page");
    space.attach(edu).expect("selftest: attach");
    let target = smp::cpu_count() - 1;
    let apic = u64::from(cpu_apic(target));
    let victim = irq::alloc_vector(on_victim).expect("selftest: victim vector");
    let unhandled = irq::stats().unhandled;
    let msi = 0xfee0_0000 | (apic << 12);
    let v = u32::from(victim);

    // 1. Forged MSIs from a device without a remapping table.
    let forged: [(&str, u32); 5] = [
        ("fixed", v),
        ("lowest priority", DM_LOWEST | v),
        ("NMI", DM_NMI),
        ("INIT", DM_INIT),
        ("ExtINT", DM_EXTINT | v),
    ];
    for (name, data) in forged {
        forge(&bar, &space, page, msi, data);
        wait_until(50, || VICTIM_HITS.load(Ordering::Acquire) > 0);
        assert_eq!(VICTIM_HITS.load(Ordering::Acquire), 0, "selftest: forged {name} MSI delivered");
        assert_eq!(irq::stats().unhandled, unhandled, "selftest: forged {name} MSI raised a vector");
    }
    kprintln!(
        "selftest: irq remap: edu {} DMA-wrote 5 forged MSIs to {:#x} (fixed + lowest priority to vector {:#x}, NMI, INIT, ExtINT): all aborted, no CPU interrupted",
        edu,
        msi,
        victim
    );

    // 2. The device's own MSI, through its remapping table; 3 runs.
    let before = usage();
    let v_own = irq::alloc_vector(on_msi).expect("selftest: vector");
    for run in 1..=3u64 {
        let cpu = 1 + (run as usize) % (smp::cpu_count() - 1);
        let hits = MSI_HITS.load(Ordering::Acquire);
        pci::enable_msi(edu, cpu, v_own).expect("selftest: enable MSI");
        let s = iommu::remap_stats();
        assert_eq!((iommu::remap_entries(edu), s.tables), (1, 1), "selftest: edu has no remapping entry");
        let (address, data) = msi_message(edu);
        assert_eq!((address, data), (0xfee0_0000, 0), "selftest: MSI not a remapped message");
        assert!(bar.write32(0x60, 0x1));
        let ok = wait_until(2000, || MSI_HITS.load(Ordering::Acquire) > hits);
        assert!(ok, "selftest: remapped edu MSI never arrived (run {run})");
        assert_eq!(MSI_CPU.load(Ordering::Relaxed), cpu, "selftest: remapped MSI landed on the wrong CPU");
        bar.write32(0x64, 0x1);
        if run == 1 {
            // A forged write while edu has a table: an index it never got.
            forge(&bar, &space, page, msi, v);
            wait_until(50, || VICTIM_HITS.load(Ordering::Acquire) > 0);
            assert_eq!(VICTIM_HITS.load(Ordering::Acquire), 0, "selftest: forged index delivered");
            kprintln!(
                "selftest: irq remap: edu MSI = remapped message (address {:#x}, data = index {}) -> vector {:#x} on cpu{}; a forged index {:#x} aborted",
                address,
                data,
                v_own,
                cpu,
                victim
            );
        }
        pci::disable_msi(edu).expect("selftest: disable MSI");
        let s = iommu::remap_stats();
        assert_eq!((iommu::remap_entries(edu), s.tables, s.entries), (0, 0, 0), "selftest: entry left after disable");
    }
    let after = usage();
    assert_eq!(before.0, after.0, "selftest: remapping tables leaked frames");
    assert!(irq::free_vector(v_own));
    kprintln!(
        "selftest: irq remap: 3 runs on cpu1..cpu{}: entry written + invalidated before MSI enable, gone with it (table freed), {} interrupt-table invalidations, 0 frames leaked",
        smp::cpu_count() - 1,
        iommu::remap_stats().invalidations
    );

    // 3. MSI-X (e1000e entry 0 -> table index 1), when q35's NIC is there.
    if let Some(nic) = find(platform::devices(), 0x8086, 0x10d3).map(|d| d.addr) {
        msix(nic, target);
        kprintln!("selftest: irq remap: e1000e MSI-X entry 0 remapped (index 1) and delivered; masked -> entry gone");
    }

    // The forged writes are interrupt requests, not page faults: QEMU's
    // amd-iommu target-aborts them without an event-log record
    // (`amdvi_mem_ir_write`: "TODO: log the event"); hardware logs
    // IO_PAGE_FAULTs with the interrupt flag.
    let logged: usize = iommu::drain_faults().len();
    assert_eq!(irq::stats().unhandled, unhandled, "selftest: stray vectors");
    assert!(irq::free_vector(victim));
    space.detach(edu).expect("selftest: detach");
    space.free_page(frames(), page).expect("selftest: free page");
    drop(space);
    pci::set_bus_master(edu, false).expect("selftest: bus master off");
    kprintln!(
        "selftest: irq remap: IOMMU event log: {} record(s) for the aborted interrupts ({} since the test began)",
        logged,
        iommu::faults_seen() - faults0
    );
    kprintln!("selftest: irq-remap OK");
}
