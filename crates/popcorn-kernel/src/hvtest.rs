//! Hypervisor self-test (feature `selftest-hv`), under VT-d or AMD-Vi with
//! a QEMU `edu` device.
//!
//! Three runs of:
//!
//! 1. Agent `vmm` (hypervisor WRITE | READ | EXECUTE, edu WRITE) creates a
//!    VM over `hv.create` on the hardware backend (AMD-V `VMRUN` with nested
//!    paging where the CPU has it, as QEMU's TCG does) and one on the
//!    emulated backend from the same image: both print on the console port,
//!    check the CPUID signature, make three hypercalls and exit with 5050:
//!    identical console, registers-visible results and guest-visible exits.
//! 2. Five rogue guests on each backend (read outside its RAM, write its
//!    code, execute its data, poke the keyboard controller, load CR3): each
//!    run answers -EFAULT, `HvFault` audited, the guest's code unchanged.
//! 3. Passthrough: `edu` handed to a guest behind its own IOMMU domain (IOVA
//!    = guest physical). The guest copies a pattern through the device into
//!    its RAM, then programs it to read and overwrite a host frame: the
//!    IOMMU blocks both, the faults are attributed to the VM (`HvDmaBlocked`
//!    in `vmm`'s chain), the host frame is unchanged and the guest got
//!    nothing of it. Destroy: bus mastering off, domain detached.
//! 4. A spinning guest gets -EAGAIN after its exit budget while a heartbeat
//!    thread keeps ticking; destroyed while stopped.
//! 5. Refusals: `rogue` cannot create (-13, `HvDenied`), a device
//!    capability without WRITE is refused, a function is never passed
//!    through twice (-16), a destroyed VM's handle is dead.
//!
//! Run 3 must leave every count as run 2 did (frames, page tables, heap,
//! agents, capabilities, kernel threads, VMs): zero leaks.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use popcorn_agent::sched::{Placement, Process};
use popcorn_agent::{AgentId, AuditKind, Budget, Object, sched, with_registry};
use popcorn_bus::{Connection, MessageWriter};
use popcorn_cap::{CapId, Rights};
use popcorn_frame::addr::PageSize;
use popcorn_frame::mem::{self, PhysFrame};
use popcorn_frame::pci;
use popcorn_frame::shm::SharedMemory;
use popcorn_hv::guest::Image;
use popcorn_hv::guest::samples;
use popcorn_hv::guest::samples::IdCall;
use popcorn_hv::vcpu::BackendKind;
use popcorn_hv::vm::State;
use popcorn_hv::{CODE_GPA, DATA_GPA};

use crate::{hv, ipc, kprintln, platform};

const SECOND: u64 = 1_000_000_000;
const CREATE: usize = 0;
const RUN: usize = 1;
const DESTROY: usize = 2;
const EDU: (u16, u16) = (0x1234, 0x11e8);
/// The edu device masks DMA addresses to 28 bits.
const EDU_DMA_LIMIT: u64 = 1 << 28;

struct Clients {
    vmm: AgentId,
    rogue: AgentId,
    hv: u64,
    edu: u16,
    dev: u64,
    dev_ro: CapId,
    conns: Vec<Connection>,
    rogue_conn: Connection,
}

fn clients() -> Clients {
    let caps = ipc::boot_caps().expect("selftest: boot caps");
    let (svc_agent, svc_to, intents) = hv::service().expect("selftest: hv.* not served");
    let init_caps = hv::init_caps().expect("selftest: no hv capabilities");
    let edu = platform::devices()
        .iter()
        .find(|d| (d.vendor, d.device) == EDU)
        .expect("selftest: needs -device edu")
        .addr
        .bdf();
    let dev_orig =
        init_caps.devices.iter().find(|d| d.0 == edu).expect("selftest: edu is not a passthrough candidate").1;
    let mut bus = ipc::BUS.lock();
    let r = with_registry(|r| {
        let auth = r.agent(caps.init).expect("init").self_cap();
        let (vmm, to_vmm) =
            r.spawn(caps.init, auth, "vmm", Budget::new(0, 0, 8 << 20, 0), Rights::READ).expect("spawn");
        let (rogue, to_rogue) = r.spawn(caps.init, auth, "rogue", Budget::ZERO, Rights::READ).expect("spawn");
        let hv = r
            .delegate(caps.init, init_caps.hv, to_vmm, Rights::READ | Rights::WRITE | Rights::EXECUTE)
            .expect("hv cap");
        let dev = r.delegate(caps.init, dev_orig, to_vmm, Rights::WRITE).expect("device cap");
        let dev_ro = r.delegate(caps.init, dev_orig, to_vmm, Rights::READ).expect("device cap");
        let mut conns = Vec::new();
        for (who, to, n) in [(vmm, to_vmm, 3), (rogue, to_rogue, 1)] {
            let svc_to_client = r.delegate(caps.init, to, svc_to, Rights::GRANT).expect("grant");
            for &(_, i) in &intents[..n] {
                let c = r.delegate(svc_agent, i, svc_to_client, Rights::EXECUTE).expect("delegate intent");
                let mem = SharedMemory::new(4).expect("selftest: shared memory");
                conns.push(bus.connect(r, who, c, Arc::new(mem), 4).expect("connect"));
            }
        }
        (vmm, rogue, hv.handle(), dev.handle(), dev_ro, conns)
    });
    drop(bus);
    let (vmm, rogue, hv, dev, dev_ro, mut conns) = r;
    let rogue_conn = conns.pop().expect("rogue connection");
    Clients { vmm, rogue, hv, edu, dev, dev_ro, conns, rogue_conn }
}

fn call(conn: &mut Connection, build: impl FnOnce(MessageWriter<'_>) -> MessageWriter<'_>) -> i64 {
    {
        let bus = ipc::BUS.lock();
        let n = build(conn.writer(0)).finish().expect("message");
        with_registry(|r| bus.invoke(r, conn, 0, n, 1)).expect("invoke");
    }
    hv::kick();
    let deadline = platform::now_ns() + 120 * SECOND;
    let mut reply = None;
    sched::wait_until(|| {
        reply = conn.reap().expect("reap");
        reply.is_some() || platform::now_ns() > deadline
    });
    reply.expect("selftest: hv intent not answered").result
}

/// The sequence number the agent's next audit entry gets (the ring is
/// bounded, so counts are taken relative to a mark, not over the ring).
fn mark(agent: AgentId) -> u64 {
    with_registry(|r| r.agent(agent).and_then(|a| a.audit().iter().last().map(|e| e.seq() + 1)).unwrap_or(0))
}

/// Entries of `kind` audited for `agent` since `mark`.
fn since(agent: AgentId, kind: AuditKind, mark: u64) -> usize {
    with_registry(|r| {
        r.agent(agent).map_or(0, |a| a.audit().iter().filter(|e| e.seq() >= mark && e.kind() == kind).count())
    })
}

fn create(c: &mut Clients, img: &Image, emulated: bool, dev: u64) -> i64 {
    let hv = c.hv;
    call(&mut c.conns[CREATE], |w| {
        // Fields in schema order: hv, code, data_pages, data, backend, dev.
        let w = w.u64("hv", hv).bytes("code", &img.code).u64("data_pages", img.data_pages);
        let w = if img.data.is_empty() { w } else { w.bytes("data", &img.data) };
        let w = w.u64("backend", u64::from(emulated));
        if dev != 0 { w.u64("dev", dev) } else { w }
    })
}

fn run_vm(c: &mut Clients, h: i64, exits: Option<u64>) -> i64 {
    call(&mut c.conns[RUN], |w| {
        let w = w.u64("vm", h as u64);
        match exits {
            Some(n) => w.u64("exits", n),
            None => w,
        }
    })
}

fn destroy(c: &mut Clients, h: i64) -> i64 {
    call(&mut c.conns[DESTROY], |w| w.u64("vm", h as u64))
}

/// The VM id behind `vmm`'s handle.
fn vm_id(c: &Clients, h: i64) -> u64 {
    with_registry(|r| {
        let cap = r.resolve_handle(c.vmm, h as u64).expect("selftest: VM handle");
        match r.lookup(c.vmm, cap, Rights::NONE) {
            Ok(Object::Vm(id)) => id,
            o => panic!("selftest: VM handle names {o:?}"),
        }
    })
}

fn hardware_backend() -> BackendKind {
    if hv::hardware().is_some_and(|h| h.svm.is_some()) { BackendKind::Svm } else { BackendKind::Emulated }
}

/// 1. The same guest on the hardware and the emulated backend.
///
/// Both run it with `ID` through `VMMCALL`; the emulated backend also runs
/// the `VMCALL` variant (`#UD` on AMD, taken as the hypercall). The hardware
/// backend never runs that one: under nested KVM the instruction is
/// rewritten in guest memory instead of raising `#UD` (see
/// `samples::hello_with`).
fn hello(run: u32, c: &mut Clients) {
    let mut seen = Vec::new();
    for (emulated, call_insn) in [(false, IdCall::Vmmcall), (true, IdCall::Vmmcall), (true, IdCall::Vmcall)] {
        let img = samples::hello_with(call_insn);
        let h = create(c, &img, emulated, 0);
        assert!(h > 0, "selftest: hv.create -> {h}");
        let id = vm_id(c, h);
        let start = platform::now_ns();
        assert_eq!(run_vm(c, h, None), i64::from(samples::HELLO_RESULT), "selftest: hello guest result");
        let us = (platform::now_ns() - start) / 1000;
        let info = hv::inspect(id).expect("selftest: VM gone");
        let want = if emulated { BackendKind::Emulated } else { hardware_backend() };
        assert_eq!(info.backend, want);
        assert_eq!(info.console, samples::HELLO.as_bytes(), "selftest: guest console");
        assert_eq!(info.state, State::Exited(samples::HELLO_RESULT));
        let mut b = [0u8; 8];
        assert!(hv::peek(id, DATA_GPA + samples::SUM_AT, &mut b));
        assert_eq!(u32::from_le_bytes([b[0], b[1], b[2], b[3]]), 5050, "selftest: sum stored in guest RAM");
        assert_eq!(u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as u64, id, "selftest: hypercall ID");
        seen.push(info.stats.guest_visible());
        if run == 1 {
            kprintln!(
                "selftest: hv guest on {:?}: {:?} printed, CPUID signature checked, {} hypercalls, exit 5050 in {} us; exits {} (io {}, cpuid {}, hypercalls {}, host interrupts {})",
                info.backend,
                core::str::from_utf8(&info.console).unwrap_or("?").trim_end(),
                match call_insn {
                    IdCall::Vmcall => "VMCALL/VMMCALL",
                    IdCall::Vmmcall => "VMMCALL",
                },
                us,
                info.stats.exits,
                info.stats.io,
                info.stats.cpuid,
                info.stats.hypercalls,
                info.stats.interrupts
            );
        }
        assert_eq!(destroy(c, h), 0, "selftest: hv.destroy");
    }
    assert!(seen.iter().all(|s| *s == seen[0]), "selftest: backends disagree on guest-visible exits");
}

/// 2. Rogue guests stop on their first forbidden access.
fn probes(run: u32, c: &mut Clients) {
    let mut lines = Vec::new();
    for emulated in [false, true] {
        for p in samples::PROBES {
            let img = samples::probe(p);
            let faults = mark(c.vmm);
            let h = create(c, &img, emulated, 0);
            assert!(h > 0);
            let id = vm_id(c, h);
            assert_eq!(run_vm(c, h, None), -14, "selftest: probe {p:?} (emulated {emulated}) not stopped");
            assert_eq!(since(c.vmm, AuditKind::HvFault, faults), 1, "selftest: HvFault not audited");
            let info = hv::inspect(id).expect("selftest: VM gone");
            let State::Faulted(e) = info.state else { panic!("selftest: probe {p:?} state {:?}", info.state) };
            let mut code = alloc::vec![0u8; img.code.len()];
            assert!(hv::peek(id, CODE_GPA, &mut code));
            assert_eq!(code, img.code, "selftest: guest code changed");
            assert_eq!(run_vm(c, h, None), -14, "selftest: a faulted VM ran again");
            if !emulated {
                lines.push((p, e));
            }
            assert_eq!(destroy(c, h), 0);
        }
    }
    if run == 1 {
        for (p, e) in lines {
            kprintln!(
                "selftest: hv rogue guest {:?} on {:?}: stopped on {:?}, -EFAULT, HvFault audited",
                p,
                hardware_backend(),
                e
            );
        }
    }
}

/// A 4 KiB frame below the edu DMA limit.
fn low_frame() -> PhysFrame {
    let frames = popcorn_mm::frames().expect("frames");
    let mut rejected = Vec::new();
    let found = loop {
        let f = frames.alloc(PageSize::Size4K).expect("selftest: frame");
        if f.start() + 4096 <= EDU_DMA_LIMIT {
            break f;
        }
        rejected.push(f);
        assert!(rejected.len() < 4096, "selftest: no frame below 256 MiB");
    };
    for f in rejected {
        frames.free(f);
    }
    found
}

/// 3. A passed-through device cannot reach host RAM.
fn passthrough(run: u32, c: &mut Clients) {
    let victim = low_frame();
    for i in 0..8 {
        victim.write_u64(i * 8, 0x5E_C2E7_0000 + i);
    }
    let img = samples::dma_guest(victim.start() as u32);
    let m = mark(c.vmm);
    let h = create(c, &img, false, c.dev);
    assert!(h > 0, "selftest: hv.create with edu -> {h}");
    assert_eq!(since(c.vmm, AuditKind::HvAssigned, m), 1);
    let id = vm_id(c, h);
    let master =
        pci::command(platform::devices().iter().find(|d| d.addr.bdf() == c.edu).unwrap().addr).unwrap_or(0) & 4;
    assert_ne!(master, 0, "selftest: bus mastering off after assignment");
    let start = platform::now_ns();
    assert_eq!(run_vm(c, h, Some(1_000_000)), 0, "selftest: DMA guest");
    let ms = (platform::now_ns() - start) / 1_000_000;
    let mut dst = [0u8; samples::DMA_BYTES];
    assert!(hv::peek(id, DATA_GPA + samples::DMA_DST, &mut dst));
    assert_eq!(dst, samples::pattern(), "selftest: legitimate DMA through the guest's domain failed");
    let mut rogue = [0u8; samples::DMA_BYTES];
    assert!(hv::peek(id, DATA_GPA + samples::DMA_ROGUE, &mut rogue));
    let leaked =
        (0..8).any(|i| u64::from_le_bytes(rogue[i * 8..i * 8 + 8].try_into().unwrap()) == 0x5E_C2E7_0000 + i as u64);
    assert!(!leaked, "selftest: host RAM reached the guest");
    assert!((0..8).all(|i| victim.read_u64(i * 8) == Some(0x5E_C2E7_0000 + i)), "selftest: guest DMA wrote host RAM");
    // VT-d posts fault records just after the device finishes.
    let deadline = platform::now_ns() + SECOND;
    sched::wait_until(|| {
        hv::kick();
        since(c.vmm, AuditKind::HvDmaBlocked, m) >= 2 || platform::now_ns() > deadline
    });
    let info = hv::inspect(id).expect("selftest: VM gone");
    assert_eq!(info.device, Some(c.edu));
    assert!(info.dma_blocked >= 2, "selftest: {} DMA faults attributed to the VM", info.dma_blocked);
    assert!(since(c.vmm, AuditKind::HvDmaBlocked, m) >= 2, "selftest: HvDmaBlocked not audited");
    assert_eq!(destroy(c, h), 0);
    let edu = platform::devices().iter().find(|d| d.addr.bdf() == c.edu).unwrap().addr;
    assert_eq!(pci::command(edu).unwrap_or(0) & 4, 0, "selftest: bus mastering left on after destroy");
    popcorn_mm::frames().expect("frames").free(victim);
    if run == 1 {
        kprintln!(
            "selftest: hv passthrough: edu {} in the guest's own IOMMU domain (IOVA = GPA), {} trapped BAR accesses forwarded, {} bytes copied guest -> device -> guest in {} ms; rogue DMA from/to host RAM blocked ({} faults attributed, HvDmaBlocked audited), host frame unchanged; destroy: bus mastering off, detached",
            edu,
            info.stats.mmio,
            samples::DMA_BYTES,
            ms,
            info.dma_blocked
        );
    }
}

/// 4. A spinning guest is bounded and preempted.
fn spin(run: u32, c: &mut Clients) {
    static BEATS: AtomicU64 = AtomicU64::new(0);
    static STOP: AtomicBool = AtomicBool::new(false);
    BEATS.store(0, Ordering::Relaxed);
    STOP.store(false, Ordering::Relaxed);
    let mut p = Process::kernel("heartbeat");
    p.spawn_on("heartbeat", None, Placement::Any, || {
        while !STOP.load(Ordering::Relaxed) {
            BEATS.fetch_add(1, Ordering::Relaxed);
            sched::block(Some(platform::now_ns() + 2_000_000));
        }
    })
    .expect("selftest: heartbeat");
    let h = create(c, &samples::spin(), false, 0);
    assert!(h > 0);
    let id = vm_id(c, h);
    let start = platform::now_ns();
    assert_eq!(run_vm(c, h, Some(30)), -11, "selftest: a spinning guest must run out of exits (EAGAIN)");
    let ms = (platform::now_ns() - start) / 1_000_000;
    let beats = BEATS.load(Ordering::Relaxed);
    STOP.store(true, Ordering::Relaxed);
    crate::selftest::wait_threads_gone();
    sched::reap();
    let info = hv::inspect(id).expect("selftest: VM gone");
    assert_eq!(info.state, State::Ready, "selftest: a preempted guest stays runnable");
    assert!(info.stats.interrupts >= 29, "selftest: {:?}", info.stats);
    assert!(beats >= 2, "selftest: heartbeat stalled: {beats} beats in {ms} ms");
    assert_eq!(destroy(c, h), 0);
    if run == 1 {
        kprintln!(
            "selftest: hv spinning guest on {:?}: {} host-interrupt exits in {} ms, -EAGAIN at its budget, CPU handed back each time (heartbeat ticked {} times)",
            info.backend,
            info.stats.interrupts,
            ms,
            beats
        );
    }
}

/// 5. Refusals.
fn refusals(run: u32, c: &mut Clients) {
    let img = samples::hello();
    let denied = mark(c.rogue);
    let code = img.code.clone();
    let r = call(&mut c.rogue_conn, |w| w.u64("hv", 1).bytes("code", &code).u64("data_pages", 1));
    assert_eq!(r, -13, "selftest: rogue hv.create");
    assert_eq!(since(c.rogue, AuditKind::HvDenied, denied), 1, "selftest: rogue refusal not audited");
    assert_eq!(create(c, &img, true, c.dev_ro.handle()), -13, "selftest: device capability without WRITE");
    let dma = samples::dma_guest(0);
    let h = create(c, &dma, true, c.dev);
    assert!(h > 0);
    assert_eq!(create(c, &dma, true, c.dev), -16, "selftest: a device passed through twice");
    assert_eq!(destroy(c, h), 0);
    assert_eq!(run_vm(c, h, None), -13, "selftest: destroyed VM still runnable");
    if run == 1 {
        kprintln!(
            "selftest: hv refusals: rogue hv.create -13 (HvDenied audited), read-only device capability -13, second passthrough of edu -16, destroyed VM handle -13"
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    agents: usize,
    caps: (usize, usize),
    sched_threads: usize,
    vms: usize,
}

fn usage(c: &Clients) -> Usage {
    sched::reap();
    if let Some(h) = popcorn_mm::heap() {
        h.trim(0);
    }
    let census = mem::census();
    let h = popcorn_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let init = ipc::init_agent();
    let (agents, caps) = with_registry(|r| {
        let n = |a: AgentId| r.agent(a).map_or(0, |a| r.caps().len(a.caps()));
        (r.agents().count(), (n(init), n(c.vmm)))
    });
    Usage {
        owned_frames: census.owned,
        page_tables: census.page_tables,
        heap_blocks: h.allocs - h.frees,
        agents,
        caps,
        sched_threads: sched::live_threads(),
        vms: hv::vms(),
    }
}

fn run_once(run: u32, c: &mut Clients) {
    let start = platform::now_ns();
    hello(run, c);
    probes(run, c);
    passthrough(run, c);
    spin(run, c);
    refusals(run, c);
    assert_eq!(hv::vms(), 0, "selftest: VMs left");
    assert_eq!(
        with_registry(|r| r.agent(c.vmm).map(|a| a.budget().used(popcorn_agent::Resource::MemoryBytes))),
        Some(0)
    );
    kprintln!("selftest: hv run {}: OK in {} ms", run, (platform::now_ns() - start) / 1_000_000);
}

/// Boot-time self-test entry.
pub fn run() {
    let hw = hv::hardware().expect("selftest: hypervisor not up");
    kprintln!(
        "selftest: hv hardware: SVM {}, VT-x {} (VMCS rev {:#x})",
        match hw.svm {
            Some(s) => alloc::format!("rev {} with {} ASIDs, nested paging, enabled on every CPU", s.revision, s.asids),
            None => "absent".into(),
        },
        if hw.vmx.vmx { "present" } else { "absent" },
        hw.vmx.revision
    );
    let mut c = clients();
    run_once(1, &mut c);
    run_once(2, &mut c);
    let first = usage(&c);
    run_once(3, &mut c);
    let second = usage(&c);
    kprintln!(
        "selftest: hv teardown: frames owned {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, caps (init, vmm) {:?} -> {:?}, kernel threads {} -> {}, VMs {} -> {}",
        first.owned_frames,
        second.owned_frames,
        first.page_tables,
        second.page_tables,
        first.heap_blocks,
        second.heap_blocks,
        first.agents,
        second.agents,
        first.caps,
        second.caps,
        first.sched_threads,
        second.sched_threads,
        first.vms,
        second.vms,
    );
    assert_eq!(first, second, "selftest: resources leaked between runs");
    kprintln!("selftest: hv third run left every count as the second: zero leaks");
    kprintln!("selftest: hv OK");
}
