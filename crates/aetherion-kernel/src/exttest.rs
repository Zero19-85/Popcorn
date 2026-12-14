//! Ring-0 WebAssembly extension self-test (feature `selftest-ext`), under
//! VT-d or AMD-Vi.
//!
//! Three runs of:
//!
//! 1. Agent `netadmin` (runtime WRITE | EXECUTE | GRANT, host EXECUTE)
//!    loads a verified packet filter through `ext.load`; the kernel's
//!    [`ext::filter`] hook runs it on synthetic packets: allowed ports pass,
//!    blocked ports, runts and a magic first byte are dropped; `ext.invoke
//!    count` reports the drops.
//! 2. An infinite loop (`spin`) is invoked with 3M fuel: `ext_keeper` runs it in
//!    blocking slices while a heartbeat thread keeps ticking on another CPU;
//!    it traps on fuel exhaustion (-ETIME, `ExtTrapped` audited) and every
//!    CPU kept running.
//! 3. A telemetry extension logs and emits through gated host functions on
//!    the [`ext::observe`] hook; revoking the loader's host capability makes
//!    the next host call trap (`ExtDenied` audited; telemetry fails open).
//! 4. Refusals: `rogue` (no capability) cannot load (-EACCES, audited); a
//!    loader whose host capability lacks TELEMETRY cannot load a module that
//!    imports `emit`; malformed bytes are refused before anything runs; an
//!    unloaded extension's handle is dead.
//!
//! Run 3 must leave every count as run 2 did (frames, page tables, heap,
//! agents, capabilities, kernel threads, extensions): zero leaks.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use cherub_cap::{CapId, Rights};
use dominion_bus::{Connection, MessageWriter};
use ophanim_agent::sched::{Placement, Process};
use ophanim_agent::{AgentId, AuditKind, Budget, Object, sched, with_registry};
use power_ext::build::samples;
use power_ext::host::Class;
use power_ext::runtime::Verdict;
use seraph_frame::mem;
use seraph_frame::shm::SharedMemory;

use crate::{ext, ipc, kprintln, platform};

const SECOND: u64 = 1_000_000_000;
const LOAD: usize = 0;
const INVOKE: usize = 1;
const UNLOAD: usize = 2;

struct Clients {
    admin: AgentId,
    to_admin: CapId,
    rogue: AgentId,
    /// `netadmin`'s runtime capability handle.
    runtime: u64,
    /// `init`'s original host capability (ALL classes) and a LOG-only one.
    host_all: CapId,
    host_log: CapId,
    /// `netadmin`: [load, invoke, unload]; `rogue`: [load].
    conns: Vec<Connection>,
    rogue_conn: Connection,
}

fn clients() -> Clients {
    let caps = ipc::boot_caps().expect("selftest: boot caps");
    let (svc_agent, svc_to, intents) = ext::service().expect("selftest: ext.* not served");
    let (rt, host_all) = ext::init_caps().expect("selftest: no ext capabilities");
    let mut bus = ipc::BUS.lock();
    let r = with_registry(|r| {
        let auth = r.agent(caps.init).expect("init").self_cap();
        let (admin, to_admin) = r.spawn(caps.init, auth, "netadmin", Budget::ZERO, Rights::READ).expect("spawn");
        let (rogue, to_rogue) = r.spawn(caps.init, auth, "rogue", Budget::ZERO, Rights::READ).expect("spawn");
        let runtime =
            r.delegate(caps.init, rt, to_admin, Rights::WRITE | Rights::EXECUTE | Rights::GRANT).expect("runtime cap");
        let host_log = r.grant_original(caps.init, Object::ExtHost(Class::LOG.0), Rights::ALL).expect("host cap");
        let mut conns = Vec::new();
        for (who, to, n) in [(admin, to_admin, 3), (rogue, to_rogue, 1)] {
            let svc_to_client = r.delegate(caps.init, to, svc_to, Rights::GRANT).expect("grant");
            for &(_, i) in &intents[..n] {
                let c = r.delegate(svc_agent, i, svc_to_client, Rights::EXECUTE).expect("delegate intent");
                let mem = SharedMemory::new(4).expect("selftest: shared memory");
                conns.push(bus.connect(r, who, c, Arc::new(mem), 4).expect("connect"));
            }
        }
        (admin, to_admin, rogue, runtime.handle(), host_log, conns)
    });
    drop(bus);
    let (admin, to_admin, rogue, runtime, host_log, mut conns) = r;
    let rogue_conn = conns.pop().expect("rogue connection");
    Clients { admin, to_admin, rogue, runtime, host_all, host_log, conns, rogue_conn }
}

fn call(conn: &mut Connection, build: impl FnOnce(MessageWriter<'_>) -> MessageWriter<'_>) -> i64 {
    {
        let bus = ipc::BUS.lock();
        let n = build(conn.writer(0)).finish().expect("message");
        with_registry(|r| bus.invoke(r, conn, 0, n, 1)).expect("invoke");
    }
    ext::kick();
    let deadline = platform::now_ns() + 120 * SECOND;
    let mut reply = None;
    sched::wait_until(|| {
        reply = conn.reap().expect("reap");
        reply.is_some() || platform::now_ns() > deadline
    });
    reply.expect("selftest: ext intent not answered").result
}

fn audited(agent: AgentId, kind: AuditKind) -> usize {
    with_registry(|r| r.agent(agent).map_or(0, |a| a.audit().count(kind)))
}

/// A host capability for `netadmin` (EXECUTE) delegated from `from`.
fn host_cap(c: &Clients, from: CapId) -> CapId {
    let init = ipc::init_agent();
    with_registry(|r| r.delegate(init, from, c.to_admin, Rights::EXECUTE)).expect("host cap")
}

fn load(c: &mut Clients, host: Option<CapId>, hook: u64, name: &str, module: &[u8], fuel: u64) -> i64 {
    let rt = c.runtime;
    let host = host.map_or(0, |h| h.handle());
    call(&mut c.conns[LOAD], |w| {
        // Fields in schema order: runtime, host, classes, hook, fuel, name, module.
        let w = w.u64("runtime", rt);
        let w = if host != 0 { w.u64("host", host).u64("classes", Class::ALL.0) } else { w };
        w.u64("hook", hook).u64("fuel", fuel).str("name", name).bytes("module", module)
    })
}

fn invoke(c: &mut Clients, ext: i64, func: &str, fuel: u64) -> i64 {
    call(&mut c.conns[INVOKE], |w| w.u64("ext", ext as u64).str("func", func).u64("fuel", fuel))
}

fn unload(c: &mut Clients, ext: i64) -> i64 {
    call(&mut c.conns[UNLOAD], |w| w.u64("ext", ext as u64))
}

fn packet(port: u16, first: u8, len: usize) -> Vec<u8> {
    let mut p = alloc::vec![0x45u8; len];
    if len > 0 {
        p[0] = first;
    }
    if len >= 4 {
        p[2..4].copy_from_slice(&port.to_be_bytes());
    }
    p
}

/// 1. A packet filter on the kernel's filter hook.
fn filters(run: u32, c: &mut Clients) -> i64 {
    let loaded0 = audited(c.admin, AuditKind::ExtLoaded);
    let h = load(c, None, 1, "portblock", &samples::packet_filter(&[23, 445, 3389]), 100_000);
    assert!(h > 0, "selftest: ext.load of the packet filter -> {h}");
    assert_eq!(audited(c.admin, AuditKind::ExtLoaded), loaded0 + 1);
    let cases: [(Vec<u8>, Verdict); 6] = [
        (packet(80, 0x45, 64), Verdict::Pass),
        (packet(443, 0x45, 1500), Verdict::Pass),
        (packet(23, 0x45, 64), Verdict::Drop),
        (packet(3389, 0x45, 40), Verdict::Drop),
        (packet(80, 0xbd, 64), Verdict::Drop),
        (packet(80, 0x45, 3), Verdict::Drop),
    ];
    let mut fuel = 0;
    for (p, want) in &cases {
        let r = ext::filter(p);
        assert_eq!(
            (r.verdict, r.ran, r.trapped),
            (*want, 1, 0),
            "selftest: filter verdict for {:?}",
            &p[..4.min(p.len())]
        );
        fuel += r.fuel;
    }
    assert_eq!(invoke(c, h, "count", 0), 4, "selftest: drops counted inside the extension");
    if run == 1 {
        kprintln!(
            "selftest: ext packet filter loaded over ext.load (verified, handle {}), {} packets through the Ring-0 filter hook: 2 passed, 4 dropped (blocked ports, magic, runt); {} fuel; ext.invoke count -> 4",
            h,
            cases.len(),
            fuel
        );
    }
    h
}

/// 2. An infinite loop traps on fuel exhaustion; the kernel keeps running.
fn spin(run: u32, c: &mut Clients) -> i64 {
    let h = load(c, None, 0, "spin", &samples::infinite_loop(), 3_000_000);
    assert!(h > 0, "selftest: ext.load spin -> {h}");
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
    let trapped0 = audited(c.admin, AuditKind::ExtTrapped);
    let (_, slices0, _) = ext::stats();
    let start = platform::now_ns();
    let r = invoke(c, h, "spin", 3_000_000);
    let ms = (platform::now_ns() - start) / 1_000_000;
    let beats = BEATS.load(Ordering::Relaxed);
    STOP.store(true, Ordering::Relaxed);
    crate::selftest::wait_threads_gone();
    sched::reap();
    let (_, slices1, _) = ext::stats();
    assert_eq!(r, -62, "selftest: infinite loop must trap on fuel (ETIME)");
    assert_eq!(audited(c.admin, AuditKind::ExtTrapped), trapped0 + 1);
    let slices = slices1 - slices0;
    assert!(slices >= 14, "selftest: ext_keeper ran {slices} slices for 3M fuel");
    assert!(beats >= slices / 2, "selftest: heartbeat stalled: {beats} beats in {ms} ms");
    if run == 1 {
        kprintln!(
            "selftest: ext infinite loop: 3M fuel in {} blocking slices over {} ms, trapped -62 (ETIME, ExtTrapped audited); heartbeat ticked {} times meanwhile: no CPU stalled",
            slices,
            ms,
            beats
        );
    }
    h
}

/// 3. Host functions are gated on every call.
fn telemetry(run: u32, c: &mut Clients) -> i64 {
    let host = host_cap(c, c.host_all);
    let h = load(c, Some(host), 2, "observer", &samples::telemetry(), 50_000);
    assert!(h > 0, "selftest: ext.load telemetry -> {h}");
    assert_eq!(invoke(c, h, "log_hello", 0), 0);
    let before = ext::telemetry().len();
    let r = ext::observe(b"Event from the kernel");
    assert_eq!((r.verdict, r.ran, r.trapped), (Verdict::Pass, 1, 0));
    let t = ext::telemetry();
    let last = *t.last().expect("selftest: no telemetry");
    assert_eq!((last.kind, last.value), (1, 21), "selftest: emitted record");
    assert!(t.len() > before || t.len() == ext::TELEMETRY_MAX);
    // Revoke the host capability: the next host call is refused.
    let denied0 = audited(c.admin, AuditKind::ExtDenied);
    with_registry(|r| r.delete(c.admin, host)).expect("selftest: drop host cap");
    let r = ext::observe(b"Second event");
    assert_eq!((r.verdict, r.ran, r.trapped), (Verdict::Pass, 1, 1), "selftest: telemetry must fail open");
    assert!(audited(c.admin, AuditKind::ExtDenied) > denied0, "selftest: host refusal not audited");
    if run == 1 {
        kprintln!(
            "selftest: ext telemetry: log + emit through gated host functions on the observe hook; host capability dropped -> next host call trapped (fail open), ExtDenied audited"
        );
    }
    h
}

/// 4. Loads that must be refused.
fn refusals(run: u32, c: &mut Clients) {
    let denied = audited(c.rogue, AuditKind::ExtDenied);
    let module = samples::packet_filter(&[]);
    let r = call(&mut c.rogue_conn, |w| w.u64("runtime", 1).str("name", "evil").bytes("module", &module));
    assert_eq!(r, -13, "selftest: rogue ext.load");
    assert_eq!(audited(c.rogue, AuditKind::ExtDenied), denied + 1, "selftest: rogue refusal not audited");
    // A LOG-only host capability cannot load a module importing `emit`.
    let log_only = host_cap(c, c.host_log);
    let sneaky = load(c, Some(log_only), 2, "sneaky", &samples::telemetry(), 50_000);
    assert!(sneaky < 0, "selftest: emit imported without TELEMETRY -> {sneaky}");
    with_registry(|r| r.delete(c.admin, log_only)).expect("selftest: drop host cap");
    let mut bad = samples::fib();
    let n = bad.len();
    bad[n / 2] ^= 0xff;
    let r = load(c, None, 0, "broken", &bad, 1_000);
    assert!(r < 0, "selftest: corrupted module accepted");
    let r = load(c, None, 0, "junk", b"\0asm\x02\0\0\0", 1_000);
    assert!(r < 0, "selftest: wrong-version module accepted");
    if run == 1 {
        kprintln!(
            "selftest: ext refusals: rogue ext.load -13 (ExtDenied audited), emit import without TELEMETRY {}, corrupted / wrong-version modules refused before running",
            sneaky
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
    extensions: usize,
}

fn usage(c: &Clients) -> Usage {
    sched::reap();
    // Cached heap pages back first (a new 2 MiB heap region has its own table).
    if let Some(h) = cherub_mm::heap() {
        h.trim(0);
    }
    let census = mem::census();
    let h = cherub_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let init = ipc::init_agent();
    let (agents, caps) = with_registry(|r| {
        let n = |a: AgentId| r.agent(a).map_or(0, |a| r.caps().len(a.caps()));
        (r.agents().count(), (n(init), n(c.admin)))
    });
    Usage {
        owned_frames: census.owned,
        page_tables: census.page_tables,
        heap_blocks: h.allocs - h.frees,
        agents,
        caps,
        sched_threads: sched::live_threads(),
        extensions: ext::stats().0,
    }
}

fn run_once(run: u32, c: &mut Clients) {
    let start = platform::now_ns();
    let f = filters(run, c);
    let s = spin(run, c);
    let t = telemetry(run, c);
    refusals(run, c);
    for h in [f, s, t] {
        assert_eq!(unload(c, h), 0, "selftest: ext.unload");
        assert_eq!(invoke(c, h, "count", 0), -13, "selftest: unloaded extension still invocable");
    }
    assert_eq!(ext::stats().0, 0, "selftest: extensions left loaded");
    let r = ext::filter(&packet(23, 0x45, 64));
    assert_eq!((r.verdict, r.ran), (Verdict::Pass, 0), "selftest: no filter loaded");
    kprintln!("selftest: ext run {}: OK in {} ms", run, (platform::now_ns() - start) / 1_000_000);
}

/// Boot-time self-test entry.
pub fn run() {
    let mut c = clients();
    run_once(1, &mut c);
    run_once(2, &mut c);
    let first = usage(&c);
    run_once(3, &mut c);
    let second = usage(&c);
    kprintln!(
        "selftest: ext teardown: frames owned {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, caps (init, netadmin) {:?} -> {:?}, kernel threads {} -> {}, extensions {} -> {}",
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
        first.extensions,
        second.extensions,
    );
    assert_eq!(first, second, "selftest: resources leaked between runs");
    kprintln!("selftest: ext third run left every count as the second: zero leaks");
    kprintln!("selftest: ext OK");
}
