//! Native Win32 fast paths + "Borg" soft-start self-test (feature
//! `selftest-adapt`), under VT-d or AMD-Vi, with the Linux userland image.
//!
//! Three runs of:
//!
//! 1. `/bin/nt-test adapt /var/adapt` calls the native fast paths from Ring 3
//!    (QueryPerformanceCounter/Frequency, NT events incl. a wait woken by
//!    another thread, W^X virtual memory, NtCreateFile/NtWriteFile on
//!    PopcornFS), then `XINPUT1_4.dll!XInputGetStateEx`, which nothing
//!    implements: the thread blocks, `adaptd` checkpoints the process and
//!    snapshots `/var/adapt`, and `adapt.missing_symbol` reaches agent
//!    `shim-provider` (names only).
//! 2. The provider installs a Wasm shim that passes its test vectors but
//!    traps on its third call in the process (a `rogue` without WRITE is
//!    refused). On trial in the sandbox, the trap rewinds the process (RAM,
//!    threads, handles) and `/var/adapt` to the checkpoint; the shim is
//!    retired; the call misses again and the provider is told again.
//! 3. A correct shim (carrying a custom section full of identifiers) is
//!    installed, the program finishes its loop, verifies that its answers
//!    and save file hold exactly one clean pass, and exits 0: the clean exit
//!    promotes the shim.
//! 4. `adapt.export_bundle` yields a signed bundle that verifies, carries the
//!    shim without its custom section, its names and vectors, and none of the
//!    program's path, working directory, name, canary (memory + disk) or the
//!    machine's attestation key; a flipped byte fails verification. The
//!    rogue cannot export. The shim is retired.
//!
//! Run 3 must leave every count as run 2 did (frames, page tables, heap,
//! agents, capabilities, kernel threads, personality + Win32 residue,
//! checkpoints, file holds, snapshots, cases, shims, outboxes): zero leaks.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use popcorn_adapt::bundle::{BundleCode, SignedBundle, strip_custom};
use popcorn_adapt::service::{self, Notice};
use popcorn_adapt::{SigTest, shim::encode_tests};
use popcorn_agent::{AgentId, AuditKind, Budget, Object, sched, with_registry};
use popcorn_bus::{Connection, Inbound, MessageWriter};
use popcorn_cap::Rights;
use popcorn_ext::ValType::{I32, I64};
use popcorn_ext::build::{Bt, Code as W, ModuleBuilder, op};
use popcorn_frame::mem;
use popcorn_frame::shm::SharedMemory;
use popcorn_win32_rs::MissingSymbol;

use crate::storage::STORAGE;
use crate::{adapt, ipc, kprintln, linux, platform, snap};

const ENV: &[&str] = &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"];
const SECOND: u64 = 1_000_000_000;
const DIR: &str = "/var/adapt";
const EXE: &str = "/bin/nt-test";
const INSTALL: usize = 0;
const EXPORT: usize = 1;
const RETIRE: usize = 2;

fn xinput() -> MissingSymbol {
    MissingSymbol::new("XINPUT1_4.dll", "XInputGetStateEx", "u32(u32,ptr)").expect("symbol")
}

/// `XInputGetStateEx(pad, state)` with no pads: 1167 for pads 0-3, 160 beyond.
fn pads(code: W) -> W {
    code.local_get(0).i32_const(4).op(op::I32_LT_U).if_(Bt::Val(I32)).i32_const(1167).else_().i32_const(160).end()
}

/// Correct, with a custom section naming the program, its directory and
/// the provider's build machine (stripped before export).
fn good_shim() -> Vec<u8> {
    let mut m = ModuleBuilder::new();
    let f = m.func(&[I32, I64], &[I32], &[], pads(W::new()));
    m.export_func("shim", f);
    let mut wasm = m.build();
    let name = b"producers";
    let payload = b"built for /bin/nt-test in /var/adapt on alice-desktop";
    let mut body = alloc::vec![name.len() as u8];
    body.extend_from_slice(name);
    body.extend_from_slice(payload);
    wasm.push(0);
    wasm.push(body.len() as u8);
    wasm.extend_from_slice(&body);
    wasm
}

/// Right for two calls; from the third on it reads past its memory (a trap).
fn bad_shim() -> Vec<u8> {
    let mut m = ModuleBuilder::new();
    m.memory(1, Some(1));
    let calls = m.global(I32, true, 0);
    let code = W::new()
        .global_get(calls)
        .i32_const(1)
        .op(op::I32_ADD)
        .global_set(calls)
        .global_get(calls)
        .i32_const(3)
        .op(op::I32_GE_U)
        .if_(Bt::Empty)
        .i32_const(0x10_000)
        .mem(op::I32_LOAD, 2, 0)
        .drop()
        .end();
    let f = m.func(&[I32, I64], &[I32], &[], pads(code));
    m.export_func("shim", f);
    m.build()
}

fn vectors() -> Vec<SigTest> {
    alloc::vec![
        SigTest { args: alloc::vec![0, 0x5000], expect: 1167 },
        SigTest { args: alloc::vec![7, 0], expect: 160 }
    ]
}

struct Clients {
    provider: AgentId,
    rogue: AgentId,
    /// The provider's `Object::Adapt` handle (READ | WRITE | EXECUTE).
    adapt_cap: u64,
    /// The rogue's (READ only).
    rogue_cap: u64,
    /// provider -> adapt: install, export, retire.
    conns: Vec<Connection>,
    /// rogue -> adapt: install, export.
    rogue_conns: Vec<Connection>,
    /// adapt -> provider (`adapt.missing_symbol`), once accepted.
    notices: Option<Inbound>,
    listener: popcorn_bus::Listener,
}

fn clients() -> Clients {
    let caps = ipc::boot_caps().expect("selftest: boot caps");
    let (svc_agent, svc_to, intents) = adapt::service().expect("selftest: adapt.* not served");
    let adapt_orig = adapt::init_cap().expect("selftest: no adapt capability");
    let mems: Vec<SharedMemory> = (0..5).map(|_| SharedMemory::new(4).expect("selftest: shared memory")).collect();
    let mut mems = mems.into_iter();
    let mut bus = ipc::BUS.lock();
    let r = with_registry(|r| {
        let auth = r.agent(caps.init).expect("init").self_cap();
        let (provider, to_p) = r.spawn(caps.init, auth, "shim-provider", Budget::ZERO, Rights::READ).expect("spawn");
        let (rogue, to_r) = r.spawn(caps.init, auth, "rogue", Budget::ZERO, Rights::READ).expect("spawn");
        let rwx = Rights::READ | Rights::WRITE | Rights::EXECUTE;
        let adapt_cap = r.delegate(caps.init, adapt_orig, to_p, rwx).expect("adapt cap");
        let rogue_cap = r.delegate(caps.init, adapt_orig, to_r, Rights::READ).expect("adapt cap");
        let mut conns = Vec::new();
        let mut listen = None;
        for (who, to, n) in [(provider, to_p, 3), (rogue, to_r, 2)] {
            let svc_to_client = r.delegate(caps.init, to, svc_to, Rights::GRANT).expect("grant");
            if who == provider {
                // The provider is authorized to hear about missing symbols.
                let c = r.delegate(svc_agent, intents[0].1, svc_to_client, Rights::READ).expect("listen cap");
                listen = Some(bus.listen(r, provider, c).expect("listen"));
            }
            for &(_, i) in &intents[1..=n] {
                let c = r.delegate(svc_agent, i, svc_to_client, Rights::EXECUTE).expect("delegate intent");
                let mem = mems.next().expect("memory");
                conns.push(bus.connect(r, who, c, Arc::new(mem), 4).expect("connect"));
            }
        }
        (provider, rogue, adapt_cap.handle(), rogue_cap.handle(), conns, listen.expect("listener"))
    });
    drop(bus);
    let (provider, rogue, adapt_cap, rogue_cap, mut conns, listener) = r;
    let rogue_conns = conns.split_off(3);
    Clients { provider, rogue, adapt_cap, rogue_cap, conns, rogue_conns, notices: None, listener }
}

fn call(conn: &mut Connection, build: impl FnOnce(MessageWriter<'_>) -> MessageWriter<'_>) -> i64 {
    {
        let bus = ipc::BUS.lock();
        let n = build(conn.writer(0)).finish().expect("message");
        with_registry(|r| bus.invoke(r, conn, 0, n, 1)).expect("invoke");
    }
    adapt::kick();
    let deadline = platform::now_ns() + 120 * SECOND;
    let mut reply = None;
    sched::wait_until(|| {
        reply = conn.reap().expect("reap");
        reply.is_some() || platform::now_ns() > deadline
    });
    reply.expect("selftest: adapt intent not answered").result
}

fn install(conn: &mut Connection, cap: u64, case: u64, module: &[u8]) -> i64 {
    let tests = encode_tests(&vectors());
    call(conn, |w| w.u64("adapt", cap).u64("case", case).u64("args", 2).bytes("tests", &tests).bytes("module", module))
}

fn audited(agent: AgentId, kind: AuditKind) -> usize {
    with_registry(|r| r.agent(agent).map_or(0, |a| a.audit().count(kind)))
}

fn read(path: &str) -> Option<Vec<u8>> {
    let mut st = STORAGE.lock();
    st.volume.as_mut()?.fs().read_file(path).ok()
}

/// Notices delivered to the provider since the last call.
fn notices(c: &mut Clients) -> Vec<Notice> {
    if c.notices.is_none() {
        c.notices = c.listener.accept();
    }
    let mut out = Vec::new();
    if let Some(i) = c.notices.as_mut() {
        let _ = i.serve(8, |d| {
            out.push(service::read_notice(d).expect("selftest: malformed notice"));
            0
        });
    }
    out
}

/// Case-insensitive ASCII + UTF-16LE search.
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    let lower = |b: &u8| b.to_ascii_lowercase();
    let n: Vec<u8> = needle.iter().map(lower).collect();
    let wide: Vec<u8> = n.iter().flat_map(|&b| [b, 0]).collect();
    let h: Vec<u8> = hay.iter().map(lower).collect();
    h.windows(n.len()).any(|w| w == n.as_slice()) || h.windows(wide.len()).any(|w| w == wide.as_slice())
}

fn run_once(run: u32, c: &mut Clients) {
    let start = platform::now_ns();
    let before = adapt::usage().stats;
    let installed = audited(c.provider, AuditKind::AdaptShimInstalled);
    let pid = linux::spawn(EXE, &["nt-test", "adapt", DIR], ENV, Rights::READ | Rights::WRITE)
        .expect("selftest: spawn nt-test adapt");
    // The provider's side: a faulting shim first, then a correct one.
    let (mut bad, mut good, mut seen) = (None, None, Vec::new());
    let mut rewound_ms = 0;
    let deadline = platform::now_ns() + 300 * SECOND;
    let mut bad_at = 0;
    while linux::alive(pid) {
        assert!(platform::now_ns() < deadline, "selftest: nt-test adapt (pid {pid}) did not finish");
        for n in notices(c) {
            assert_eq!(n.symbol, xinput(), "selftest: notice names another symbol");
            seen.push(n.attempt);
            if n.attempt == 0 {
                // A rogue without WRITE is refused (and audited).
                let denied = audited(c.rogue, AuditKind::AdaptDenied);
                assert_eq!(install(&mut c.rogue_conns[INSTALL], c.rogue_cap, n.case, &good_shim()), -13);
                assert_eq!(audited(c.rogue, AuditKind::AdaptDenied), denied + 1);
                let h = install(&mut c.conns[INSTALL], c.adapt_cap, n.case, &bad_shim());
                assert!(h > 0, "selftest: install bad shim -> {h}");
                bad = Some(h);
                bad_at = platform::now_ns();
            } else {
                rewound_ms = (platform::now_ns() - bad_at) / 1_000_000;
                let h = install(&mut c.conns[INSTALL], c.adapt_cap, n.case, &good_shim());
                assert!(h > 0, "selftest: install good shim -> {h}");
                good = Some(h);
            }
        }
        sched::block(Some(platform::now_ns() + 10_000_000));
    }
    let status = linux::wait(pid);
    assert_eq!(status, Some(popcorn_linux_abi::ExitStatus::Code(0)), "selftest: nt-test adapt exit");
    crate::selftest::wait_threads_gone();
    assert_eq!(seen, [0, 1], "selftest: notices (attempts)");
    let (bad, good) = (bad.expect("bad shim"), good.expect("good shim"));
    let after = adapt::usage().stats;
    assert_eq!(
        (after.0 - before.0, after.1 - before.1, after.2 - before.2),
        (1, 0, 1),
        "selftest: (promoted, abandoned, rollbacks)"
    );
    assert_eq!(audited(c.provider, AuditKind::AdaptShimInstalled), installed + 2);
    // The save file holds exactly one clean pass: the faulting shim's
    // writes were rewound with the directory.
    let save = read(&alloc::format!("{DIR}/save.dat")).expect("selftest: save file");
    assert_eq!(&save[..], b"level 1 1167 1167 1167 1167 160 160 1167 1167", "selftest: save file");
    // The bad shim's capability went with its retirement.
    let bad_cap = with_registry(|r| r.resolve_handle(c.provider, bad as u64).is_ok());
    assert!(!bad_cap, "selftest: retired shim capability left");
    // 4. Export (the provider opted in), verify, scan.
    let rogue_export = call(&mut c.rogue_conns[EXPORT], |w| w.u64("shim", good as u64));
    assert_eq!(rogue_export, -13, "selftest: rogue export");
    let t0 = platform::now_ns();
    let ticket = call(&mut c.conns[EXPORT], |w| w.u64("shim", good as u64));
    let export_ms = (platform::now_ns() - t0) / 1_000_000;
    assert!(ticket > 0, "selftest: adapt.export_bundle -> {ticket}");
    let bytes = adapt::take_bundle(c.provider, ticket as u64).expect("selftest: bundle in the outbox");
    assert!(adapt::take_bundle(c.provider, ticket as u64).is_none(), "selftest: bundle handed out twice");
    let signed = SignedBundle::from_bytes(&bytes).expect("selftest: bundle bytes");
    let (bundle, fp) = signed.verify().expect("selftest: bundle signature");
    assert_eq!((bundle.dll.as_str(), bundle.symbol.as_str()), ("xinput1_4.dll", "XInputGetStateEx"));
    assert_eq!(bundle.code, BundleCode::Wasm(strip_custom(&good_shim()).expect("strip")));
    assert_eq!(bundle.tests, vectors());
    let canary = read(&alloc::format!("{DIR}/canary")).expect("selftest: canary");
    let ak = crate::attest::with(|a| a.ak_public().fingerprint());
    let mut needles: Vec<Vec<u8>> =
        [EXE, DIR, "nt-test", "alice-desktop"].iter().map(|s| s.as_bytes().to_vec()).collect();
    needles.push(canary.clone());
    needles.extend(ak.map(|k| k.to_vec()));
    for n in &needles {
        assert!(!contains(&bytes, n), "selftest: bundle leaks '{}'", String::from_utf8_lossy(n));
    }
    let mut forged = bytes.clone();
    let mid = forged.len() / 3;
    forged[mid] ^= 1;
    assert!(SignedBundle::from_bytes(&forged).and_then(|b| b.verify()).is_err(), "selftest: forged bundle verified");
    assert_eq!(audited(c.provider, AuditKind::AdaptExported), run as usize);
    // Retire it: no process is served any more.
    assert_eq!(call(&mut c.conns[RETIRE], |w| w.u64("shim", good as u64)), 0, "selftest: adapt.retire_shim");
    let u = adapt::usage();
    assert_eq!((u.cases, u.checkpoints, u.shims, u.instances, u.outbox), (0, 0, 0, 0, 0), "selftest: adapt residue");
    assert_eq!(snap::usage(), (0, 0, 0), "selftest: checkpoint residue");
    assert_eq!(linux::checkpoint_holds(), 0, "selftest: file holds left");
    let lx = linux::snapshot().expect("personality");
    assert_eq!(lx.win32, (0, 0), "selftest: Win32 residue");
    if run == 1 {
        kprintln!(
            "selftest: adapt pid {} (Ring 3: QPC 10 MHz, NT events + a cross-thread wait, W^X NtAllocate/NtProtect, NtCreateFile/NtWriteFile in {}) missed {}!{}: checkpointed + snapshot, provider told (names only)",
            pid,
            DIR,
            bundle.dll,
            bundle.symbol
        );
        kprintln!(
            "selftest: adapt faulting Wasm shim trapped on trial -> process + {} rewound, shim retired, told again after {} ms; correct shim passed (clean exit) and was promoted; save file = one clean pass",
            DIR,
            rewound_ms
        );
        kprintln!(
            "selftest: adapt bundle {} bytes signed (ML-DSA-65, key {:02x}{:02x}{:02x}{:02x}.., fresh per bundle) in {} ms: verifies, custom section stripped, {} identifiers absent (path, dir, name, canary, AK); forged byte rejected; rogue install/export -13",
            bytes.len(),
            fp[0],
            fp[1],
            fp[2],
            fp[3],
            export_ms,
            needles.len()
        );
    }
    kprintln!("selftest: adapt run {}: OK in {} ms", run, (platform::now_ns() - start) / 1_000_000);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    agents: usize,
    caps: (usize, usize, usize, usize),
    sched_threads: usize,
    residue: (usize, usize, usize),
    snapshots: usize,
}

fn usage(c: &Clients) -> Usage {
    let snapshots = {
        let mut st = STORAGE.lock();
        let fs = st.volume.as_mut().expect("selftest: volume").fs();
        fs.gc().expect("selftest: gc");
        fs.drop_caches();
        fs.snapshots().expect("selftest: snapshots").len()
    };
    sched::reap();
    if let Some(h) = popcorn_mm::heap() {
        h.trim(0);
    }
    let census = mem::census();
    let h = popcorn_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let (init, me) = (ipc::init_agent(), linux::agent().expect("personality"));
    let svc = adapt::service().expect("adapt").0;
    let (agents, caps) = with_registry(|r| {
        let n = |a: AgentId| r.agent(a).map_or(0, |a| r.caps().len(a.caps()));
        (r.agents().count(), (n(init), n(me), n(c.provider), n(svc)))
    });
    Usage {
        owned_frames: census.owned,
        page_tables: census.page_tables,
        heap_blocks: h.allocs - h.frees,
        agents,
        caps,
        sched_threads: sched::live_threads(),
        residue: linux::snapshot().expect("personality").residue,
        snapshots,
    }
}

/// Boot-time self-test entry.
pub fn run() {
    assert!(linux::agent().is_some(), "selftest: no Linux personality");
    assert!(adapt::service().is_some(), "selftest: no soft-start service");
    let mut c = clients();
    // The provider's capability really is an `Object::Adapt`.
    let obj = with_registry(|r| {
        let cap = r.resolve_handle(c.provider, c.adapt_cap).ok()?;
        r.lookup(c.provider, cap, Rights::WRITE).ok()
    });
    assert_eq!(obj, Some(Object::Adapt(1)));
    run_once(1, &mut c);
    run_once(2, &mut c);
    let first = usage(&c);
    run_once(3, &mut c);
    let second = usage(&c);
    assert_eq!(second.residue, (0, 0, 0), "selftest: personality residue");
    kprintln!(
        "selftest: adapt teardown: frames owned {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, caps (init, linux, provider, adapt) {:?} -> {:?}, kernel threads {} -> {}, volume snapshots {} -> {}, cases/checkpoints/shims/outbox 0, Win32 handles 0",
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
        first.snapshots,
        second.snapshots,
    );
    assert_eq!(first, second, "selftest: resources leaked between runs");
    kprintln!("selftest: adapt third run left every count as the second: zero leaks");
    kprintln!("selftest: adapt OK");
}
