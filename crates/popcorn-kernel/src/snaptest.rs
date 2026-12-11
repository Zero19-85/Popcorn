//! Live checkpoint self-test (feature `selftest-snap`), under VT-d or
//! AMD-Vi, with the Linux userland image.
//!
//! Three runs of:
//!
//! 1. `/bin/lxtest snap /var/snap` starts: two threads (one sleeping in a
//!    loop with TLS), 2 MiB of patterned heap, files under `/var/snap`, a
//!    descriptor open at offset 1; it reports `ready` in `/var/snapctl`.
//! 2. Agent `debugger` (`Object::Snap` WRITE | EXECUTE | READ, a volume
//!    capability READ | WRITE | EXECUTE) checkpoints it over `snap.create`
//!    with scope `/var/snap`: the process is frozen (every thread parked),
//!    captured page by page into owned frames with keyed BLAKE3 digests, the
//!    scope is snapshotted, then the process runs on. `rogue` is refused.
//! 3. The kernel tells it to mutate (`/var/snap/go`, inside the scope): it
//!    overwrites its memory, rewrites / deletes / creates files and writes
//!    through the open descriptor.
//! 4. A bit flipped in a stored page makes `snap.fork` fail with -EBADMSG
//!    (`SnapTampered` audited, section `pages`); flipped back.
//! 5. `snap.restore`: the process is frozen again, `/var/snap` is rewound
//!    (and its digest checked against the checkpoint's), its memory rebuilt
//!    from the verified frames, its threads replaced. Told to verify, it finds
//!    its memory, files, descriptor offset and helper thread exactly as at
//!    the checkpoint (`verified ok`).
//! 6. `snap.fork` starts a second process from the same checkpoint, which
//!    verifies too; both exit when told to.
//! 7. `snap.drop`: frames, file holds and the PopcornFS snapshot are freed.
//!
//! Run 3 must leave every count as run 2 did (frames, page tables, heap,
//! agents, capabilities, kernel threads, personality residue, checkpoints,
//! checkpoint frames, file holds, snapshots): zero leaks.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use popcorn_agent::{AgentId, AuditKind, Budget, Object, sched, with_registry};
use popcorn_bus::{Connection, MessageWriter};
use popcorn_cap::Rights;
use popcorn_frame::mem;
use popcorn_frame::shm::SharedMemory;
use popcorn_snap::Section;

use crate::storage::STORAGE;
use crate::{ipc, kprintln, linux, platform, snap};

const ENV: &[&str] = &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"];
const SECOND: u64 = 1_000_000_000;
const SCOPE: &str = "/var/snap";
const CTL: &str = "/var/snapctl";
const CREATE: usize = 0;
const RESTORE: usize = 1;
const FORK: usize = 2;
const DROP: usize = 3;

struct Clients {
    debugger: AgentId,
    rogue: AgentId,
    snap: u64,
    vol: u64,
    /// `debugger`: [create, restore, fork, drop]; `rogue`: [create].
    conns: Vec<Connection>,
    rogue_conn: Connection,
}

fn clients() -> Clients {
    let caps = ipc::boot_caps().expect("selftest: boot caps");
    let (svc_agent, svc_to, intents) = snap::service().expect("selftest: snap.* not served");
    let snap_cap = snap::init_cap().expect("selftest: no snap capability");
    let vol_cap = STORAGE.lock().volume_cap.expect("selftest: no volume");
    let mut bus = ipc::BUS.lock();
    let r = with_registry(|r| {
        let auth = r.agent(caps.init).expect("init").self_cap();
        let budget = Budget::new(1 << 40, 1 << 40, 256 << 20, 0);
        let (debugger, to_d) = r.spawn(caps.init, auth, "debugger", budget, Rights::READ).expect("spawn");
        let (rogue, to_r) = r.spawn(caps.init, auth, "rogue", Budget::ZERO, Rights::READ).expect("spawn");
        let rwx = Rights::READ | Rights::WRITE | Rights::EXECUTE;
        let snap = r.delegate(caps.init, snap_cap, to_d, rwx).expect("snap cap");
        let vol = r.delegate(caps.init, vol_cap, to_d, rwx).expect("volume cap");
        let mut conns = Vec::new();
        for (who, to, n) in [(debugger, to_d, 4), (rogue, to_r, 1)] {
            let svc_to_client = r.delegate(caps.init, to, svc_to, Rights::GRANT).expect("grant");
            for &(_, i) in &intents[..n] {
                let c = r.delegate(svc_agent, i, svc_to_client, Rights::EXECUTE).expect("delegate intent");
                let mem = SharedMemory::new(4).expect("selftest: shared memory");
                conns.push(bus.connect(r, who, c, Arc::new(mem), 4).expect("connect"));
            }
        }
        (debugger, rogue, snap.handle(), vol.handle(), conns)
    });
    drop(bus);
    let (debugger, rogue, snap, vol, mut conns) = r;
    let rogue_conn = conns.pop().expect("rogue connection");
    Clients { debugger, rogue, snap, vol, conns, rogue_conn }
}

fn call(conn: &mut Connection, build: impl FnOnce(MessageWriter<'_>) -> MessageWriter<'_>) -> i64 {
    {
        let bus = ipc::BUS.lock();
        let n = build(conn.writer(0)).finish().expect("message");
        with_registry(|r| bus.invoke(r, conn, 0, n, 1)).expect("invoke");
    }
    snap::kick();
    let deadline = platform::now_ns() + 120 * SECOND;
    let mut reply = None;
    sched::wait_until(|| {
        reply = conn.reap().expect("reap");
        reply.is_some() || platform::now_ns() > deadline
    });
    reply.expect("selftest: snap intent not answered").result
}

fn audited(agent: AgentId, kind: AuditKind) -> usize {
    with_registry(|r| r.agent(agent).map_or(0, |a| a.audit().count(kind)))
}

fn read(path: &str) -> Option<Vec<u8>> {
    let mut st = STORAGE.lock();
    st.volume.as_mut()?.fs().read_file(path).ok()
}

fn write(path: &str, data: &[u8]) {
    let mut st = STORAGE.lock();
    let fs = st.volume.as_mut().expect("selftest: volume").fs();
    fs.write_file(path, data).expect("selftest: write control file");
    fs.commit().expect("selftest: commit");
}

fn state(pid: i32) -> String {
    let b = read(&alloc::format!("{CTL}/state.{pid}")).unwrap_or_default();
    String::from_utf8(b).unwrap_or_default()
}

/// Wait until `pid`'s state file starts with `want`; the whole state.
fn wait_state(pid: i32, want: &str, secs: u64) -> String {
    let deadline = platform::now_ns() + secs * SECOND;
    loop {
        let s = state(pid);
        if s.starts_with(want) {
            return s;
        }
        assert!(platform::now_ns() < deadline, "selftest: pid {pid} never reported '{want}' (state: '{s}')");
        sched::block(Some(platform::now_ns() + 20_000_000));
    }
}

fn wait_gone(pid: i32, secs: u64) {
    let deadline = platform::now_ns() + secs * SECOND;
    sched::wait_until(|| !linux::alive(pid) || platform::now_ns() > deadline);
    assert!(!linux::alive(pid), "selftest: pid {pid} did not exit");
}

fn run_once(run: u32, c: &mut Clients) {
    let start = platform::now_ns();
    let pid = linux::spawn("/bin/lxtest", &["lxtest", "snap", SCOPE, CTL], ENV, Rights::READ | Rights::WRITE)
        .expect("selftest: spawn lxtest snap");
    wait_state(pid, "ready", 60);
    // 2. Checkpoint (and a rogue attempt).
    let denied = audited(c.rogue, AuditKind::SnapDenied);
    let r = call(&mut c.rogue_conn, |w| w.u64("snap", 1).u64("pid", pid as u64));
    assert_eq!(r, -13, "selftest: rogue snap.create");
    assert_eq!(audited(c.rogue, AuditKind::SnapDenied), denied + 1);
    let (sh, vh) = (c.snap, c.vol);
    let t0 = platform::now_ns();
    let h = call(&mut c.conns[CREATE], |w| w.u64("snap", sh).u64("pid", pid as u64).u64("vol", vh).str("scope", SCOPE));
    let create_ms = (platform::now_ns() - t0) / 1_000_000;
    assert!(h > 0, "selftest: snap.create -> {h}");
    let ckpt = h as u64;
    let id = with_registry(|r| {
        let cap = r.resolve_handle(c.debugger, ckpt).ok()?;
        match r.lookup(c.debugger, cap, Rights::READ) {
            Ok(Object::Checkpoint(id)) => Some(id),
            _ => None,
        }
    })
    .expect("selftest: checkpoint capability");
    let (n, bytes, frames) = snap::usage();
    assert_eq!(n, 1);
    assert!(bytes >= 2 << 20 && frames * 4096 == bytes, "selftest: checkpoint holds {bytes} bytes in {frames} frames");
    // 3. Mutate.
    write(&alloc::format!("{SCOPE}/go"), b"1 mutate");
    wait_state(pid, "mutated 1", 60);
    assert_eq!(read(&alloc::format!("{SCOPE}/a.txt")).as_deref(), Some(&b"beta: changed after the checkpoint"[..]));
    // 4. Tamper detection.
    assert!(snap::flip_page_bit(id));
    let tampered = audited(c.debugger, AuditKind::SnapTampered);
    assert_eq!(call(&mut c.conns[FORK], |w| w.u64("ckpt", ckpt)), -74, "selftest: tampered page accepted");
    assert_eq!(audited(c.debugger, AuditKind::SnapTampered), tampered + 1);
    let section = with_registry(|r| {
        r.agent(c.debugger)
            .and_then(|a| a.audit().iter().rfind(|e| e.kind() == AuditKind::SnapTampered).map(|e| e.args().1))
    });
    assert_eq!(section, Some(Section::Pages.code()));
    assert!(snap::flip_page_bit(id));
    // 5. Rewind, then let it check itself.
    let t1 = platform::now_ns();
    assert_eq!(call(&mut c.conns[RESTORE], |w| w.u64("ckpt", ckpt).u64("vol", vh)), 0, "selftest: snap.restore");
    let restore_ms = (platform::now_ns() - t1) / 1_000_000;
    assert_eq!(read(&alloc::format!("{SCOPE}/a.txt")).as_deref(), Some(&b"alpha: the state at the checkpoint"[..]));
    assert!(read(&alloc::format!("{SCOPE}/c.txt")).is_none(), "selftest: file created after the checkpoint survived");
    assert_eq!(read(&alloc::format!("{SCOPE}/go")).as_deref(), Some(&b"0"[..]));
    write(&alloc::format!("{SCOPE}/go"), b"2 verify");
    let s = wait_state(pid, "verified 2", 60);
    assert_eq!(s.trim_end(), "verified 2 ok", "selftest: the rewound process found a difference");
    // 6. Branch.
    let child = call(&mut c.conns[FORK], |w| w.u64("ckpt", ckpt));
    assert!(child > 0 && child != i64::from(pid), "selftest: snap.fork -> {child}");
    let child = child as i32;
    let s = wait_state(child, "verified 2", 60);
    assert_eq!(s.trim_end(), "verified 2 ok", "selftest: the forked copy found a difference");
    write(&alloc::format!("{SCOPE}/go"), b"3 exit");
    let status = linux::wait(pid);
    assert_eq!(status, Some(popcorn_linux_abi::ExitStatus::Code(0)), "selftest: lxtest snap exit");
    wait_gone(child, 60);
    crate::selftest::wait_threads_gone();
    // 7. Drop.
    assert_eq!(call(&mut c.conns[DROP], |w| w.u64("ckpt", ckpt)), 0, "selftest: snap.drop");
    assert_eq!(call(&mut c.conns[RESTORE], |w| w.u64("ckpt", ckpt)), -13, "selftest: dropped checkpoint usable");
    assert_eq!(snap::usage(), (0, 0, 0), "selftest: checkpoint residue");
    assert_eq!(linux::checkpoint_holds(), 0, "selftest: file holds left");
    for p in [pid, child] {
        let mut st = STORAGE.lock();
        let fs = st.volume.as_mut().expect("selftest: volume").fs();
        let _ = fs.unlink(&alloc::format!("{CTL}/state.{p}"));
        fs.commit().expect("selftest: commit");
    }
    let stats = linux::snapshot().expect("personality").stats;
    if run == 1 {
        kprintln!(
            "selftest: snap checkpoint of pid {} (2 threads, {} KiB of pages in {} frames, scope {}) in {} ms; mutated; one flipped bit -> snap.fork -74 (SnapTampered, section pages)",
            pid,
            bytes >> 10,
            frames,
            SCOPE,
            create_ms
        );
        kprintln!(
            "selftest: snap restore in {} ms: memory, threads (TLS), descriptor offset and {} rewound; the process verified itself, so did pid {} forked from the checkpoint; {} threads parked so far",
            restore_ms,
            SCOPE,
            child,
            stats.parks
        );
    }
    kprintln!("selftest: snap run {}: OK in {} ms", run, (platform::now_ns() - start) / 1_000_000);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    agents: usize,
    caps: (usize, usize, usize),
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
    // Hand cached heap pages back first: a run that happened to grow the
    // heap into a new 2 MiB region would otherwise show its page table.
    if let Some(h) = popcorn_mm::heap() {
        h.trim(0);
    }
    let census = mem::census();
    let h = popcorn_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let (init, me) = (ipc::init_agent(), linux::agent().expect("personality"));
    let (agents, caps) = with_registry(|r| {
        let n = |a: AgentId| r.agent(a).map_or(0, |a| r.caps().len(a.caps()));
        (r.agents().count(), (n(init), n(me), n(c.debugger)))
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
    let mut c = clients();
    run_once(1, &mut c);
    run_once(2, &mut c);
    let first = usage(&c);
    run_once(3, &mut c);
    let second = usage(&c);
    assert_eq!(second.residue, (0, 0, 0), "selftest: personality residue");
    kprintln!(
        "selftest: snap teardown: frames owned {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, caps (init, linux, debugger) {:?} -> {:?}, kernel threads {} -> {}, volume snapshots {} -> {}, checkpoints 0, file holds 0",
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
    kprintln!("selftest: snap third run left every count as the second: zero leaks");
    kprintln!("selftest: snap OK");
}
