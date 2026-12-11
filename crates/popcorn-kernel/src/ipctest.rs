//! IPC self-tests: cross-CPU zero-copy popcorn-ring throughput with
//! capability-gated endpoints (feature `selftest-ring`), and popcorn-bus
//! intent dispatch between capability-scoped agents on two CPUs
//! (feature `selftest-bus`).

#![allow(dead_code, unused_imports)]

use alloc::format;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use popcorn_agent::{AgentError, AgentId, AuditKind, Budget, Object, with_registry};
use popcorn_bus::{BusError, Connection, FieldType, Inbound, Schema};
use popcorn_cap::{CapError, CapId, Rights};
use popcorn_frame::shm::SharedMemory;
use popcorn_frame::smp;
use popcorn_frame::sync::SpinLock;
use popcorn_ring::{Backing, Payload, Reaper, RingConfig, RingError, Server, Sqe, Submitter};

use crate::ipc::{self, BUS, RINGS};
use crate::{kprintln, platform};

/// Spawn a child of `init` (READ on itself); returns it and init's capability to it.
fn spawn(name: &str) -> (AgentId, CapId) {
    let init = ipc::init_agent();
    with_registry(|r| {
        let auth = r.agent(init).expect("init").self_cap();
        r.spawn(init, auth, name, Budget::ZERO, Rights::READ)
    })
    .unwrap_or_else(|e| panic!("selftest: spawn {name}: {e:?}"))
}

fn deadline(secs: u64) -> u64 {
    platform::now_ns() + secs * 1_000_000_000
}

fn expired(at: u64) -> bool {
    platform::now_ns() > at
}

/// First failure seen by a worker CPU (0 = none).
static FAIL: AtomicU64 = AtomicU64::new(0);

fn fail(code: u64) {
    let _ = FAIL.compare_exchange(0, code, Ordering::AcqRel, Ordering::Relaxed);
}

fn check_workers(what: &str) {
    let f = FAIL.swap(0, Ordering::AcqRel);
    assert_eq!(f, 0, "selftest: {what} worker failed with code {f:#x}");
}

fn shm_for(words: usize) -> SharedMemory {
    SharedMemory::new(words.div_ceil(popcorn_frame::shm::WORDS_PER_PAGE)).expect("selftest: shared memory")
}

fn rate(n: u64, ns: u64) -> (u64, u64) {
    let per_sec = (u128::from(n) * 1_000_000_000 / u128::from(ns.max(1))) as u64;
    (per_sec / 1_000_000, per_sec / 10_000 % 100)
}

// ---------------------------------------------------------------------------
// popcorn-ring
// ---------------------------------------------------------------------------

const SPSC_N: u64 = 200_000;
const DEPTH: u32 = 256;
const SLOT_WORDS: usize = 8;
const SLOTS: u64 = 2 * DEPTH as u64;
const MP_EACH: u64 = 40_000;
const MP_PRODUCERS: usize = 3;

static SUBMIT: SpinLock<Option<Submitter>> = SpinLock::new(None);
static REAP: SpinLock<Option<Reaper>> = SpinLock::new(None);
static SERVE: SpinLock<Option<Server>> = SpinLock::new(None);
static PAYLOAD: SpinLock<Option<SharedMemory>> = SpinLock::new(None);
static MP_SUBMIT: [SpinLock<Option<Submitter>>; MP_PRODUCERS] = [const { SpinLock::new(None) }; MP_PRODUCERS];
static FULL_STALLS: AtomicU64 = AtomicU64::new(0);

fn payload_sum(i: u64) -> u64 {
    (0..SLOT_WORDS as u64).map(|j| i * 8 + j).sum()
}

/// CPU 1: write each payload in place, submit a descriptor for it, reap
/// completions (bounded in flight so payload slots are reused only after
/// their completion arrived).
fn spsc_producer(_: usize) {
    let (Some(mut s), Some(mut r), Some(pay)) = (SUBMIT.lock().take(), REAP.lock().take(), PAYLOAD.lock().clone())
    else {
        return fail(1);
    };
    let words = pay.words();
    let (mut sent, mut reaped) = (0u64, 0u64);
    let end = deadline(60);
    'run: while reaped < SPSC_N {
        while sent < SPSC_N && sent - reaped < u64::from(DEPTH) {
            let base = (sent % SLOTS) as usize * SLOT_WORDS;
            for (j, w) in words[base..base + SLOT_WORDS].iter().enumerate() {
                w.store(sent * 8 + j as u64, Ordering::Relaxed);
            }
            let sqe =
                Sqe { opcode: 1, flags: 0, len: 64, user_data: sent, addr: base as u64 * 8, arg: payload_sum(sent) };
            match s.submit(&sqe) {
                Ok(()) => sent += 1,
                Err(RingError::Full) => {
                    FULL_STALLS.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                Err(_) => {
                    fail(2);
                    break 'run;
                }
            }
        }
        loop {
            match r.reap() {
                Ok(Some(c)) => {
                    if c.user_data != reaped || c.result != payload_sum(reaped) as i64 {
                        fail(0x100 | reaped);
                        break 'run;
                    }
                    reaped += 1;
                }
                Ok(None) => break,
                Err(_) => {
                    fail(3);
                    break 'run;
                }
            }
        }
        if expired(end) {
            fail(4);
            break;
        }
    }
    *SUBMIT.lock() = Some(s);
    *REAP.lock() = Some(r);
}

/// CPU 2: serve descriptors, reading each payload where the producer wrote it.
fn spsc_consumer(_: usize) {
    let (Some(mut srv), Some(pay)) = (SERVE.lock().take(), PAYLOAD.lock().clone()) else { return fail(5) };
    let area = Payload::new(pay.words());
    let mut served = 0;
    let end = deadline(60);
    while served < SPSC_N as usize {
        let r = srv.serve(64, |sqe| match area.get(sqe.addr, sqe.len) {
            Ok(w) => {
                let sum: u64 = w.iter().map(|x| x.load(Ordering::Relaxed)).sum();
                if sum == sqe.arg { sum as i64 } else { -1 }
            }
            Err(_) => -14,
        });
        match r {
            Ok(n) => served += n,
            Err(_) => return fail(6),
        }
        if expired(end) {
            return fail(7);
        }
    }
    *SERVE.lock() = Some(srv);
}

fn mp_producer(k: usize) {
    let Some(mut s) = MP_SUBMIT[k].lock().take() else { return fail(8) };
    let end = deadline(60);
    for i in 0..MP_EACH {
        loop {
            match s.submit(&Sqe { user_data: ((k as u64) << 32) | i, ..Sqe::default() }) {
                Ok(()) => break,
                Err(RingError::Full) if !expired(end) => core::hint::spin_loop(),
                Err(_) => return fail(9),
            }
        }
    }
    *MP_SUBMIT[k].lock() = Some(s);
}

pub fn ring() {
    let cpus = smp::cpu_count();
    assert!(cpus > MP_PRODUCERS, "selftest: ring needs -smp >= 4 (got {cpus})");
    let init = ipc::init_agent();
    let shared0 = popcorn_frame::paging::region_stats().shared;
    let (producer, to_producer) = spawn("ring-producer");
    let (consumer, to_consumer) = spawn("ring-consumer");
    let (outsider, _) = spawn("ring-outsider");

    // ---- SPSC, CPU 1 -> CPU 2, 64-byte payloads read in place ----
    let cfg = RingConfig::new(DEPTH, Some(DEPTH), false).expect("geometry");
    let ring_mem = shm_for(cfg.words());
    let payload = shm_for(SLOTS as usize * SLOT_WORDS);
    let (submitter, reaper, server, ring_cap, producer_cap) = {
        let mut rings = RINGS.lock();
        with_registry(|r| {
            let (id, cap) = rings.create(r, init, cfg, Arc::new(ring_mem.clone())).expect("create ring");
            let p = r.delegate(init, cap, to_producer, Rights::WRITE | Rights::READ).expect("delegate");
            let c = r.delegate(init, cap, to_consumer, Rights::EXECUTE).expect("delegate");
            // Capability gating: the wrong agent, the wrong right, a foreign handle.
            assert_eq!(
                rings.submitter(r, outsider, p).unwrap_err(),
                RingError::Denied(AgentError::Cap(CapError::WrongTable)),
                "selftest: outsider attached with the producer's handle"
            );
            assert!(matches!(rings.server(r, producer, p), Err(RingError::Denied(_))), "selftest: WRITE served");
            assert!(
                matches!(rings.submitter(r, consumer, c), Err(RingError::Denied(_))),
                "selftest: EXECUTE submitted"
            );
            let s = rings.submitter(r, producer, p).expect("submitter");
            assert_eq!(rings.submitter(r, producer, p).unwrap_err(), RingError::Busy, "selftest: two SPSC producers");
            let rp = rings.reaper(r, producer, p).expect("reaper");
            let sv = rings.server(r, consumer, c).expect("server");
            kprintln!("selftest: ring #{} SQ {} x 32 B + CQ {} x 16 B in {:?}", id.get(), DEPTH, DEPTH, ring_mem);
            (s, rp, sv, cap, p)
        })
    };
    *SUBMIT.lock() = Some(submitter);
    *REAP.lock() = Some(reaper);
    *SERVE.lock() = Some(server);
    *PAYLOAD.lock() = Some(payload.clone());
    let t0 = platform::now_ns();
    let tc = smp::post(2, spsc_consumer, 0).expect("post consumer");
    let tp = smp::post(1, spsc_producer, 0).expect("post producer");
    assert!(smp::wait(tp) && smp::wait(tc), "selftest: ring worker CPU went offline");
    let ns = platform::now_ns() - t0;
    check_workers("SPSC");
    let (m, f) = rate(SPSC_N, ns);
    kprintln!(
        "selftest: ring SPSC {} x 64 B payloads cpu1 -> cpu2 (+ completions back) in {} ms = {}.{:02} M msgs/s, zero-copy; {} full-ring stalls",
        SPSC_N,
        ns / 1_000_000,
        m,
        f,
        FULL_STALLS.load(Ordering::Relaxed)
    );

    // ---- Revocation invalidates every endpoint of the ring ----
    {
        let rings = RINGS.lock();
        with_registry(|r| {
            assert_eq!(rings.revoke(r, init, ring_cap), Ok(2), "selftest: revoke");
        });
        let mut s = SUBMIT.lock().take().expect("submitter back");
        assert_eq!(s.submit(&Sqe::default()), Err(RingError::Revoked), "selftest: revoked submitter still works");
        drop(s);
        drop(REAP.lock().take());
        drop(SERVE.lock().take());
        with_registry(|r| {
            assert_eq!(
                rings.submitter(r, producer, producer_cap).unwrap_err(),
                RingError::Denied(AgentError::Cap(CapError::Stale)),
                "selftest: re-attached with a revoked capability"
            );
            let p = r.agent(producer).expect("producer").audit();
            let o = r.agent(outsider).expect("outsider").audit();
            assert!(p.count(AuditKind::RingAttached) >= 2 && p.count(AuditKind::RingDenied) >= 2);
            assert_eq!(o.count(AuditKind::RingDenied), 1, "selftest: refusal not audited");
            assert!(p.verify() && o.verify());
        });
    }
    kprintln!(
        "selftest: ring capabilities: wrong agent/right/handle refused, revocation stops every endpoint, all audited"
    );

    // ---- MPSC: CPUs 1..=3 -> BSP ----
    let mcfg = RingConfig::new(1024, None, true).expect("geometry");
    let mp_mem = shm_for(mcfg.words());
    let (mut server, mp_cap) = {
        let mut rings = RINGS.lock();
        with_registry(|r| {
            let (_, cap) = rings.create(r, init, mcfg, Arc::new(mp_mem.clone())).expect("create mpsc");
            let p = r.delegate(init, cap, to_producer, Rights::WRITE).expect("delegate");
            for slot in &MP_SUBMIT {
                *slot.lock() = Some(rings.submitter(r, producer, p).expect("mp submitter"));
            }
            (rings.server(r, init, cap).expect("mp server"), cap)
        })
    };
    let total = MP_EACH * MP_PRODUCERS as u64;
    let mut next = [0u64; MP_PRODUCERS];
    let mut got = 0u64;
    let t0 = platform::now_ns();
    let tickets: alloc::vec::Vec<_> =
        (0..MP_PRODUCERS).map(|k| smp::post(k + 1, mp_producer, k).expect("post mp producer")).collect();
    let end = deadline(60);
    while got < total && !expired(end) {
        let n = server
            .serve(usize::MAX, |sqe| {
                let (k, i) = ((sqe.user_data >> 32) as usize, sqe.user_data & 0xffff_ffff);
                match next.get_mut(k) {
                    Some(n) if *n == i => *n += 1,
                    _ => fail(0x200 | sqe.user_data),
                }
                0
            })
            .expect("mp serve");
        got += n as u64;
    }
    let ns = platform::now_ns() - t0;
    for t in tickets {
        assert!(smp::wait(t));
    }
    check_workers("MPSC");
    assert_eq!(got, total, "selftest: MPSC lost entries");
    assert!(next.iter().all(|&n| n == MP_EACH), "selftest: per-producer order");
    let (m, f) = rate(total, ns);
    kprintln!(
        "selftest: ring MPSC {} producers (cpu1-3) -> cpu0: {} entries in {} ms = {}.{:02} M/s, per-producer FIFO kept",
        MP_PRODUCERS,
        total,
        ns / 1_000_000,
        m,
        f
    );
    for slot in &MP_SUBMIT {
        drop(slot.lock().take());
    }
    drop(server);
    drop(PAYLOAD.lock().take());

    // ---- Destruction: owner only; memory goes with the last reference ----
    {
        let mut rings = RINGS.lock();
        with_registry(|r| {
            assert_eq!(
                rings.destroy(r, producer, mp_cap).unwrap_err(),
                RingError::Denied(AgentError::Cap(CapError::WrongTable))
            );
            assert_eq!(rings.destroy(r, init, ring_cap), Ok(1), "selftest: destroy SPSC ring");
            assert_eq!(rings.destroy(r, init, mp_cap), Ok(2), "selftest: destroy MPSC ring");
        });
        assert!(rings.is_empty(), "selftest: ring table not empty");
    }
    drop((ring_mem, mp_mem, payload));
    assert_eq!(popcorn_frame::paging::region_stats().shared, shared0, "selftest: ring memory leaked");
    with_registry(|r| {
        for a in [producer, consumer, outsider] {
            r.exit(a).expect("exit");
        }
    });
    kprintln!("selftest: ring destroyed by its owner; table empty, shared pages unmapped and freed");
    kprintln!("selftest: ring OK");
}

// ---------------------------------------------------------------------------
// popcorn-bus
// ---------------------------------------------------------------------------

const INTENTS: u64 = 5_000;
const BUS_DEPTH: u32 = 64;
const MSG_SLOT: usize = 40;

static CONN: SpinLock<Option<Connection>> = SpinLock::new(None);
static INBOUND: SpinLock<Option<Inbound>> = SpinLock::new(None);

/// The file service (CPU 2): parse the path in place, answer with an "fd".
fn fs_serve(_: usize) {
    let Some(mut inbound) = INBOUND.lock().take() else { return fail(0x10) };
    let end = deadline(60);
    let prefix = b"/srv/data/";
    while inbound.counts().0 < INTENTS {
        let r = inbound.serve(64, |d| {
            let Some(path) = d.message.str("path") else { return -2 };
            let Some(flags) = d.message.u64("flags") else { return -22 };
            if !path.iter().take(prefix.len()).eq(prefix.iter().copied()) {
                return -2;
            }
            let n = path
                .iter()
                .skip(prefix.len())
                .try_fold(0u64, |acc, b| b.is_ascii_digit().then(|| acc * 10 + u64::from(b - b'0')));
            if n == Some(flags) { 3 + flags as i64 } else { -2 }
        });
        if r.is_err() {
            return fail(0x11);
        }
        if expired(end) {
            return fail(0x12);
        }
    }
    *INBOUND.lock() = Some(inbound);
}

/// The application (CPU 1): write each request in place, invoke (capability
/// check + validation + audit by the bus), reap the replies.
fn app_client(_: usize) {
    let Some(mut conn) = CONN.lock().take() else { return fail(0x20) };
    let (mut sent, mut done) = (0u64, 0u64);
    let end = deadline(60);
    'run: while done < INTENTS {
        while sent < INTENTS && sent - done < u64::from(BUS_DEPTH) {
            let off = (sent % u64::from(BUS_DEPTH)) as usize * MSG_SLOT;
            let path = format!("/srv/data/{sent}");
            let Ok(n) = conn.writer(off).str("path", &path).u64("flags", sent).finish() else {
                fail(0x21);
                break 'run;
            };
            let r = {
                let bus = BUS.lock();
                with_registry(|reg| bus.invoke(reg, &mut conn, off, n, sent))
            };
            match r {
                Ok(_) => sent += 1,
                Err(BusError::Ring(RingError::Full)) => break,
                Err(_) => {
                    fail(0x22);
                    break 'run;
                }
            }
        }
        loop {
            match conn.reap() {
                Ok(Some(c)) if c.user_data == done && c.result == 3 + done as i64 => done += 1,
                Ok(Some(c)) => {
                    fail(0x2000_0000 | (c.user_data << 8) | (c.result as u64 & 0xff));
                    break 'run;
                }
                Ok(None) => break,
                Err(_) => {
                    fail(0x23);
                    break 'run;
                }
            }
        }
        if expired(end) {
            fail(0x24);
            break;
        }
    }
    *CONN.lock() = Some(conn);
}

pub fn bus() {
    assert!(smp::cpu_count() >= 3, "selftest: bus needs -smp >= 3");
    let caps = ipc::boot_caps().expect("boot namespaces");
    let init = caps.init;
    let (fs, to_fs) = spawn("fs");
    let (app, to_app) = spawn("app");
    let (rogue, _) = spawn("rogue");
    let file_open =
        Schema::new("file.open", 1, &[("path", FieldType::Str { max: 256 }, true), ("flags", FieldType::U64, false)])
            .expect("schema");
    let window_focus = Schema::new("window.focus", 1, &[("window", FieldType::U64, true)]).expect("schema");
    let memory = shm_for(8 * popcorn_frame::shm::WORDS_PER_PAGE);

    let (fs_intent, app_intent) = {
        let mut bus = BUS.lock();
        with_registry(|r| {
            // init delegates the `file` namespace to the file service only.
            let fs_ns = r.delegate(init, caps.namespaces[0], to_fs, Rights::WRITE).expect("delegate ns");
            let (id, fs_intent) = bus.register(r, fs, fs_ns, file_open.clone()).expect("register file.open");
            // Scoping: fs cannot define window.* intents; nobody else can define anything.
            assert_eq!(bus.register(r, fs, fs_ns, window_focus.clone()), Err(BusError::OutsideNamespace));
            assert!(matches!(bus.register(r, rogue, fs_ns, window_focus.clone()), Err(BusError::Denied(_))));
            assert!(matches!(bus.register(r, app, caps.namespaces[1], window_focus.clone()), Err(BusError::Denied(_))));
            // fs grants EXECUTE on file.open to the app (through a GRANT capability init gives it).
            let fs_to_app = r.delegate(init, to_app, to_fs, Rights::GRANT).expect("delegate grant");
            let app_intent = r.delegate(fs, fs_intent, fs_to_app, Rights::EXECUTE).expect("delegate intent");
            // Unauthorised invocation: no capability, a foreign handle, the wrong right.
            assert_eq!(
                bus.connect(r, rogue, app_intent, Arc::new(memory.clone()), BUS_DEPTH).unwrap_err(),
                BusError::Denied(AgentError::Cap(CapError::WrongTable)),
                "selftest: rogue used the app's handle"
            );
            assert!(matches!(bus.listen(r, app, app_intent), Err(BusError::Denied(_))), "selftest: EXECUTE listened");
            let conn = bus.connect(r, app, app_intent, Arc::new(memory.clone()), BUS_DEPTH).expect("connect");
            let inbound = bus.listen(r, fs, fs_intent).expect("listen").accept().expect("accept");
            kprintln!(
                "selftest: bus schema #{} {} by {} (handler); {} connected over {:?}",
                id.get(),
                file_open,
                fs,
                app,
                memory
            );
            *CONN.lock() = Some(conn);
            *INBOUND.lock() = Some(inbound);
            (fs_intent, app_intent)
        })
    };

    let t0 = platform::now_ns();
    let th = smp::post(2, fs_serve, 0).expect("post fs");
    let tc = smp::post(1, app_client, 0).expect("post app");
    assert!(smp::wait(tc) && smp::wait(th));
    let ns = platform::now_ns() - t0;
    check_workers("bus");
    let (delivered, refused) = INBOUND.lock().as_ref().map(Inbound::counts).expect("inbound back");
    assert_eq!((delivered, refused), (INTENTS, 0));
    let (m, f) = rate(INTENTS, ns);
    kprintln!(
        "selftest: bus {} file.open intents app@cpu1 -> fs@cpu2 in {} ms ({}.{:02} M/s), messages read in place, every reply checked",
        INTENTS,
        ns / 1_000_000,
        m,
        f
    );

    // Audit: every invocation is in the caller's chain, which still verifies.
    with_registry(|r| {
        let a = r.agent(app).expect("app").audit();
        let id = BUS.lock().find("file.open").expect("registered").get();
        assert!(a.total() > INTENTS, "selftest: invocations not audited");
        assert!(a.iter().rev().take(32).all(|e| e.kind() == AuditKind::IntentSent && e.args().0 == id));
        assert!(a.verify(), "selftest: app audit chain broken");
        let g = r.agent(rogue).expect("rogue").audit();
        assert_eq!(g.count(AuditKind::IntentDenied), 2, "selftest: rogue's refusals not audited");
        assert_eq!(r.agent(fs).expect("fs").audit().count(AuditKind::SchemaRegistered), 1);
        kprintln!(
            "selftest: bus audit: app {} entries (head {:#018x}, verifies), rogue {} refusals audited",
            a.total(),
            a.head(),
            g.count(AuditKind::IntentDenied)
        );
    });

    // Kernel intent: sys.status, handled by init on the BSP.
    {
        let mut bus = BUS.lock();
        let mut conn = CONN.lock().take().expect("conn back");
        with_registry(|r| {
            assert!(
                matches!(bus.connect(r, app, caps.sys_status.1, Arc::new(memory.clone()), 4), Err(BusError::Denied(_))),
                "selftest: sys.status without a capability"
            );
            let status_cap = r.delegate(init, caps.sys_status.1, to_app, Rights::EXECUTE).expect("delegate");
            let mem2 = shm_for(popcorn_frame::shm::WORDS_PER_PAGE);
            let mut sc = bus.connect(r, app, status_cap, Arc::new(mem2), 4).expect("connect sys.status");
            let mut inbound = bus.listen(r, init, caps.sys_status.1).expect("listen").accept().expect("accept");
            let n = sc.writer(0).bool("verbose", true).finish().expect("message");
            bus.invoke(r, &mut sc, 0, n, 7).expect("invoke sys.status");
            inbound
                .serve(1, |d| if d.message.bool("verbose") == Some(true) { smp::online_count() as i64 } else { -22 })
                .expect("serve");
            let reply = sc.reap().expect("reap").expect("reply");
            assert_eq!(reply.result, smp::online_count() as i64);
            kprintln!("selftest: bus sys.status -> {} CPUs online (kernel intent, capability-delegated)", reply.result);

            // Revocation: fs takes back what it delegated; the next invocation is refused and audited.
            assert!(r.revoke(fs, fs_intent).expect("revoke") >= 1);
            let n = conn.writer(0).str("path", "/srv/data/0").finish().expect("message");
            assert_eq!(
                bus.invoke(r, &mut conn, 0, n, 0),
                Err(BusError::Denied(AgentError::Cap(CapError::Stale))),
                "selftest: invoked after revocation"
            );
            assert_eq!(
                r.agent(app).expect("app").audit().iter().last().map(|e| e.kind()),
                Some(AuditKind::IntentDenied)
            );
            let _ = app_intent;
        });
    }
    drop(INBOUND.lock().take());
    kprintln!("selftest: bus OK");
}
