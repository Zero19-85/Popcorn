//! Streaming-mesh self-test (feature `selftest-mesh`), under VT-d or AMD-Vi
//! with two `virtio-net-pci,iommu_platform=on` NICs on one QEMU hub.
//!
//! Three runs of:
//!
//! 1. Agent `streamer` (Net READ | WRITE | EXECUTE) opens stream B on NIC 1
//!    (responder) and stream A on NIC 0 (initiator) over `net.stream`, both
//!    with a pre-shared key: the ML-KEM-768 handshake crosses the hub, both
//!    sessions become keyed. A streams 64 video frames to B through its
//!    lane (`OP_SEND` from the transmit area); B reads every payload in its
//!    NIC's receive slot, where the device DMA'd it (zero-copy), decrypted in
//!    place, with strictly increasing sequence numbers and monotonic TSC
//!    stamps, and recycles the slots; B answers with 16 input frames.
//! 2. Telemetry blackhole: a payload naming `telemetry` (built-in rule 4) and
//!    a stream to an OTLP collector port (rule 1) complete `-EPERM` without
//!    reaching the wire; agent `netadmin` (NetPolicy WRITE) adds an inbound
//!    rule and B's `covert-beacon` frame is dropped at NIC 0 before A's lane
//!    sees it; a Wasm packet filter loaded over `ext.load` drops a stream to
//!    port 6100 on the Ring-0 hook. Every drop is audited `NetBlocked` in
//!    `streamer`'s chain with the deciding rule (u64::MAX for the hook).
//! 3. Mismatched pre-shared keys: the responder refuses the `HELLO`
//!    (`StreamRejected` audited), sends answer `-EAGAIN`.
//! 4. Refusals: `rogue` cannot open, edit the policy or read status (-13,
//!    `NetDenied`); `streamer` cannot edit the policy with its Net capability;
//!    a second receiver on a NIC is `-EBUSY`.
//!
//! Run 3 must leave every count as run 2 did (frames, page tables, heap,
//! agents, capabilities, kernel threads, streams, rings, IOMMU mappings of
//! both NICs, budgets): zero leaks.

use alloc::sync::Arc;
use alloc::vec::Vec;

use popcorn_agent::{AgentId, AuditKind, Budget, Resource, sched, with_registry};
use popcorn_bus::{Connection, MessageWriter};
use popcorn_cap::{CapId, Rights};
use popcorn_ext::build::samples;
use popcorn_frame::mem;
use popcorn_frame::shm::SharedMemory;
use popcorn_net_mesh::lane::{self, OP_RECYCLE, OP_SEND};
use popcorn_net_mesh::stream::{self, Header};
use popcorn_net_mesh::{read_area, write_area};
use popcorn_ring::{Cqe, Reaper, Sqe, Submitter};

use crate::{ext, ipc, kprintln, net, platform};

const SECOND: u64 = 1_000_000_000;
const STATUS: usize = 0;
const POLICY: usize = 1;
const STREAM: usize = 2;
const NIC0: u64 = 0x0a4d_0001;
const NIC1: u64 = 0x0a4d_0002;
const PSK: [u8; 32] = [0x5a; 32];
const FRAMES: usize = 64;
const INPUTS: usize = 16;

struct Clients {
    streamer: AgentId,
    admin: AgentId,
    rogue: AgentId,
    net: u64,
    policy: u64,
    runtime: u64,
    /// `streamer`: status, policy, stream.
    conns: Vec<Connection>,
    /// `netadmin`: net status, net policy, ext load, ext unload.
    admin_conns: Vec<Connection>,
    /// `rogue`: status, policy, stream.
    rogue_conns: Vec<Connection>,
}

fn connect(
    r: &mut popcorn_agent::Registry,
    bus: &mut popcorn_bus::Bus,
    init: AgentId,
    who: (AgentId, CapId),
    svc: (AgentId, CapId),
    intents: &[CapId],
) -> Vec<Connection> {
    let svc_to_client = r.delegate(init, who.1, svc.1, Rights::GRANT).expect("grant");
    intents
        .iter()
        .map(|&i| {
            let c = r.delegate(svc.0, i, svc_to_client, Rights::EXECUTE).expect("delegate intent");
            let mem = SharedMemory::new(4).expect("selftest: shared memory");
            bus.connect(r, who.0, c, Arc::new(mem), 4).expect("connect")
        })
        .collect()
}

fn clients() -> Clients {
    let caps = ipc::boot_caps().expect("selftest: boot caps");
    let (svc, svc_to, intents) = net::service().expect("selftest: net.* not served");
    let (net_orig, pol_orig) = net::init_caps().expect("selftest: no net capabilities");
    let (ext_svc, ext_to, ext_intents) = ext::service().expect("selftest: ext.* not served");
    let (rt, _) = ext::init_caps().expect("selftest: no ext capabilities");
    let mut bus = ipc::BUS.lock();
    let c = with_registry(|r| {
        let auth = r.agent(caps.init).expect("init").self_cap();
        let (streamer, to_s) =
            r.spawn(caps.init, auth, "streamer", Budget::new(0, 0, 4 << 20, 0), Rights::READ).expect("spawn");
        let (admin, to_a) = r.spawn(caps.init, auth, "netadmin", Budget::ZERO, Rights::READ).expect("spawn");
        let (rogue, to_r) = r.spawn(caps.init, auth, "rogue", Budget::ZERO, Rights::READ).expect("spawn");
        let net =
            r.delegate(caps.init, net_orig, to_s, Rights::READ | Rights::WRITE | Rights::EXECUTE).expect("net cap");
        let policy = r.delegate(caps.init, pol_orig, to_a, Rights::READ | Rights::WRITE).expect("policy cap");
        let runtime = r.delegate(caps.init, rt, to_a, Rights::WRITE | Rights::EXECUTE).expect("runtime cap");
        let net_intents: Vec<CapId> = intents.iter().map(|i| i.1).collect();
        let conns = connect(r, &mut bus, caps.init, (streamer, to_s), (svc, svc_to), &net_intents);
        let rogue_conns = connect(r, &mut bus, caps.init, (rogue, to_r), (svc, svc_to), &net_intents);
        let mut admin_conns = connect(r, &mut bus, caps.init, (admin, to_a), (svc, svc_to), &net_intents[..2]);
        admin_conns.extend(connect(
            r,
            &mut bus,
            caps.init,
            (admin, to_a),
            (ext_svc, ext_to),
            &[ext_intents[0].1, ext_intents[2].1],
        ));
        Clients {
            streamer,
            admin,
            rogue,
            net: net.handle(),
            policy: policy.handle(),
            runtime: runtime.handle(),
            conns,
            admin_conns,
            rogue_conns,
        }
    });
    drop(bus);
    c
}

fn call(conn: &mut Connection, build: impl FnOnce(MessageWriter<'_>) -> MessageWriter<'_>) -> i64 {
    {
        let bus = ipc::BUS.lock();
        let n = build(conn.writer(0)).finish().expect("message");
        with_registry(|r| bus.invoke(r, conn, 0, n, 1)).expect("invoke");
    }
    net::kick();
    ext::kick();
    let deadline = platform::now_ns() + 120 * SECOND;
    let mut reply = None;
    sched::wait_until(|| {
        reply = conn.reap().expect("reap");
        reply.is_some() || platform::now_ns() > deadline
    });
    reply.expect("selftest: intent not answered").result
}

fn mark(agent: AgentId) -> u64 {
    with_registry(|r| r.agent(agent).and_then(|a| a.audit().iter().last().map(|e| e.seq() + 1)).unwrap_or(0))
}

/// `(a, b)` of entries of `kind` audited for `agent` since `mark`.
fn since(agent: AgentId, kind: AuditKind, mark: u64) -> Vec<(u64, u64)> {
    with_registry(|r| {
        r.agent(agent).map_or(Vec::new(), |a| {
            a.audit().iter().filter(|e| e.seq() >= mark && e.kind() == kind).map(|e| e.args()).collect()
        })
    })
}

/// A stream as a kernel client holds it.
struct Lane {
    handle: u64,
    id: u64,
    sub: Submitter,
    reap: Reaper,
    tx: SharedMemory,
    rx: Option<SharedMemory>,
}

#[allow(clippy::too_many_arguments)]
fn open_raw(
    conns: &mut [Connection],
    net: u64,
    nic: u64,
    local: u64,
    remote_ip: u64,
    remote_port: u64,
    auth: u64,
    psk: Option<[u8; 32]>,
    receive: bool,
) -> i64 {
    call(&mut conns[STREAM], |w| {
        let w = w
            .u64("net", net)
            .u64("op", 0)
            .u64("nic", nic)
            .u64("local_port", local)
            .u64("remote_ip", remote_ip)
            .u64("remote_port", remote_port)
            .u64("auth", auth);
        let w = match psk {
            Some(k) => w.bytes("psk", &k),
            None => w,
        };
        w.bool("receive", receive)
    })
}

#[allow(clippy::too_many_arguments)]
fn open(
    c: &mut Clients,
    nic: u64,
    local: u64,
    remote_ip: u64,
    remote_port: u64,
    auth: u64,
    psk: Option<[u8; 32]>,
    receive: bool,
) -> Lane {
    let h = open_raw(&mut c.conns, c.net, nic, local, remote_ip, remote_port, auth, psk, receive);
    assert!(h > 0, "selftest: net.stream open -> {h}");
    let handle = h as u64;
    let lane_h = call(&mut c.conns[STATUS], |w| w.u64("net", handle).bool("lane", true));
    assert!(lane_h > 0, "selftest: lane capability -> {lane_h}");
    let (sub, reap) = net::attach_lane(c.streamer, lane_h as u64).expect("selftest: attach lane");
    let (tx, rx) = net::areas(c.streamer, handle).expect("selftest: stream areas");
    let id = net::stream_id(c.streamer, handle, Rights::READ).expect("selftest: stream id");
    Lane { handle, id, sub, reap, tx, rx }
}

fn close(c: &mut Clients, l: Lane) {
    let h = l.handle;
    drop(l);
    assert_eq!(call(&mut c.conns[STREAM], |w| w.u64("net", 0).u64("op", 1).u64("stream", h)), 0);
}

fn send(l: &mut Lane, slot: usize, kind: u8, payload: &[u8], user_data: u64) {
    assert!(write_area(l.tx.words(), slot * lane::SLOT, payload));
    let sqe = Sqe {
        opcode: OP_SEND,
        flags: u16::from(kind),
        len: payload.len() as u32,
        user_data,
        addr: slot as u64,
        arg: 0,
    };
    l.sub.submit(&sqe).expect("selftest: lane submit");
    net::kick();
}

/// Wait until `l` has `n` completions (or the deadline passes).
fn reap(l: &mut Lane, n: usize, timeout: u64) -> Vec<Cqe> {
    let mut v = Vec::new();
    let deadline = platform::now_ns() + timeout;
    sched::wait_until(|| {
        while let Some(c) = l.reap.reap().expect("selftest: reap") {
            v.push(c);
        }
        v.len() >= n || platform::now_ns() > deadline
    });
    v
}

fn established(id: u64) -> bool {
    net::stream_info(id).is_some_and(|i| i.keyed)
}

fn wait(cond: impl Fn() -> bool, timeout: u64) -> bool {
    let deadline = platform::now_ns() + timeout;
    sched::wait_until(|| cond() || platform::now_ns() > deadline);
    cond()
}

fn payload(run: u32, i: usize) -> Vec<u8> {
    let mut p = alloc::format!("frame {i:03} of run {run}: ").into_bytes();
    // Frames of 200..1400 bytes, a recognizable pattern.
    let len = 200 + (i * 37) % 1200;
    while p.len() < len {
        p.push((p.len() as u8).wrapping_mul(31) ^ i as u8);
    }
    p
}

fn stream_pair(run: u32, c: &mut Clients) -> (Lane, Lane) {
    let start = platform::now_ns();
    let mut b = open(c, 1, 6001, NIC0, 6000, 2, Some(PSK), true);
    let mut a = open(c, 0, 6000, NIC1, 6001, 1, Some(PSK), true);
    assert!(
        wait(|| established(a.id) && established(b.id), 60 * SECOND),
        "selftest: ML-KEM handshake did not complete: {:?} / {:?}",
        net::stream_info(a.id),
        net::stream_info(b.id)
    );
    let handshake_ms = (platform::now_ns() - start) / 1_000_000;
    // A second receiver on NIC 0 is busy.
    assert_eq!(open_raw(&mut c.conns, c.net, 0, 6100, NIC1, 1, 0, None, true), -16);
    // 64 video frames A -> B, in batches of the transmit slots.
    let rx = b.rx.clone().expect("B receives");
    let (mut last_seq, mut last_tsc) = (None::<u64>, 0u64);
    let mut received = 0;
    let mut bytes = 0;
    for batch in 0..FRAMES / lane::TX_SLOTS {
        for slot in 0..lane::TX_SLOTS {
            let i = batch * lane::TX_SLOTS + slot;
            send(&mut a, slot, stream::KIND_VIDEO, &payload(run, i), i as u64);
        }
        let done = reap(&mut a, lane::TX_SLOTS, 30 * SECOND);
        assert_eq!(done.len(), lane::TX_SLOTS, "selftest: sends not completed");
        assert!(done.iter().all(|c| c.result >= 0), "selftest: send failed: {done:?}");
        let got = reap(&mut b, lane::TX_SLOTS, 30 * SECOND);
        assert_eq!(got.len(), lane::TX_SLOTS, "selftest: frames not received ({} of {})", got.len(), lane::TX_SLOTS);
        for cqe in got {
            let (slot, kind, len) = lane::parse_recv(&cqe).expect("selftest: a receive completion");
            let mut p = alloc::vec![0u8; len];
            assert!(read_area(rx.words(), slot * lane::SLOT + lane::RX_PAYLOAD, &mut p));
            assert_eq!(
                (kind, p.as_slice()),
                (stream::KIND_VIDEO, payload(run, received).as_slice()),
                "frame {received}"
            );
            let mut h = [0u8; stream::HEADER];
            assert!(read_area(rx.words(), slot * lane::SLOT + lane::RX_HEADER, &mut h));
            let h = Header::decode(&h).expect("selftest: frame header in the slot");
            assert_eq!(h.flags, stream::FLAG_ENCRYPTED | stream::FLAG_KEYED);
            assert!(last_seq.is_none_or(|s| h.seq > s) && h.tsc >= last_tsc, "selftest: sequence/TSC order");
            (last_seq, last_tsc) = (Some(h.seq), h.tsc);
            received += 1;
            bytes += len;
            b.sub.submit(&Sqe { opcode: OP_RECYCLE, addr: slot as u64, ..Sqe::default() }).expect("recycle");
        }
        net::kick();
    }
    // 16 input events B -> A.
    for i in 0..INPUTS {
        send(&mut b, i, stream::KIND_INPUT, alloc::format!("key {i} down").as_bytes(), i as u64);
    }
    assert_eq!(reap(&mut b, INPUTS, 30 * SECOND).len(), INPUTS);
    let got = reap(&mut a, INPUTS, 30 * SECOND);
    assert_eq!(got.len(), INPUTS, "selftest: input frames not received");
    let arx = a.rx.clone().expect("A receives");
    for (i, cqe) in got.iter().enumerate() {
        let (slot, kind, len) = lane::parse_recv(cqe).expect("receive");
        let mut p = alloc::vec![0u8; len];
        assert!(read_area(arx.words(), slot * lane::SLOT + lane::RX_PAYLOAD, &mut p));
        assert_eq!((kind, p.as_slice()), (stream::KIND_INPUT, alloc::format!("key {i} down").as_bytes()));
        a.sub.submit(&Sqe { opcode: OP_RECYCLE, addr: slot as u64, ..Sqe::default() }).expect("recycle");
    }
    net::kick();
    assert!(wait(
        || net::nic_info(0).is_some_and(|n| n.held == 0) && net::nic_info(1).is_some_and(|n| n.held == 0),
        10 * SECOND
    ));
    if run == 1 {
        let info = net::stream_info(b.id).expect("B");
        let hz = platform::clock().map_or(1, |c| c.tsc_hz.max(1));
        let us = |t: u64| t * 1_000_000 / hz;
        kprintln!(
            "selftest: mesh ML-KEM-768 + PSK handshake over the hub in {} ms; {} video frames ({} bytes) A -> B zero-copy: read in NIC 1's receive slots, decrypted in place, keyed-BLAKE3 tags verified, sequence + TSC monotonic; one-way latency {}..{} us (mean {} us); {} input frames B -> A",
            handshake_ms,
            received,
            bytes,
            us(info.stats.latency_min),
            us(info.stats.latency_max),
            us(info.stats.latency_sum / info.stats.received.max(1)),
            INPUTS
        );
    }
    (a, b)
}

fn load_filter(c: &mut Clients) -> i64 {
    let rt = c.runtime;
    let module = samples::packet_filter(&[6100]);
    // ext.load fields in schema order: runtime, host, classes, hook, fuel, name, module.
    call(&mut c.admin_conns[2], |w| {
        w.u64("runtime", rt).u64("hook", 1).u64("fuel", 100_000).str("name", "mesh-hook").bytes("module", &module)
    })
}

fn blackhole(run: u32, c: &mut Clients, a: &mut Lane, b: &mut Lane) {
    let m = mark(c.streamer);
    let wired = |i: usize| net::nic_info(i).map_or(0, |n| n.driver.tx_frames);
    let wire0 = wired(0);
    // 1. A telemetry payload on A's stream (built-in rule 4).
    send(a, 0, stream::KIND_DATA, b"{\"event\":\"telemetry\",\"gpu\":\"...\",\"uptime\":1234}", 900);
    assert_eq!(reap(a, 1, 30 * SECOND), [Cqe { user_data: 900, result: -1 }], "selftest: telemetry not blackholed");
    // 2. A stream to an OTLP collector (rule 1).
    let mut otlp = open(c, 0, 7000, NIC1, 4317, 0, None, false);
    send(&mut otlp, 0, stream::KIND_DATA, b"resourceSpans", 901);
    assert_eq!(reap(&mut otlp, 1, 30 * SECOND), [Cqe { user_data: 901, result: -1 }]);
    assert_eq!(wired(0), wire0, "selftest: a blackholed frame reached the device");
    // 3. An inbound rule (netadmin): B's beacon never reaches A's lane.
    let pol = c.policy;
    let rule = call(&mut c.admin_conns[POLICY], |w| {
        w.u64("net", pol).u64("op", 0).u64("dir", 1).bytes("pattern", b"covert-beacon").u64("action", 1)
    });
    assert!(rule > 0, "selftest: net.policy add -> {rule}");
    let rx_before = net::stream_info(a.id).expect("A").stats.received;
    send(b, 0, stream::KIND_DATA, b"..covert-beacon: host=..", 902);
    let sent = reap(b, 1, 30 * SECOND);
    assert!(sent.len() == 1 && sent[0].result >= 0, "selftest: beacon leaves NIC 1: {sent:?}");
    assert!(
        wait(|| net::stream_info(a.id).is_some_and(|i| i.stats.blocked_in > 0), 10 * SECOND),
        "selftest: beacon not blocked at NIC 0"
    );
    assert!(reap(a, 1, SECOND / 5).is_empty(), "selftest: beacon delivered to A");
    assert_eq!(net::stream_info(a.id).expect("A").stats.received, rx_before);
    assert_eq!(call(&mut c.admin_conns[POLICY], |w| w.u64("net", pol).u64("op", 1).u64("rule", rule as u64)), 0);
    // 4. The Wasm filter hook drops a stream to port 6100.
    let h = load_filter(c);
    assert!(h > 0, "selftest: ext.load of the packet filter -> {h}");
    let mut hooked = open(c, 0, 7100, NIC1, 6100, 0, None, false);
    send(&mut hooked, 0, stream::KIND_DATA, b"harmless-looking", 903);
    assert_eq!(
        reap(&mut hooked, 1, 30 * SECOND),
        [Cqe { user_data: 903, result: -1 }],
        "selftest: filter hook did not drop"
    );
    assert_eq!(call(&mut c.admin_conns[3], |w| w.u64("ext", h as u64)), 0, "selftest: ext.unload");
    assert_eq!(wired(0), wire0, "selftest: a blackholed frame reached the device");
    close(c, otlp);
    close(c, hooked);
    // Audited in streamer's chain, with the deciding rule.
    let blocked = since(c.streamer, AuditKind::NetBlocked, m);
    let rules: Vec<u64> = blocked.iter().map(|e| e.0).collect();
    assert_eq!(rules, [4, 1, rule as u64, u64::MAX], "selftest: NetBlocked audit records {blocked:?}");
    assert_eq!(blocked[0].1, (NIC1 << 16) | 6001);
    assert_eq!(blocked[2].1, (NIC1 << 16) | 6001, "inbound: the remote is the sender");
    if run == 1 {
        let (rules_now, nb, na) = net::policy().expect("policy");
        kprintln!(
            "selftest: mesh telemetry blackhole: telemetry payload (rule 4) and OTLP :4317 stream (rule 1) -> -EPERM before any DMA, inbound covert-beacon (rule {}) dropped at NIC 0 before A's lane, Wasm filter hook (ext.load) dropped :6100; 4 NetBlocked audited in streamer's chain; table {} rules, {} blocked / {} allowed",
            rule,
            rules_now.len(),
            nb,
            na
        );
    }
}

fn mismatched_keys(run: u32, c: &mut Clients) {
    let m = mark(c.streamer);
    let b = open(c, 1, 6001, NIC0, 6000, 2, Some([1; 32]), true);
    let mut a = open(c, 0, 6000, NIC1, 6001, 1, Some([2; 32]), true);
    assert!(wait(|| !since(c.streamer, AuditKind::StreamRejected, m).is_empty(), 30 * SECOND));
    assert!(!established(a.id) && !established(b.id));
    send(&mut a, 0, stream::KIND_VIDEO, b"too early", 7);
    assert_eq!(reap(&mut a, 1, 30 * SECOND), [Cqe { user_data: 7, result: -11 }]);
    let rej = since(c.streamer, AuditKind::StreamRejected, m);
    assert!(rej.iter().all(|&(s, code)| s == b.id && code == stream::StreamError::BadTag.code()), "{rej:?}");
    close(c, a);
    close(c, b);
    if run == 1 {
        kprintln!(
            "selftest: mesh mismatched pre-shared keys: HELLO refused ({} StreamRejected BadTag audited), never established, send -> -EAGAIN",
            rej.len()
        );
    }
}

fn refusals(run: u32, c: &mut Clients) {
    let m = mark(c.rogue);
    let net_h = c.net;
    assert_eq!(open_raw(&mut c.rogue_conns, net_h, 0, 6000, NIC1, 6001, 0, None, false), -13);
    let pol = c.policy;
    assert_eq!(call(&mut c.rogue_conns[POLICY], |w| w.u64("net", pol).u64("op", 1).u64("rule", 1)), -13);
    assert_eq!(call(&mut c.rogue_conns[STATUS], |w| w.u64("net", net_h)), -13);
    assert_eq!(since(c.rogue, AuditKind::NetDenied, m).len(), 3);
    // The Net capability does not edit the policy.
    let ms = mark(c.streamer);
    assert_eq!(call(&mut c.conns[POLICY], |w| w.u64("net", net_h).u64("op", 1).u64("rule", 1)), -13);
    assert_eq!(since(c.streamer, AuditKind::NetDenied, ms).len(), 1);
    // Built-in rules cannot be removed.
    assert_eq!(call(&mut c.admin_conns[POLICY], |w| w.u64("net", pol).u64("op", 1).u64("rule", 1)), -2);
    // Status.
    let st = call(&mut c.conns[STATUS], |w| w.u64("net", net_h));
    assert_eq!(st >> 48, 2, "selftest: two NICs");
    if run == 1 {
        kprintln!(
            "selftest: mesh refusals: rogue net.stream/net.policy/net.status -13 (NetDenied audited), Net capability cannot edit the policy -13, built-in rule removal -2, second receiver on a NIC -16"
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    agents: usize,
    caps: (usize, usize, usize),
    sched_threads: usize,
    streams: usize,
    rings: usize,
    mapped: (usize, usize),
    budget: u64,
}

/// `netd` runs on another CPU and holds a round's packets in transient
/// buffers: sample until two samples a few milliseconds apart agree.
fn usage(c: &Clients) -> Usage {
    let mut last = sample(c);
    for _ in 0..50 {
        let deadline = platform::now_ns() + 5_000_000;
        sched::wait_until(|| platform::now_ns() > deadline);
        let now = sample(c);
        if now == last {
            return now;
        }
        last = now;
    }
    last
}

fn sample(c: &Clients) -> Usage {
    sched::reap();
    if let Some(h) = popcorn_mm::heap() {
        h.trim(0);
    }
    let census = mem::census();
    let h = popcorn_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let init = ipc::init_agent();
    let (agents, caps, budget) = with_registry(|r| {
        let n = |a: AgentId| r.agent(a).map_or(0, |a| r.caps().len(a.caps()));
        let used = r.agent(c.streamer).map_or(0, |a| a.budget().used(Resource::MemoryBytes));
        (r.agents().count(), (n(init), n(c.streamer), n(c.admin)), used)
    });
    let mapped = |i| net::nic_info(i).map_or(0, |n| n.mapped_pages);
    Usage {
        owned_frames: census.owned,
        page_tables: census.page_tables,
        heap_blocks: h.allocs - h.frees,
        agents,
        caps,
        sched_threads: sched::live_threads(),
        streams: net::streams(),
        rings: ipc::RINGS.lock().len(),
        mapped: (mapped(0), mapped(1)),
        budget,
    }
}

fn run_once(run: u32, c: &mut Clients) {
    let start = platform::now_ns();
    let (mut a, mut b) = stream_pair(run, c);
    blackhole(run, c, &mut a, &mut b);
    refusals(run, c);
    close(c, a);
    close(c, b);
    mismatched_keys(run, c);
    assert_eq!(net::streams(), 0, "selftest: streams left");
    for i in 0..2 {
        let n = net::nic_info(i).expect("nic");
        assert_eq!((n.posted, n.held, n.receiver), (lane::RX_SLOTS, 0, None), "selftest: NIC {i} receive slots");
    }
    assert_eq!(with_registry(|r| r.agent(c.streamer).map(|a| a.budget().used(Resource::MemoryBytes))), Some(0));
    kprintln!("selftest: mesh run {}: OK in {} ms", run, (platform::now_ns() - start) / 1_000_000);
}

/// Boot-time self-test entry.
pub fn run() {
    assert_eq!(net::nics(), 2, "selftest: needs two VirtIO-Net NICs");
    for i in 0..2 {
        let (addr, domain) = net::nic_domain(i).expect("nic");
        let n = net::nic_info(i).expect("nic");
        assert!(n.msix[0].is_some() && n.msix[1].is_some(), "selftest: NIC {i} without MSI-X");
        assert_eq!(n.posted, lane::RX_SLOTS);
        kprintln!(
            "selftest: mesh NIC {} at {}: IOMMU domain {}, MSI-X rx {:?} tx {:?}, {} IOVA pages mapped (queues, transmit buffers, receive area)",
            i,
            addr,
            domain,
            n.msix[0],
            n.msix[1],
            n.mapped_pages
        );
    }
    let mut c = clients();
    run_once(1, &mut c);
    run_once(2, &mut c);
    let first = usage(&c);
    run_once(3, &mut c);
    let second = usage(&c);
    kprintln!(
        "selftest: mesh MSI-X interrupts {}; teardown: frames owned {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, caps (init, streamer, netadmin) {:?} -> {:?}, kernel threads {} -> {}, streams {} -> {}, rings {} -> {}, NIC IOVA pages {:?} -> {:?}, budget {} -> {}",
        net::irqs(),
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
        first.streams,
        second.streams,
        first.rings,
        second.rings,
        first.mapped,
        second.mapped,
        first.budget,
        second.budget,
    );
    assert!(net::irqs() > 0, "selftest: no MSI-X interrupt taken");
    assert_eq!(first, second, "selftest: resources leaked between runs");
    kprintln!("selftest: mesh third run left every count as the second: zero leaks");
    kprintln!("selftest: mesh OK");
}
