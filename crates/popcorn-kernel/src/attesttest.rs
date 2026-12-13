//! Measured boot + attestation self-test (feature `selftest-attest`), under
//! VT-d or AMD-Vi.
//!
//! Boot already measured the kernel image (PCR 8), the attestation key
//! (PCR 11) and the security invariants (PCR 10); this test checks they are
//! what the attestor reports (IOMMU enforcing, kernel W^X with zero
//! violations, NX), then runs three times:
//!
//! 1. `attest.*` intents over the bus: agent `verifier` (READ on
//!    `Object::Attest`) asks for a quote over a fresh nonce, takes it from the
//!    service's outbox and verifies it **independently** (ML-DSA-65 under the
//!    AK, nonce, PCRs replayed from the live log); `attest.verify` accepts it
//!    (0) and refuses a tampered copy (-EBADMSG) and another nonce
//!    (-ESTALE). Agent `rogue` (no attestation capability) is refused (-EACCES,
//!    `AttestDenied` audited).
//! 2. Signed input: a kernel-side session receives the simulated HID
//!    source's events (TSC-stamped by `attestd`), its signed batch verifies
//!    through `attest.hid_batch` and a forged one is refused (-EBADMSG).
//! 3. Ring 3: `/bin/lxtest enclave` seals itself, verifies its nonce-bound
//!    quote, KEM secret and signed input batches itself, sees the kernel
//!    refuse a tampered quote and a wrong nonce, and runs `lxtest intruder`
//!    on itself: reading or patching its memory through `/proc/<pid>/mem`,
//!    reading its maps / environment and injecting input are all refused and
//!    audited (`EnclaveDenied`, `HidSpoofDenied` in the personality's chain).
//!
//! Run 3 must leave every count as run 2 did (frames, page tables, heap,
//! agents, capabilities, threads, measurement log, sessions, outbox,
//! personality residue): zero leaks. Timing (how many HID events a run
//! batches, which CPU a thread first queues on) can let one lazily grown
//! kernel structure settle one run late; then a fourth run must leave every
//! count as run 3 did. A leak in every run changes both pairs.

use alloc::sync::Arc;
use alloc::vec::Vec;

use popcorn_agent::{AgentId, AuditKind, Budget, sched, with_registry};
use popcorn_attest::hid::Batch;
use popcorn_attest::pcr::{PCR_KERNEL, PCR_PROGRAMS, PCR_SECURITY};
use popcorn_attest::quote;
use popcorn_attest::security::flag;
use popcorn_bus::Connection;
use popcorn_cap::{CapId, Rights};
use popcorn_crypto::mldsa::PublicKey;
use popcorn_frame::mem;
use popcorn_frame::shm::SharedMemory;
use popcorn_linux_abi::ExitStatus;

use crate::attest;
use crate::storage::STORAGE;
use crate::{ipc, kprintln, linux, platform};

const ENV: &[&str] = &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"];
const SECOND: u64 = 1_000_000_000;

/// The persistent clients (bus connections have no teardown: made once).
struct Clients {
    verifier: AgentId,
    rogue: AgentId,
    /// `verifier`'s attestation capability handle.
    handle: u64,
    /// `verifier`: [quote, verify, hid_batch]; `rogue`: [quote].
    conns: Vec<Connection>,
    rogue_conn: Connection,
    ak: PublicKey,
}

fn clients() -> Clients {
    let caps = ipc::boot_caps().expect("selftest: boot caps");
    let intents = attest::intents().expect("selftest: attest.* not served");
    let (svc_agent, svc_to) = attest::service_agent().expect("selftest: attest agent");
    let init_cap = attest::init_cap().expect("selftest: no attestation capability");
    let mut bus = ipc::BUS.lock();
    let (verifier, rogue, handle, mut conns) = with_registry(|r| {
        let auth = r.agent(caps.init).expect("init").self_cap();
        let (verifier, to_v) = r.spawn(caps.init, auth, "verifier", Budget::ZERO, Rights::READ).expect("spawn");
        let (rogue, to_r) = r.spawn(caps.init, auth, "rogue", Budget::ZERO, Rights::READ).expect("spawn");
        let cap: CapId = r.delegate(caps.init, init_cap, to_v, Rights::READ).expect("attest cap");
        let mut conns = Vec::new();
        for (who, to, n) in [(verifier, to_v, 3), (rogue, to_r, 1)] {
            let svc_to_client = r.delegate(caps.init, to, svc_to, Rights::GRANT).expect("grant");
            for &(_, i) in &intents[..n] {
                let c = r.delegate(svc_agent, i, svc_to_client, Rights::EXECUTE).expect("delegate intent");
                let mem = SharedMemory::new(4).expect("selftest: shared memory");
                conns.push(bus.connect(r, who, c, Arc::new(mem), 4).expect("connect"));
            }
        }
        (verifier, rogue, cap.handle(), conns)
    });
    drop(bus);
    let rogue_conn = conns.pop().expect("rogue connection");
    let ak = attest::with(|a| a.ak_public().clone()).expect("attestor");
    Clients { verifier, rogue, handle, conns, rogue_conn, ak }
}

/// Send a message built by `build` on `conn`; the reply.
fn call(
    conn: &mut Connection,
    build: impl FnOnce(popcorn_bus::MessageWriter<'_>) -> popcorn_bus::MessageWriter<'_>,
) -> i64 {
    {
        let bus = ipc::BUS.lock();
        let n = build(conn.writer(0)).finish().expect("message");
        with_registry(|r| bus.invoke(r, conn, 0, n, 1)).expect("invoke");
    }
    attest::kick();
    let deadline = platform::now_ns() + 30 * SECOND;
    let mut reply = None;
    sched::wait_until(|| {
        reply = conn.reap().expect("reap");
        reply.is_some() || platform::now_ns() > deadline
    });
    reply.expect("selftest: attest intent not answered").result
}

fn audited(agent: AgentId, kind: AuditKind) -> usize {
    with_registry(|r| r.agent(agent).map_or(0, |a| a.audit().count(kind)))
}

fn wait_for(what: &str, secs: u64, mut done: impl FnMut() -> bool) {
    let deadline = platform::now_ns() + secs * SECOND;
    let mut ok = false;
    sched::wait_until(|| {
        ok = done();
        ok || platform::now_ns() > deadline
    });
    assert!(ok, "selftest: timed out waiting for {what}");
}

fn nonce() -> [u8; 32] {
    attest::with(|a| {
        let mut n = [0u8; 32];
        a.random(&mut n);
        n
    })
    .expect("attestor")
}

/// 1. Quotes over the bus.
fn quotes(run: u32, c: &mut Clients) {
    let h = c.handle;
    let n = nonce();
    let serial = call(&mut c.conns[0], |w| w.u64("cap", h).bytes("nonce", &n));
    assert!(serial > 0, "selftest: attest.quote -> {serial}");
    let q = attest::take_quote(c.verifier, serial as u64).expect("selftest: quote not in the outbox");
    assert!(attest::take_quote(c.verifier, serial as u64).is_none(), "selftest: a quote handed out twice");
    // Independent verification: signature, nonce, then the PCRs replayed
    // from the live measurement log.
    let got = quote::verify(&q.quote, &q.sig[..], &c.ak, &n).expect("selftest: quote does not verify");
    attest::with(|a| got.check_log(a.log())).expect("attestor").expect("selftest: PCRs do not replay");
    assert!(got.session.is_none() && got.kem.is_none());
    let sec = got.security;
    assert!(sec.has(flag::IOMMU_ENFORCING | flag::KERNEL_WX | flag::NX | flag::FRAMEKERNEL | flag::ENCLAVE_KERNEL));
    assert_eq!(sec.wx_violations, 0, "selftest: W+X kernel mappings");
    let sig = &q.sig[..];
    let verify = |c: &mut Clients, nonce: &[u8; 32], quote: &[u8]| {
        call(&mut c.conns[1], |w| w.u64("cap", h).bytes("nonce", nonce).bytes("quote", quote).bytes("sig", sig))
    };
    assert_eq!(verify(c, &n, &q.quote), 0, "selftest: attest.verify of a genuine quote");
    let mut tampered = q.quote.clone();
    tampered[100] ^= 1; // a PCR value
    assert_eq!(verify(c, &n, &tampered), -74, "selftest: tampered quote");
    let mut other = n;
    other[31] ^= 0x80;
    assert_eq!(verify(c, &other, &q.quote), -116, "selftest: quote for another nonce");
    let denied = audited(c.rogue, AuditKind::AttestDenied);
    let r = call(&mut c.rogue_conn, |w| w.u64("cap", 1).bytes("nonce", &n));
    assert_eq!(r, -13, "selftest: rogue attest.quote");
    assert_eq!(audited(c.rogue, AuditKind::AttestDenied), denied + 1);
    if run == 1 {
        let pcr = |i: usize| {
            let v = got.pcrs[i];
            alloc::format!("{:02x}{:02x}{:02x}{:02x}", v[0], v[1], v[2], v[3])
        };
        kprintln!(
            "selftest: attest quote #{} ({} bytes, ML-DSA-65 {} bytes) verified independently: nonce, AK, PCR 8 {} / 9 {} / 10 {} / 11 {} replayed from {} log events; iommu {}, kernel W^X {} leaves / 0 violations",
            serial,
            q.quote.len(),
            sig.len(),
            pcr(0),
            pcr(1),
            pcr(2),
            pcr(3),
            got.log_len,
            sec.iommu.name(),
            sec.wx_pages,
        );
        kprintln!(
            "selftest: attest.verify: genuine 0, tampered -74 (EBADMSG), wrong nonce -116 (ESTALE); rogue without capability -13 (AttestDenied audited)"
        );
    }
}

/// 2. Signed input through `attest.hid_batch`.
fn input(run: u32, c: &mut Clients) {
    let owner = c.verifier.get();
    let (id, _pk) = attest::with(|a| a.seal(owner, 0, [0x11; 32])).expect("attestor").expect("selftest: seal");
    wait_for("simulated input", 10, || attest::with(|a| a.hid_pending(id) >= 8).unwrap_or(false));
    let (batch, sig) = attest::with(|a| a.hid_batch(id, owner, 64)).expect("attestor").expect("selftest: batch");
    let b = Batch::decode(&batch).expect("selftest: batch decode");
    assert!(b.events.windows(2).all(|w| w[0].tsc <= w[1].tsc), "selftest: TSC went backwards");
    let h = c.handle;
    let n = call(&mut c.conns[2], |w| w.u64("cap", h).u64("session", id).bytes("batch", &batch).bytes("sig", &sig[..]));
    assert_eq!(n, b.events.len() as i64, "selftest: attest.hid_batch");
    let mut forged = batch.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let r =
        call(&mut c.conns[2], |w| w.u64("cap", h).u64("session", id).bytes("batch", &forged).bytes("sig", &sig[..]));
    assert_eq!(r, -74, "selftest: forged input batch");
    assert!(attest::with(|a| a.unseal(id)).expect("attestor"));
    if run == 1 {
        kprintln!(
            "selftest: attest input: {} TSC-stamped events (keyboard/mouse/controller) in a signed batch -> attest.hid_batch {}; one bit changed -> -74",
            b.events.len(),
            n
        );
    }
}

/// 3. The sealed game and the intruder, from Ring 3.
fn enclave(run: u32) {
    let me = linux::agent().expect("personality");
    let s0 = linux::snapshot().expect("personality").stats;
    let (denied0, spoof0) = (audited(me, AuditKind::EnclaveDenied), audited(me, AuditKind::HidSpoofDenied));
    let start = platform::now_ns();
    let pid = linux::spawn("/bin/lxtest", &["lxtest", "enclave"], ENV, Rights::READ | Rights::WRITE)
        .expect("selftest: spawn lxtest enclave");
    let status = linux::wait(pid);
    crate::selftest::wait_threads_gone();
    assert_eq!(status, Some(ExitStatus::Code(0)), "selftest: lxtest enclave run {run}");
    let s1 = linux::snapshot().expect("personality").stats;
    let (denied, spoof) =
        (audited(me, AuditKind::EnclaveDenied) - denied0, audited(me, AuditKind::HidSpoofDenied) - spoof0);
    assert_eq!(s1.enclaves_sealed - s0.enclaves_sealed, 1);
    // mem (read), mem (write), maps, environ.
    assert_eq!((s1.enclave_denied - s0.enclave_denied, denied), (4, 4), "selftest: enclave refusals");
    // The intruder's injection and the game's own attempt.
    assert_eq!((s1.hid_spoof_denied - s0.hid_spoof_denied, spoof), (2, 2), "selftest: input injection refusals");
    assert_eq!(attest::with(|a| a.sessions()), Some(0), "selftest: session outlived its process");
    kprintln!(
        "selftest: attest run {}: sealed Ring-3 game verified its quote + signed input; intruder blocked {} times (EnclaveDenied) + {} injections (HidSpoofDenied), all audited; {} ms",
        run,
        denied,
        spoof,
        (platform::now_ns() - start) / 1_000_000
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    agents: usize,
    caps: (usize, usize, usize),
    sched_threads: usize,
    log: usize,
    sessions: usize,
    outbox: usize,
    residue: (usize, usize, usize),
}

fn usage(c: &Clients) -> Usage {
    {
        let mut st = STORAGE.lock();
        let fs = st.volume.as_mut().expect("selftest: volume").fs();
        fs.gc().expect("selftest: gc");
        fs.drop_caches();
    }
    sched::reap();
    let (log, sessions) = attest::with(|a| (a.log().len(), a.sessions())).expect("attestor");
    let census = mem::census();
    let h = popcorn_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let (init, me) = (ipc::init_agent(), linux::agent().expect("personality"));
    let (agents, caps) = with_registry(|r| {
        let n = |a: AgentId| r.agent(a).map_or(0, |a| r.caps().len(a.caps()));
        (r.agents().count(), (n(init), n(me), n(c.verifier)))
    });
    Usage {
        owned_frames: census.owned,
        page_tables: census.page_tables,
        heap_blocks: h.allocs - h.frees,
        agents,
        caps,
        sched_threads: sched::live_threads(),
        log,
        sessions,
        outbox: attest::outbox_len(),
        residue: linux::snapshot().expect("personality").residue,
    }
}

fn run_once(run: u32, c: &mut Clients) {
    quotes(run, c);
    input(run, c);
    enclave(run);
}

/// Boot-time self-test entry.
pub fn run() {
    assert!(attest::running(), "selftest: attestation not running");
    assert!(linux::agent().is_some(), "selftest: no Linux personality");
    let (sec, kernel, sec_pcr, programs) = attest::with(|a| {
        let b = a.bank();
        (a.security(), b.read(PCR_KERNEL), b.read(PCR_SECURITY), b.read(PCR_PROGRAMS))
    })
    .expect("attestor");
    assert!(sec.has(flag::IOMMU_ENFORCING), "selftest: IOMMU not measured as enforcing");
    assert!(sec.has(flag::KERNEL_WX) && sec.wx_violations == 0 && sec.wx_pages > 0, "selftest: kernel W^X");
    assert!(kernel != [0; 32] && sec_pcr != [0; 32] && programs == [0; 32]);
    let key = attest::key_source();
    assert_eq!(
        sec.has(flag::KEY_EPHEMERAL),
        key == attest::KeySource::Ephemeral,
        "selftest: measured key source differs from the machine key's"
    );
    kprintln!(
        "selftest: attest boot measurements: kernel image (PCR 8), invariants (PCR 10), AK + key source {:?} (PCR 11); no program yet (PCR 9 zero)",
        key
    );
    let mut c = clients();
    run_once(1, &mut c);
    run_once(2, &mut c);
    let mut first = usage(&c);
    run_once(3, &mut c);
    let mut second = usage(&c);
    let mut later = 3;
    if second != first {
        kprintln!(
            "selftest: attest run 3 changed a count (heap blocks {} -> {}): one more run",
            first.heap_blocks,
            second.heap_blocks
        );
        first = second;
        run_once(4, &mut c);
        second = usage(&c);
        later = 4;
    }
    assert_eq!((second.sessions, second.outbox), (0, 0), "selftest: attestation residue");
    assert_eq!(second.residue, (0, 0, 0), "selftest: personality residue");
    kprintln!(
        "selftest: attest teardown (run {later}): frames owned {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, caps (init, linux, verifier) {:?} -> {:?}, kernel threads {} -> {}, log events {} -> {}, sessions 0, outbox 0",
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
        first.log,
        second.log,
    );
    assert_eq!(first, second, "selftest: resources leaked between runs");
    kprintln!("selftest: attest a later run left every count as the one before: zero leaks");
    kprintln!("selftest: attest OK");
}
