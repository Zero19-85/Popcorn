//! AI memory + scheduling self-test (feature `selftest-kv`): the KV-cache
//! page pool on real tiers (VRAM window in the GPU's IOMMU domain, DDR,
//! NVMe namespace 3), the gaming pressure governor, gaming cores and the
//! unified accelerator scheduler, under VT-d or AMD-Vi.
//!
//! Each run:
//! 1. Agent `llm` (budgets: VRAM, RAM, accelerator time) gets a KV pool and
//!    allocates six 1 MiB caches in VRAM, fills them, and computes a GEMV
//!    over each on the simulated NPU (one also on the CPU engine: same
//!    result); an infeasible deadline and a capability-less submit are
//!    refused and audited.
//! 2. Background `llm` threads run: four bursty spinners (one pinned to a
//!    CPU the game will get) and a decoder that keeps
//!    reading every cache (`kv::read_wait`: it waits while one is evicted).
//! 3. Ring 3 runs `/bin/lxtest game 600` (DRM master, three full-screen
//!    buffers, render + logic threads). The governor sees the master: VRAM ->
//!    DDR -> NVMe in one pass, gaming cores reserved for the game's agent.
//!    Background threads must never run on them.
//! 4. The game exits: cores released, caches restored VRAM-first, every
//!    page from NVMe BLAKE3-verified; patterns and NPU results must be
//!    identical (lossless) and the decoder must have seen no wrong data.
//! 5. `kv.*` intents over the bus: a READ-only monitor reads status but
//!    cannot evict; `llm` evicts a cache to NVMe, the extent is corrupted
//!    behind the pool's back, and `kv.restore` answers -EBADMSG (audited
//!    `KvCorrupt`) while the agent lives on.
//! 6. The pool is destroyed.
//!
//! Run 3 must leave every count as run 2 (frames, page tables, heap,
//! agents, capabilities, threads, NVMe and GPU DMA mappings, KV windows,
//! budgets, accelerator queues, gaming reservation).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use popcorn_agent::sched::{self, Placement, Process, Tid};
use popcorn_agent::{AgentId, AuditKind, Budget, Resource, with_registry};
use popcorn_bus::Connection;
use popcorn_cap::{CapId, Rights};
use popcorn_frame::mem;
use popcorn_frame::shm::SharedMemory;
use popcorn_gpu::kms::GpuDevice;
use popcorn_kv::{AllocId, PoolId, Tier};
use popcorn_linux_abi::{BlockLanes, BlockOp, BlockOpKind, ExitStatus};
use popcorn_npu::{AccelError, DeviceKind, Finished, JobId, Op, Operands, Request};

use crate::accel::{self, ACCEL};
use crate::gpu::GPU;
use crate::kv::{self, KV, KvMem};
use crate::storage::STORAGE;
use crate::{ipc, kprintln, linux, platform};

const ENV: &[&str] = &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"];
/// Caches and their size.
const CACHES: usize = 6;
const PAGES: usize = 256;
const BYTES: u64 = (PAGES * 4096) as u64;
const WORDS: usize = PAGES * 512;
/// GEMV shape over one cache: 1024 x 1024 int8.
const ROWS: u32 = 1024;
const COLS: u32 = 1024;
const GAME_MS: &str = "600";
const SECOND: u64 = 1_000_000_000;

static STOP: AtomicBool = AtomicBool::new(false);
static SPINS: AtomicU64 = AtomicU64::new(0);
static READS: AtomicU64 = AtomicU64::new(0);
static WAITS: AtomicU64 = AtomicU64::new(0);
static BAD: AtomicU64 = AtomicU64::new(0);
static ERRORS: AtomicU64 = AtomicU64::new(0);
static JOBS: AtomicU64 = AtomicU64::new(0);

fn pattern(run: u32, cache: usize, word: usize) -> u64 {
    let mut z = (u64::from(run) << 40) ^ ((cache as u64) << 32) ^ word as u64 ^ 0x9E37_79B9_7F4A_7C15;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The persistent clients (bus connections have no teardown, so they are
/// made once and reused by every run).
struct Clients {
    llm: AgentId,
    to_llm: CapId,
    ops: AgentId,
    to_ops: CapId,
    /// `llm`'s accelerator capability.
    accel: CapId,
    /// `llm`: [status, evict, restore]; `ops`: [status, evict].
    llm_conns: Vec<Connection>,
    ops_conns: Vec<Connection>,
}

fn clients() -> Clients {
    let caps = ipc::boot_caps().expect("selftest: boot caps");
    let (svc_agent, svc_to, svc_intents) = {
        let g = KV.lock();
        let svc = &g.as_ref().expect("selftest: kv not running").service;
        (svc.agent, svc.to_agent, svc.intents)
    };
    let budget =
        Budget::new(0, 0, 64 << 20, 0).with(Resource::VramBytes, 24 << 20).with(Resource::AccelMicros, 1 << 40);
    let mut bus = ipc::BUS.lock();
    let (llm, to_llm, ops, to_ops, llm_conns, ops_conns) = with_registry(|r| {
        let auth = r.agent(caps.init).expect("init").self_cap();
        let (llm, to_llm) = r.spawn(caps.init, auth, "llm", budget, Rights::READ).expect("spawn llm");
        let (ops, to_ops) = r.spawn(caps.init, auth, "ops", Budget::ZERO, Rights::READ).expect("spawn ops");
        // init hands the kv service a GRANT capability naming each client;
        // the service delegates EXECUTE on its intents through it.
        let mut conns = |who: AgentId, to: CapId, n: usize| -> Vec<Connection> {
            let svc_to_client = r.delegate(caps.init, to, svc_to, Rights::GRANT).expect("grant");
            svc_intents[..n]
                .iter()
                .map(|&(_, i)| {
                    let c = r.delegate(svc_agent, i, svc_to_client, Rights::EXECUTE).expect("delegate intent");
                    let mem = SharedMemory::new(1).expect("selftest: shared memory");
                    bus.connect(r, who, c, Arc::new(mem), 4).expect("connect")
                })
                .collect()
        };
        let llm_conns = conns(llm, to_llm, 3);
        let ops_conns = conns(ops, to_ops, 2);
        (llm, to_llm, ops, to_ops, llm_conns, ops_conns)
    });
    drop(bus);
    let accel = accel::grant(to_llm, Rights::READ | Rights::EXECUTE).expect("selftest: accel grant");
    Clients { llm, to_llm, ops, to_ops, accel, llm_conns, ops_conns }
}

/// `kv.*` call from a persistent connection; the reply.
fn call(conn: &mut Connection, handle: u64, alloc: u64, tier: u64) -> i64 {
    {
        let bus = ipc::BUS.lock();
        let n = conn.writer(0).u64("pool", handle).u64("alloc", alloc).u64("tier", tier).finish().expect("message");
        with_registry(|r| bus.invoke(r, conn, 0, n, 1)).expect("invoke");
    }
    kv::kick();
    let deadline = platform::now_ns() + 5 * SECOND;
    let mut reply = None;
    sched::wait_until(|| {
        reply = conn.reap().expect("reap");
        reply.is_some() || platform::now_ns() > deadline
    });
    reply.expect("selftest: kv intent not answered").result
}

fn audited(agent: AgentId, kind: AuditKind, since: u64) -> usize {
    with_registry(|r| {
        r.agent(agent).map_or(0, |a| a.audit().iter().filter(|e| e.seq() >= since && e.kind() == kind).count())
    })
}

fn audit_head(agent: AgentId) -> u64 {
    with_registry(|r| r.agent(agent).map_or(0, |a| a.audit().total()))
}

/// Wait in the home context until `done` (or panic after `secs`).
fn wait_for(what: &str, secs: u64, mut done: impl FnMut() -> bool) {
    let deadline = platform::now_ns() + secs * SECOND;
    let mut ok = false;
    sched::wait_until(|| {
        ok = done();
        ok || platform::now_ns() > deadline
    });
    assert!(ok, "selftest: timed out waiting for {what}");
}

fn read_now(pool: PoolId, id: AllocId, word: usize, out: &mut [u64]) {
    KV.lock().as_mut().expect("kv").mgr.read_words(pool, id, word, out).expect("selftest: read");
}

fn job(llm: AgentId, cap: CapId, op: Op, a: KvMem, b: &KvMem, device: DeviceKind, slack_us: u64) -> (KvMem, JobId) {
    let out = KvMem(SharedMemory::new(1).expect("selftest: out"));
    let req = Request {
        op,
        operands: Operands { a: Some(a), b: Some(b.clone()), out: Some(out.clone()) },
        deadline_us: platform::now_ns() / 1000 + slack_us,
        best_effort: false,
        device: Some(device),
    };
    (out, accel::submit(llm, cap, req).expect("selftest: accel submit"))
}

fn finished(llm: AgentId, j: JobId) -> Finished {
    let mut f = None;
    wait_for("an accelerator job", 5, || {
        f = ACCEL.lock().as_mut().and_then(|a| a.unified.take(llm, j).ok());
        f.is_some()
    });
    f.expect("finished")
}

/// GEMV over every cache on the NPU: the result sums.
fn npu_sums(c: &Clients, cap: CapId, ids: &[AllocId], x: &KvMem) -> Vec<u64> {
    let gemv = Op::Gemv { rows: ROWS, cols: COLS };
    let jobs: Vec<(AllocId, KvMem, JobId)> = ids
        .iter()
        .map(|&id| {
            let w = kv::pin(c.llm, cap, id).expect("selftest: pin");
            let (out, j) = job(c.llm, c.accel, gemv, w, x, DeviceKind::Npu, 2 * SECOND / 1000);
            (id, out, j)
        })
        .collect();
    jobs.iter()
        .map(|(id, _out, j)| {
            let f = finished(c.llm, *j);
            kv::unpin(c.llm, cap, *id).expect("selftest: unpin");
            assert_eq!(f.device, DeviceKind::Npu);
            f.result.expect("selftest: NPU job failed")
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    agents: usize,
    caps: (usize, usize, usize),
    sched_threads: usize,
    nvme_mappings: usize,
    lane_attached: (usize, usize),
    gpu_mapped_pages: usize,
    gpu_window_pages: usize,
    kms: (usize, usize),
    kv_counts: (usize, usize),
    kv_bytes: (u64, u64, u64),
    llm_used: (u64, u64),
    accel: (usize, usize, usize),
    reserved: u64,
    residue: (usize, usize, usize),
}

fn usage(c: &Clients) -> Usage {
    let (nvme_mappings, lane_attached) = {
        let mut st = STORAGE.lock();
        if let Some(vol) = st.volume.as_mut() {
            let fs = vol.fs();
            fs.gc().expect("selftest: gc");
            fs.drop_caches();
        }
        let lanes = st.lanes.as_ref().expect("selftest: no lane namespace");
        let cold = st.kv_cold.as_ref().expect("selftest: no kv namespace");
        (lanes.nvme().domain_mappings(), (lanes.attached(), cold.attached()))
    };
    let (gpu_mapped_pages, gpu_window_pages, kms) = {
        let g = GPU.lock();
        let k = g.kms.as_ref().expect("selftest: no GPU");
        (k.device().mapped_pages(), k.device().window_pages(), (k.stats().clients, k.stats().buffers))
    };
    let (kv_counts, kv_bytes) = {
        let mut g = KV.lock();
        let k = g.as_mut().expect("kv");
        k.events.clear();
        (k.mgr.counts(), k.mgr.usage())
    };
    let a = accel::stats().expect("accel");
    sched::reap();
    let census = mem::census();
    let h = popcorn_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let init = ipc::init_agent();
    let (agents, caps, llm_used) = with_registry(|r| {
        let n = |a: AgentId| r.agent(a).map_or(0, |a| r.caps().len(a.caps()));
        let b = r.agent(c.llm).expect("llm").budget();
        (
            r.agents().count(),
            (n(init), n(c.llm), n(c.ops)),
            (b.used(Resource::VramBytes), b.used(Resource::MemoryBytes)),
        )
    });
    Usage {
        owned_frames: census.owned,
        page_tables: census.page_tables,
        heap_blocks: h.allocs - h.frees,
        agents,
        caps,
        sched_threads: sched::live_threads(),
        nvme_mappings,
        lane_attached,
        gpu_mapped_pages,
        gpu_window_pages,
        kms,
        kv_counts,
        kv_bytes,
        llm_used,
        accel: (a.1, a.2, a.3),
        reserved: sched::gaming_stats().reserved.0,
        residue: linux::snapshot().expect("personality").residue,
    }
}

/// Start the background threads: three floating spinners, one spinner
/// pinned to the first CPU the gaming plan reserves (it must be moved off
/// while the game runs and come back after), and the decoder. Returns
/// their count and the pinned spinner with its CPU.
fn spawn_workers(c: &Clients, cap: CapId, ids: &[AllocId], run: u32) -> (usize, Tid, usize) {
    STOP.store(false, Ordering::Release);
    for s in [&SPINS, &READS, &WAITS, &BAD, &ERRORS, &JOBS] {
        s.store(0, Ordering::Relaxed);
    }
    let mut p = Process::kernel("llm");
    let home = kv::plan_gaming_cores().and_then(|r| r.cpus.iter().next()).expect("selftest: gaming plan");
    let mut pinned = Tid(0);
    for i in 0..4 {
        let placement = if i == 3 { Placement::Pinned(home) } else { Placement::Any };
        let t = p
            .spawn_on("llm-bg", Some(c.llm), placement, move || {
                let mut x = i as u64;
                while !STOP.load(Ordering::Acquire) {
                    for _ in 0..20_000 {
                        x = core::hint::black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1));
                    }
                    SPINS.fetch_add(1, Ordering::Relaxed);
                    // Bursty (kernel threads are cooperative: a thread that only
                    // yielded would starve its CPU's home context).
                    sched::block(Some(platform::now_ns() + 1_000_000));
                }
            })
            .expect("selftest: spawn spinner");
        if i == 3 {
            pinned = t;
        }
    }
    let (llm, accel_cap, ids) = (c.llm, c.accel, ids.to_vec());
    p.spawn_on("llm-decode", Some(llm), Placement::Any, move || {
        // Its own small weights (not a cache, so nothing stays pinned): a
        // 256 x 256 GEMV on the NPU every 8 reads, through `accel::wait`.
        let shm = |pages| KvMem(SharedMemory::new(pages).expect("selftest: decoder memory"));
        let (w, x, y) = (shm(16), shm(1), shm(1));
        for (j, v) in w.0.words().iter().chain(x.0.words()).enumerate() {
            v.store(pattern(run, 77, j), Ordering::Relaxed);
        }
        let mut expect = None;
        let mut i = 0;
        while !STOP.load(Ordering::Acquire) {
            if i % 8 == 7 {
                let req = Request {
                    op: Op::Gemv { rows: 256, cols: 256 },
                    operands: Operands { a: Some(w.clone()), b: Some(x.clone()), out: Some(y.clone()) },
                    deadline_us: platform::now_ns() / 1000 + 100_000,
                    best_effort: true,
                    device: Some(DeviceKind::Npu),
                };
                let r = accel::submit(llm, accel_cap, req)
                    .and_then(|j| accel::wait(llm, accel_cap, j, platform::now_ns() + 5 * SECOND))
                    .and_then(|f| f.result);
                match (r, expect) {
                    (Ok(v), None) => expect = Some(v),
                    (Ok(v), Some(e)) if v == e => {}
                    _ => {
                        BAD.fetch_add(1, Ordering::Relaxed);
                    }
                }
                JOBS.fetch_add(1, Ordering::Relaxed);
            }
            let k = i % ids.len();
            i += 1;
            let mut w = [0u64; 8];
            match kv::read_wait(llm, cap, ids[k], 0, &mut w, platform::now_ns() + 10 * SECOND) {
                Ok(waits) => {
                    READS.fetch_add(1, Ordering::Relaxed);
                    WAITS.fetch_add(waits, Ordering::Relaxed);
                    if w.iter().enumerate().any(|(j, &v)| v != pattern(run, k, j)) {
                        BAD.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    ERRORS.fetch_add(1, Ordering::Relaxed);
                }
            }
            sched::block(Some(platform::now_ns() + 1_000_000));
        }
    })
    .expect("selftest: spawn decoder");
    (5, pinned, home)
}

/// Flip one bit of `page` of an allocation's NVMe copy, behind the pool's back.
fn corrupt(at: u64, page: u64) {
    let mut st = STORAGE.lock();
    let cold = st.kv_cold.as_mut().expect("kv namespace");
    let buf = SharedMemory::new(1).expect("selftest: buffer");
    let token = cold.attach(&buf).expect("selftest: attach");
    let dev = at + page * 4096;
    let rd = BlockOp { kind: BlockOpKind::Read, offset: 0, bytes: 4096, dev };
    assert!(cold.run(token, &[rd]).iter().all(|&r| r >= 0), "selftest: read cold page");
    buf.words()[17].fetch_xor(1 << 9, Ordering::Relaxed);
    let wr = BlockOp { kind: BlockOpKind::Write, offset: 0, bytes: 4096, dev };
    let fl = BlockOp { kind: BlockOpKind::Flush, offset: 0, bytes: 0, dev: 0 };
    assert!(cold.run(token, &[wr, fl]).iter().all(|&r| r >= 0), "selftest: write cold page");
    cold.detach(token);
}

fn run_once(run: u32, c: &mut Clients) {
    let start = platform::now_ns();
    let base_threads = sched::live_threads();
    let rw = Rights::READ | Rights::WRITE;

    // 1. Pool, caches in VRAM, NPU/CPU baselines.
    let (pool, cap) = kv::create_pool(c.llm, c.to_llm).expect("selftest: create pool");
    let ops_cap = kv::grant_pool(pool, c.to_ops, Rights::READ).expect("selftest: grant monitor");
    let ids: Vec<AllocId> =
        (0..CACHES).map(|_| kv::alloc(c.llm, cap, PAGES, Tier::Hot).expect("selftest: alloc")).collect();
    let mut chunk = alloc::vec![0u64; 4096];
    for (k, &id) in ids.iter().enumerate() {
        for base in (0..WORDS).step_by(chunk.len()) {
            for (j, w) in chunk.iter_mut().enumerate() {
                *w = pattern(run, k, base + j);
            }
            kv::write_words(c.llm, cap, id, base, &chunk).expect("selftest: fill");
        }
    }
    drop(chunk);
    let u = kv::usage().expect("kv");
    assert_eq!(u.counts, (1, CACHES), "selftest: pool / caches");
    assert_eq!(u.bytes, (CACHES as u64 * BYTES, 0, 0), "selftest: caches not in VRAM");
    let window_pages = GPU.lock().kms.as_ref().map_or(0, |k| k.device().window_pages());
    assert_eq!(window_pages, CACHES * PAGES, "selftest: VRAM window pages");

    let x = KvMem(SharedMemory::new(1).expect("selftest: x"));
    for (j, w) in x.0.words().iter().take(COLS as usize / 8).enumerate() {
        w.store(pattern(run, 99, j), Ordering::Relaxed);
    }
    let acc0 = audit_head(c.llm);
    let t_npu = platform::now_ns();
    let baseline = npu_sums(c, cap, &ids, &x);
    let npu_ms = (platform::now_ns() - t_npu) / 1_000_000;
    // The same GEMV on the CPU engine must agree bit for bit.
    let w0 = kv::pin(c.llm, cap, ids[0]).expect("pin");
    let (npu_out, j_npu) =
        job(c.llm, c.accel, Op::Gemv { rows: ROWS, cols: COLS }, w0.clone(), &x, DeviceKind::Npu, SECOND / 1000);
    let (cpu_out, j_cpu) =
        job(c.llm, c.accel, Op::Gemv { rows: ROWS, cols: COLS }, w0, &x, DeviceKind::Cpu, SECOND / 1000);
    let (f_npu, f_cpu) = (finished(c.llm, j_npu), finished(c.llm, j_cpu));
    kv::unpin(c.llm, cap, ids[0]).expect("unpin");
    assert_eq!(f_cpu.device, DeviceKind::Cpu);
    assert_eq!(f_npu.result, f_cpu.result, "selftest: NPU and CPU disagree");
    assert_eq!(f_npu.result, Ok(baseline[0]));
    assert!(
        (0..ROWS as usize).all(|r| popcorn_npu::out_i32(&npu_out, r) == popcorn_npu::out_i32(&cpu_out, r)),
        "selftest: NPU/CPU outputs differ"
    );
    // A deadline nobody can meet, and a submit without a capability.
    let w0 = kv::pin(c.llm, cap, ids[0]).expect("pin");
    let tight = Request {
        op: Op::Gemv { rows: ROWS, cols: COLS },
        operands: Operands { a: Some(w0), b: Some(x.clone()), out: Some(npu_out.clone()) },
        deadline_us: platform::now_ns() / 1000 + 5,
        best_effort: false,
        device: None,
    };
    let refused = accel::submit(c.llm, c.accel, tight.clone());
    assert!(
        matches!(refused, Err(AccelError::Infeasible { .. })),
        "selftest: infeasible deadline admitted: {refused:?}"
    );
    let ops0 = audit_head(c.ops);
    assert!(accel::submit(c.ops, ops_cap, tight).is_err(), "selftest: submit without an accelerator capability");
    kv::unpin(c.llm, cap, ids[0]).expect("unpin");
    assert_eq!(audited(c.ops, AuditKind::AccelDenied, ops0), 1);
    let submitted = audited(c.llm, AuditKind::AccelSubmitted, acc0);
    assert_eq!(submitted, CACHES + 2);
    assert_eq!(audited(c.llm, AuditKind::AccelDenied, acc0), 1);
    if run == 1 {
        let (s, ..) = accel::stats().expect("accel");
        kprintln!(
            "selftest: kv pool: agent llm, {} x {} KiB caches in the VRAM window ({} pages mapped rw- into the GPU's IOMMU domain), filled",
            CACHES,
            BYTES >> 10,
            window_pages
        );
        kprintln!(
            "selftest: kv accel: {} GEMV {}x{} int8 on the NPU in {} ms (EDF, deadline-admitted, {} us accelerator time charged); NPU == CPU engine bit for bit; infeasible deadline refused, capability-less submit refused (both audited); {} met / {} missed",
            CACHES,
            ROWS,
            COLS,
            npu_ms,
            s.charged_us,
            s.met,
            s.missed
        );
    }

    // 2. Background AI threads (governor decisions counted from here).
    KV.lock().as_mut().expect("kv").events.clear();
    let (workers, pinned, pinned_home) = spawn_workers(c, cap, &ids, run);
    let g0 = sched::gaming_stats();
    let s0 = kv::usage().expect("kv").stats;
    wait_for("the decoder", 5, || READS.load(Ordering::Relaxed) >= CACHES as u64);

    // 3. The game.
    let t_game = platform::now_ns();
    let pid = linux::spawn("/bin/lxtest", &["lxtest", "game", GAME_MS], ENV, rw).expect("selftest: spawn lxtest game");
    assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: lxtest game run {run}");
    let game_ms = (platform::now_ns() - t_game) / 1_000_000;
    wait_for("game threads to go", 5, || sched::live_threads() == base_threads + workers);
    let g1 = sched::gaming_stats();

    // 4. Pressure gone: cores released, caches back in VRAM.
    wait_for("the caches to come back to VRAM", 10, || {
        kv::usage().is_some_and(|u| u.bytes == (CACHES as u64 * BYTES, 0, 0))
            && sched::gaming_stats().reserved.is_empty()
    });
    let s1 = kv::usage().expect("kv").stats;
    let back = sched::thread(pinned).map(|t| t.placement);
    assert_eq!(back, Some(Placement::Pinned(pinned_home)), "selftest: pinned background thread not put back");
    let events = KV.lock().as_ref().expect("kv").events.clone();
    STOP.store(true, Ordering::Release);
    wait_for("the AI threads to stop", 15, || sched::live_threads() == base_threads);

    let fg: Vec<_> = events.iter().filter(|e| e.foreground.is_some()).collect();
    let first = fg.first().expect("selftest: the governor never saw the game");
    let evicted_vram: u64 =
        fg.iter().map(|e| e.rebalance.bytes(Tier::Hot, Tier::Warm) + e.rebalance.bytes(Tier::Hot, Tier::Cold)).sum();
    let to_nvme: u64 =
        fg.iter().map(|e| e.rebalance.bytes(Tier::Warm, Tier::Cold) + e.rebalance.bytes(Tier::Hot, Tier::Cold)).sum();
    assert_eq!(evicted_vram, CACHES as u64 * BYTES, "selftest: VRAM not vacated for the game");
    assert!(
        to_nvme >= (CACHES as u64 * BYTES).saturating_sub(kv::WARM_FOREGROUND_BYTES),
        "selftest: DDR overflow not on NVMe"
    );
    assert!(
        fg.iter().all(|e| e.rebalance.failed.is_empty() && e.rebalance.lost.is_empty()),
        "selftest: eviction failures"
    );
    let restored: u64 = events
        .iter()
        .filter(|e| e.foreground.is_none())
        .map(|e| {
            let r = &e.rebalance;
            r.bytes(Tier::Warm, Tier::Hot) + r.bytes(Tier::Cold, Tier::Hot) + r.bytes(Tier::Cold, Tier::Warm)
        })
        .sum();
    assert!(restored >= CACHES as u64 * BYTES, "selftest: not restored");
    assert!(!first.reserved.is_empty(), "selftest: no gaming cores for the game");
    assert_eq!(g1.bg_reserved, 0, "selftest: background threads ran on gaming cores");
    let (fg_in, fg_out) = (g1.fg_reserved - g0.fg_reserved, g1.fg_open - g0.fg_open);
    assert!(fg_in > 0 && fg_in >= 9 * fg_out, "selftest: the game ran off its cores ({fg_in} in, {fg_out} out)");
    assert!(g1.migrations > g0.migrations, "selftest: the pinned background thread was not moved off");
    assert_eq!(g1.reservations, g0.reservations + 1);
    assert!(s1.verified_pages - s0.verified_pages >= to_nvme / 4096, "selftest: cold pages not verified");
    assert_eq!(s1.corrupt, s0.corrupt);
    assert_eq!(
        (BAD.load(Ordering::Relaxed), ERRORS.load(Ordering::Relaxed)),
        (0, 0),
        "selftest: the decoder saw bad data"
    );
    assert!(WAITS.load(Ordering::Relaxed) > 0, "selftest: the decoder never waited for an evicted cache");
    kprintln!(
        "selftest: kv game: {} ms, up to {} KiB of graphics buffers; VRAM -> DDR/NVMe {} KiB with the hot tier empty in {} us (pass {} us), DDR -> NVMe {} KiB, restored {} KiB ({} pages BLAKE3-verified); decoder {} reads, {} waits for evicted caches, {} NPU jobs meanwhile, never killed",
        game_ms,
        fg.iter().map(|e| e.graphics).max().unwrap_or(0) >> 10,
        evicted_vram >> 10,
        first.vacate_ns / 1000,
        first.total_ns / 1000,
        to_nvme >> 10,
        restored >> 10,
        s1.verified_pages - s0.verified_pages,
        READS.load(Ordering::Relaxed),
        WAITS.load(Ordering::Relaxed),
        JOBS.load(Ordering::Relaxed),
    );
    kprintln!(
        "selftest: kv gaming cores: {:#x} for the game's agent; {} migration(s) of background threads (one pinned to CPU {}, put back after), foreground slices {} reserved / {} open, background slices on reserved cores {}; {} spinner rounds; released",
        first.reserved.0,
        g1.migrations - g0.migrations,
        pinned_home,
        fg_in,
        fg_out,
        g1.bg_reserved,
        SPINS.load(Ordering::Relaxed),
    );

    // Lossless.
    let mut buf = alloc::vec![0u64; 4096];
    for (k, &id) in ids.iter().enumerate() {
        for base in (0..WORDS).step_by(buf.len()) {
            read_now(pool, id, base, &mut buf);
            assert!(
                buf.iter().enumerate().all(|(j, &v)| v == pattern(run, k, base + j)),
                "selftest: cache {k} changed"
            );
        }
    }
    drop(buf);
    assert_eq!(npu_sums(c, cap, &ids, &x), baseline, "selftest: NPU results changed");
    kprintln!(
        "selftest: kv restore: {} allocation(s) back in VRAM, every page BLAKE3-verified, patterns + NPU results identical",
        CACHES
    );

    // 5. Intents.
    let (h, oh) = (cap.handle(), ops_cap.handle());
    let ops1 = audit_head(c.ops);
    let llm1 = audit_head(c.llm);
    assert_eq!(call(&mut c.ops_conns[0], oh, 0, 0), (CACHES as u64 * BYTES) as i64, "selftest: kv.status");
    assert_eq!(call(&mut c.ops_conns[1], oh, 0, 2), -13, "selftest: READ-only kv.evict");
    assert_eq!(audited(c.ops, AuditKind::KvDenied, ops1), 1);
    let victim = ids[CACHES - 1];
    assert_eq!(call(&mut c.llm_conns[1], h, victim.0, 2), BYTES as i64, "selftest: kv.evict to NVMe");
    assert_eq!(call(&mut c.llm_conns[0], h, victim.0, 2), BYTES as i64);
    let (at, _) = KV.lock().as_ref().expect("kv").mgr.cold_extent(victim).expect("selftest: no extent");
    corrupt(at, 7);
    assert_eq!(call(&mut c.llm_conns[2], h, victim.0, 0), -74, "selftest: corrupted restore");
    assert_eq!(call(&mut c.llm_conns[0], h, victim.0, 3), BYTES as i64, "selftest: lost bytes");
    assert_eq!(
        (audited(c.llm, AuditKind::KvEvicted, llm1) >= 1, audited(c.llm, AuditKind::KvCorrupt, llm1)),
        (true, 1)
    );
    assert!(with_registry(|r| r.agent(c.llm).is_some()), "selftest: llm agent gone");
    // The other caches are untouched.
    let mut w = [0u64; 8];
    read_now(pool, ids[0], 0, &mut w);
    assert!(w.iter().enumerate().all(|(j, &v)| v == pattern(run, 0, j)));
    if run == 1 {
        kprintln!(
            "selftest: kv intents: kv.status by a READ-only monitor ok, its kv.evict -> -13 (KvDenied); llm kv.evict -> NVMe {} KiB; one bit flipped on NVMe: kv.restore of a corrupted NVMe copy -> -74 (KvCorrupt audited), agent llm alive",
            BYTES >> 10
        );
    }

    // 6. Teardown: the lost cache is freed like any other.
    kv::free(c.llm, cap, victim).expect("selftest: free a lost cache");
    assert_eq!(kv::destroy_pool(pool), CACHES - 1);
    assert_eq!(accel::cancel_agent(c.llm), 0, "selftest: accelerator jobs left");
    kprintln!(
        "selftest: kv run {}: pool + game + restore + intents in {} ms",
        run,
        (platform::now_ns() - start) / 1_000_000
    );
}

/// Boot-time self-test entry.
pub fn run() {
    assert!(linux::agent().is_some(), "selftest: no Linux personality");
    assert!(kv::running(), "selftest: kv not running (GPU + NVMe namespace 3 needed)");
    assert!(kv::plan_gaming_cores().is_some(), "selftest: no gaming core plan");
    let mut c = clients();
    run_once(1, &mut c);
    run_once(2, &mut c);
    let first = usage(&c);
    run_once(3, &mut c);
    let second = usage(&c);
    assert_eq!(second.kv_counts, (0, 0), "selftest: kv residue");
    assert_eq!((second.gpu_window_pages, second.kv_bytes, second.llm_used), (0, (0, 0, 0), (0, 0)));
    assert_eq!((second.kms, second.reserved, second.accel), ((0, 0), 0, (0, 0, 0)));
    kprintln!(
        "selftest: kv teardown: frames owned {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, caps (init, llm, ops) {:?} -> {:?}, NVMe domain pages {} -> {}, GPU DMA pages {} -> {}, KV windows {}, llm VRAM/RAM charged {:?}",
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
        first.nvme_mappings,
        second.nvme_mappings,
        first.gpu_mapped_pages,
        second.gpu_mapped_pages,
        second.gpu_window_pages,
        second.llm_used,
    );
    assert_eq!(first, second, "selftest: resources leaked between runs");
    kprintln!("selftest: kv third run left every count as the second: zero leaks");
    kprintln!("selftest: kv OK");
}
