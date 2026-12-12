//! AI memory: the KV-cache page pool ([`popcorn_kv`]) on real tiers, its
//! `kv.*` intents, and the **gaming pressure governor**.
//!
//! Tiers (see [`KernelTiers`]):
//! * hot = the pages mapped rw- into the boot GPU's IOMMU domain as a pinned
//!   window (`GpuDevice::map_window`, under `GPU`). QEMU's VirtIO-GPU has no
//!   VRAM, so the governor treats [`VRAM_BYTES`] as the device's memory and
//!   splits it between graphics buffers (dumb buffers) and KV caches;
//! * warm = the same pages, unmapped from the device (IOTLB invalidated);
//! * cold = an extent of NVMe namespace [`storage::KV_NSID`], written and read
//!   zero-copy through the direct path (pages mapped into the NVMe domain only
//!   for the transfer, under `STORAGE`), every page BLAKE3-verified on restore.
//!
//! The governor (kernel thread `kv-governor`, agent `kv`) wakes when a DRM
//! job changes the graphics memory claimed or the DRM master
//! ([`gpu_pressure`], called under `GPU`: atomics and a wake-up only) and
//! every [`PERIOD_NS`] to serve intents. A DRM master is a **foreground**
//! workload: the KV hot tier shrinks to nothing and the warm tier to
//! [`WARM_FOREGROUND_BYTES`] (VRAM -> DDR in one pass of unmaps, then the
//! DDR overflow -> NVMe), and half the CPUs of one L3 domain become gaming
//! cores for the master's agent (`sched::reserve_cores`). When the master
//! goes, the cores are released and the caches restored, most recently
//! used first. Agents are never killed: a read of an evicted allocation
//! waits ([`read_wait`]) until it is back.
//!
//! Lock order: `KV` (sleeping) before `GPU` or `STORAGE` (one at a time,
//! never both) and before the registry / `SCHED` spinlocks. Nothing takes
//! `KV` while holding `GPU`, `STORAGE`, `ACCEL` or a spinlock; `KV` and
//! `ACCEL` are never held together.

#![cfg_attr(not(feature = "selftest-kv"), allow(dead_code))] // agent API: first user is the kv self-test

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use popcorn_agent::cores::{self, CoreInfo, CpuSet};
use popcorn_agent::sched::{self, Placement, Process, Tid};
use popcorn_agent::sync::Mutex;
use popcorn_agent::{AgentId, AuditKind, Budget, Object, with_registry};
use popcorn_bus::{BusError, Inbound, Listener, SchemaId};
use popcorn_cap::{CapId, Rights};
use popcorn_frame::shm::SharedMemory;
use popcorn_frame::sync::SpinLock;
use popcorn_gpu::kms::GpuDevice;
use popcorn_kv::service;
use popcorn_kv::{
    Accounting, AllocId, KvConfig, KvError, KvManager, KvMemory, PoolId, Rebalance, Tier, TierError, Tiers,
};
use popcorn_linux_abi::{BlockLanes, BlockOp, BlockOpKind};

use crate::gpu::GPU;
use crate::storage::{self, STORAGE};
use crate::{ipc, kprintln, platform};

/// Device memory the governor assumes for the boot GPU.
pub const VRAM_BYTES: u64 = 24 << 20;
/// RAM for KV caches normally.
pub const WARM_BYTES: u64 = 64 << 20;
/// RAM for KV caches while a foreground game runs.
pub const WARM_FOREGROUND_BYTES: u64 = 2 << 20;
/// Governor housekeeping period (intents, waiters).
pub const PERIOD_NS: u64 = 10_000_000;

/// KV pages: shared memory (kernel-only: never mapped into Ring 3).
#[derive(Clone, Debug)]
pub struct KvMem(pub SharedMemory);

impl KvMemory for KvMem {
    fn pages(&self) -> usize {
        self.0.pages()
    }
    fn words(&self) -> &[AtomicU64] {
        self.0.words()
    }
}

impl popcorn_npu::TensorMemory for KvMem {
    fn words(&self) -> &[AtomicU64] {
        self.0.words()
    }
}

/// The tiers on the boot GPU and NVMe (each call takes its own lock).
#[derive(Debug, Default)]
pub struct KernelTiers;

fn cold_io(at: u64, mem: &KvMem, write: bool) -> Result<(), TierError> {
    let mut st = STORAGE.lock();
    let cold = st.kv_cold.as_mut().ok_or(TierError::Device)?;
    let g = cold.geometry();
    let bytes = mem.0.bytes();
    if at.checked_add(bytes).is_none_or(|end| end > g.blocks * u64::from(g.block)) {
        return Err(TierError::Io);
    }
    let token = cold.attach(&mem.0).map_err(|_| TierError::NoMemory)?;
    let chunk = (u64::from(g.max_transfer) & !4095).max(4096);
    let kind = if write { BlockOpKind::Write } else { BlockOpKind::Read };
    let mut ops: Vec<BlockOp> = (0..bytes)
        .step_by(chunk as usize)
        .map(|off| BlockOp { kind, offset: off, bytes: chunk.min(bytes - off), dev: at + off })
        .collect();
    if write {
        ops.push(BlockOp { kind: BlockOpKind::Flush, offset: 0, bytes: 0, dev: 0 });
    }
    let res = cold.run(token, &ops);
    cold.detach(token);
    if res.iter().all(|&r| r >= 0) { Ok(()) } else { Err(TierError::Io) }
}

impl Tiers for KernelTiers {
    type Mem = KvMem;

    fn alloc(&mut self, pages: usize) -> Result<KvMem, TierError> {
        SharedMemory::new(pages).map(KvMem).map_err(|_| TierError::NoMemory)
    }

    fn map_hot(&mut self, mem: &KvMem) -> Result<u64, TierError> {
        let mut g = GPU.lock();
        let kms = g.kms.as_mut().ok_or(TierError::Device)?;
        kms.device_mut().map_window(&mem.0).map_err(|_| TierError::Device)
    }

    fn unmap_hot(&mut self, window: u64, mem: &KvMem) -> Result<(), TierError> {
        let mut g = GPU.lock();
        let kms = g.kms.as_mut().ok_or(TierError::Device)?;
        kms.device_mut().unmap_window(window, mem.0.pages()).map_err(|_| TierError::Device)
    }

    fn cold_write(&mut self, at: u64, mem: &KvMem) -> Result<(), TierError> {
        cold_io(at, mem, true)
    }

    fn cold_read(&mut self, at: u64, mem: &KvMem) -> Result<(), TierError> {
        cold_io(at, mem, false)
    }

    fn now_ns(&self) -> u64 {
        platform::now_ns()
    }
}

/// Residency charged to agent budgets through the registry (one short
/// registry section per call: never across a tier operation).
#[derive(Debug, Default)]
pub struct KernelAcct;

impl Accounting for KernelAcct {
    fn charge(&mut self, owner: AgentId, tier: Tier, bytes: u64) -> bool {
        with_registry(|r| Accounting::charge(r, owner, tier, bytes))
    }
    fn refund(&mut self, owner: AgentId, tier: Tier, bytes: u64) {
        with_registry(|r| Accounting::refund(r, owner, tier, bytes));
    }
}

/// One governor decision, for reports and self-tests.
#[derive(Clone, Debug, Default)]
pub struct GovEvent {
    /// The foreground agent after the decision (`None`: background only).
    pub foreground: Option<AgentId>,
    /// Graphics buffer bytes claimed.
    pub graphics: u64,
    /// Gaming cores reserved after it.
    pub reserved: CpuSet,
    /// Nanoseconds until the hot tier was within capacity.
    pub vacate_ns: u64,
    /// Nanoseconds for the whole rebalance.
    pub total_ns: u64,
    /// The rebalance.
    pub rebalance: Rebalance,
}

/// The `kv` service: its agent and intents.
#[derive(Debug)]
pub struct KvService {
    /// The agent (handler of the `kv.*` intents).
    pub agent: AgentId,
    /// `init`'s capability naming the agent (to hand it GRANT capabilities
    /// for clients).
    pub to_agent: CapId,
    /// `kv.status`, `kv.evict`, `kv.restore`: schema ids and the service's
    /// original intent capabilities.
    pub intents: [(SchemaId, CapId); 3],
    listeners: Vec<Listener>,
    inbound: Vec<Inbound>,
}

/// The KV subsystem.
#[derive(Debug)]
pub struct Kv {
    /// The engine.
    pub mgr: KvManager<KvMem>,
    /// The service.
    pub service: KvService,
    /// `init`'s original capability per pool.
    pools: BTreeMap<PoolId, CapId>,
    /// Governor decisions (most recent last; bounded).
    pub events: Vec<GovEvent>,
    /// Current foreground agent.
    pub foreground: Option<AgentId>,
    /// Graphics bytes last seen.
    pub graphics: u64,
}

/// The KV subsystem (sleeping mutex; see the module docs).
pub static KV: Mutex<Option<Box<Kv>>> = Mutex::new(None);
static GOVERNOR: AtomicU64 = AtomicU64::new(0);
static STARTED: AtomicBool = AtomicBool::new(false);
static GFX: AtomicU64 = AtomicU64::new(0);
static MASTER: AtomicU64 = AtomicU64::new(0);
static GENERATION: AtomicU64 = AtomicU64::new(0);
/// Threads waiting for an evicted allocation to come back.
static WAITERS: SpinLock<Vec<Tid>> = SpinLock::new(Vec::new());
/// Most governor events kept.
const EVENTS: usize = 16;

/// Report the GPU's graphics memory claim and DRM master's agent (after a
/// DRM job, under `GPU`): wakes the governor if either changed.
pub fn gpu_pressure(buffer_bytes: u64, master: Option<u64>) {
    if !STARTED.load(Ordering::Acquire) {
        return;
    }
    let m = master.map_or(0, |a| a + 1);
    let g = GFX.swap(buffer_bytes, Ordering::AcqRel) != buffer_bytes;
    let o = MASTER.swap(m, Ordering::AcqRel) != m;
    if g || o {
        GENERATION.fetch_add(1, Ordering::AcqRel);
        kick();
    }
}

/// Wake the governor now (intents sent, self-tests).
pub fn kick() {
    let t = GOVERNOR.load(Ordering::Acquire);
    if t != 0 {
        sched::wake(Tid(t));
    }
}

fn wake_waiters() {
    let w = core::mem::take(&mut *WAITERS.lock());
    for t in &w {
        sched::wake(*t);
    }
    drop(w);
}

fn agent_by_id(id: u64) -> Option<AgentId> {
    with_registry(|r| r.agents().find(|a| a.id().get() == id).map(|a| a.id()))
}

/// Topology as the core policy sees it.
fn core_infos() -> Vec<CoreInfo> {
    let Some(t) = platform::topology() else { return Vec::new() };
    t.cpus
        .iter()
        .map(|c| CoreInfo {
            cpu: c.cpu,
            core: c.core,
            package: c.package,
            l3: c.l3,
            vcache: c.l3.and_then(|i| t.l3.get(i)).is_some_and(|d| d.vcache),
        })
        .collect()
}

/// Gaming cores for a foreground agent: half the online CPUs (at least
/// one) on one L3 domain, whole cores, never CPU 0.
pub fn plan_gaming_cores() -> Option<cores::Reservation> {
    let topo = core_infos();
    let online = popcorn_frame::smp::online_count();
    cores::plan(&topo, CpuSet::first(online), (online / 2).max(1)).ok()
}

impl Kv {
    /// Apply the current pressure (see the module docs).
    fn apply_pressure(&mut self) {
        let gfx = GFX.load(Ordering::Acquire);
        let master = MASTER.load(Ordering::Acquire);
        let fg = if master == 0 { None } else { agent_by_id(master - 1) };
        let t0 = platform::now_ns();
        let mut reserved = sched::gaming_stats().reserved;
        if fg != self.foreground {
            match (fg, plan_gaming_cores()) {
                (Some(a), Some(plan)) => {
                    let _ = sched::reserve_cores(plan.cpus, core_infos(), alloc::vec![a]);
                    reserved = plan.cpus;
                }
                _ => {
                    sched::release_cores();
                    reserved = CpuSet::EMPTY;
                }
            }
        }
        let (hot, warm) =
            if fg.is_some() { (0, WARM_FOREGROUND_BYTES) } else { (VRAM_BYTES.saturating_sub(gfx), WARM_BYTES) };
        self.mgr.set_capacity(hot, warm);
        let r = self.mgr.rebalance(&mut KernelTiers, &mut KernelAcct);
        let total_ns = platform::now_ns().saturating_sub(t0);
        let vacate_ns = r.moves.iter().filter(|m| m.from == Tier::Hot).map(|m| m.ns).sum();
        // Governor moves are audited in each owner's chain, per pool.
        let mut per_pool: BTreeMap<(PoolId, bool), u64> = BTreeMap::new();
        for m in &r.moves {
            *per_pool.entry((m.pool, m.to > m.from)).or_default() += m.bytes;
        }
        for ((pool, evicted), bytes) in per_pool {
            if let Some(owner) = self.mgr.pool_owner(pool) {
                let kind = if evicted { AuditKind::KvEvicted } else { AuditKind::KvRestored };
                let _ = with_registry(|reg| reg.record(owner, kind, pool.0, bytes));
            }
        }
        for &id in &r.lost {
            if let Some(i) = self.mgr.info(id)
                && let Some(owner) = self.mgr.pool_owner(i.pool)
            {
                let _ = with_registry(|reg| reg.record(owner, AuditKind::KvCorrupt, i.pool.0, id.0));
            }
        }
        if !r.moves.is_empty() || fg != self.foreground {
            let mib = |b: u64| b >> 10;
            kprintln!(
                "  kv governor {}: VRAM->DDR {} KiB, DDR->NVMe {} KiB, VRAM->NVMe {} KiB, NVMe->DDR/VRAM {} KiB, DDR->VRAM {} KiB; hot tier within capacity in {} us, all in {} us; gaming cores {:#x}",
                match fg {
                    Some(a) => alloc::format!("foreground {}", a),
                    None => alloc::string::String::from("background"),
                },
                mib(r.bytes(Tier::Hot, Tier::Warm)),
                mib(r.bytes(Tier::Warm, Tier::Cold)),
                mib(r.bytes(Tier::Hot, Tier::Cold)),
                mib(r.bytes(Tier::Cold, Tier::Warm) + r.bytes(Tier::Cold, Tier::Hot)),
                mib(r.bytes(Tier::Warm, Tier::Hot)),
                vacate_ns / 1000,
                total_ns / 1000,
                reserved.0,
            );
        }
        if self.events.len() >= EVENTS {
            self.events.remove(0);
        }
        self.events.push(GovEvent { foreground: fg, graphics: gfx, reserved, vacate_ns, total_ns, rebalance: r });
        self.foreground = fg;
        self.graphics = gfx;
    }

    /// Accept new intent connections and serve what they sent.
    fn serve_intents(&mut self) {
        let Kv { mgr, service: svc, .. } = self;
        for l in &svc.listeners {
            while let Some(i) = l.accept() {
                svc.inbound.push(i);
            }
        }
        for inbound in &mut svc.inbound {
            let _ = inbound.serve(16, |d| {
                let req = match service::decode(d) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                let pool = match with_registry(|r| service::authorize(r, &req)) {
                    Ok(p) => p,
                    Err(e) => return e,
                };
                let res = service::execute(mgr, &mut KernelTiers, &mut KernelAcct, pool, &req);
                with_registry(|r| service::audit(r, &req, pool, res))
            });
        }
    }
}

fn governor() {
    let mut seen = u64::MAX;
    loop {
        let generation = GENERATION.load(Ordering::Acquire);
        {
            let mut g = KV.lock();
            let Some(kv) = g.as_mut() else { break };
            kv.serve_intents();
            if generation != seen {
                seen = generation;
                kv.apply_pressure();
            }
        }
        wake_waiters();
        sched::block(Some(platform::now_ns() + PERIOD_NS));
    }
}

/// Bring the KV subsystem up if the boot GPU and the KV namespace are both
/// there: the `kv` agent, its intents in a new `kv` namespace, the governor.
pub fn init() {
    // The hot tier needs a device window: the GOP fallback has none.
    let gpu = GPU.lock().kms.as_ref().is_some_and(|k| k.device().virtio().is_some());
    let cold = STORAGE.lock().kv_cold.as_ref().map(|c| {
        let g = c.geometry();
        g.blocks * u64::from(g.block)
    });
    let (true, Some(cold_bytes)) = (gpu, cold) else { return };
    let Some(caps) = ipc::boot_caps() else { return };
    let mut key = [0u8; 32];
    crate::linux::random(&mut key);
    let svc = {
        let mut bus = ipc::BUS.lock();
        with_registry(|r| {
            let auth = r.agent(caps.init).expect("init").self_cap();
            let (agent, to_agent) =
                r.spawn(caps.init, auth, "kv", Budget::ZERO, Rights::READ).map_err(BusError::Denied)?;
            let ns = bus.create_namespace(r, caps.init, caps.root, "kv")?;
            let ns_svc = r.delegate(caps.init, ns, to_agent, Rights::WRITE).map_err(BusError::Denied)?;
            let [status, evict, restore] = service::schemas();
            let intents = [
                bus.register(r, agent, ns_svc, status)?,
                bus.register(r, agent, ns_svc, evict)?,
                bus.register(r, agent, ns_svc, restore)?,
            ];
            let listeners = intents.iter().map(|&(_, c)| bus.listen(r, agent, c)).collect::<Result<Vec<_>, _>>()?;
            Ok::<_, BusError>(KvService { agent, to_agent, intents, listeners, inbound: Vec::new() })
        })
    };
    let svc = match svc {
        Ok(s) => s,
        Err(e) => {
            kprintln!("  kv          \x1b[91mservice not started: {:?}\x1b[0m", e);
            return;
        }
    };
    let agent = svc.agent;
    let mgr = KvManager::new(KvConfig { hot_bytes: VRAM_BYTES, warm_bytes: WARM_BYTES, cold_bytes, key });
    *KV.lock() = Some(Box::new(Kv {
        mgr,
        service: svc,
        pools: BTreeMap::new(),
        events: Vec::new(),
        foreground: None,
        graphics: 0,
    }));
    let mut p = Process::kernel("kv");
    match p.spawn_on("kv-governor", Some(agent), Placement::Any, governor) {
        Ok(t) => GOVERNOR.store(t.0, Ordering::Release),
        Err(e) => kprintln!("  kv          \x1b[91mgovernor not started: {:?}\x1b[0m", e),
    }
    STARTED.store(true, Ordering::Release);
    let plan = plan_gaming_cores();
    kprintln!(
        "  kv          KV-cache pool: VRAM window {} MiB (GPU IOMMU domain), DDR {} MiB ({} MiB under a game), NVMe ns{} {} MiB; agent {} serves kv.status/kv.evict/kv.restore; gaming cores {}",
        VRAM_BYTES >> 20,
        WARM_BYTES >> 20,
        WARM_FOREGROUND_BYTES >> 20,
        storage::KV_NSID,
        cold_bytes >> 20,
        agent,
        match plan {
            Some(r) =>
                alloc::format!("{:#x} (L3 domain {}{})", r.cpus.0, r.domain, if r.vcache { ", 3D V-Cache" } else { "" }),
            None => alloc::string::String::from("unavailable (too few CPUs)"),
        }
    );
}

// ---- agent API ------------------------------------------------------------

fn pool_of(agent: AgentId, cap: CapId, needed: Rights) -> Result<PoolId, KvError> {
    match with_registry(|r| r.lookup(agent, cap, needed)) {
        Ok(Object::KvPool(id)) => Ok(PoolId(id)),
        _ => {
            let _ = with_registry(|r| r.record(agent, AuditKind::KvDenied, 0, 13));
            Err(KvError::NoSuchPool)
        }
    }
}

fn with_kv<R>(f: impl FnOnce(&mut Kv) -> Result<R, KvError>) -> Result<R, KvError> {
    let mut g = KV.lock();
    let kv = g.as_mut().ok_or(KvError::NoSuchPool)?;
    f(kv)
}

/// A pool for `owner` (`to_owner`: `init`'s capability to it, with GRANT);
/// `init` keeps the original pool capability, the owner gets READ | WRITE |
/// EXECUTE. Returns the pool and the owner's capability.
pub fn create_pool(owner: AgentId, to_owner: CapId) -> Result<(PoolId, CapId), KvError> {
    let init = ipc::init_agent();
    with_kv(|kv| {
        let pool = kv.mgr.create_pool(owner);
        let caps = with_registry(|r| {
            let orig = r.grant_original(init, Object::KvPool(pool.0), Rights::ALL)?;
            let theirs = r.delegate(init, orig, to_owner, Rights::READ | Rights::WRITE | Rights::EXECUTE)?;
            Ok::<_, popcorn_agent::AgentError>((orig, theirs))
        });
        match caps {
            Ok((orig, theirs)) => {
                kv.pools.insert(pool, orig);
                Ok((pool, theirs))
            }
            Err(_) => {
                kv.mgr.destroy_pool(&mut KernelTiers, &mut KernelAcct, pool);
                Err(KvError::NoSuchPool)
            }
        }
    })
}

/// Delegate `pool`'s capability from `init` to the agent `to` names.
pub fn grant_pool(pool: PoolId, to: CapId, rights: Rights) -> Result<CapId, KvError> {
    let init = ipc::init_agent();
    with_kv(|kv| {
        let orig = *kv.pools.get(&pool).ok_or(KvError::NoSuchPool)?;
        with_registry(|r| r.delegate(init, orig, to, rights)).map_err(|_| KvError::NoSuchPool)
    })
}

/// Free everything in `pool`, revoke every capability to it, forget it.
/// Returns the allocations freed.
pub fn destroy_pool(pool: PoolId) -> usize {
    let init = ipc::init_agent();
    let (n, orig) = {
        let mut g = KV.lock();
        let Some(kv) = g.as_mut() else { return 0 };
        let n = kv.mgr.destroy_pool(&mut KernelTiers, &mut KernelAcct, pool);
        (n, kv.pools.remove(&pool))
    };
    if let Some(c) = orig {
        let _ = with_registry(|r| {
            r.revoke(init, c)?;
            r.delete(init, c)
        });
    }
    n
}

/// Allocate `pages` in the pool `cap` names (WRITE), wanting `want`.
pub fn alloc(agent: AgentId, cap: CapId, pages: usize, want: Tier) -> Result<AllocId, KvError> {
    let pool = pool_of(agent, cap, Rights::WRITE)?;
    let id = with_kv(|kv| kv.mgr.alloc(&mut KernelTiers, &mut KernelAcct, pool, pages, want))?;
    let _ = with_registry(|r| r.record(agent, AuditKind::KvAllocated, pool.0, pages as u64 * 4096));
    Ok(id)
}

/// Free an allocation (WRITE).
pub fn free(agent: AgentId, cap: CapId, id: AllocId) -> Result<(), KvError> {
    let pool = pool_of(agent, cap, Rights::WRITE)?;
    with_kv(|kv| kv.mgr.free(&mut KernelTiers, &mut KernelAcct, pool, id))?;
    let _ = with_registry(|r| r.record(agent, AuditKind::KvFreed, pool.0, id.0));
    Ok(())
}

/// Store words into a resident allocation (WRITE).
pub fn write_words(agent: AgentId, cap: CapId, id: AllocId, word: usize, data: &[u64]) -> Result<(), KvError> {
    let pool = pool_of(agent, cap, Rights::WRITE)?;
    with_kv(|kv| kv.mgr.write_words(pool, id, word, data))
}

/// Load words of an allocation (READ), waiting while it is evicted: the
/// governor wakes waiters after every pass (and `deadline_ns` bounds the
/// wait: `NotResident` after it).
pub fn read_wait(
    agent: AgentId,
    cap: CapId,
    id: AllocId,
    word: usize,
    out: &mut [u64],
    deadline_ns: u64,
) -> Result<u64, KvError> {
    let pool = pool_of(agent, cap, Rights::READ)?;
    let mut waits = 0;
    loop {
        // Registered under `KV`: the governor wakes waiters only after
        // dropping it, so a restore cannot slip in unnoticed.
        let r = with_kv(|kv| {
            let r = kv.mgr.read_words(pool, id, word, out);
            if matches!(r, Err(KvError::NotResident(_))) {
                WAITERS.lock().push(sched::current());
            }
            r
        });
        match r {
            Err(KvError::NotResident(t)) => {
                let now = platform::now_ns();
                if now >= deadline_ns {
                    return Err(KvError::NotResident(t));
                }
                waits += 1;
                sched::block(Some((now + PERIOD_NS * 5).min(deadline_ns)));
            }
            other => return other.map(|()| waits),
        }
    }
}

/// Pin a resident allocation for an accelerator job (READ): returns its memory.
pub fn pin(agent: AgentId, cap: CapId, id: AllocId) -> Result<KvMem, KvError> {
    let pool = pool_of(agent, cap, Rights::READ)?;
    with_kv(|kv| kv.mgr.pin(pool, id))
}

/// Drop a pin.
pub fn unpin(agent: AgentId, cap: CapId, id: AllocId) -> Result<(), KvError> {
    let pool = pool_of(agent, cap, Rights::READ)?;
    with_kv(|kv| kv.mgr.unpin(pool, id))
}

/// What the pool holds.
#[derive(Clone, Copy, Debug)]
pub struct KvUsage {
    /// `(pools, allocations)`.
    pub counts: (usize, usize),
    /// `(hot, warm, cold)` bytes.
    pub bytes: (u64, u64, u64),
    /// Counters.
    pub stats: popcorn_kv::KvStats,
}

/// Current usage, if the subsystem runs.
pub fn usage() -> Option<KvUsage> {
    KV.lock().as_ref().map(|kv| KvUsage { counts: kv.mgr.counts(), bytes: kv.mgr.usage(), stats: kv.mgr.stats() })
}

/// Whether the subsystem runs.
pub fn running() -> bool {
    STARTED.load(Ordering::Acquire)
}
