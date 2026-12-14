//! Hot-loadable WebAssembly extensions in Ring 0 ([`power_ext`]).
//!
//! * Agent `ext` (child of `init`) serves `ext.load`, `ext.invoke` and
//!   `ext.unload` in a new top-level `ext` namespace; `init` holds the
//!   original `Object::ExtRuntime(1)` (load) and `Object::ExtHost(ALL)` (host
//!   functions) capabilities and delegates attenuated copies.
//! * Every module is verified (structure, types, stack discipline, limits)
//!   before it is instantiated; it runs in the fuel-metered interpreter with
//!   bounds-checked linear memory. Thread `ext_keeper` serves the intents and runs
//!   invocations in fuel slices of [`SLICE`], **blocking** between slices
//!   (a cooperative kernel thread must not starve its CPU), so an infinite
//!   loop costs its CPU one slice per tick until its fuel runs out and it
//!   traps (`-ETIME`, audited `ExtTrapped`). While an invocation is paused
//!   its extension is busy: hooks treat it as trapped (a filter drops) and
//!   never run inside a paused invocation's memory.
//! * Host functions are re-authorized on **every** call against the loader's
//!   `Object::ExtHost` capability ([`service::host_allowed`]): revoking it
//!   stops them at once (`ExtDenied` audited in the loader's chain).
//! * Hook points: [`filter`] (packet / event filters: every loaded `filter`
//!   extension sees the event, the first drop wins, a trap drops: fail
//!   closed) and [`observe`] (telemetry: traps are ignored, fail open). Hooks
//!   run synchronously in the caller's context, each extension bounded by its
//!   own load-time fuel.
//! * Extensions whose owner capability is gone (revoked, deleted, owner
//!   exited) are unloaded by `ext_keeper`'s sweep.
//!
//! Lock order: `EXT` is a sleeping mutex, never taken under a spinlock and
//! never held with another sleeping mutex or `LINUX`; it is taken before the
//! registry / `BUS` / `SCHED` spinlocks (host calls take the registry for
//! one lookup).

#![cfg_attr(not(feature = "selftest-ext"), allow(dead_code))] // hook API: first user is the ext self-test

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use cherub_cap::{CapId, Rights};
use dominion_bus::{BusError, Inbound, Listener, SchemaId};
use ophanim_agent::sched::{self, Placement, Process, Tid};
use ophanim_agent::sync::Mutex;
use ophanim_agent::{AgentId, Budget, Object, with_registry};
use power_ext::Limits;
use power_ext::host::{Class, Host};
use power_ext::runtime::{Hook, HookReport};
use power_ext::service::{self, Auth, ExtService, Gate, Request};
use seraph_frame::sync::SpinLock;

use crate::{ipc, kprintln, platform};

/// Fuel per slice of an `ext.invoke` (then `ext_keeper` blocks until the next tick).
pub const SLICE: u64 = 200_000;
/// Extensions loaded at once.
pub const MAX_EXTENSIONS: usize = 64;
/// Telemetry records kept (oldest dropped first).
pub const TELEMETRY_MAX: usize = 256;
/// `ext_keeper` period when idle.
const IDLE_PERIOD_NS: u64 = 50_000_000;

/// One `emit(kind, value)` from an extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Telemetry {
    /// Extension id.
    pub ext: u64,
    /// Kind (extension-defined).
    pub kind: u32,
    /// Value.
    pub value: u64,
}

/// The bus side of the service.
struct ExtBus {
    agent: AgentId,
    intents: [(SchemaId, CapId); 3],
    listeners: Vec<Listener>,
    inbound: Vec<Inbound>,
}

/// The extension subsystem.
pub struct Ext {
    /// Runtime and ownership.
    pub svc: ExtService,
    /// What extensions emitted (newest last).
    pub telemetry: VecDeque<Telemetry>,
    /// Lines extensions logged.
    pub logged: u64,
    /// Slices `ext_keeper` ran (and blocked after).
    pub slices: u64,
}

/// The extension subsystem (sleeping mutex; see the module docs).
pub static EXT: Mutex<Option<Ext>> = Mutex::new(None);
static EXTD: AtomicU64 = AtomicU64::new(0);
/// `init`'s original capabilities: (runtime, host).
static INIT_CAPS: SpinLock<Option<(CapId, CapId)>> = SpinLock::new(None);
/// The service's agent and intents.
/// The service's agent, `init`'s capability naming it, and its intents.
pub type ServiceInfo = (AgentId, CapId, [(SchemaId, CapId); 3]);
static SERVICE: SpinLock<Option<ServiceInfo>> = SpinLock::new(None);

/// Host functions for one extension, re-authorized per call through the
/// registry; what it emits is collected for [`Ext::telemetry`].
struct KernelHost {
    gates: BTreeMap<u64, Gate>,
    ext: u64,
    out: Vec<Telemetry>,
    logged: u64,
}

impl KernelHost {
    fn new(gates: BTreeMap<u64, Gate>, ext: u64) -> Self {
        Self { gates, ext, out: Vec::new(), logged: 0 }
    }
}

impl Host for KernelHost {
    fn select(&mut self, ext: u64) {
        self.ext = ext;
    }

    fn allowed(&mut self, class: Class) -> bool {
        let Some(gate) = self.gates.get(&self.ext).copied() else { return false };
        let ext = self.ext;
        with_registry(|r| service::host_allowed(r, &gate, ext, class))
    }

    fn log(&mut self, msg: &[u8]) {
        self.logged += 1;
        if self.logged <= 4 {
            let s = core::str::from_utf8(msg).unwrap_or("<not UTF-8>");
            kprintln!("ext {}: {}", self.ext, s);
        }
    }

    fn now_ns(&mut self) -> u64 {
        platform::now_ns()
    }

    fn emit(&mut self, kind: u32, value: u64) -> bool {
        self.out.push(Telemetry { ext: self.ext, kind, value });
        true
    }

    fn random(&mut self) -> u64 {
        let mut b = [0u8; 8];
        crate::linux::random(&mut b);
        u64::from_le_bytes(b)
    }
}

impl Ext {
    fn gates(&self) -> BTreeMap<u64, Gate> {
        self.svc.rt.ids().into_iter().filter_map(|id| Some((id, self.svc.owner(id)?.gate))).collect()
    }

    fn absorb(&mut self, h: KernelHost) {
        self.logged += h.logged;
        for t in h.out {
            if self.telemetry.len() == TELEMETRY_MAX {
                self.telemetry.pop_front();
            }
            self.telemetry.push_back(t);
        }
    }
}

/// Bring the service up: agent `ext`, namespace `ext`, `init`'s original
/// capabilities, thread `ext_keeper`.
pub fn init() {
    let Some(caps) = ipc::boot_caps() else { return };
    let started = {
        let mut bus = ipc::BUS.lock();
        with_registry(|r| {
            let auth = r.agent(caps.init).expect("init").self_cap();
            let (agent, to_agent) =
                r.spawn(caps.init, auth, "ext", Budget::ZERO, Rights::READ).map_err(BusError::Denied)?;
            let ns = bus.create_namespace(r, caps.init, caps.root, "ext")?;
            let ns_svc = r.delegate(caps.init, ns, to_agent, Rights::WRITE).map_err(BusError::Denied)?;
            let [load, invoke, unload] = service::schemas();
            let intents = [
                bus.register(r, agent, ns_svc, load)?,
                bus.register(r, agent, ns_svc, invoke)?,
                bus.register(r, agent, ns_svc, unload)?,
            ];
            let listeners = intents.iter().map(|&(_, c)| bus.listen(r, agent, c)).collect::<Result<Vec<_>, _>>()?;
            let rt = r.grant_original(caps.init, Object::ExtRuntime(1), Rights::ALL).map_err(BusError::Denied)?;
            let host =
                r.grant_original(caps.init, Object::ExtHost(Class::ALL.0), Rights::ALL).map_err(BusError::Denied)?;
            Ok::<_, BusError>((ExtBus { agent, intents, listeners, inbound: Vec::new() }, to_agent, rt, host))
        })
    };
    let (bus, to_agent, rt, host) = match started {
        Ok(s) => s,
        Err(e) => {
            kprintln!("  ext         \x1b[91mservice not started: {:?}\x1b[0m", e);
            return;
        }
    };
    *INIT_CAPS.lock() = Some((rt, host));
    *SERVICE.lock() = Some((bus.agent, to_agent, bus.intents));
    let agent = bus.agent;
    *EXT.lock() = Some(Ext {
        svc: ExtService::new(Limits::DEFAULT, MAX_EXTENSIONS),
        telemetry: VecDeque::new(),
        logged: 0,
        slices: 0,
    });
    let mut p = Process::kernel("ext");
    match p.spawn_on("ext-keeper", Some(agent), Placement::Any, move || ext_keeper(bus)) {
        Ok(t) => EXTD.store(t.0, Ordering::Release),
        Err(e) => kprintln!("  ext         \x1b[91mext-keeper not started: {:?}\x1b[0m", e),
    }
    let l = Limits::DEFAULT;
    kprintln!(
        "  ext         agent {} serves ext.load/ext.invoke/ext.unload: Wasm MVP integer subset verified before load, fuel-metered ({} per slice), {} KiB modules, {} pages of memory, call depth {}; hooks: filter (fail closed), observe (fail open)",
        agent,
        SLICE,
        l.module_bytes >> 10,
        l.memory_pages,
        l.call_depth,
    );
}

fn ext_keeper(mut bus: ExtBus) {
    loop {
        for l in &bus.listeners {
            while let Some(i) = l.accept() {
                bus.inbound.push(i);
            }
        }
        for inbound in &mut bus.inbound {
            let _ = inbound.serve(8, serve);
        }
        if let Some(e) = EXT.lock().as_mut() {
            let dead = with_registry(|r| e.svc.sweep(r));
            if !dead.is_empty() {
                kprintln!("ext: unloaded {} extension(s) whose owner capability is gone", dead.len());
            }
        }
        sched::block(Some(platform::now_ns() + IDLE_PERIOD_NS));
    }
}

/// One `ext.*` delivery: decode -> authorize (registry) -> execute (under
/// `EXT`, invocations in blocking slices) -> audit (registry).
fn serve(d: &dominion_bus::Delivery<'_>) -> i64 {
    let req = match service::decode(d) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let auth = match with_registry(|r| service::authorize(r, &req)) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let mut g = EXT.lock();
    let Some(e) = g.as_mut() else { return -38 };
    match &req {
        Request::Load { .. } => {
            let Auth::Load { gate, .. } = auth else { return -22 };
            let mut h = KernelHost::new(BTreeMap::from([(0, gate)]), 0);
            let r = e.svc.load(&req, &auth, &mut h);
            e.absorb(h);
            with_registry(|reg| e.svc.finish_load(reg, &req, &auth, r))
        }
        Request::Unload { .. } => with_registry(|reg| e.svc.unload(reg, &req, &auth)),
        Request::Invoke { func, args, input, fuel, .. } => {
            let Auth::Ext { id, .. } = auth else { return -22 };
            let client = req.client();
            let mut h = KernelHost::new(e.gates(), id);
            let input = input.as_ref().map(|(at, b)| (*at, &b[..]));
            let r = match e.svc.rt.begin(id, func, args, input, *fuel) {
                Err(err) => Err(err),
                Ok(mut p) => loop {
                    let step = match g.as_mut() {
                        Some(e) => e.svc.rt.step(&mut p, SLICE, &mut h),
                        None => return -38,
                    };
                    match step {
                        Ok(Some(o)) => break Ok(o),
                        Err(err) => break Err(err),
                        Ok(None) => {
                            // Out of slice, not of fuel: give the CPU away
                            // (blocking, so this CPU's home context runs too).
                            if let Some(e) = g.as_mut() {
                                e.slices += 1;
                            }
                            drop(g);
                            sched::block(Some(platform::now_ns() + 1));
                            g = EXT.lock();
                        }
                    }
                },
            };
            let Some(e) = g.as_mut() else { return -38 };
            e.absorb(h);
            with_registry(|reg| service::audit_invoke(reg, client, id, r))
        }
    }
}

/// Run every `filter` extension on `event` (packets, input events...):
/// `Drop` if any drops it or traps (fail closed).
pub fn filter(event: &[u8]) -> HookReport {
    run_hook(Hook::Filter, event)
}

/// Show `event` to every `observe` extension (telemetry; traps ignored).
pub fn observe(event: &[u8]) -> HookReport {
    run_hook(Hook::Telemetry, event)
}

fn run_hook(hook: Hook, event: &[u8]) -> HookReport {
    let mut g = EXT.lock();
    let Some(e) = g.as_mut() else {
        return HookReport { verdict: power_ext::runtime::Verdict::Pass, ran: 0, trapped: 0, fuel: 0 };
    };
    let mut h = KernelHost::new(e.gates(), 0);
    let r = e.svc.rt.run_hook(hook, event, &mut h);
    e.absorb(h);
    r
}

/// Telemetry emitted so far (oldest first).
pub fn telemetry() -> Vec<Telemetry> {
    EXT.lock().as_ref().map(|e| e.telemetry.iter().copied().collect()).unwrap_or_default()
}

/// (loaded extensions, slices run, lines logged).
pub fn stats() -> (usize, u64, u64) {
    EXT.lock().as_ref().map_or((0, 0, 0), |e| (e.svc.rt.len(), e.slices, e.logged))
}

/// Wake `ext_keeper` (an intent was sent).
pub fn kick() {
    let t = EXTD.load(Ordering::Acquire);
    if t != 0 {
        sched::wake(Tid(t));
    }
}

/// `init`'s original (runtime, host) capabilities.
pub fn init_caps() -> Option<(CapId, CapId)> {
    *INIT_CAPS.lock()
}

/// The service's agent, `init`'s capability naming it, and its intents.
pub fn service() -> Option<ServiceInfo> {
    *SERVICE.lock()
}
