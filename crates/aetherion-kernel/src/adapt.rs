//! "Virtue" speculative soft-start ([`virtue_adapt`]) for the native Win32
//! fast paths of the Linux personality ([`virtue_linux::win32`]).
//!
//! * Agent `adapt` (child of `init`) registers `adapt.missing_symbol`,
//!   `adapt.install_shim`, `adapt.export_bundle` and `adapt.retire_shim` in a
//!   new top-level `adapt` namespace; `init` holds the original
//!   `Object::Adapt(1)` (WRITE: install shims, EXECUTE: export opt-in) and
//!   delegates it, and READ on `adapt.missing_symbol`, to shim providers.
//!   The agent holds a volume capability (READ | WRITE | EXECUTE) for the
//!   copy-on-write snapshots of the processes' working directories.
//! * The personality reports [`AdaptEvent`]s (a missing symbol, and while a
//!   shim is on trial: faults, capability refusals, exit requests, process
//!   ends). `with_linux` hands them over after `LINUX` drops ([`post`]);
//!   thread `adapt_keeper` feeds them to the [`Adapt`] engine and performs the
//!   actions it returns:
//!   1. missing symbol: the calling thread already sleeps; `adapt_keeper` freezes
//!      the process, checkpoints it (memory, threads, descriptors, Win32
//!      handles; AetherionFS snapshot of its working directory; keyed BLAKE3)
//!      through `snap`, thaws it, and sends `adapt.missing_symbol` (names
//!      only) to the providers;
//!   2. `adapt.install_shim`: the shim (Wasm or a registered safe-Rust
//!      handler) passes its test vectors, is bound to that process only, the
//!      process is sandboxed (faults and exits are contained) and resumes;
//!   3. a fault, fuel trap, refusal or bad exit on trial rewinds memory and
//!      working directory to the checkpoint and retires the shim; a clean
//!      exit or a quiet window promotes it (served to every process);
//!   4. `adapt.export_bundle` (EXECUTE on the shim: opt-in) signs a bundle of
//!      the verified shim, its names and vectors with a fresh ML-DSA key,
//!      refused if any identifier of the machine or a process that hit the
//!      symbol occurs in it; it waits in the sender's outbox ([`take_bundle`]).
//! * Shims run in personality jobs ([`call`]), never under `LINUX` or the
//!   registry, bounded by their fuel.
//!
//! Lock order: `ADAPT` is a sleeping mutex, never taken under a spinlock and
//! never held with `LINUX`, `SNAP`, `STORAGE` or another sleeping mutex;
//! it is taken before the registry / `BUS` spinlocks (taken only for short
//! sections: no shim, vector or signature runs under them). `adapt_keeper` drops
//! it before it acts on the personality or on checkpoints. `EVENTS` is a
//! leaf spinlock.

#![cfg_attr(not(feature = "selftest-adapt"), allow(dead_code))] // query API: first user is the adapt self-test

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use cherub_cap::{CapId, Rights};
use dominion_bus::{BusError, Connection, Inbound, Listener, SchemaId};
use ophanim_agent::sched::{self, Placement, Process, Tid};
use ophanim_agent::sync::Mutex;
use ophanim_agent::{AgentId, Budget, Object, Registry, with_registry};
use ophanim_snap::Checkpoint;
use seraph_frame::mem::PhysFrame;
use seraph_frame::shm::SharedMemory;
use seraph_frame::sync::SpinLock;
use virtue_adapt::service::{self, Adapt};
use virtue_adapt::{Action, Event, NativeShim, Policy, Reg};
use virtue_linux::AdaptEvent;

use crate::storage::STORAGE;
use crate::{ipc, kprintln, linux, platform, snap};

/// `adapt_keeper` period when idle.
const IDLE_PERIOD_NS: u64 = 20_000_000;

/// The kernel's policy: a shim must run cleanly for 5 s (or until a clean
/// exit) to be promoted; three shims per case; 30 s to get one.
pub const POLICY: Policy =
    Policy { window_ns: 5_000_000_000, max_attempts: 3, wait_ns: 30_000_000_000, shim_fuel: 100_000 };

fn no_pads(a: &[u64]) -> Option<u64> {
    // ERROR_DEVICE_NOT_CONNECTED for pads 0-3, ERROR_BAD_ARGUMENTS beyond.
    Some(if a[0] < 4 { 1167 } else { 160 })
}

fn zero(_: &[u64]) -> Option<u64> {
    Some(0)
}

/// Registered safe-Rust shim handlers (`adapt.install_shim { native }`).
pub static NATIVES: [NativeShim; 2] =
    [NativeShim { name: "xinput_no_pads", args: 2, f: no_pads }, NativeShim { name: "return_zero", args: 0, f: zero }];

/// The registry, taken per section.
struct Global;

impl Reg for Global {
    fn with<R>(&mut self, f: impl FnOnce(&mut Registry) -> R) -> R {
        with_registry(f)
    }
}

struct State {
    svc: Adapt,
    /// Pre-shim checkpoints of open cases, by checkpoint id.
    checkpoints: BTreeMap<u64, Checkpoint<PhysFrame>>,
    /// Actions from shim calls (personality jobs), for `adapt_keeper`.
    pending: Vec<Action>,
    /// The agent's volume capability and the volume's id.
    vol: Option<(CapId, u64)>,
}

/// The service (sleeping mutex; see the module docs).
static ADAPT: Mutex<Option<State>> = Mutex::new(None);
/// Events from the personality (leaf spinlock).
static EVENTS: SpinLock<Vec<AdaptEvent>> = SpinLock::new(Vec::new());
static ADAPTD: AtomicU64 = AtomicU64::new(0);
static INIT_CAP: SpinLock<Option<CapId>> = SpinLock::new(None);
/// The service's agent, `init`'s capability naming it, and its intents
/// (missing_symbol, install_shim, export_bundle, retire_shim).
pub type ServiceInfo = (AgentId, CapId, [(SchemaId, CapId); 4]);
static SERVICE: SpinLock<Option<ServiceInfo>> = SpinLock::new(None);

struct AdaptBus {
    /// install / export / retire.
    listeners: Vec<Listener>,
    inbound: Vec<Inbound>,
    /// adapt -> providers (`adapt.missing_symbol`).
    notify: Connection,
}

/// Bring the service up (after `linux::init` and `snap::init`): agent
/// `adapt`, namespace `adapt`, `init`'s original `Object::Adapt(1)`, thread
/// `adapt_keeper`; the personality starts reporting missing symbols.
pub fn init() {
    let Some(caps) = ipc::boot_caps() else { return };
    if linux::agent().is_none() || snap::next_id().is_none() {
        kprintln!("  adapt       no personality or checkpoint service: soft-start not started");
        return;
    }
    let init_vol = STORAGE.lock().volume_cap;
    let Ok(mem) = SharedMemory::new(4) else {
        kprintln!("  adapt       \x1b[91mno memory for the notice ring\x1b[0m");
        return;
    };
    let started = {
        let mut bus = ipc::BUS.lock();
        with_registry(|r| {
            let auth = r.agent(caps.init).expect("init").self_cap();
            let (agent, to_agent) =
                r.spawn(caps.init, auth, "adapt", Budget::ZERO, Rights::READ).map_err(BusError::Denied)?;
            let ns = bus.create_namespace(r, caps.init, caps.root, "adapt")?;
            let ns_svc = r.delegate(caps.init, ns, to_agent, Rights::WRITE).map_err(BusError::Denied)?;
            let [missing, install, export, retire] = service::schemas();
            let intents = [
                bus.register(r, agent, ns_svc, missing)?,
                bus.register(r, agent, ns_svc, install)?,
                bus.register(r, agent, ns_svc, export)?,
                bus.register(r, agent, ns_svc, retire)?,
            ];
            let listeners =
                intents[1..].iter().map(|&(_, c)| bus.listen(r, agent, c)).collect::<Result<Vec<_>, _>>()?;
            let notify = bus.connect(r, agent, intents[0].1, Arc::new(mem), 8)?;
            let cap = r.grant_original(caps.init, Object::Adapt(1), Rights::ALL).map_err(BusError::Denied)?;
            let vol = match init_vol {
                Some(v) => {
                    let rwx = Rights::READ | Rights::WRITE | Rights::EXECUTE;
                    let c = r.delegate(caps.init, v, to_agent, rwx).map_err(BusError::Denied)?;
                    match r.lookup(agent, c, Rights::NONE) {
                        Ok(Object::Volume(id)) => Some((c, id)),
                        _ => None,
                    }
                }
                None => None,
            };
            Ok::<_, BusError>((agent, to_agent, intents, listeners, notify, cap, vol))
        })
    };
    let (agent, to_agent, intents, listeners, notify, cap, vol) = match started {
        Ok(s) => s,
        Err(e) => {
            kprintln!("  adapt       \x1b[91mservice not started: {:?}\x1b[0m", e);
            return;
        }
    };
    let mut seed = [0u8; 32];
    if crate::attest::with(|a| a.random(&mut seed)).is_none() {
        linux::random(&mut seed);
    }
    let mut svc = Adapt::new(POLICY, agent, &NATIVES, seed);
    // What identifies this machine never leaves in a bundle.
    if let Some(fp) = crate::attest::with(|a| a.ak_public().fingerprint()) {
        svc.forbidden.bytes(&fp);
    }
    *ADAPT.lock() = Some(State { svc, checkpoints: BTreeMap::new(), pending: Vec::new(), vol });
    *INIT_CAP.lock() = Some(cap);
    *SERVICE.lock() = Some((agent, to_agent, intents));
    linux::set_adapt(true);
    let bus = AdaptBus { listeners, inbound: Vec::new(), notify };
    let mut p = Process::kernel("adapt");
    match p.spawn_on("adapt-keeper", Some(agent), Placement::Any, move || adapt_keeper(bus)) {
        Ok(t) => ADAPTD.store(t.0, Ordering::Release),
        Err(e) => kprintln!("  adapt       \x1b[91madapt-keeper not started: {:?}\x1b[0m", e),
    }
    kprintln!(
        "  adapt       agent {} serves adapt.missing_symbol/install_shim/export_bundle/retire_shim: missing Win32 symbols -> checkpoint + CoW snapshot, fuel-metered Wasm / safe-Rust shims on trial in a sandbox, rewind on failure, signed anonymous bundles ({} native shims)",
        agent,
        NATIVES.len()
    );
}

/// Events from the personality (called with no lock held).
pub fn post(events: Vec<AdaptEvent>) {
    if events.is_empty() {
        return;
    }
    EVENTS.lock().extend(events);
    kick();
}

/// Call shim `shim` for process `pid` (a personality job, with `LINUX`
/// dropped). A failure while it is on trial in `pid` schedules the rewind.
/// Errors are negative errnos (`-ETIME`: out of fuel).
pub fn call(pid: i32, shim: u64, args: &[u64]) -> Result<u64, i64> {
    let mut g = ADAPT.lock();
    let Some(s) = g.as_mut() else { return Err(-38) };
    let mut actions = Vec::new();
    let r = s.svc.call(&mut Global, pid, shim, args, &mut actions);
    let wake = !actions.is_empty();
    s.pending.extend(actions);
    drop(g);
    if wake {
        kick();
    }
    r.map_err(|f| f.errno())
}

fn adapt_keeper(mut bus: AdaptBus) {
    loop {
        let mut actions: VecDeque<Action> = VecDeque::new();
        // Intents from providers.
        for l in &bus.listeners {
            while let Some(i) = l.accept() {
                bus.inbound.push(i);
            }
        }
        for inbound in &mut bus.inbound {
            let _ = inbound.serve(4, |d| {
                let mut g = ADAPT.lock();
                let Some(s) = g.as_mut() else { return -38 };
                let (reply, a) = s.svc.handle(&mut Global, d, platform::now_ns());
                actions.extend(a);
                reply
            });
        }
        // Notices delivered: their acknowledgements.
        while let Ok(Some(_)) = bus.notify.reap() {}
        // Events from the personality.
        let events = core::mem::take(&mut *EVENTS.lock());
        {
            let mut g = ADAPT.lock();
            if let Some(s) = g.as_mut() {
                let now = platform::now_ns();
                for ev in events {
                    let a = match ev {
                        AdaptEvent::Missing { pid, symbol } => s.svc.missing(pid, symbol),
                        AdaptEvent::Fault { pid } => s.svc.event(&mut Global, pid, Event::Fault),
                        AdaptEvent::Denied { pid } => s.svc.event(&mut Global, pid, Event::Denied),
                        AdaptEvent::Exit { pid, code } => s.svc.event(&mut Global, pid, Event::Exit(code)),
                        AdaptEvent::Gone { pid } => s.svc.exited(&mut Global, pid),
                    };
                    actions.extend(a);
                }
                actions.extend(core::mem::take(&mut s.pending));
                actions.extend(s.svc.tick(&mut Global, now));
                actions.extend(s.svc.sweep(&mut Global));
                s.svc.sweep_outbox(&mut Global);
            }
        }
        let busy = !actions.is_empty();
        while let Some(a) = actions.pop_front() {
            actions.extend(perform(&mut bus, a));
        }
        if !busy {
            sched::block(Some(platform::now_ns() + IDLE_PERIOD_NS));
        }
    }
}

/// Run `f` on the service; `None` if it is not up.
fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    ADAPT.lock().as_mut().map(f)
}

/// Perform one action (with `ADAPT` dropped while the personality, the
/// checkpoint service or the volume work); the follow-up actions.
fn perform(bus: &mut AdaptBus, a: Action) -> Vec<Action> {
    let now = platform::now_ns();
    match a {
        Action::Checkpoint { case, pid } => {
            let r = checkpoint(pid);
            with_state(|s| s.svc.checkpointed(&mut Global, case, r, now)).unwrap_or_default()
        }
        Action::Notify { case } => {
            let Some(n) = with_state(|s| s.svc.notice(case)).flatten() else { return Vec::new() };
            let sent = {
                let bus_g = ipc::BUS.lock();
                let w = bus.notify.writer(0);
                match service::write_notice(w, &n) {
                    Ok(len) => with_registry(|r| bus_g.invoke(r, &mut bus.notify, 0, len, case)).is_ok(),
                    Err(_) => false,
                }
            };
            if sent { Vec::new() } else { with_state(|s| s.svc.give_up(&mut Global, case)).unwrap_or_default() }
        }
        Action::Bind { pid, symbol, shim, .. } => {
            if linux::win32_bind(pid, &symbol, shim).is_err() {
                return with_state(|s| s.svc.exited(&mut Global, pid)).unwrap_or_default();
            }
            Vec::new()
        }
        Action::Rollback { case, pid, checkpoint, shim, .. } => {
            linux::win32_unbind(pid, shim.id);
            let cp = with_state(|s| s.checkpoints.remove(&checkpoint)).flatten();
            let agent = with_state(|s| (s.svc.agent(), s.vol.map(|v| v.0)));
            let r = match (cp.as_ref(), agent) {
                (Some(cp), Some((agent, vol))) => {
                    snap::verify(cp).and_then(|()| snap::rewind(cp, agent, vol)).map_err(|f| -f.errno)
                }
                _ => Err(-2),
            };
            with_state(|s| {
                if let Some(cp) = cp {
                    s.checkpoints.insert(checkpoint, cp);
                }
                s.svc.rolled_back(&mut Global, case, r, now)
            })
            .unwrap_or_default()
        }
        Action::Leave { pid } => {
            linux::win32_leave(pid);
            Vec::new()
        }
        Action::Release { checkpoint } => {
            if let Some(cp) = with_state(|s| s.checkpoints.remove(&checkpoint)).flatten() {
                snap::release(cp);
            }
            Vec::new()
        }
        Action::Promote { symbol, shim } => {
            linux::win32_promote(&symbol, shim);
            Vec::new()
        }
        Action::GiveUp { pid, symbol } => {
            linux::win32_give_up(pid, &symbol);
            Vec::new()
        }
        Action::Retire { shim } => {
            linux::win32_retire(shim);
            Vec::new()
        }
        Action::Kill { pid } => {
            kprintln!("adapt: pid {} cannot be rewound safely: killed", pid);
            linux::kill(pid);
            Vec::new()
        }
    }
}

/// Checkpoint `pid` before a shim runs in it: memory, threads, descriptors,
/// Win32 handles and (with a volume) a snapshot of its working directory.
/// What identifies the process becomes forbidden in bundles.
fn checkpoint(pid: i32) -> Result<u64, i64> {
    let (agent, vol) = with_state(|s| (s.svc.agent(), s.vol)).ok_or(-38)?;
    if let Some(ids) = linux::identifiers(pid) {
        with_state(|s| ids.iter().for_each(|i| s.svc.forbidden.string(i)));
    }
    let id = snap::next_id().ok_or(-38)?;
    let cwd = linux::cwd_of(pid).ok_or(-3)?;
    let scope = match vol {
        Some((cap, volume)) if cwd != "/" => Some(snap::Scope { path: &cwd, client: agent, cap: Some(cap), volume }),
        _ => None,
    };
    let cp = snap::take_checkpoint(pid, id, scope).map_err(|e| -e)?;
    let id = cp.meta.id;
    with_state(|s| s.checkpoints.insert(id, cp));
    Ok(id)
}

/// Wake `adapt_keeper`.
pub fn kick() {
    let t = ADAPTD.load(Ordering::Acquire);
    if t != 0 {
        sched::wake(Tid(t));
    }
}

/// `init`'s original `Object::Adapt` capability.
pub fn init_cap() -> Option<CapId> {
    *INIT_CAP.lock()
}

/// The service's agent, `init`'s capability naming it, and its intents.
pub fn service() -> Option<ServiceInfo> {
    *SERVICE.lock()
}

/// Take a signed bundle out of `agent`'s outbox (`adapt.export_bundle`'s
/// reply is the ticket).
pub fn take_bundle(agent: AgentId, ticket: u64) -> Option<Vec<u8>> {
    with_state(|s| s.svc.take_bundle(agent, ticket)).flatten()
}

/// Service counters and residue.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Open cases.
    pub cases: usize,
    /// Pre-shim checkpoints held.
    pub checkpoints: usize,
    /// Installed shims.
    pub shims: usize,
    /// Wasm instances of shims.
    pub instances: usize,
    /// Bundles waiting in outboxes.
    pub outbox: usize,
    /// (promoted, abandoned, rollbacks) so far.
    pub stats: (u64, u64, u64),
}

/// Current counters.
pub fn usage() -> Usage {
    with_state(|s| Usage {
        cases: s.svc.engine.cases().count(),
        checkpoints: s.checkpoints.len(),
        shims: s.svc.shims.len(),
        instances: s.svc.shims.instances(),
        outbox: s.svc.outbox_len(),
        stats: s.svc.engine.stats(),
    })
    .unwrap_or_default()
}
