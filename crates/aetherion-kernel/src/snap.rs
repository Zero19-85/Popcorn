//! Live checkpoints of Linux processes ([`ophanim_snap`] + the personality's
//! [`virtue_linux::snap`] + AetherionFS snapshots).
//!
//! * Agent `snap` (child of `init`) serves `snap.create`, `snap.restore`,
//!   `snap.fork` and `snap.drop` in a new top-level `snap` namespace;
//!   `init` holds the original `Object::Snap(1)` capability (WRITE:
//!   checkpoint a process). A checkpoint is an `Object::Checkpoint` minted
//!   for its creator (EXECUTE restore / fork, WRITE drop).
//! * **Create**: freeze the process (every thread parked: nothing of it runs),
//!   capture registers, FS/GS bases, FPU state, signal state, areas,
//!   descriptors and every private page into owned frames with a keyed
//!   BLAKE3 digest each (bound to checkpoint, address and protection), take
//!   an AetherionFS snapshot (O(1)) and digest the scoped directory if one was
//!   asked (the sender's volume capability must allow snapshots), thaw,
//!   then seal the manifest with a keyed MAC. Pages are charged to the
//!   creator's `MemoryBytes` budget.
//! * **Restore** / **fork**: every page digest and the MAC are verified
//!   first (`-EBADMSG`, audited `SnapTampered` with the section). Restore
//!   freezes the process, rewinds the scoped directory to the snapshot
//!   (`restore_subtree`, needs a volume capability with WRITE | EXECUTE) and
//!   checks its digest, rebuilds the address space from the verified frames
//!   and replaces the process's threads, descriptors and state; fork starts
//!   a new process from the image.
//! * Keys are per boot (random): a checkpoint never outlives the boot.
//!
//! Lock order: `SNAP` is a sleeping mutex held only for table operations,
//! never together with `STORAGE`, `LINUX` or another sleeping mutex (an
//! entry is taken out of the table while it is worked on). `snap_keeper` takes
//! `LINUX` (freeze, capture, restore) and `STORAGE` (snapshots) one at a
//! time, never both.

#![cfg_attr(not(feature = "selftest-snap"), allow(dead_code))] // query API: first user is the snap self-test

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use cherub_cap::{CapId, Rights};
use dominion_bus::{BusError, Delivery, Inbound, Listener, SchemaId};
use ophanim_agent::budget::Resource;
use ophanim_agent::sched::{self, Placement, Process, Tid};
use ophanim_agent::sync::Mutex;
use ophanim_agent::{AgentId, Budget, Object, with_registry};
use ophanim_snap::service::{self, Auth, Entry, Failure, Op, Request, Table};
use ophanim_snap::{Checkpoint, FsScope, Meta, PAGE, PageStore, Section, SnapError};
use seraph_frame::addr::PageSize;
use seraph_frame::mem::PhysFrame;
use seraph_frame::sync::SpinLock;
use virtue_linux::errno;
use virtue_linux::mm::Prot;

use crate::storage::STORAGE;
use crate::{ipc, kprintln, linux, platform};

/// How long a process may take to park every thread.
const FREEZE_TIMEOUT_NS: u64 = 2_000_000_000;
/// `snap_keeper` period when idle.
const IDLE_PERIOD_NS: u64 = 50_000_000;

/// Checkpoint pages in owned cherub-mm frames.
#[derive(Debug, Default)]
pub struct FrameStore;

/// Frames currently holding checkpoint pages.
static FRAMES: AtomicU64 = AtomicU64::new(0);

impl PageStore for FrameStore {
    type Page = PhysFrame;
    fn store(&mut self, data: &[u8; PAGE]) -> Result<PhysFrame, SnapError> {
        let f = cherub_mm::frames().and_then(|a| a.alloc(PageSize::Size4K)).ok_or(SnapError::NoMemory)?;
        if !f.write_bytes(0, data) {
            self.release(f);
            return Err(SnapError::NoMemory);
        }
        FRAMES.fetch_add(1, Ordering::Relaxed);
        Ok(f)
    }
    fn load(&self, page: &PhysFrame, out: &mut [u8; PAGE]) {
        page.read_bytes(0, out);
    }
    fn release(&mut self, page: PhysFrame) {
        FRAMES.fetch_sub(1, Ordering::Relaxed);
        if let Some(a) = cherub_mm::frames() {
            a.free(page);
        }
    }
}

struct State {
    table: Table<PhysFrame>,
    key: [u8; 32],
}

/// Live checkpoints (sleeping mutex; see the module docs).
static SNAP: Mutex<Option<State>> = Mutex::new(None);
static SNAPD: AtomicU64 = AtomicU64::new(0);
static INIT_CAP: SpinLock<Option<CapId>> = SpinLock::new(None);
/// The service's agent, `init`'s capability naming it, and its intents.
pub type ServiceInfo = (AgentId, CapId, [(SchemaId, CapId); 4]);
static SERVICE: SpinLock<Option<ServiceInfo>> = SpinLock::new(None);

struct SnapBus {
    listeners: Vec<Listener>,
    inbound: Vec<Inbound>,
}

/// Bring the service up: agent `snap`, namespace `snap`, `init`'s original
/// `Object::Snap(1)`, the per-boot key, thread `snap_keeper`.
pub fn init() {
    let Some(caps) = ipc::boot_caps() else { return };
    let started = {
        let mut bus = ipc::BUS.lock();
        with_registry(|r| {
            let auth = r.agent(caps.init).expect("init").self_cap();
            let (agent, to_agent) =
                r.spawn(caps.init, auth, "snap", Budget::ZERO, Rights::READ).map_err(BusError::Denied)?;
            let ns = bus.create_namespace(r, caps.init, caps.root, "snap")?;
            let ns_svc = r.delegate(caps.init, ns, to_agent, Rights::WRITE).map_err(BusError::Denied)?;
            let [create, restore, fork, drop] = service::schemas();
            let intents = [
                bus.register(r, agent, ns_svc, create)?,
                bus.register(r, agent, ns_svc, restore)?,
                bus.register(r, agent, ns_svc, fork)?,
                bus.register(r, agent, ns_svc, drop)?,
            ];
            let listeners = intents.iter().map(|&(_, c)| bus.listen(r, agent, c)).collect::<Result<Vec<_>, _>>()?;
            let cap = r.grant_original(caps.init, Object::Snap(1), Rights::ALL).map_err(BusError::Denied)?;
            Ok::<_, BusError>((agent, to_agent, intents, listeners, cap))
        })
    };
    let (agent, to_agent, intents, listeners, cap) = match started {
        Ok(s) => s,
        Err(e) => {
            kprintln!("  snap        \x1b[91mservice not started: {:?}\x1b[0m", e);
            return;
        }
    };
    let mut key = [0u8; 32];
    if crate::attest::with(|a| a.random(&mut key)).is_none() {
        linux::random(&mut key);
    }
    *SNAP.lock() = Some(State { table: Table::default(), key });
    *INIT_CAP.lock() = Some(cap);
    *SERVICE.lock() = Some((agent, to_agent, intents));
    let bus = SnapBus { listeners, inbound: Vec::new() };
    let mut p = Process::kernel("snap");
    match p.spawn_on("snap-keeper", Some(agent), Placement::Any, move || snap_keeper(bus)) {
        Ok(t) => SNAPD.store(t.0, Ordering::Release),
        Err(e) => kprintln!("  snap        \x1b[91msnap-keeper not started: {:?}\x1b[0m", e),
    }
    kprintln!(
        "  snap        agent {} serves snap.create/snap.restore/snap.fork/snap.drop: freeze + capture Ring-3 processes (registers, FPU, FS/GS, pages, descriptors) + AetherionFS snapshot scope, keyed BLAKE3 per page + manifest MAC (per-boot key)",
        agent
    );
}

fn snap_keeper(mut bus: SnapBus) {
    loop {
        for l in &bus.listeners {
            while let Some(i) = l.accept() {
                bus.inbound.push(i);
            }
        }
        for inbound in &mut bus.inbound {
            let _ = inbound.serve(4, serve);
        }
        let dead = SNAP.lock().as_mut().map(|s| with_registry(|r| s.table.sweep(r))).unwrap_or_default();
        if !dead.is_empty() {
            kprintln!("snap: dropped {} checkpoint(s) whose capability is gone", dead.len());
        }
        for e in dead {
            discard(e.cp, e.owner, e.charged);
        }
        sched::block(Some(platform::now_ns() + IDLE_PERIOD_NS));
    }
}

fn key() -> Option<[u8; 32]> {
    SNAP.lock().as_ref().map(|s| s.key)
}

/// One `snap.*` delivery: decode -> authorize (registry) -> execute ->
/// audit (registry).
fn serve(d: &Delivery<'_>) -> i64 {
    let req = match service::decode(d) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let auth = match with_registry(|r| service::authorize(r, &req)) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match auth {
        Auth::Create { parent, volume } => create(&req, parent, volume),
        Auth::Checkpoint { id, cap, volume } => {
            let r = match req.op {
                Op::Restore => restore(&req, id, volume),
                Op::Fork => fork(id),
                Op::Drop => drop_checkpoint(&req, id, cap),
                Op::Create => Err(Failure::errno(22)),
            };
            with_registry(|reg| service::audit(reg, &req, id, r))
        }
    }
}

fn snapshot_name(id: u64) -> String {
    format!("snap-{id}")
}

fn tampered(e: SnapError) -> Failure {
    Failure { errno: e.errno(), tampered: Some(e.section()) }
}

/// Resolve the sender's volume capability handle (authorized already).
fn volume_cap(req: &Request) -> Option<CapId> {
    with_registry(|r| r.resolve_handle(req.client, req.vol).ok())
}

/// The file-system scope of a checkpoint: `path`, snapshotted (and later
/// rewound) with `client`'s volume capability `cap` on volume `volume`.
pub(crate) struct Scope<'a> {
    pub path: &'a str,
    pub client: AgentId,
    pub cap: Option<CapId>,
    pub volume: u64,
}

/// A fresh checkpoint id (unique across `snap.*` and the soft-start
/// service: personality file holds and snapshot names are keyed by it).
pub(crate) fn next_id() -> Option<u64> {
    SNAP.lock().as_mut().map(|s| s.table.next_id())
}

/// Freeze `pid`, capture it as checkpoint `id` (and snapshot `scope`), thaw
/// it, seal the image. On failure nothing is left behind.
pub(crate) fn take_checkpoint(pid: i32, id: u64, scope: Option<Scope<'_>>) -> Result<Checkpoint<PhysFrame>, i64> {
    let key = key().ok_or(errno::ENOSYS)?;
    linux::freeze(pid, FREEZE_TIMEOUT_NS)?;
    // Everything of the process is parked: capture memory and state.
    let captured = linux::capture(pid, id, |c| {
        let mut cp = Checkpoint::new(Meta {
            id,
            pid: c.pid,
            comm: c.comm.clone(),
            created_ns: platform::now_ns(),
            generation: 0,
        });
        cp.threads = c.threads.clone();
        cp.regions = c.regions.clone();
        cp.handles = c.handles.clone();
        cp.process = c.process.clone();
        let mut store = FrameStore;
        let r = c.mm.for_each_page(
            // File pages not filled yet are read now: a checkpoint holds every
            // page itself and never depends on a file.
            |req| linux::fill_pages(req).map_err(|_| SnapError::Malformed(Section::Pages)),
            |va, prot, data| cp.add_page(&mut store, &key, va, prot.bits(), data),
            |_| SnapError::Malformed(Section::Pages),
        );
        match r {
            Ok(()) => Ok(cp),
            Err(e) => {
                cp.release(&mut store);
                Err(e)
            }
        }
    });
    let mut cp = match captured {
        Ok(Ok(cp)) => cp,
        Ok(Err(e)) => {
            linux::release_checkpoint(id);
            linux::thaw(pid);
            return Err(e.errno());
        }
        Err(e) => {
            linux::thaw(pid);
            return Err(e);
        }
    };
    // Still frozen: the file system scope.
    let mut failed = None;
    if let Some(scope) = scope {
        let name = snapshot_name(id);
        let mut st = STORAGE.lock();
        let r = match (st.volume.as_mut(), scope.cap) {
            (Some(v), Some(cap)) => with_registry(|r| v.snapshot(r, scope.client, cap, &name))
                .map_err(errno::from_service)
                .and_then(|_| v.fs().tree_digest(Some(&name), scope.path).map_err(|_| errno::ENOENT)),
            _ => Err(errno::ENODEV),
        };
        drop(st);
        match r {
            Ok(digest) => {
                cp.fs =
                    Some(FsScope { volume: scope.volume, snapshot: name, path: scope.path.into(), digest: digest.0 })
            }
            Err(e) => failed = Some(e),
        }
    }
    linux::thaw(pid);
    let failed = failed.or_else(|| cp.seal(&key).err().map(SnapError::errno));
    match failed {
        Some(errno) => {
            release(cp);
            Err(errno)
        }
        None => Ok(cp),
    }
}

fn create(req: &Request, parent: CapId, volume: Option<u64>) -> i64 {
    let Some(id) = next_id() else { return -38 };
    let refuse = |errno: i64| with_registry(|r| service::audit(r, req, id, Err(Failure::errno(errno))));
    let scope = match (req.scope.as_deref(), volume) {
        (Some(path), Some(volume)) => Some(Scope { path, client: req.client, cap: volume_cap(req), volume }),
        _ => None,
    };
    let cp = match take_checkpoint(req.pid, id, scope) {
        Ok(cp) => cp,
        Err(e) => return refuse(e),
    };
    let bytes = cp.page_bytes();
    if with_registry(|r| r.charge(req.client, Resource::MemoryBytes, bytes)).is_err() {
        discard(cp, req.client, 0);
        return refuse(errno::ENOMEM);
    }
    // Mint the creator's capability (a refusal is audited there).
    match with_registry(|r| service::finish_create(r, req.client, parent, id, req.pid)) {
        Ok(handle) => {
            let cap = with_registry(|r| r.resolve_handle(req.client, handle as u64)).expect("just minted");
            if let Some(s) = SNAP.lock().as_mut() {
                s.table.insert(Entry { cp, owner: req.client, cap, charged: bytes });
            }
            handle
        }
        Err(e) => {
            discard(cp, req.client, bytes);
            e
        }
    }
}

/// Free a checkpoint: its frames, its hold on open files, its snapshot, its
/// budget charge.
fn discard(cp: Checkpoint<PhysFrame>, owner: AgentId, charged: u64) {
    if charged > 0 {
        with_registry(|r| r.refund(owner, Resource::MemoryBytes, charged)).ok();
    }
    release(cp);
}

/// Free a checkpoint that was never charged: its frames, its hold on open
/// files, its volume snapshot.
pub(crate) fn release(cp: Checkpoint<PhysFrame>) {
    let id = cp.meta.id;
    let snapshot = cp.fs.as_ref().map(|f| f.snapshot.clone());
    cp.release(&mut FrameStore);
    linux::release_checkpoint(id);
    if let Some(name) = snapshot {
        let mut st = STORAGE.lock();
        if let Some(v) = st.volume.as_mut() {
            let _ = v.fs().delete_snapshot(&name);
        }
    }
}

/// Take entry `id` out of the table while it is worked on.
fn take(id: u64) -> Result<Entry<PhysFrame>, Failure> {
    SNAP.lock().as_mut().and_then(|s| s.table.remove(id)).ok_or(Failure::errno(2))
}

fn put_back(e: Entry<PhysFrame>) {
    if let Some(s) = SNAP.lock().as_mut() {
        s.table.insert(e);
    }
}

/// Rebuild a verified checkpoint's address space in a fresh space.
fn rebuild(cp: &Checkpoint<PhysFrame>) -> Result<virtue_linux::mm::Mm<linux::KSpace>, i64> {
    let space = linux::new_space()?;
    let mut mm = virtue_linux::build_mm(space, &cp.regions, &cp.process)?;
    let mut buf = [0u8; PAGE];
    for p in &cp.pages {
        FrameStore.load(&p.page, &mut buf);
        if let Err(e) = mm.restore_page(p.va, Prot::from_bits(p.prot), &buf) {
            drop(mm.release());
            return Err(e);
        }
    }
    Ok(mm)
}

fn with_entry<T>(id: u64, f: impl FnOnce(&Entry<PhysFrame>) -> Result<T, Failure>) -> Result<T, Failure> {
    let key = key().ok_or(Failure::errno(38))?;
    let e = take(id)?;
    let r = match e.cp.verify(&FrameStore, &key) {
        Ok(()) => f(&e),
        Err(err) => Err(tampered(err)),
    };
    put_back(e);
    r
}

fn restore(req: &Request, id: u64, volume: Option<u64>) -> Result<i32, Failure> {
    with_entry(id, |e| {
        if let Some(f) = &e.cp.fs
            && Some(f.volume) != volume
        {
            return Err(Failure::errno(13));
        }
        rewind(&e.cp, req.client, volume_cap(req)).map(|()| e.cp.meta.pid)
    })
}

/// Check checkpoint `cp`'s seal (every page digest and the manifest MAC).
pub(crate) fn verify(cp: &Checkpoint<PhysFrame>) -> Result<(), Failure> {
    let key = key().ok_or(Failure::errno(38))?;
    cp.verify(&FrameStore, &key).map_err(tampered)
}

/// Put process `cp.meta.pid` back to verified checkpoint `cp`: freeze it,
/// rewind the scoped directory (with `client`'s volume capability `cap`)
/// and check its digest, rebuild its memory, replace its threads,
/// descriptors and state. On failure it is thawed as it was.
pub(crate) fn rewind(cp: &Checkpoint<PhysFrame>, client: AgentId, cap: Option<CapId>) -> Result<(), Failure> {
    let pid = cp.meta.pid;
    let id = cp.meta.id;
    linux::freeze(pid, FREEZE_TIMEOUT_NS).map_err(Failure::errno)?;
    let fail = |f: Failure| {
        linux::thaw(pid);
        Err(f)
    };
    if let Some(f) = &cp.fs {
        let mut st = STORAGE.lock();
        let r = match (st.volume.as_mut(), cap) {
            (Some(v), Some(cap)) => match with_registry(|r| v.restore_subtree(r, client, cap, &f.snapshot, &f.path)) {
                Ok(_) => Ok(v.fs().tree_digest(None, &f.path).map(|d| d.0)),
                Err(e) => Err(errno::from_service(e)),
            },
            _ => Err(errno::ENODEV),
        };
        drop(st);
        match r {
            Ok(Ok(d)) if d == f.digest => {}
            Ok(_) => return fail(tampered(SnapError::Tampered(Section::Fs))),
            Err(errno) => return fail(Failure::errno(errno)),
        }
    }
    let mm = match rebuild(cp) {
        Ok(mm) => mm,
        Err(errno) => return fail(Failure::errno(errno)),
    };
    match linux::restore(pid, id, cp, mm) {
        Ok(()) => Ok(()),
        Err(errno) => fail(Failure::errno(errno)),
    }
}

fn fork(id: u64) -> Result<i32, Failure> {
    with_entry(id, |e| {
        let mm = rebuild(&e.cp).map_err(Failure::errno)?;
        linux::fork_checkpoint(id, &e.cp, mm).map_err(Failure::errno)
    })
}

fn drop_checkpoint(req: &Request, id: u64, cap: CapId) -> Result<i32, Failure> {
    let e = take(id)?;
    discard(e.cp, e.owner, e.charged);
    with_registry(|r| r.delete(req.client, cap)).ok();
    Ok(0)
}

/// Wake `snap_keeper` (an intent was sent).
pub fn kick() {
    let t = SNAPD.load(Ordering::Acquire);
    if t != 0 {
        sched::wake(Tid(t));
    }
}

/// `init`'s original `Object::Snap` capability.
pub fn init_cap() -> Option<CapId> {
    *INIT_CAP.lock()
}

/// The service's agent, `init`'s capability naming it, and its intents.
pub fn service() -> Option<ServiceInfo> {
    *SERVICE.lock()
}

/// (live checkpoints, bytes of pages they hold, frames holding pages).
pub fn usage() -> (usize, u64, u64) {
    let (n, b) = SNAP.lock().as_ref().map_or((0, 0), |s| (s.table.len(), s.table.page_bytes()));
    (n, b, FRAMES.load(Ordering::Relaxed))
}

/// Flip one bit of checkpoint `id`'s first page in place (self-test of the
/// tamper check; flipping twice puts it back).
#[cfg(feature = "selftest-snap")]
pub fn flip_page_bit(id: u64) -> bool {
    let g = SNAP.lock();
    let Some(p) = g.as_ref().and_then(|s| s.table.get(id)).and_then(|e| e.cp.pages.first()) else { return false };
    let mut b = [0u8; 1];
    p.page.read_bytes(0, &mut b);
    p.page.write_bytes(0, &[b[0] ^ 1])
}
