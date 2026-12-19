//! Slow work done **without** the personality lock.
//!
//! The personality's state is guarded by one short lock in the kernel
//! (`LINUX`, IRQ-safe), held only for in-memory bookkeeping. Anything that
//! can take long is a [`Job`], run by the calling thread with no
//! personality lock held and interrupts enabled:
//!
//! * volume I/O (AetherionFS through the `Volume` service; the kernel runs it
//!   under the storage lock, a sleeping mutex);
//! * loading a program (reading it, parsing it, building a *fresh* address
//!   space nobody else can see);
//! * copying an address space for `fork`: the parent's [`Mm`] is *checked
//!   out* of the personality for the copy. Threads that need it meanwhile
//!   (a system call or page fault of a sibling) sleep until it is checked
//!   back in; nothing spins;
//! * GPU work (DRM ioctls: device commands under the GPU lock);
//! * attestation (`/dev/aetherion-attest`: key generation and ML-DSA
//!   signing under the attestation lock);
//! * bypass-lane batches (block lanes under the storage lock, GPU lanes
//!   under the GPU lock): the job itself takes the ring entries, runs them
//!   and posts the completions, so the handler changes nothing before it.
//!
//! Protocol (the same restart model as a blocked call):
//!
//! 1. A handler asks for the *k*-th job of the current call
//!    ([`Linux::fs`], [`Linux::load_job`], [`Linux::fork_job`], ...). If
//!    the thread's log already holds a result for an identical request at
//!    position *k*, it is served. Otherwise the request is recorded and the
//!    handler bails out with the internal [`EDEFER`].
//! 2. [`Linux::syscall`] returns [`Dispatch::Job`]; the kernel drops the
//!    lock, runs [`Job::run`], hands the result to [`Linux::job_done`] and
//!    dispatches the same call again.
//! 3. The replay is served the logged results in order. A replay that
//!    diverges (another thread changed something in between) asks for a
//!    different request: the stale results are discarded (and whatever they
//!    hold released) and the new request is run.
//!
//! The rule that makes this sound: **a handler changes no personality state
//! before its last job** (it reads, asks, then commits), so a replayed call
//! behaves like one atomic run that happened at the time of its final round.
//!
//! Teardown that may be slow (committing a closed file, freeing a dead
//! address space, closing a DRM client) is queued as [`Deferred`] work and
//! run by the kernel after the lock is dropped.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use cherub_fs::service::{ServiceError, open};
use cherub_fs::{DirEntry, FsError, ObjectKind, Stat};
use ophanim_agent::{AgentId, Object};
use seraph_frame::user::UserContext;

use alloc::sync::Arc;

use crate::elf;
use crate::errno::*;
use crate::files::{DirOp, o};
use crate::lanes::{BlockGeometry, LaneCore};
use seraph_gpu::kms::{
    ClientId, ConnectorInfo, CrtcInfo, DumbInfo, EncoderInfo, FbInfo, FbRequest, GpuDevice, Kms, KmsError, ModeInfo,
    Node, Resources,
};
use seraph_gpu::{DeviceInfo, Rect};

use crate::attest::AttestVal;
use crate::linux::{Host, Id, Linux, Loaded, from_service};
use crate::mm::{Backing, CHUNK, FillBufs, FillReq, Mm, PAGE, STACK_TOP, Tally, UserSpace};
use crate::stack::{self, at};
use crate::vfs;

/// Internal "run a job first" marker. Never returned to user space:
/// [`Linux::syscall`] turns it into [`Dispatch::Job`] (or `EIO` and a log
/// line if a handler raised it without recording a request).
pub(crate) const EDEFER: Errno = 1 << 20;

/// Volume work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FsJob {
    /// `stat` of a path, with the given authority.
    Stat { agent: AgentId, vol: CapId, path: String },
    /// Resolve an absolute path through the volume's symbolic links
    /// ([`cherub_fs::AetherionFs::walk`]; READ), the last one only with
    /// `follow`; `hops` links were followed already.
    Walk { agent: AgentId, vol: CapId, path: String, follow: bool, hops: u32 },
    /// `readlink` of a canonical path (READ).
    Readlink { agent: AgentId, vol: CapId, path: String },
    /// `symlink`: a link at `path` to `target` with the process's
    /// authority (WRITE), then a commit with the personality's.
    Symlink { agent: AgentId, vol: CapId, path: String, target: String, commit: (AgentId, CapId) },
    /// `link` / `linkat`: a second name `to` for the file or symbolic link
    /// at `from` (WRITE on `vol` for both), then a commit with the
    /// personality's authority. `expect` (`AT_EMPTY_PATH`): the object an
    /// open description names, which `from` must still name (`ENOENT`).
    Link { agent: AgentId, vol: CapId, from: String, to: String, expect: Option<u64>, commit: (AgentId, CapId) },
    /// `fstat` of an open file capability.
    Fstat { agent: AgentId, cap: CapId },
    /// Read up to `len` bytes at `off`.
    Read { agent: AgentId, cap: CapId, off: u64, len: usize },
    /// Write `data`.
    Write { agent: AgentId, cap: CapId, at: WriteAt, data: Vec<u8> },
    /// Open (creating / truncating per Linux `flags`): stat, checks, open, fstat.
    /// A file it creates gets permission bits `mode` (already masked by the
    /// umask; `None`: left unset).
    /// A file of `busy` (a running program) is not opened for writing or
    /// truncated (`ETXTBSY`). `scope`: a restricted process's directory
    /// scope and the rights it needs, checked by object first.
    Open {
        agent: AgentId,
        vol: CapId,
        path: String,
        flags: u32,
        mode: Option<u32>,
        busy: Vec<u64>,
        scope: Option<(AgentId, CapId, Rights)>,
    },
    /// A second handle (READ, with `write` also WRITE, from volume
    /// capability `vol`) to the object the open file capability `file`
    /// names: no path is looked up, so it reaches a file that is open and
    /// unlinked, never one created at its old path since (PUI-48).
    Reopen { agent: AgentId, vol: CapId, file: CapId, write: bool },
    /// The volume's size and use (`statfs`; READ, any scope of it).
    Statfs { agent: AgentId, vol: CapId },
    /// List a directory.
    Readdir { agent: AgentId, vol: CapId, path: String },
    /// Commit the volume.
    Sync { agent: AgentId, vol: CapId },
    /// `ftruncate` of an open file capability.
    Truncate { agent: AgentId, cap: CapId, size: u64 },
    /// `truncate` of a path: open for writing, truncate, close, commit.
    TruncatePath {
        agent: AgentId,
        vol: CapId,
        path: String,
        size: u64,
        busy: Vec<u64>,
        scope: Option<(AgentId, CapId, Rights)>,
    },
    /// `mkdir` / `unlink` / `rmdir` with the process's authority, then a
    /// commit with the personality's.
    /// `mode`: permission bits of a directory `mkdir` creates.
    Dir { agent: AgentId, vol: CapId, path: String, op: DirOp, mode: Option<u32>, commit: (AgentId, CapId) },
    /// `chmod` family and `utimensat`: set permission bits or the
    /// modification time (WRITE on `vol`), then a commit with the
    /// personality's authority.
    Chmod { agent: AgentId, vol: CapId, target: ChmodTarget, attr: Attr, commit: (AgentId, CapId) },
    /// `rename` / `renameat2` with the process's authority, then a commit
    /// with the personality's.
    Rename {
        agent: AgentId,
        vol: CapId,
        from: String,
        to: String,
        noreplace: bool,
        exchange: bool,
        commit: (AgentId, CapId),
    },
    /// A directory-snapshot request ([`crate::dirsnap`]) on directory
    /// object `obj` at `path`, with the process's authority (commits with
    /// the personality's).
    Snap { agent: AgentId, vol: CapId, op: crate::dirsnap::SnapOp, path: String, obj: u64, commit: (AgentId, CapId) },
}

/// The metadata a [`FsJob::Chmod`] sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Attr {
    /// Permission bits.
    Mode(u32),
    /// Modification time, Unix nanoseconds (`None`: the volume clock's now).
    Mtime(Option<u64>),
}

/// What a [`FsJob::Chmod`] changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ChmodTarget {
    /// A path, with the process's own authority.
    Path(String),
    /// An open description's file capability (the personality's).
    File(CapId),
}

/// Work on kernel services other than the volume and the GPU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HostJob {
    /// `reboot`: restart, halt or power off.
    Power(crate::power::PowerCmd),
    /// Open a Ring-3 mesh stream lane for a process agent.
    NetOpen { agent: AgentId, net: CapId, spec: crate::netdev::NetSpec },
    /// Mesh status through a process's capability.
    NetStatus { agent: AgentId, net: CapId },
    /// A NIC's facts through a process's mesh capability (READ).
    NetNicInfo { agent: AgentId, net: CapId, nic: u32 },
    /// A blackhole-policy request through a process's `Object::NetPolicy`.
    NetPolicy { agent: AgentId, pol: CapId, op: crate::netdev::PolicyOp },
    /// A raw lane's NIC address and gateway.
    NetSetIpv4 { agent: AgentId, net: CapId, stream: u64, ip: [u8; 4], gw: Option<[u8; 6]> },
    /// Intent-bus work (`/dev/aetherion-bus`).
    Bus(crate::bus::BusJob),
    /// Read a log record file (`/dev/aetherion-logs`).
    LogRead { agent: AgentId, cap: CapId, file: u32, off: u64, len: usize },
    /// Write a log record file in place.
    LogWrite { agent: AgentId, cap: CapId, file: u32, off: u64, data: Vec<u8> },
    /// `membarrier`: a full barrier on every online CPU.
    Membarrier,
    /// Unlock the encrypted `/data` volume (`/dev/aetherion-data`) through
    /// `agent`'s kind-14 capability `cap` (EXECUTE).
    DataUnlock { agent: AgentId, cap: CapId, pass: crate::datadev::Passphrase },
}

/// What host work produced (`M`: shared memory).
#[derive(Clone, Debug)]
pub(crate) enum HostVal<M> {
    Unit,
    Status([u64; 3]),
    Lane(crate::netdev::NetLane<M>),
    Nic(crate::netdev::NicFacts),
    Policy(crate::netdev::PolicyOut),
    Bus(crate::bus::BusVal),
    Data(Vec<u8>),
}

/// Where a write goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteAt {
    /// At this offset.
    At(u64),
    /// At the end (`O_APPEND`), decided under the volume lock.
    End,
}

/// What volume work produced.
#[derive(Clone, Debug)]
pub(crate) enum FsVal {
    Unit,
    Stat(Stat),
    Data(Vec<u8>),
    Wrote {
        n: usize,
        at: u64,
    },
    Opened {
        cap: CapId,
        stat: Stat,
        dir: bool,
        changed: bool,
    },
    Entries(Vec<DirEntry>),
    /// A [`FsJob::Statfs`] answer.
    Statfs(cherub_fs::FsInfo),
    Snap(crate::dirsnap::SnapOut),
    /// Where a [`FsJob::Walk`] ended: the canonical path (or, when it
    /// reached a mount point or left the `/data` volume, the rest from
    /// there, unnormalised) and the links followed so far.
    Walked {
        path: String,
        end: WalkEnd,
        hops: u32,
    },
    /// A link target.
    Link(String),
}

/// How a [`FsJob::Walk`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WalkEnd {
    /// On a volume: the path is canonical (global: `/data/...` on the
    /// `/data` volume).
    Here,
    /// At `/proc`, `/sys` or `/dev` (resolved lexically), or at `/data`
    /// (the walk goes on there).
    Mount,
    /// The `/data` volume was left (an absolute link target, `..` at its
    /// root): the walk goes on from the global root.
    Escape,
}

/// The `/data` mount point.
pub(crate) const DATA: &str = "/data";

/// `path` on the `/data` volume, if it lies there (`/data` itself is its
/// root).
pub(crate) fn data_rel(path: &str) -> Option<&str> {
    match path.strip_prefix(DATA)? {
        "" => Some("/"),
        r if r.starts_with('/') => Some(r),
        _ => None,
    }
}

/// Object numbers of the `/data` volume carry this bit in the personality
/// (AetherionFS numbers objects per volume, from 1 up: never near it), so
/// caches, locks, running programs and inode numbers keyed by object never
/// mix the two volumes. Jobs strip it on the way in and set it on the way
/// out.
pub(crate) const DATA_OBJ: u64 = 1 << 62;

/// The `/data` volume's form of the objects in a job's result.
fn tag_data(v: FsVal) -> FsVal {
    match v {
        FsVal::Stat(mut s) => {
            s.obj |= DATA_OBJ;
            FsVal::Stat(s)
        }
        FsVal::Opened { cap, mut stat, dir, changed } => {
            stat.obj |= DATA_OBJ;
            FsVal::Opened { cap, stat, dir, changed }
        }
        FsVal::Entries(mut es) => {
            for e in &mut es {
                e.obj |= DATA_OBJ;
            }
            FsVal::Entries(es)
        }
        v => v,
    }
}

/// The global path of `rel` on the `/data` volume.
pub(crate) fn data_abs(rel: &str) -> String {
    let mut p = String::from(DATA);
    if rel != "/" {
        p.push_str(rel);
    }
    p
}

/// Whether capability `cap` of `agent` names the `/data` volume (the
/// volume, a directory scope of it or a file opened on it).
pub(crate) fn names_data<H: Host>(host: &mut H, agent: AgentId, cap: CapId) -> bool {
    let Some(id) = host.data_volume() else { return false };
    host.registry(|r| {
        matches!(r.lookup(agent, cap, Rights::NONE),
            Ok(Object::Volume(v) | Object::VolumeDir { volume: v, .. } | Object::File { volume: v, .. }) if v == id)
    })
}

/// Run `f` on the volume capability `cap` of `agent` names (`None`: that
/// volume is not served).
pub(crate) fn on_volume<H: Host, R>(
    host: &mut H,
    agent: AgentId,
    cap: CapId,
    f: impl FnOnce(&mut cherub_fs::service::Volume<H::Disk>, &mut ophanim_agent::Registry) -> R,
) -> Option<R> {
    if names_data(host, agent, cap) { host.data(f) } else { host.fs(f) }
}

/// Load a program into a fresh address space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoadJob {
    /// Checked for every file the load reads: the process's agent and its
    /// root and `/data` volume capabilities; the one of the file's volume
    /// must allow READ (`None`: the caller already checked).
    pub auth: Option<(AgentId, Option<CapId>, Option<CapId>)>,
    /// A restricted process: its agent and directory scopes; every file the
    /// load reads (program, `#!` interpreter, ELF interpreter) must be in
    /// one with READ, checked by object after its links were followed.
    pub scopes: Option<(AgentId, Vec<CapId>)>,
    /// The personality's agent and volumes (they read the file): root and
    /// `/data`.
    pub agent: AgentId,
    pub vol: Option<CapId>,
    pub data: Option<CapId>,
    pub path: String,
    pub argv: Vec<Vec<u8>>,
    pub envp: Vec<Vec<u8>>,
    /// Install the read-only pages of a program of at most [`PREFILL_MAX`]
    /// bytes at once (the personality's `prefill` switch: always on but in
    /// host tests of demand paging).
    pub prefill: bool,
}

/// GPU work: one call into the KMS core, under the GPU lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GpuJob {
    Open {
        node: Node,
        rights: Rights,
        /// The opening process's agent (the KMS owner tag: the kernel's
        /// gaming governor learns the DRM master's agent from it).
        owner: u64,
    },
    Info,
    GetCap {
        client: ClientId,
        cap: u64,
    },
    SetClientCap {
        client: ClientId,
        cap: u64,
        value: u64,
    },
    SetMaster {
        client: ClientId,
        on: bool,
    },
    Resources {
        client: ClientId,
    },
    Connector {
        client: ClientId,
        id: u32,
    },
    Encoder {
        client: ClientId,
        id: u32,
    },
    Crtc {
        client: ClientId,
        id: u32,
    },
    SetCrtc {
        client: ClientId,
        crtc: u32,
        fb: Option<u32>,
        x: u32,
        y: u32,
        connectors: Vec<u32>,
        mode: Option<ModeInfo>,
    },
    CreateDumb {
        client: ClientId,
        width: u32,
        height: u32,
        bpp: u32,
    },
    MapDumb {
        client: ClientId,
        handle: u32,
    },
    CloseHandle {
        client: ClientId,
        handle: u32,
    },
    AddFb {
        client: ClientId,
        req: FbRequest,
    },
    GetFb {
        client: ClientId,
        fb: u32,
    },
    RmFb {
        client: ClientId,
        fb: u32,
    },
    DirtyFb {
        client: ClientId,
        fb: u32,
        clips: Vec<Rect>,
    },
    Mmap {
        client: ClientId,
        offset: u64,
        len: u64,
    },
    PageFlip {
        client: ClientId,
        crtc: u32,
        fb: u32,
    },
    Vblank {
        client: ClientId,
        pipe: u32,
    },
}

/// What GPU work produced (`M`: buffer memory).
#[derive(Clone, Debug)]
pub(crate) enum GpuVal<M> {
    Unit,
    Value(u64),
    Client(ClientId),
    Info(DeviceInfo),
    Resources(Resources),
    Connector(ConnectorInfo),
    Encoder(EncoderInfo),
    Crtc(CrtcInfo),
    Dumb(DumbInfo),
    Fb(FbInfo),
    Memory(Vec<M>),
}

/// Identity of a request (what a replay must match).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Key {
    Fs(FsJob),
    Attest(crate::attest::AttestJob),
    Load(LoadJob),
    /// Copy address space `mm` (checked out while it runs); `wx`: the
    /// child keeps the W^X opt-in (PUI-42).
    Fork(u64, bool),
    Gpu(GpuJob),
    /// Serve up to `max` entries of lane `lane` (`write`: the caller may write).
    Lane {
        lane: u64,
        max: u32,
        write: bool,
    },
    /// The block-lane device's geometry.
    BlkGeometry,
    /// Flush one rectangle of framebuffer `fb` through GPU lane `lane`
    /// (a Win32 `DxgiPresent`).
    Present {
        lane: u64,
        fb: u32,
        rect: [u32; 4],
    },
    /// Call soft-start shim `shim` for process `pid` (a Win32 import bound
    /// to a shim).
    Shim {
        pid: Id,
        shim: u64,
        args: Vec<u64>,
    },
    /// Power, mesh lanes.
    Host(HostJob),
}

/// What lane work produced.
#[derive(Clone, Copy, Debug)]
pub(crate) enum LaneVal {
    Served(u64),
    Geometry(BlockGeometry),
}

type GpuResult<S> = Result<GpuVal<<S as UserSpace>::Shared>, Errno>;
type HostResult<S> = Result<HostVal<<S as UserSpace>::Shared>, Errno>;

/// A logged result.
enum Out<S: UserSpace> {
    Fs(Result<FsVal, Errno>),
    Attest(Result<AttestVal, Errno>),
    /// Served once (it owns an address space).
    Load(Option<Result<Box<Loaded<S>>, Errno>>),
    Fork(Option<Result<Box<Mm<S>>, Errno>>),
    Gpu(GpuResult<S>),
    Lane(Result<LaneVal, Errno>),
    Shim(Result<u64, i64>),
    Host(HostResult<S>),
}

/// A result served to a handler.
pub(crate) enum Served<S: UserSpace> {
    Fs(Result<FsVal, Errno>),
    Attest(Result<AttestVal, Errno>),
    Load(Result<Box<Loaded<S>>, Errno>),
    Fork(Result<Box<Mm<S>>, Errno>),
    Gpu(GpuResult<S>),
    Lane(Result<LaneVal, Errno>),
    Shim(Result<u64, i64>),
    Host(HostResult<S>),
}

/// Per-thread (or kernel caller) record of the current call's jobs.
pub(crate) struct JobLog<S: UserSpace> {
    done: Vec<(Key, Out<S>)>,
    cursor: usize,
    want: Option<Key>,
    running: Option<Key>,
    /// The call is run again after a fill (no log entry of its own).
    refilled: bool,
}

impl<S: UserSpace> Default for JobLog<S> {
    fn default() -> Self {
        Self { done: Vec::new(), cursor: 0, want: None, running: None, refilled: false }
    }
}

enum Work<S: UserSpace> {
    Fs(FsJob),
    Attest(crate::attest::AttestJob),
    Load(Box<LoadJob>, Tally),
    Fork {
        mm: u64,
        parent: Box<Mm<S>>,
        wx: bool,
    },
    Gpu(GpuJob),
    Lane {
        core: Option<Arc<LaneCore<S::Shared>>>,
        max: u32,
        write: bool,
    },
    BlkGeometry,
    Present {
        core: Option<Arc<LaneCore<S::Shared>>>,
        fb: u32,
        rect: [u32; 4],
    },
    Shim {
        pid: Id,
        shim: u64,
        args: Vec<u64>,
    },
    Host(HostJob),
    /// File bytes for pages of address space `mm` (no log entry), composed
    /// in a reused buffer set.
    Fill {
        mm: u64,
        req: FillReq,
        bufs: FillBufs,
    },
}

enum Done<S: UserSpace> {
    Attest(Result<AttestVal, Errno>),
    Fs(Result<FsVal, Errno>),
    Load(Result<Box<Loaded<S>>, Errno>),
    Fork { mm: u64, parent: Box<Mm<S>>, child: Result<Box<Mm<S>>, Errno> },
    Gpu(GpuResult<S>),
    Lane(Result<LaneVal, Errno>),
    Shim(Result<u64, i64>),
    Host(HostResult<S>),
    Fill { mm: u64, req: FillReq, data: Result<(), Errno>, bufs: FillBufs },
}

/// Slow work a system call needs, to be run without the personality lock
/// ([`Job::run`]), then handed back with [`Linux::job_done`].
pub struct Job<S: UserSpace>(Work<S>);

/// The result of a [`Job`].
pub struct JobOut<S: UserSpace>(Done<S>);

impl<S: UserSpace> core::fmt::Debug for Job<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Job({})", self.kind())
    }
}

impl<S: UserSpace> core::fmt::Debug for JobOut<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let k = match &self.0 {
            Done::Fs(_) => "fs",
            Done::Attest(_) => "attest",
            Done::Load(_) => "load",
            Done::Fork { .. } => "fork",
            Done::Gpu(_) => "gpu",
            Done::Lane(_) => "lane",
            Done::Shim(_) => "shim",
            Done::Host(_) => "host",
            Done::Fill { .. } => "fill",
        };
        write!(f, "JobOut({k})")
    }
}

/// What a system call wants next.
#[derive(Debug)]
pub enum Dispatch<S: UserSpace> {
    /// Done (or blocked, yielded, exited): act on the step.
    Step(ophanim_agent::Step),
    /// Run this job without the lock, then [`Linux::job_done`] and dispatch
    /// the same call again.
    Job(Job<S>),
}

impl<S: UserSpace> Job<S> {
    /// What kind of work this is (`fs`, `load`, `fork`, `gpu`, `lane`).
    pub fn kind(&self) -> &'static str {
        match &self.0 {
            Work::Fs(_) => "fs",
            Work::Attest(_) => "attest",
            Work::Load(..) => "load",
            Work::Fork { .. } => "fork",
            Work::Gpu(_) => "gpu",
            Work::Lane { .. } | Work::BlkGeometry | Work::Present { .. } => "lane",
            Work::Shim { .. } => "shim",
            Work::Host(_) => "host",
            Work::Fill { .. } => "fill",
        }
    }

    /// Do the work. Call it with **no** personality lock held: it takes the
    /// volume / GPU locks it needs through `host`.
    pub fn run<H: Host<Space = S>>(self, host: &mut H) -> JobOut<S> {
        JobOut(match self.0 {
            Work::Fs(j) => Done::Fs(run_fs(host, j)),
            Work::Attest(j) => Done::Attest(crate::attest::run(host, j)),
            Work::Load(j, tally) => Done::Load(load(host, &j, &tally).map(Box::new)),
            Work::Fork { mm, parent, wx } => {
                let child = host.new_space().and_then(|space| parent.fork(space, wx)).map(Box::new);
                Done::Fork { mm, parent, child }
            }
            Work::Gpu(j) => Done::Gpu(run_gpu(host, j)),
            Work::Lane { core, max, write } => {
                Done::Lane(crate::lanes::run_lane(host, core, max, write).map(LaneVal::Served))
            }
            Work::BlkGeometry => Done::Lane(crate::lanes::run_geometry(host).map(LaneVal::Geometry)),
            Work::Present { core, fb, rect } => {
                Done::Lane(crate::lanes::run_present(host, core, fb, rect).map(LaneVal::Served))
            }
            Work::Shim { pid, shim, args } => Done::Shim(host.shim(pid, shim, &args)),
            Work::Host(j) => Done::Host(run_host(host, j)),
            Work::Fill { mm, req, mut bufs } => {
                let data = run_fill_into(host, &req, &mut bufs);
                Done::Fill { mm, req, data, bufs }
            }
        })
    }

    /// A fill of file-backed pages of address space `mm`, in `bufs`.
    pub(crate) fn fill(mm: u64, req: FillReq, bufs: FillBufs) -> Self {
        Job(Work::Fill { mm, req, bufs })
    }
}

/// Read the file bytes of a fill: whole chunks, each checked against the
/// digest it was measured with (pinned backings: `EBADMSG` if the file
/// changed).
pub fn run_fill<H: Host>(host: &mut H, req: &FillReq) -> Result<Vec<u8>, Errno> {
    let mut bufs = FillBufs::default();
    run_fill_into(host, req, &mut bufs)?;
    Ok(bufs.into_data())
}

/// [`run_fill`] into a reused buffer set (the pages: [`FillBufs::data`]).
pub fn run_fill_into<H: Host>(host: &mut H, req: &FillReq, bufs: &mut FillBufs) -> Result<(), Errno> {
    let (agent, cap) = req.handle.ok_or(EIO)?;
    req.compose_into(bufs, |c, buf| {
        let lo = c * CHUNK;
        let n = req.size.saturating_sub(lo).min(CHUNK) as usize;
        buf.clear();
        buf.resize(n, 0);
        let mut got = 0;
        on_volume(host, agent, cap, |v, r| {
            while got < n {
                match v.read(r, agent, cap, lo + got as u64, &mut buf[got..]) {
                    Ok(0) => break,
                    Ok(k) => got += k,
                    Err(e) => return Err(from_service(e)),
                }
            }
            Ok(())
        })
        .ok_or(EIO)??;
        buf.truncate(got);
        if let Some(want) = req.digest(c)
            && cherub_crypto::blake3::hash(buf).as_bytes() != want
        {
            return Err(EBADMSG);
        }
        Ok(())
    })
}

/// Close work queued while the lock is held, run after it is dropped.
#[derive(Debug)]
pub(crate) enum Close {
    /// Commit (with the personality's root or `/data` capability in `sync`,
    /// the one of the file's volume) and delete a file capability of the
    /// personality.
    Vol { agent: AgentId, sync: Option<(Option<CapId>, Option<CapId>)>, cap: CapId },
    /// Close a `/dev/dri` client of the KMS core (its framebuffers, buffers
    /// and scanouts go with it).
    Gpu { client: ClientId },
    /// End a sealed-enclave session (its keys and queued input are dropped).
    Unseal { session: u64 },
    /// Close a Ring-3 mesh stream (the host's stream handle).
    Net { agent: AgentId, stream: u64 },
    /// Withdraw an intent a closed `/dev/aetherion-bus` descriptor served.
    Bus { agent: AgentId, cap: CapId, id: u64 },
}

/// A `MAP_SHARED` file cache to write back and drop ([`crate::shm`]).
pub(crate) struct Writeback<M> {
    pub agent: AgentId,
    /// The personality's capability of the file's volume (the commit).
    pub vol: Option<CapId>,
    /// The personality's read-write handle (deleted after).
    pub cap: CapId,
    pub size: u64,
    pub pages: Vec<M>,
}

/// Teardown to run after the personality lock is dropped.
pub struct Deferred<S: UserSpace> {
    pub(crate) release: Vec<Mm<S>>,
    pub(crate) close: Vec<Close>,
    /// Lanes to detach from their device and release.
    pub(crate) lanes: Vec<Arc<LaneCore<S::Shared>>>,
    /// Shared file caches to write back.
    pub(crate) writeback: Vec<Writeback<S::Shared>>,
    /// Backings let go: the last holder closes the handle.
    pub(crate) backings: Vec<Arc<Backing>>,
    /// Fill buffers the pool does not keep (freed with the lock dropped:
    /// each release of a 64 KiB run is a TLB shootdown on every CPU).
    pub(crate) fill_bufs: Vec<FillBufs>,
}

impl<S: UserSpace> Default for Deferred<S> {
    fn default() -> Self {
        Self {
            release: Vec::new(),
            close: Vec::new(),
            lanes: Vec::new(),
            writeback: Vec::new(),
            backings: Vec::new(),
            fill_bufs: Vec::new(),
        }
    }
}

impl<S: UserSpace> core::fmt::Debug for Deferred<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Deferred({} spaces, {} closes, {} lanes, {} write-backs)",
            self.release.len(),
            self.close.len(),
            self.lanes.len(),
            self.writeback.len()
        )
    }
}

impl<S: UserSpace> Deferred<S> {
    /// Nothing to do.
    pub fn is_empty(&self) -> bool {
        self.release.is_empty()
            && self.close.is_empty()
            && self.lanes.is_empty()
            && self.writeback.is_empty()
            && self.backings.is_empty()
            && self.fill_bufs.is_empty()
    }

    /// Do it (no personality lock held).
    pub fn run<H: Host<Space = S>>(self, host: &mut H) {
        // Write-backs first: a cache's handle may be the file's last.
        for w in self.writeback {
            let mut data = alloc::vec![0u8; w.size as usize];
            crate::shm::mem_read(&w.pages, 0, &mut data);
            on_volume(host, w.agent, w.cap, |v, r| {
                let _ = v.truncate(r, w.agent, w.cap, w.size);
                let _ = v.write(r, w.agent, w.cap, 0, &data);
                // Closed first: an unlinked file goes before the commit.
                let _ = v.close(r, w.agent, w.cap);
                if let Some(vol) = w.vol {
                    let _ = v.sync(r, w.agent, vol);
                }
            });
        }
        for c in self.close {
            match c {
                Close::Vol { agent, sync, cap } => {
                    let data = names_data(host, agent, cap);
                    let sync = sync.and_then(|(root, d)| if data { d } else { root });
                    on_volume(host, agent, cap, |v, r| {
                        // The last handle of an unlinked file removes it
                        // (before the commit, so it is never committed).
                        let _ = v.close(r, agent, cap);
                        if let Some(vol) = sync {
                            let _ = v.sync(r, agent, vol);
                        }
                    });
                }
                Close::Gpu { client } => {
                    host.gpu(|k| k.close(client));
                }
                Close::Unseal { session } => {
                    host.attest(|a| a.unseal(session));
                }
                Close::Net { agent, stream } => host.net_close(agent, stream),
                Close::Bus { agent, cap, id } => {
                    let _ = host.bus(crate::bus::BusJob::Retire { agent, cap, id });
                }
            }
        }
        for core in self.lanes {
            crate::lanes::close_lane(host, core);
        }
        let mut backings = self.backings;
        for mut mm in self.release {
            backings.extend(mm.take_backings());
            drop(mm.release());
        }
        for b in backings {
            if let Some(b) = Arc::into_inner(b) {
                close_backing(host, b);
            }
        }
    }
}

// ---- running jobs -----------------------------------------------------------

/// KMS failures as errno values.
pub(crate) fn kms_errno(e: KmsError) -> Errno {
    match e {
        KmsError::Invalid => EINVAL,
        KmsError::NoEntry => ENOENT,
        KmsError::Access | KmsError::NotMaster => EACCES,
        KmsError::NoMemory => ENOMEM,
        KmsError::Busy => EBUSY,
        KmsError::NotSupported => EOPNOTSUPP,
        KmsError::Device(_) => EIO,
    }
}

fn run_gpu<H: Host>(host: &mut H, j: GpuJob) -> GpuResult<H::Space> {
    let missing = if matches!(j, GpuJob::Open { .. }) { ENOENT } else { ENODEV };
    host.gpu(|k| gpu_op(k, j)).unwrap_or(Err(missing))
}

fn gpu_op<G: GpuDevice>(k: &mut Kms<G>, j: GpuJob) -> Result<GpuVal<G::Memory>, Errno> {
    use GpuVal as V;
    let r = match j {
        GpuJob::Open { node, rights, owner } => k.open_for(node, rights, owner).map(V::Client),
        GpuJob::Info => Ok(V::Info(k.info().clone())),
        GpuJob::GetCap { client, cap } => k.get_cap(client, cap).map(V::Value),
        GpuJob::SetClientCap { client, cap, value } => k.set_client_cap(client, cap, value).map(|()| V::Unit),
        GpuJob::SetMaster { client, on } => k.set_master(client, on).map(|()| V::Unit),
        GpuJob::Resources { client } => k.resources(client).map(V::Resources),
        GpuJob::Connector { client, id } => k.connector(client, id).map(V::Connector),
        GpuJob::Encoder { client, id } => k.encoder(client, id).map(V::Encoder),
        GpuJob::Crtc { client, id } => k.crtc(client, id).map(V::Crtc),
        GpuJob::SetCrtc { client, crtc, fb, x, y, connectors, mode } => {
            k.set_crtc(client, crtc, fb, (x, y), &connectors, mode).map(|()| V::Unit)
        }
        GpuJob::CreateDumb { client, width, height, bpp } => k.create_dumb(client, width, height, bpp).map(V::Dumb),
        GpuJob::MapDumb { client, handle } => k.map_dumb(client, handle).map(V::Value),
        GpuJob::CloseHandle { client, handle } => k.close_handle(client, handle).map(|()| V::Unit),
        GpuJob::AddFb { client, req } => k.add_fb(client, req).map(|fb| V::Value(u64::from(fb))),
        GpuJob::GetFb { client, fb } => k.get_fb(client, fb).map(V::Fb),
        GpuJob::RmFb { client, fb } => k.rm_fb(client, fb).map(|()| V::Unit),
        GpuJob::DirtyFb { client, fb, clips } => k.dirty_fb(client, fb, &clips).map(|()| V::Unit),
        GpuJob::Mmap { client, offset, len } => k.mmap(client, offset, len).map(V::Memory),
        GpuJob::PageFlip { client, crtc, fb } => k.page_flip(client, crtc, fb).map(|hz| V::Value(u64::from(hz))),
        GpuJob::Vblank { client, pipe } => k.vblank_hz(client, pipe).map(|hz| V::Value(u64::from(hz))),
    };
    r.map_err(kms_errno)
}

fn run_host<H: Host>(host: &mut H, j: HostJob) -> HostResult<H::Space> {
    match j {
        HostJob::Power(cmd) => host.power(cmd).map(|()| HostVal::Unit),
        HostJob::NetOpen { agent, net, spec } => host.net_open(agent, net, &spec).map(HostVal::Lane),
        HostJob::NetStatus { agent, net } => host.net_status(agent, net).map(HostVal::Status),
        HostJob::NetNicInfo { agent, net, nic } => host.net_nic_info(agent, net, nic).map(HostVal::Nic),
        HostJob::NetPolicy { agent, pol, op } => host.net_policy(agent, pol, op).map(HostVal::Policy),
        HostJob::NetSetIpv4 { agent, net, stream, ip, gw } => {
            host.net_set_ipv4(agent, net, stream, ip, gw).map(|()| HostVal::Unit)
        }
        HostJob::Bus(j) => host.bus(j).map(HostVal::Bus),
        HostJob::LogRead { agent, cap, file, off, len } => host.log_read(agent, cap, file, off, len).map(HostVal::Data),
        HostJob::LogWrite { agent, cap, file, off, data } => {
            host.log_write(agent, cap, file, off, &data).map(|()| HostVal::Unit)
        }
        HostJob::DataUnlock { agent, cap, pass } => host.data_unlock(agent, cap, pass.bytes()).map(|()| HostVal::Unit),
        HostJob::Membarrier => {
            host.membarrier();
            Ok(HostVal::Unit)
        }
    }
}

impl FsJob {
    /// The agent and capability the job acts with (it decides the volume).
    fn authority(&self) -> (AgentId, CapId) {
        match self {
            Self::Stat { agent, vol, .. }
            | Self::Walk { agent, vol, .. }
            | Self::Readlink { agent, vol, .. }
            | Self::Symlink { agent, vol, .. }
            | Self::Link { agent, vol, .. }
            | Self::Open { agent, vol, .. }
            | Self::Readdir { agent, vol, .. }
            | Self::Sync { agent, vol }
            | Self::TruncatePath { agent, vol, .. }
            | Self::Dir { agent, vol, .. }
            | Self::Chmod { agent, vol, .. }
            | Self::Rename { agent, vol, .. }
            | Self::Snap { agent, vol, .. }
            | Self::Reopen { agent, vol, .. }
            | Self::Statfs { agent, vol } => (*agent, *vol),
            Self::Fstat { agent, cap } | Self::Read { agent, cap, .. } | Self::Write { agent, cap, .. } => {
                (*agent, *cap)
            }
            Self::Truncate { agent, cap, .. } => (*agent, *cap),
        }
    }

    /// Its global paths (a link's target is not one: it is stored as given).
    fn paths_mut(&mut self) -> Vec<&mut String> {
        match self {
            Self::Stat { path, .. }
            | Self::Walk { path, .. }
            | Self::Readlink { path, .. }
            | Self::Symlink { path, .. }
            | Self::Open { path, .. }
            | Self::Readdir { path, .. }
            | Self::TruncatePath { path, .. }
            | Self::Dir { path, .. }
            | Self::Snap { path, .. }
            | Self::Chmod { target: ChmodTarget::Path(path), .. } => alloc::vec![path],
            Self::Rename { from, to, .. } | Self::Link { from, to, .. } => alloc::vec![from, to],
            _ => Vec::new(),
        }
    }
}

fn run_fs<H: Host>(host: &mut H, mut j: FsJob) -> Result<FsVal, Errno> {
    let missing = match &j {
        FsJob::Stat { .. } | FsJob::Open { .. } | FsJob::Walk { .. } | FsJob::Readlink { .. } => ENOENT,
        FsJob::Dir { .. }
        | FsJob::Rename { .. }
        | FsJob::Link { .. }
        | FsJob::Chmod { .. }
        | FsJob::Snap { .. }
        | FsJob::Symlink { .. } => EROFS,
        _ => EIO,
    };
    // The capability decides the volume; paths on the `/data` volume are
    // relative to its root. A path the capability's volume does not hold
    // is refused (the personality picks the capability by path, so this
    // is a fail-safe, never a route).
    let mounted = host.data_volume().is_some();
    let (agent, cap) = j.authority();
    let nested = names_data(host, agent, cap);
    let walk = matches!(j, FsJob::Walk { .. });
    for p in j.paths_mut() {
        match (nested, data_rel(p)) {
            (true, Some(rel)) => *p = String::from(rel),
            (true, None) => return Err(EACCES),
            (false, Some(_)) if mounted && !walk => return Err(EACCES),
            _ => {}
        }
    }
    // Objects: only those of this volume, in its own numbering.
    let here = |o: &u64| (o & DATA_OBJ != 0) == nested;
    match &mut j {
        FsJob::Open { busy, .. } | FsJob::TruncatePath { busy, .. } => {
            busy.retain(here);
            busy.iter_mut().for_each(|o| *o &= !DATA_OBJ);
        }
        FsJob::Snap { obj, .. } | FsJob::Link { expect: Some(obj), .. } => {
            if !here(obj) {
                return Err(EACCES);
            }
            *obj &= !DATA_OBJ;
        }
        _ => {}
    }
    let sync_job = matches!(j, FsJob::Sync { .. });
    let run = |v: &mut cherub_fs::service::Volume<H::Disk>, r: &mut ophanim_agent::Registry| match j {
        FsJob::Sync { .. } => sync(v, r, &j),
        j => fs_op(v, r, j, nested, mounted),
    };
    let out = if nested { host.data(run).map(|r| r.map(tag_data)) } else { host.fs(run) };
    out.unwrap_or(if sync_job { Ok(FsVal::Unit) } else { Err(missing) })
}

fn sync<D: cherub_fs::BlockDevice>(
    v: &mut cherub_fs::service::Volume<D>,
    r: &mut ophanim_agent::Registry,
    j: &FsJob,
) -> Result<FsVal, Errno> {
    let FsJob::Sync { agent, vol } = j else { return Err(EINVAL) };
    v.sync(r, *agent, *vol).map(|_| FsVal::Unit).map_err(from_service)
}

/// One volume operation. `nested`: `v` is the `/data` volume (paths are
/// relative to its root); `mounted`: `/data` is a mount point of the root.
fn fs_op<D: cherub_fs::BlockDevice>(
    v: &mut cherub_fs::service::Volume<D>,
    r: &mut ophanim_agent::Registry,
    j: FsJob,
    nested: bool,
    mounted: bool,
) -> Result<FsVal, Errno> {
    let e = from_service;
    match j {
        FsJob::Stat { agent, vol, path } => v.stat(r, agent, vol, &path).map(FsVal::Stat).map_err(e),
        FsJob::Walk { agent, vol, path, follow, mut hops } => {
            let w = if nested {
                v.walk_nested(r, agent, vol, &path, follow, &mut hops)
            } else {
                v.walk(r, agent, vol, &path, follow, &|n| vfs::is_mount(n) || (mounted && n == "data"), &mut hops)
            };
            let (path, end) = match w.map_err(e)? {
                cherub_fs::Walked::Here { path, .. } if nested => (data_abs(&path), WalkEnd::Here),
                cherub_fs::Walked::Here { path, .. } => (path, WalkEnd::Here),
                cherub_fs::Walked::Mount { path } => (path, WalkEnd::Mount),
                cherub_fs::Walked::Escape { path } => (path, WalkEnd::Escape),
            };
            Ok(FsVal::Walked { path, end, hops })
        }
        FsJob::Readlink { agent, vol, path } => v.readlink(r, agent, vol, &path).map(FsVal::Link).map_err(e),
        FsJob::Symlink { agent, vol, path, target, commit } => {
            v.symlink(r, agent, vol, &path, &target).map_err(e)?;
            v.sync(r, commit.0, commit.1).map(|_| FsVal::Unit).map_err(e)
        }
        FsJob::Link { agent, vol, from, to, expect, commit } => {
            if let Some(obj) = expect
                && v.stat(r, agent, vol, &from).map_err(e)?.obj != obj
            {
                return Err(ENOENT);
            }
            v.link(r, agent, vol, &from, &to).map_err(|x| match x {
                // Linux: a directory cannot be linked (EPERM, not EISDIR).
                ServiceError::Fs(FsError::IsDir) => EPERM,
                x => e(x),
            })?;
            v.sync(r, commit.0, commit.1).map(|_| FsVal::Unit).map_err(e)
        }
        FsJob::Fstat { agent, cap } => v.fstat(r, agent, cap).map(FsVal::Stat).map_err(e),
        FsJob::Read { agent, cap, off, len } => {
            let mut b = alloc::vec![0u8; len];
            let n = v.read(r, agent, cap, off, &mut b).map_err(e)?;
            b.truncate(n);
            Ok(FsVal::Data(b))
        }
        FsJob::Write { agent, cap, at, data } => {
            let off = match at {
                WriteAt::At(o) => o,
                WriteAt::End => v.fstat(r, agent, cap).map_err(e)?.size,
            };
            let n = v.write(r, agent, cap, off, &data).map_err(e)?;
            Ok(FsVal::Wrote { n, at: off })
        }
        FsJob::Open { agent, vol, path, flags, mode, busy, scope } => {
            in_scope(v, r, scope, &path)?;
            open_file(v, r, agent, vol, &path, flags, mode, &busy)
        }
        FsJob::Reopen { agent, vol, file, write } => {
            let rights = if write { Rights::READ | Rights::WRITE } else { Rights::READ };
            let cap = v.reopen(r, agent, file, vol, rights).map_err(e)?;
            match v.fstat(r, agent, cap) {
                Ok(stat) => Ok(FsVal::Opened { cap, stat, dir: false, changed: false }),
                Err(x) => {
                    let _ = v.close(r, agent, cap);
                    Err(e(x))
                }
            }
        }
        FsJob::Statfs { agent, vol } => v.statfs(r, agent, vol).map(FsVal::Statfs).map_err(e),
        FsJob::Readdir { agent, vol, path } => v.readdir(r, agent, vol, &path).map(FsVal::Entries).map_err(e),
        FsJob::Sync { agent, vol } => v.sync(r, agent, vol).map(|_| FsVal::Unit).map_err(e),
        FsJob::Truncate { agent, cap, size } => v.truncate(r, agent, cap, size).map(|()| FsVal::Unit).map_err(e),
        FsJob::TruncatePath { agent, vol, path, size, busy, scope } => {
            in_scope(v, r, scope, &path)?;
            let st = v.stat(r, agent, vol, &path).map_err(e)?;
            if st.kind == ObjectKind::Dir {
                return Err(EISDIR);
            }
            if busy.contains(&st.obj) {
                return Err(ETXTBSY);
            }
            let cap = v.open(r, agent, vol, &path, open::READ | open::WRITE).map_err(e)?;
            let res = v.truncate(r, agent, cap, size).map_err(e);
            let _ = r.delete(agent, cap);
            res?;
            v.sync(r, agent, vol).map(|_| FsVal::Unit).map_err(e)
        }
        FsJob::Chmod { agent, vol, target, attr, commit } => {
            match (target, attr) {
                (ChmodTarget::Path(path), Attr::Mode(mode)) => v.chmod(r, agent, vol, &path, mode),
                (ChmodTarget::File(cap), Attr::Mode(mode)) => v.chmod_file(r, agent, vol, cap, mode),
                (ChmodTarget::Path(path), Attr::Mtime(t)) => v.set_mtime(r, agent, vol, &path, t),
                (ChmodTarget::File(cap), Attr::Mtime(t)) => v.set_mtime_file(r, agent, vol, cap, t),
            }
            .map_err(e)?;
            v.sync(r, commit.0, commit.1).map(|_| FsVal::Unit).map_err(e)
        }
        FsJob::Dir { agent, vol, path, op, mode, commit } => {
            if op != DirOp::Mkdir {
                let st = v.stat(r, agent, vol, &path).map_err(e)?;
                match (op, st.kind == ObjectKind::Dir) {
                    (DirOp::Unlink, true) => return Err(EISDIR),
                    (DirOp::Rmdir, false) => return Err(ENOTDIR),
                    _ => {}
                }
            }
            match op {
                DirOp::Mkdir => v.mkdir(r, agent, vol, &path).and_then(|_| match mode {
                    Some(m) => v.chmod(r, agent, vol, &path, m),
                    None => Ok(()),
                }),
                DirOp::Unlink | DirOp::Rmdir => v.unlink(r, agent, vol, &path),
            }
            .map_err(e)?;
            v.sync(r, commit.0, commit.1).map(|_| FsVal::Unit).map_err(e)
        }
        FsJob::Rename { agent, vol, from, to, noreplace, exchange, commit } => {
            v.rename(r, agent, vol, &from, &to, noreplace, exchange).map_err(e)?;
            v.sync(r, commit.0, commit.1).map(|_| FsVal::Unit).map_err(e)
        }
        FsJob::Snap { agent, vol, op, path, obj, commit } => {
            crate::dirsnap::run(v, r, agent, vol, op, &path, obj, commit)
        }
    }
}

/// A restricted process's scope allows `needed` on `path` (by object, in
/// the same job as the operation): `EACCES` otherwise.
fn in_scope<D: cherub_fs::BlockDevice>(
    v: &mut cherub_fs::service::Volume<D>,
    r: &mut ophanim_agent::Registry,
    scope: Option<(AgentId, CapId, Rights)>,
    path: &str,
) -> Result<(), Errno> {
    match scope {
        Some((agent, cap, needed)) => v.check(r, agent, cap, needed, path, false).map_err(|_| EACCES),
        None => Ok(()),
    }
}

/// `open` of a volume path (the process's authority was checked already;
/// this is the personality's handle).
#[allow(clippy::too_many_arguments)]
fn open_file<D: cherub_fs::BlockDevice>(
    v: &mut cherub_fs::service::Volume<D>,
    r: &mut ophanim_agent::Registry,
    agent: AgentId,
    vol: CapId,
    path: &str,
    flags: u32,
    mode: Option<u32>,
    busy: &[u64],
) -> Result<FsVal, Errno> {
    let acc = flags & o::ACCMODE;
    let (exists, is_dir) = match v.stat(r, agent, vol, path) {
        Ok(st) => {
            if busy.contains(&st.obj) && (acc != o::RDONLY || flags & o::TRUNC != 0) {
                return Err(ETXTBSY);
            }
            (true, st.kind == ObjectKind::Dir)
        }
        Err(ServiceError::Fs(FsError::NotFound)) => (false, false),
        Err(e) => return Err(from_service(e)),
    };
    if exists && flags & o::CREAT != 0 && flags & o::EXCL != 0 {
        return Err(EEXIST);
    }
    // Only a link left unfollowed (O_NOFOLLOW) reaches here as a link.
    if exists && v.stat(r, agent, vol, path).is_ok_and(|st| st.kind == ObjectKind::Symlink) {
        return Err(ELOOP);
    }
    if !exists && flags & o::CREAT == 0 {
        return Err(ENOENT);
    }
    if is_dir && acc != o::RDONLY {
        return Err(EISDIR);
    }
    if !is_dir && flags & o::DIRECTORY != 0 {
        return Err(if exists { ENOTDIR } else { ENOENT });
    }
    // The personality's own handle always reads (fstat, O_APPEND); the
    // descriptor's access mode is enforced on every read and write.
    let mut f = open::READ;
    if acc != o::RDONLY {
        f |= open::WRITE;
    }
    if flags & o::CREAT != 0 {
        f |= open::CREATE;
    }
    if flags & o::TRUNC != 0 && acc != o::RDONLY {
        f |= open::TRUNCATE;
    }
    let changed = !exists || f & open::TRUNCATE != 0;
    let cap = v.open(r, agent, vol, path, f).map_err(from_service)?;
    // A file this open created gets its mode (O_CREAT's `mode & ~umask`).
    if !exists
        && let Some(m) = mode
        && let Err(e) = v.chmod_file(r, agent, vol, cap, m)
    {
        let _ = r.delete(agent, cap);
        return Err(from_service(e));
    }
    match v.fstat(r, agent, cap) {
        Ok(stat) => Ok(FsVal::Opened { cap, stat, dir: is_dir, changed }),
        Err(e) => {
            let _ = r.delete(agent, cap);
            Err(from_service(e))
        }
    }
}

/// Largest program (or interpreter) `execve` loads. It is read once, as
/// it is measured, a [`STREAM`] at a time, and never held whole: its
/// read-only pages are filled on demand.
pub const MAX_PROGRAM: u64 = 1 << 30;
/// Bytes read per volume call while a program is measured.
const STREAM: usize = 1 << 20;
/// Largest program (or interpreter) whose read-only pages `execve` installs
/// at once, from the bytes it just read and measured, instead of filling
/// them on demand: a small program is read once, not twice. Larger ones
/// stay demand-paged (their pages are only filled where they are touched).
pub const PREFILL_MAX: u64 = 2 << 20;

/// A program read for loading: its backing, its SHA-256 and, for a program
/// of at most [`PREFILL_MAX`] bytes, the bytes read (one buffer per
/// [`STREAM`]).
struct Streamed {
    backing: Arc<Backing>,
    digest: [u8; 32],
    bytes: Option<Vec<Vec<u8>>>,
}

impl Streamed {
    /// Copy the file's bytes at `off` into `out` (across stream buffers),
    /// if they were kept and the file has them all.
    fn read_at(&self, mut off: u64, out: &mut [u8]) -> bool {
        let Some(bytes) = self.bytes.as_ref() else { return false };
        let mut done = 0;
        while done < out.len() {
            let Some(buf) = bytes.get((off / STREAM as u64) as usize) else { return false };
            let lo = (off % STREAM as u64) as usize;
            let n = buf.len().saturating_sub(lo).min(out.len() - done);
            if n == 0 {
                return false;
            }
            out[done..done + n].copy_from_slice(&buf[lo..lo + n]);
            done += n;
            off += n as u64;
        }
        true
    }

    /// Back `img`'s segments with this program and, if its bytes were kept,
    /// install its read-only pages now ([`Mm::prefill`]).
    fn back<S: UserSpace>(&self, img: &elf::Image, mm: &mut Mm<S>) {
        mm.back_segments(img, &self.backing);
        if self.bytes.is_some() {
            let start = img.segments.iter().map(|s| s.vaddr).min().unwrap_or(0);
            mm.prefill(start, img.end(), &self.backing, |off, out| self.read_at(off, out));
        }
    }
}

/// A program opened for loading: the personality's read handle (kept as
/// the image's backing), its object and size, and its first bytes.
struct Program {
    agent: AgentId,
    cap: CapId,
    obj: u64,
    size: u64,
    head: Vec<u8>,
}

/// Read `buf.len()` bytes at `off` (`EIO` if the file ends first).
fn read_exact<D: cherub_fs::BlockDevice>(
    v: &mut cherub_fs::service::Volume<D>,
    r: &mut ophanim_agent::Registry,
    agent: AgentId,
    cap: CapId,
    off: u64,
    buf: &mut [u8],
) -> Result<(), Errno> {
    let mut got = 0;
    while got < buf.len() {
        match v.read(r, agent, cap, off + got as u64, &mut buf[got..]) {
            Ok(0) => return Err(EIO),
            Ok(n) => got += n,
            Err(e) => return Err(from_service(e)),
        }
    }
    Ok(())
}

/// Delete the personality's handle `cap`.
fn close_handle<H: Host>(host: &mut H, agent: AgentId, cap: CapId) {
    on_volume(host, agent, cap, |v, r| {
        let _ = v.close(r, agent, cap);
    });
}

/// Follow `path`'s links (an interpreter is often one, as musl's
/// `/lib/libc.musl-x86_64.so.1`) across the root and `/data` volumes, never
/// into `/proc`, `/sys` or `/dev`: whether it lies on `/data` and its
/// canonical path on that volume.
fn program_path<H: Host>(host: &mut H, j: &LoadJob, path: &str) -> Result<(bool, String), Errno> {
    let mounted = host.data_volume().is_some();
    let mut path = String::from(path);
    let mut hops = 0;
    // Each round follows at least one link (or reaches the end), so the
    // walk's own limit ends it; the bound only keeps the loop finite.
    for _ in 0..=cherub_fs::MAX_HOPS + 1 {
        if vfs::route(&path)? != vfs::Route::Volume {
            return Err(EACCES);
        }
        let rel = data_rel(&path).filter(|_| mounted).map(String::from);
        let nested = rel.is_some();
        let vol = if nested { j.data } else { j.vol }.ok_or(ENOENT)?;
        let agent = j.agent;
        let walked = |v: &mut cherub_fs::service::Volume<H::Disk>, r: &mut ophanim_agent::Registry| match &rel {
            Some(rel) => v.walk_nested(r, agent, vol, rel, true, &mut hops),
            None => v.walk(r, agent, vol, &path, true, &|n| vfs::is_mount(n) || (mounted && n == "data"), &mut hops),
        };
        let w = if nested { host.data(walked) } else { host.fs(walked) };
        match w.ok_or(ENOENT)?.map_err(from_service)? {
            cherub_fs::Walked::Here { path, .. } => return Ok((nested, path)),
            cherub_fs::Walked::Mount { path: p } if !nested && mounted && data_rel(&p).is_some() => path = p,
            cherub_fs::Walked::Mount { .. } => return Err(EACCES),
            cherub_fs::Walked::Escape { path: p } => path = p,
        }
    }
    Err(ELOOP)
}

/// Open an AetherionFS program for exec and read its first [`elf::HEAD`] bytes.
fn open_program<H: Host>(host: &mut H, j: &LoadJob, path: &str) -> Result<Program, Errno> {
    let (nested, path) = program_path(host, j, path)?;
    let agent = j.agent;
    let vol = if nested { j.data } else { j.vol }.ok_or(ENOENT)?;
    // The process's capability of that volume must allow READ.
    if let Some((pa, pvol, pdata)) = j.auth {
        let cap = if nested { pdata } else { pvol }.ok_or(EACCES)?;
        match host.registry(|r| r.lookup(pa, cap, Rights::READ)) {
            Ok(Object::Volume(_)) => {}
            _ => return Err(EACCES),
        }
    }
    let scopes = j.scopes.as_ref();
    let run = |v: &mut cherub_fs::service::Volume<H::Disk>, r: &mut ophanim_agent::Registry| {
        let path = path.as_str();
        // Landlock: executing needs READ in one of the scopes.
        if let Some((pa, caps)) = scopes
            && !caps.iter().any(|&c| v.check(r, *pa, c, Rights::READ, path, false).is_ok())
        {
            return Err(EACCES);
        }
        let st = v.stat(r, agent, vol, path).map_err(from_service)?;
        if st.kind != ObjectKind::File {
            return Err(EACCES);
        }
        if st.size > MAX_PROGRAM {
            return Err(ENOMEM);
        }
        let cap = v.open(r, agent, vol, path, open::READ).map_err(from_service)?;
        let mut head = alloc::vec![0u8; (st.size as usize).min(elf::HEAD)];
        match read_exact(v, r, agent, cap, 0, &mut head) {
            Ok(()) => Ok(Program { agent, cap, obj: st.obj, size: st.size, head }),
            Err(e) => {
                let _ = r.delete(agent, cap);
                Err(e)
            }
        }
    };
    let mut p = if nested { host.data(run) } else { host.fs(run) }.ok_or(ENOENT)??;
    if nested {
        p.obj |= DATA_OBJ;
    }
    Ok(p)
}

/// Read program `p` once, start to end: its SHA-256 (the measurement), the
/// BLAKE3 of every chunk (what its pages must be filled with from now on),
/// and the bytes of its writable pages into `mm`. Returns the backing that
/// pins it and the digest, and keeps the bytes of a program of at most
/// [`PREFILL_MAX`] bytes (no buffer larger than a [`STREAM`], as when they
/// are not kept).
fn stream_program<S: UserSpace, H: Host<Space = S>>(
    host: &mut H,
    p: &Program,
    img: &elf::Image,
    mm: &mut Mm<S>,
    tally: &Tally,
    prefill: bool,
) -> Result<Streamed, Errno> {
    let keep = prefill && p.size <= PREFILL_MAX;
    let mut sha = cherub_crypto::sha2::Sha256::new();
    let mut digests = Vec::with_capacity(p.size.div_ceil(CHUNK) as usize);
    let mut kept = Vec::new();
    let mut spare = if keep { Vec::new() } else { alloc::vec![0u8; STREAM.min(p.size as usize)] };
    let mut off = 0u64;
    while off < p.size {
        let n = ((p.size - off) as usize).min(STREAM);
        let mut buf = if keep { alloc::vec![0u8; n] } else { core::mem::take(&mut spare) };
        let chunk = &mut buf[..n];
        on_volume(host, p.agent, p.cap, |v, r| read_exact(v, r, p.agent, p.cap, off, chunk)).ok_or(EIO)??;
        // The headers were parsed from the first read: the bytes measured
        // must be those.
        if off == 0 && chunk[..p.head.len()] != p.head[..] {
            return Err(EIO);
        }
        sha.update(chunk);
        for c in chunk.chunks(CHUNK as usize) {
            digests.push(*cherub_crypto::blake3::hash(c).as_bytes());
        }
        mm.write_segments(img, off, chunk)?;
        off += n as u64;
        if keep {
            kept.push(buf);
        } else {
            spare = buf;
        }
    }
    let backing = Backing {
        obj: p.obj,
        handle: Some((p.agent, p.cap)),
        size: p.size,
        digests: Some(digests),
        ticket: tally.ticket(),
    };
    Ok(Streamed { backing: Arc::new(backing), digest: sha.finalize(), bytes: keep.then_some(kept) })
}

/// Load `path` (following one `#!` line) into a fresh address space.
fn load<S: UserSpace, H: Host<Space = S>>(host: &mut H, j: &LoadJob, tally: &Tally) -> Result<Loaded<S>, Errno> {
    let mut path = j.path.clone();
    let mut argv = j.argv.clone();
    let mut prog = open_program(host, j, &path)?;
    if prog.head.starts_with(b"#!") {
        let head = &prog.head;
        let line_end = head.iter().position(|&b| b == b'\n').unwrap_or(head.len()).min(256);
        let line = core::str::from_utf8(&head[2..line_end]).map_err(|_| ENOEXEC);
        close_handle(host, prog.agent, prog.cap);
        let line = line?.trim();
        let mut parts = line.splitn(2, char::is_whitespace);
        let interp = String::from(parts.next().filter(|s| !s.is_empty()).ok_or(ENOEXEC)?);
        let mut new_argv = alloc::vec![interp.clone().into_bytes()];
        if let Some(arg) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
            new_argv.push(arg.as_bytes().to_vec());
        }
        new_argv.push(path.clone().into_bytes());
        new_argv.extend(argv.into_iter().skip(1));
        argv = new_argv;
        path = interp;
        prog = open_program(host, j, &path)?;
    }
    let img = match elf::parse_head(&prog.head, prog.size, elf::DYN_BASE) {
        Ok(img) => img,
        Err(e) => {
            close_handle(host, prog.agent, prog.cap);
            return Err(e.errno());
        }
    };
    // A dynamically linked program: its interpreter (the dynamic linker) is
    // loaded at a base of its own and started first; it finds the program
    // through the auxiliary vector (AT_PHDR / AT_ENTRY / AT_BASE). The
    // interpreter is read with the same authority, passes the same W^X
    // checks, and may not name an interpreter itself.
    let interp = match &img.interp {
        None => None,
        Some(ipath) => {
            let iprog = match open_program(host, j, ipath) {
                Ok(p) => p,
                Err(e) => {
                    close_handle(host, prog.agent, prog.cap);
                    return Err(e);
                }
            };
            let iimg = elf::parse_head(&iprog.head, iprog.size, elf::INTERP_BASE)
                .map_err(|e| e.errno())
                .and_then(|i| if i.interp.is_some() { Err(elf::ElfError::Interpreter.errno()) } else { Ok(i) });
            match iimg {
                Ok(iimg) => Some((ipath.clone(), iimg, iprog)),
                Err(e) => {
                    close_handle(host, iprog.agent, iprog.cap);
                    close_handle(host, prog.agent, prog.cap);
                    return Err(e);
                }
            }
        }
    };
    let space = match host.new_space() {
        Ok(s) => s,
        Err(e) => {
            if let Some((_, _, ip)) = &interp {
                close_handle(host, ip.agent, ip.cap);
            }
            close_handle(host, prog.agent, prog.cap);
            return Err(e);
        }
    };
    let mut mm = Mm::new(space);
    let built = load_into(host, j, tally, &mut mm, &path, &argv, &img, &prog, interp.as_ref());
    match built {
        Ok((ctx, digest)) => {
            let mut cmdline = Vec::new();
            for a in &argv {
                cmdline.extend_from_slice(a);
                cmdline.push(0);
            }
            Ok(Loaded { mm, ctx, exe: path, cmdline, digest })
        }
        Err(e) => {
            // Handles the backings own are closed with them; the others here.
            let backed = mm.take_backings();
            drop(mm.release());
            let mut open = alloc::vec![prog.cap];
            if let Some((_, _, ip)) = &interp {
                open.push(ip.cap);
            }
            for b in backed {
                if let Some(b) = Arc::into_inner(b) {
                    open.retain(|c| Some(*c) != b.handle.map(|h| h.1));
                    close_backing(host, b);
                }
            }
            for cap in open {
                close_handle(host, j.agent, cap);
            }
            Err(e)
        }
    }
}

/// Close the handle of a backing whose last holder let it go.
pub(crate) fn close_backing<H: Host>(host: &mut H, b: Backing) {
    if let Some((agent, cap)) = b.handle {
        close_handle(host, agent, cap);
    }
}

/// Build the address space of a loaded program (see [`load`]): the
/// program's and the interpreter's images, both read and measured once
/// before anything runs, then the stack. Returns the start context and the
/// program's digest.
#[allow(clippy::too_many_arguments)]
fn load_into<S: UserSpace, H: Host<Space = S>>(
    host: &mut H,
    j: &LoadJob,
    tally: &Tally,
    mm: &mut Mm<S>,
    path: &str,
    argv: &[Vec<u8>],
    img: &elf::Image,
    prog: &Program,
    interp: Option<&(String, elf::Image, Program)>,
) -> Result<(UserContext, [u8; 32]), Errno> {
    mm.load_image(img)?;
    let streamed = stream_program(host, prog, img, mm, tally, j.prefill)?;
    streamed.back(img, mm);
    let digest = streamed.digest;
    drop(streamed);
    let (base, start) = match interp {
        Some((ipath, iimg, iprog)) => {
            // Overlap with the program is refused (EEXIST -> ENOEXEC).
            mm.load_segments(iimg).map_err(|_| ENOEXEC)?;
            let istreamed = stream_program(host, iprog, iimg, mm, tally, j.prefill)?;
            istreamed.back(iimg, mm);
            let idigest = istreamed.digest;
            drop(istreamed);
            host.attest(|a| a.measure_program(ipath, &idigest));
            (iimg.bias, iimg.entry)
        }
        None => (0, img.entry),
    };
    // Measured boot for Ring 3: every distinct program goes into PCR 9 the
    // first time it is loaded (before any of it runs).
    host.attest(|a| a.measure_program(path, &digest));
    let mut random = [0u8; 16];
    host.random(&mut random);
    let aux = [
        (at::PHDR, img.phdr),
        (at::PHENT, 56),
        (at::PHNUM, img.phnum),
        (at::PAGESZ, PAGE),
        (at::BASE, base),
        (at::FLAGS, 0),
        (at::ENTRY, img.entry),
        (at::UID, 0),
        (at::EUID, 0),
        (at::GID, 0),
        (at::EGID, 0),
        (at::SECURE, 0),
        (at::HWCAP, 0x178b_fbff),
        (at::CLKTCK, 100),
    ];
    let a: Vec<&[u8]> = argv.iter().map(Vec::as_slice).collect();
    let e: Vec<&[u8]> = j.envp.iter().map(Vec::as_slice).collect();
    let st = stack::build(STACK_TOP, &a, &e, &aux, random, path.as_bytes())?;
    mm.load_stack(&st.bytes)?;
    Ok((UserContext::new(start, st.sp), digest))
}

// ---- the log ------------------------------------------------------------------

impl<S: UserSpace> Linux<S> {
    /// Serve job `key` of the current call of the current caller (a thread,
    /// or 0 for a kernel caller), or record the request and fail with
    /// [`EDEFER`].
    fn job(&mut self, key: Key) -> Result<Served<S>, Errno> {
        let who = self.caller;
        let log = self.logs.entry(who).or_default();
        let i = log.cursor;
        if let Some((k, out)) = log.done.get_mut(i)
            && *k == key
        {
            let served = match out {
                Out::Fs(r) => Some(Served::Fs(r.clone())),
                Out::Attest(r) => Some(Served::Attest(r.clone())),
                Out::Load(o) => o.take().map(Served::Load),
                Out::Fork(o) => o.take().map(Served::Fork),
                Out::Gpu(r) => Some(Served::Gpu(r.clone())),
                Out::Lane(r) => Some(Served::Lane(*r)),
                Out::Shim(r) => Some(Served::Shim(*r)),
                Out::Host(r) => Some(Served::Host(r.clone())),
            };
            if let Some(s) = served {
                log.cursor += 1;
                return Ok(s);
            }
        }
        let stale: Vec<Out<S>> = log.done.drain(i..).map(|(_, o)| o).collect();
        log.want = Some(key);
        for o in stale {
            self.discard(o);
        }
        Err(EDEFER)
    }

    /// Volume work for the current caller.
    pub(crate) fn fs(&mut self, j: FsJob) -> Result<FsVal, Errno> {
        match self.job(Key::Fs(j))? {
            Served::Fs(r) => r,
            _ => Err(EIO),
        }
    }

    /// Attestation work for the current caller.
    pub(crate) fn attest_job(&mut self, j: crate::attest::AttestJob) -> Result<AttestVal, Errno> {
        match self.job(Key::Attest(j))? {
            Served::Attest(r) => r,
            _ => Err(EIO),
        }
    }

    /// A program loaded for the current caller.
    pub(crate) fn load_job(&mut self, j: LoadJob) -> Result<Loaded<S>, Errno> {
        match self.job(Key::Load(j))? {
            Served::Load(r) => r.map(|l| *l),
            _ => Err(EIO),
        }
    }

    /// GPU work for the current caller.
    pub(crate) fn gpu(&mut self, j: GpuJob) -> GpuResult<S> {
        match self.job(Key::Gpu(j))? {
            Served::Gpu(r) => r,
            _ => Err(EIO),
        }
    }

    /// Serve lane `lane` for the current caller (a job): entries completed.
    pub(crate) fn lane_job(&mut self, lane: u64, max: u32, write: bool) -> Result<u64, Errno> {
        match self.job(Key::Lane { lane, max, write })? {
            Served::Lane(Ok(LaneVal::Served(n))) => Ok(n),
            Served::Lane(Err(e)) => Err(e),
            _ => Err(EIO),
        }
    }

    /// The block-lane device's geometry (a job).
    pub(crate) fn blk_geometry(&mut self) -> Result<BlockGeometry, Errno> {
        match self.job(Key::BlkGeometry)? {
            Served::Lane(Ok(LaneVal::Geometry(g))) => Ok(g),
            Served::Lane(Err(e)) => Err(e),
            _ => Err(EIO),
        }
    }

    /// Flush one rectangle through GPU lane `lane` (a job).
    pub(crate) fn present_job(&mut self, lane: u64, fb: u32, rect: [u32; 4]) -> Result<u64, Errno> {
        match self.job(Key::Present { lane, fb, rect })? {
            Served::Lane(Ok(LaneVal::Served(n))) => Ok(n),
            Served::Lane(Err(e)) => Err(e),
            _ => Err(EIO),
        }
    }

    /// Call shim `shim` for process `pid` (a job). A failure is the shim's
    /// negative errno, as a positive [`Errno`].
    pub(crate) fn shim_job(&mut self, pid: Id, shim: u64, args: &[u64]) -> Result<u64, Errno> {
        match self.job(Key::Shim { pid, shim, args: args.to_vec() })? {
            Served::Shim(Ok(v)) => Ok(v),
            Served::Shim(Err(e)) => Err(e.saturating_neg().max(1)),
            _ => Err(EIO),
        }
    }

    /// Power or mesh work for the current caller.
    pub(crate) fn host_job(&mut self, j: HostJob) -> HostResult<S> {
        match self.job(Key::Host(j))? {
            Served::Host(r) => r,
            _ => Err(EIO),
        }
    }

    /// A copy of address space `mm` for the current caller.
    pub(crate) fn fork_job(&mut self, mm: u64, wx: bool) -> Result<Mm<S>, Errno> {
        match self.job(Key::Fork(mm, wx))? {
            Served::Fork(r) => r.map(|m| *m),
            _ => Err(EIO),
        }
    }

    /// Release what an unused result holds.
    fn discard(&mut self, o: Out<S>) {
        match o {
            Out::Fs(Ok(FsVal::Opened { cap, .. })) => {
                self.deferred.close.push(Close::Vol { agent: self.cfg.agent, sync: None, cap });
            }
            Out::Load(Some(Ok(l))) => self.deferred.release.push(l.mm),
            Out::Fork(Some(Ok(m))) => self.deferred.release.push(*m),
            Out::Gpu(Ok(GpuVal::Client(client))) => self.deferred.close.push(Close::Gpu { client }),
            // A session sealed for a call that did not commit it.
            Out::Attest(Ok(AttestVal::Sealed { session, .. })) => self.deferred.close.push(Close::Unseal { session }),
            // A stream opened for a call that did not keep it.
            Out::Host(Ok(HostVal::Lane(l))) => {
                // The agent is the process's (it is in the key); closing by
                // the host's stream handle needs no agent lookup.
                self.deferred.close.push(Close::Net { agent: self.cfg.agent, stream: l.stream });
            }
            _ => {}
        }
    }

    /// Start the current call of `who` from its first job.
    pub(crate) fn rewind_jobs(&mut self, who: Id) {
        if let Some(l) = self.logs.get_mut(&who) {
            l.cursor = 0;
            l.want = None;
        }
    }

    /// Whether `who` is replaying a call (it has results logged).
    pub(crate) fn replaying(&self, who: Id) -> bool {
        self.logs.get(&who).is_some_and(|l| !l.done.is_empty())
    }

    /// The current call of `who` is run again after a fill: what it asked
    /// for in this round is dropped (it asks again).
    pub(crate) fn refill(&mut self, who: Id) {
        let log = self.logs.entry(who).or_default();
        log.want = None;
        log.refilled = true;
    }

    /// Whether `who`'s call is being run again after a fill.
    pub(crate) fn refilled(&self, who: Id) -> bool {
        self.logs.get(&who).is_some_and(|l| l.refilled)
    }

    /// The call of `who` ended: forget its log, releasing unserved results.
    pub(crate) fn finish_jobs(&mut self, who: Id) {
        if let Some(mut log) = self.logs.remove(&who) {
            let cursor = log.cursor.min(log.done.len());
            let stale: Vec<Out<S>> = log.done.drain(cursor..).map(|(_, o)| o).collect();
            for o in stale {
                self.discard(o);
            }
        }
    }

    /// The job the current call of `who` asked for: `Ok(Some(job))`, or
    /// `Err(mm)` if it needs an address space that is checked out (the
    /// caller then waits for it).
    pub(crate) fn take_job(&mut self, who: Id) -> Result<Option<Job<S>>, u64> {
        let Some(key) = self.logs.get_mut(&who).and_then(|l| l.want.take()) else { return Ok(None) };
        let work = match &key {
            Key::Fs(j) => Work::Fs(j.clone()),
            Key::Attest(j) => Work::Attest(j.clone()),
            Key::Load(j) => Work::Load(Box::new(j.clone()), self.tally.clone()),
            Key::Gpu(j) => Work::Gpu(j.clone()),
            // A lane closed or revoked meanwhile is served as EACCES.
            Key::Lane { lane, max, write } => {
                Work::Lane { core: self.lanes.get(lane).cloned(), max: *max, write: *write }
            }
            Key::BlkGeometry => Work::BlkGeometry,
            Key::Present { lane, fb, rect } => {
                Work::Present { core: self.lanes.get(lane).cloned(), fb: *fb, rect: *rect }
            }
            Key::Shim { pid, shim, args } => Work::Shim { pid: *pid, shim: *shim, args: args.clone() },
            Key::Host(j) => Work::Host(j.clone()),
            Key::Fork(mm, wx) => {
                let slot = self.mms.get_mut(mm).ok_or(*mm)?;
                match slot.mm.take() {
                    Some(parent) => Work::Fork { mm: *mm, parent: Box::new(parent), wx: *wx },
                    None => {
                        slot.waiters.insert(who);
                        return Err(*mm);
                    }
                }
            }
        };
        if let Some(l) = self.logs.get_mut(&who) {
            l.running = Some(key);
        }
        Ok(Some(Job(work)))
    }

    /// Hand back the result of the job `who` (0: a kernel caller) ran; then
    /// dispatch its call again. A checked-out address space is checked in
    /// first (waking whoever waits for it).
    pub fn job_done(&mut self, who: Id, out: JobOut<S>) {
        let out = match out.0 {
            // Pages, not a result of the call: nothing for its log.
            Done::Fill { mm, req, data, bufs } => {
                self.fill_done(mm, &req, data.map(|()| bufs.data()));
                self.fill_pool_put(bufs);
                return;
            }
            Done::Fork { mm, parent, child } => {
                self.check_in(mm, *parent);
                Out::Fork(Some(child))
            }
            Done::Fs(r) => Out::Fs(r),
            Done::Attest(r) => Out::Attest(r),
            Done::Load(r) => Out::Load(Some(r)),
            Done::Gpu(r) => Out::Gpu(r),
            Done::Lane(r) => Out::Lane(r),
            Done::Shim(r) => Out::Shim(r),
            Done::Host(r) => Out::Host(r),
        };
        let key = self.logs.get_mut(&who).and_then(|l| l.running.take());
        match (key, self.logs.get_mut(&who)) {
            (Some(k), Some(log)) => log.done.push((k, out)),
            _ => self.discard(out),
        }
    }

    /// Put a checked-out address space back.
    pub(crate) fn check_in(&mut self, id: u64, mm: Mm<S>) {
        let Some(slot) = self.mms.get_mut(&id) else {
            self.deferred.release.push(mm);
            return;
        };
        slot.mm = Some(mm);
        let clears = core::mem::take(&mut slot.clears);
        let waiters: Vec<Id> = core::mem::take(&mut slot.waiters).into_iter().collect();
        let orphan = slot.users == 0;
        for addr in clears {
            let key = self
                .mms
                .get_mut(&id)
                .and_then(|s| s.mm.as_mut())
                .and_then(|m| m.write_u32(addr, 0).is_ok().then(|| crate::futex::key(m, id, addr, false)));
            if let Some(key) = key {
                self.futex_wake(key, 1, u32::MAX);
            }
        }
        self.wake_all(waiters);
        if orphan && let Some(slot) = self.mms.remove(&id) {
            self.futexes.forget_space(id);
            if let Some(m) = slot.mm {
                self.deferred.release.push(m);
            }
        }
    }

    /// If `tid`'s address space is checked out, register it as a waiter and
    /// return the space's id.
    pub(crate) fn mm_busy(&mut self, tid: Id) -> Option<u64> {
        let id = self.proc(tid).ok()?.mm;
        let slot = self.mms.get_mut(&id)?;
        if slot.mm.is_some() {
            return None;
        }
        slot.waiters.insert(tid);
        Some(id)
    }

    /// Teardown queued since the last call (run it with the lock dropped).
    /// With no process left the fill pool goes too, so resource counts
    /// taken between runs do not depend on how many fills overlapped.
    pub fn take_deferred(&mut self) -> Deferred<S> {
        if self.procs.is_empty() {
            self.deferred.fill_bufs.append(&mut self.fill_pool);
        }
        core::mem::take(&mut self.deferred)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kept_program_bytes_read_across_stream_buffers() {
        let file: Vec<u8> = (0..STREAM as u64 + 5000).map(|i| (i % 253) as u8).collect();
        let bytes: Vec<Vec<u8>> = file.chunks(STREAM).map(<[u8]>::to_vec).collect();
        let s = Streamed { backing: Arc::new(crate::mm::test_backing(&file)), digest: [0; 32], bytes: Some(bytes) };
        // A read that straddles the first and second 1 MiB buffer.
        let mut out = alloc::vec![0u8; 300];
        let at = STREAM as u64 - 100;
        assert!(s.read_at(at, &mut out));
        assert_eq!(out, file[at as usize..at as usize + 300]);
        // Up to the last byte; past it the bytes are not there.
        let mut end = alloc::vec![0u8; 8];
        assert!(s.read_at(file.len() as u64 - 8, &mut end));
        assert!(!s.read_at(file.len() as u64 - 4, &mut end), "past the end of the file");
        // Bytes that were not kept (a large program) are never read.
        let none = Streamed { bytes: None, ..s };
        assert!(!none.read_at(0, &mut out));
    }
}
