//! Checkpoints of Linux processes (the personality's half of `ophanim-snap`).
//!
//! * **Freeze.** [`Linux::freeze`] marks a process frozen and wakes its
//!   threads. Each thread *parks* at its next personality entry: a system
//!   call that is not mid-job (the call is rewound to its `SYSCALL`
//!   instruction, so it is issued again after a restore: restart
//!   semantics; on a plain thaw the blocked call simply carries on), a
//!   preemption or a fault (the context as it is; the faulting instruction
//!   runs again). Parking saves the thread's [`ContextImage`]. A parked
//!   thread sleeps until [`Linux::thaw`] (or a kill); spurious wake-ups park
//!   it again. Nothing of the process runs while it is frozen and every
//!   thread is parked ([`Linux::all_parked`]).
//! * **Capture** ([`Linux::capture`]) takes a frozen, fully parked process:
//!   its threads' images and signal state, its areas, its descriptors and
//!   its process state (encoded with [`ophanim_snap::wire`] for the sealed
//!   image), and *checks out* its address space so the caller can copy every
//!   page without the personality lock ([`Mm::for_each_page`]), then gives
//!   it back ([`Linux::finish_capture`]). Refused: a sealed address space
//!   (`EPERM`, an enclave is never inspected), a shared one (vfork /
//!   `CLONE_VM`), device mappings and descriptors that are device sessions
//!   (DRM, lanes, NT-sync, attestation) (`EOPNOTSUPP`). Native Win32 state
//!   ([`crate::win32`]) is part of the process state: imports, allocations
//!   and handles (sync objects with their state, files held like
//!   descriptors; GPU lane handles are device sessions: `EOPNOTSUPP`).
//! * The checkpoint **holds a reference** to every open file description its
//!   descriptors name, like a stopped fork child would (a pipe keeps its end
//!   open while a checkpoint holds it), until [`Linux::release_checkpoint`].
//!   File offsets are part of the image and are put back on restore (they
//!   are per description, so a description shared with another process sees
//!   the rewind too). Pipe contents are not rewound.
//! * **Restore** ([`Linux::restore`]) replaces a frozen, fully parked
//!   process's image with a checkpoint: a fresh address space rebuilt (by
//!   the caller, outside the lock: [`build_mm`] + [`Mm::restore_page`]) from
//!   verified pages, new threads with the checkpoint's tids and contexts
//!   (every context validated by [`UserContext::from_image`]), the
//!   descriptor table, signal handlers, working directory and umask. The old
//!   threads' kernel threads exit when they wake (their host ids no longer
//!   match: [`Linux::owns`]). Everything is validated before anything
//!   changes.
//! * **Fork from a checkpoint** ([`Linux::fork_checkpoint`]) starts a new
//!   process (parent: the kernel) from the image, with new pid/tids and a new
//!   agent holding capabilities attenuated to the image's rights.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use cherub_cap::Rights;
use ophanim_agent::Step;
use ophanim_snap::wire::{Reader, Writer};
use ophanim_snap::{Handle, Region, Section, ThreadImage};
use seraph_frame::signal::{AltStack, SigAction, ss};
use seraph_frame::user::{ContextImage, UserContext};

use crate::elf::USER_TOP;
use crate::errno::*;
use crate::linux::{Fd, Host, Id, Linux, NewAgent, NewThread, Obj, Pending, Proc, Thread, Wait};
use crate::mm::{Mm, Prot, UserSpace, VmaKind};

/// A thread stopped for a checkpoint.
#[derive(Debug)]
pub(crate) struct Parked {
    /// Its context (rewound to the `SYSCALL` for a call in progress).
    pub image: Box<ContextImage>,
    /// The system call it was in, if any (issued again after a restore).
    pub restart: Option<u64>,
    /// It holds 32-bit segment state (a compatibility-mode CS, TLS slots,
    /// non-null selectors, an `int $0x80` call) that a context image does
    /// not carry: the process is not checkpointable (`EOPNOTSUPP`).
    pub segments: bool,
}

fn has_segments(ctx: &UserContext) -> bool {
    ctx.has_segment_state() || ctx.syscall_abi() == seraph_frame::user::SyscallAbi::Int80
}

/// Descriptor kinds in a checkpoint image.
pub mod kind {
    /// An AetherionFS file or directory.
    pub const VOL: u8 = 1;
    /// A character device (console, null, zero, random, ...).
    pub const DEV: u8 = 2;
    /// The read end of a pipe.
    pub const PIPE_R: u8 = 3;
    /// The write end of a pipe.
    pub const PIPE_W: u8 = 4;
    /// A generated `/proc` / `/sys` file.
    pub const SYNTH: u8 = 5;
    /// A virtual directory.
    pub const SYNTH_DIR: u8 = 6;
    /// An epoll instance.
    pub const EPOLL: u8 = 7;
}

/// Area kinds in a checkpoint image.
fn vma_code(k: VmaKind) -> u8 {
    match k {
        VmaKind::Image => 0,
        VmaKind::Heap => 1,
        VmaKind::Stack => 2,
        VmaKind::Anon => 3,
        VmaKind::File => 4,
        VmaKind::Device => 5,
    }
}

fn vma_kind(c: u8) -> Result<VmaKind, Errno> {
    Ok(match c {
        0 => VmaKind::Image,
        1 => VmaKind::Heap,
        2 => VmaKind::Stack,
        3 => VmaKind::Anon,
        4 => VmaKind::File,
        _ => return Err(EINVAL),
    })
}

fn kind_of(obj: &Obj) -> Option<(u8, &str)> {
    Some(match obj {
        Obj::Vol { path, .. } => (kind::VOL, path.as_str()),
        // Unlocking `/data` is authorised at open: never re-created.
        Obj::Dev(crate::vfs::Dev::Data, _) => return None,
        Obj::Dev(..) => (kind::DEV, ""),
        Obj::PipeR(_) => (kind::PIPE_R, ""),
        Obj::PipeW(_) => (kind::PIPE_W, ""),
        Obj::Synth { path, .. } => (kind::SYNTH, path.as_str()),
        Obj::SynthDir { path, .. } => (kind::SYNTH_DIR, path.as_str()),
        Obj::Epoll { .. } => (kind::EPOLL, ""),
        // Device state, shared memory and connections a checkpoint cannot
        // own (sockets have peers; memfds and evdev queues are shared).
        Obj::Drm { .. }
        | Obj::BlkLanes
        | Obj::Lane { .. }
        | Obj::NtSyncDev { .. }
        | Obj::NtObject { .. }
        | Obj::AttestDev { .. }
        | Obj::LogFile { .. }
        | Obj::Unix(_)
        | Obj::Memfd(_)
        | Obj::Input(_)
        | Obj::NetDev
        | Obj::NetLane(_)
        | Obj::BusNode(_)
        | Obj::InetDev(_)
        | Obj::Kmsg
        | Obj::EventFd(_)
        | Obj::TimerFd(_)
        | Obj::Ruleset(_)
        | Obj::Ptm(_)
        | Obj::Pts(_) => return None,
    })
}

const STATE_VERSION: u8 = 5;
const UNBLOCKABLE: u64 = (1 << (9 - 1)) | (1 << (19 - 1));
const MAX_FD: i32 = 1 << 16;

/// Process-wide state kept in a checkpoint (the `process` section).
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProcImage {
    rights: Rights,
    comm: String,
    exe: String,
    cmdline: Vec<u8>,
    cwd: String,
    umask: u32,
    exe_digest: [u8; 32],
    brk_start: u64,
    brk: u64,
    actions: Vec<(i32, SigAction)>,
    /// `PR_SET_MDWE` flags.
    mdwe: u8,
    /// `PR_SET_NO_NEW_PRIVS`.
    no_new_privs: bool,
    /// `membarrier` registrations.
    membarrier: u32,
    /// Signals pending for the process.
    sigq: crate::asig::Queue,
    /// Native Win32 state ([`crate::win32`]): imports, allocations, handles.
    win32: Option<Vec<u8>>,
}

fn bad(_: ophanim_snap::SnapError) -> Errno {
    EINVAL
}

impl ProcImage {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.u8(STATE_VERSION);
        w.u8(self.rights.bits());
        w.str(&self.comm);
        w.str(&self.exe);
        w.bytes(&self.cmdline);
        w.str(&self.cwd);
        w.u32(self.umask);
        w.fixed(&self.exe_digest);
        w.u64(self.brk_start);
        w.u64(self.brk);
        w.u32(self.actions.len() as u32);
        for (signo, a) in &self.actions {
            w.i32(*signo);
            for v in [a.handler, a.flags, a.restorer, a.mask] {
                w.u64(v);
            }
        }
        w.u8(self.mdwe);
        w.u8(u8::from(self.no_new_privs));
        w.u32(self.membarrier);
        self.sigq.encode(&mut w);
        match &self.win32 {
            Some(b) => {
                w.u8(1);
                w.bytes(b);
            }
            None => w.u8(0),
        }
        w.0
    }

    fn decode(b: &[u8]) -> Result<Self, Errno> {
        let mut r = Reader::new(b, Section::Process);
        if r.u8().map_err(bad)? != STATE_VERSION {
            return Err(EINVAL);
        }
        let rights = Rights::from_bits(r.u8().map_err(bad)?);
        let comm = r.str(16).map_err(bad)?;
        let exe = r.str(4096).map_err(bad)?;
        let cmdline = r.bytes(1 << 17).map_err(bad)?;
        let cwd = r.str(4096).map_err(bad)?;
        let umask = r.u32().map_err(bad)?;
        let exe_digest = r.array::<32>().map_err(bad)?;
        let (brk_start, brk) = (r.u64().map_err(bad)?, r.u64().map_err(bad)?);
        let n = r.count(36, 64).map_err(bad)?;
        let mut actions = Vec::with_capacity(n);
        let mut last = 0;
        for _ in 0..n {
            let signo = r.i32().map_err(bad)?;
            let mut v = [0u64; 4];
            for x in &mut v {
                *x = r.u64().map_err(bad)?;
            }
            let a = SigAction { handler: v[0], flags: v[1], restorer: v[2], mask: v[3] };
            if signo <= last || signo > 64 || signo == 9 || signo == 19 || a.mask & UNBLOCKABLE != 0 {
                return Err(EINVAL);
            }
            last = signo;
            actions.push((signo, a));
        }
        let mdwe = r.u8().map_err(bad)?;
        let no_new_privs = match r.u8().map_err(bad)? {
            0 => false,
            1 => true,
            _ => return Err(EINVAL),
        };
        let membarrier = r.u32().map_err(bad)?;
        let sigq = crate::asig::Queue::decode(&mut r)?;
        let win32 = match r.u8().map_err(bad)? {
            0 => None,
            1 => Some(r.bytes(1 << 22).map_err(bad)?),
            _ => return Err(EINVAL),
        };
        let ok = r.is_empty()
            && (rights.bits() & !(Rights::READ | Rights::WRITE).bits()) == 0
            && rights.contains(Rights::READ)
            && umask & !0o777 == 0
            && cwd.starts_with('/')
            && brk_start <= brk
            && brk <= USER_TOP
            && crate::syscalls::mdwe::set(0, [0, u64::from(mdwe), 0, 0, 0, 0]).is_ok_and(|m| m == mdwe)
            && membarrier & !crate::syscalls::membarrier::REGISTERABLE == 0;
        if !ok {
            return Err(EINVAL);
        }
        Ok(Self {
            rights,
            comm,
            exe,
            cmdline,
            cwd,
            umask,
            exe_digest,
            brk_start,
            brk,
            actions,
            mdwe,
            no_new_privs,
            membarrier,
            sigq,
            win32,
        })
    }
}

/// Per-thread state kept in a checkpoint (`ThreadImage::state`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct ThreadState {
    clear_tid: u64,
    mask: u64,
    alt: AltStack,
    /// Signals pending for the thread.
    sigq: crate::asig::Queue,
}

impl ThreadState {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.u8(STATE_VERSION);
        w.u64(self.clear_tid);
        w.u64(self.mask);
        w.u64(self.alt.sp);
        w.u32(self.alt.flags);
        w.u64(self.alt.size);
        self.sigq.encode(&mut w);
        w.0
    }

    fn decode(b: &[u8]) -> Result<Self, Errno> {
        let mut r = Reader::new(b, Section::Threads);
        if r.u8().map_err(bad)? != STATE_VERSION {
            return Err(EINVAL);
        }
        let clear_tid = r.u64().map_err(bad)?;
        let mask = r.u64().map_err(bad)?;
        let (sp, flags, size) = (r.u64().map_err(bad)?, r.u32().map_err(bad)?, r.u64().map_err(bad)?);
        let sigq = crate::asig::Queue::decode(&mut r)?;
        if !r.is_empty() || mask & UNBLOCKABLE != 0 || clear_tid >= USER_TOP {
            return Err(EINVAL);
        }
        let alt = if flags == ss::DISABLE && sp == 0 && size == 0 {
            AltStack::default()
        } else {
            crate::signals::validate_altstack(sp, flags, size)?
        };
        Ok(Self { clear_tid, mask, alt, sigq })
    }
}

/// A frozen process's state, minus its pages (which the caller copies from
/// [`mm`](Self::mm) without the personality lock, then hands everything
/// back with [`Linux::finish_capture`]).
pub struct Captured<S: UserSpace> {
    /// The process.
    pub pid: Id,
    /// Its command name.
    pub comm: String,
    /// Its threads (context images, restart numbers, signal state).
    pub threads: Vec<ThreadImage>,
    /// Its areas.
    pub regions: Vec<Region>,
    /// Its descriptors, by number.
    pub handles: Vec<Handle>,
    /// Process-wide state (opaque to `ophanim-snap`).
    pub process: Vec<u8>,
    /// Its address space, checked out of the personality.
    pub mm: Mm<S>,
    mm_id: u64,
}

impl<S: UserSpace> core::fmt::Debug for Captured<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Captured(pid {}, {} threads, {} pages)", self.pid, self.threads.len(), self.mm.pages())
    }
}

/// Rebuild a checkpoint's address space in `space` (a fresh one, outside
/// the personality lock): its areas and heap bounds. Put the pages back
/// with [`Mm::restore_page`], then hand the result to [`Linux::restore`]
/// or [`Linux::fork_checkpoint`].
pub fn build_mm<S: UserSpace>(space: S, regions: &[Region], process: &[u8]) -> Result<Mm<S>, Errno> {
    let p = ProcImage::decode(process)?;
    let mut areas = Vec::with_capacity(regions.len());
    for r in regions {
        areas.push((r.start, r.end, Prot::from_linux(u64::from(r.prot))?, vma_kind(r.kind)?));
    }
    Mm::rebuild(space, areas, p.brk_start, p.brk)
}

/// A checkpoint image checked against the personality, ready to install.
struct Install {
    proc: ProcImage,
    threads: Vec<(Id, UserContext, ThreadState)>,
    fds: BTreeMap<i32, Fd>,
    offsets: Vec<(u64, u64)>,
}

impl<S: UserSpace> Linux<S> {
    /// Whether the kernel thread `host` is (still) thread `tid`: a restore
    /// replaces a process's threads with new ones under the same tids, and
    /// the old kernel threads must then exit without touching them.
    pub fn owns(&self, tid: Id, host: u64) -> bool {
        self.threads.get(&tid).is_none_or(|t| t.host == Some(host))
    }

    fn is_frozen(&self, pid: Id) -> bool {
        self.procs.get(&pid).is_some_and(|p| p.frozen)
    }

    /// Stop every thread of `pid` at its next entry into the personality
    /// (blocked threads are woken to park). Idempotent.
    pub fn freeze(&mut self, pid: Id) -> Result<(), Errno> {
        let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
        if p.zombie.is_some() || p.exiting.is_some() {
            return Err(ESRCH);
        }
        p.frozen = true;
        let tids: Vec<Id> = p.threads.iter().copied().collect();
        self.wake_all(tids);
        Ok(())
    }

    /// Let a frozen process run again.
    pub fn thaw(&mut self, pid: Id) {
        let Some(p) = self.procs.get_mut(&pid) else { return };
        p.frozen = false;
        let tids: Vec<Id> = p.threads.iter().copied().collect();
        for &t in &tids {
            if let Some(th) = self.threads.get_mut(&t) {
                th.parked = None;
            }
        }
        self.wake_all(tids);
    }

    /// Whether every thread of `pid` is parked (`None`: no such process, or
    /// it is not frozen).
    pub fn all_parked(&self, pid: Id) -> Option<bool> {
        let p = self.procs.get(&pid).filter(|p| p.frozen && p.zombie.is_none())?;
        Some(p.threads.iter().all(|t| self.threads.get(t).is_some_and(|t| t.parked.is_some())))
    }

    /// Park `tid` at the start of a system call if its process is frozen.
    pub(crate) fn park_in_call(&mut self, tid: Id, ctx: &UserContext) -> Option<Step> {
        let pid = self.threads.get(&tid)?.pid;
        if !self.is_frozen(pid) || self.replaying(tid) {
            return None;
        }
        let t = self.threads.get_mut(&tid)?;
        // The call is issued again after a thaw or restore: an
        // `rt_sigsuspend` gives its mask back, a `rt_sigtimedwait` its set.
        if let Some(m) = t.sig.saved.take() {
            t.sig.mask = m;
        }
        t.sig.waiting = 0;
        if t.parked.is_none() {
            let mut c = ctx.clone();
            c.regs.rip = c.regs.rip.wrapping_sub(2);
            t.parked = Some(Parked {
                image: Box::new(c.save_image()),
                restart: Some(ctx.regs.rax),
                segments: has_segments(ctx),
            });
            self.stats.parks += 1;
        }
        Some(Step::Block { deadline: None })
    }

    /// Park `tid` where it stands (preempted or faulting) if its process is
    /// frozen: the kernel then sleeps until [`Linux::resume_parked`] says
    /// otherwise.
    pub(crate) fn park_in_user(&mut self, tid: Id, ctx: &UserContext) -> Option<Step> {
        let pid = self.threads.get(&tid)?.pid;
        if !self.is_frozen(pid) {
            return None;
        }
        let t = self.threads.get_mut(&tid)?;
        if t.parked.is_none() {
            t.parked = Some(Parked { image: Box::new(ctx.save_image()), restart: None, segments: has_segments(ctx) });
            self.stats.parks += 1;
        }
        Some(Step::Wait { deadline: None })
    }

    /// Whether `tid` is parked.
    pub fn is_parked(&self, tid: Id) -> bool {
        self.threads.get(&tid).is_some_and(|t| t.parked.is_some())
    }

    /// A thread parked by a preemption or fault woke up: `None` while it
    /// must stay parked (sleep again), else what to do (`Resume` once
    /// thawed, `Exit` if it was killed or is gone).
    pub fn resume_parked<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id) -> Option<Step> {
        let Some(t) = self.threads.get(&tid) else { return Some(Step::Exit) };
        if t.killed {
            self.exit_thread(host, tid);
            return Some(Step::Exit);
        }
        if t.parked.is_some() && self.is_frozen(t.pid) {
            return None;
        }
        if let Some(t) = self.threads.get_mut(&tid) {
            t.parked = None;
        }
        Some(Step::Resume)
    }

    /// Check that `pid` can be captured or replaced now; returns its address
    /// space's id.
    fn checkpointable(&mut self, pid: Id) -> Result<u64, Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        if p.zombie.is_some() || p.exiting.is_some() {
            return Err(ESRCH);
        }
        if self.all_parked(pid) != Some(true) {
            return Err(EBUSY);
        }
        let slot = self.mms.get(&p.mm).ok_or(EFAULT)?;
        if slot.sealed.is_some() || p.session.is_some() {
            self.stats.enclave_denied += 1;
            return Err(EPERM);
        }
        if slot.users != 1 || p.vfork_parent.is_some() {
            return Err(EOPNOTSUPP);
        }
        // A restore would hand back the default capabilities: a narrowed
        // process, or one holding intents beyond the kernel's, is refused.
        if p.narrowed || p.intents.len() > self.cfg.kintents.iter().flatten().count() {
            return Err(EOPNOTSUPP);
        }
        let Some(mm) = slot.mm.as_ref() else { return Err(EBUSY) };
        // 32-bit segment state (PUI-41) is not in the image format: refused
        // rather than lost.
        let segments =
            p.threads.iter().any(|t| self.threads.get(t).and_then(|t| t.parked.as_ref()).is_some_and(|k| k.segments));
        // Neither is the W^X opt-in (PUI-42): a restore would run W+X
        // pages in a space that never opted in.
        if segments || mm.space().ldt(&mut []) != 0 || mm.wx() {
            return Err(EOPNOTSUPP);
        }
        Ok(p.mm)
    }

    /// Capture frozen process `pid` (every thread parked) as checkpoint
    /// `ckpt`: see the module docs. The address space is checked out until
    /// [`Linux::finish_capture`]; the checkpoint holds the open file
    /// descriptions until [`Linux::release_checkpoint`].
    pub fn capture(&mut self, pid: Id, ckpt: u64) -> Result<Captured<S>, Errno> {
        let mm_id = self.checkpointable(pid)?;
        if self.holds.contains_key(&ckpt) {
            return Err(EEXIST);
        }
        let p = &self.procs[&pid];
        let mm = self.mms[&mm_id].mm.as_ref().expect("checked");
        if mm.has_devices() {
            return Err(EOPNOTSUPP);
        }
        let mut handles = Vec::with_capacity(p.fds.len());
        for (&fd, f) in &p.fds {
            let of = self.files.get(&f.file).ok_or(EBADF)?;
            let (kind, path) = kind_of(&of.obj).ok_or(EOPNOTSUPP)?;
            handles.push(Handle {
                fd,
                file: f.file,
                kind,
                flags: of.flags,
                cloexec: f.cloexec,
                offset: of.off,
                path: path.into(),
            });
        }
        let mut win32_files = Vec::new();
        let win32 = self.win32_capture(pid, &mut win32_files)?;
        let mut regions = Vec::new();
        for (start, v) in mm.vmas() {
            regions.push(Region { start, end: v.end, prot: v.prot.bits(), kind: vma_code(v.kind) });
        }
        let mut threads = Vec::with_capacity(p.threads.len());
        for &tid in &p.threads {
            let t = &self.threads[&tid];
            let parked = t.parked.as_ref().expect("all parked");
            let st = ThreadState { clear_tid: t.clear_tid, mask: t.sig.mask, alt: t.sig.alt, sigq: t.sigq.clone() };
            threads.push(ThreadImage {
                tid,
                context: parked.image.bytes().to_vec(),
                restart: parked.restart,
                state: st.encode(),
            });
        }
        let process = ProcImage {
            rights: p.rights,
            comm: p.comm.clone(),
            exe: p.exe.clone(),
            cmdline: p.cmdline.clone(),
            cwd: p.cwd.clone(),
            umask: p.umask,
            exe_digest: p.exe_digest,
            brk_start: mm.brk_start,
            brk: mm.brk,
            actions: p.actions.iter().collect(),
            mdwe: p.mdwe,
            no_new_privs: p.no_new_privs,
            membarrier: p.membarrier,
            sigq: p.sigq.clone(),
            win32,
        }
        .encode();
        let comm = p.comm.clone();
        // Nothing can fail from here on.
        let held: BTreeSet<u64> = handles.iter().map(|h| h.file).chain(win32_files).collect();
        for &f in &held {
            self.files.get_mut(&f).expect("open").refs += 1;
        }
        self.holds.insert(ckpt, held.into_iter().collect());
        let mm = self.mms.get_mut(&mm_id).and_then(|s| s.mm.take()).expect("checked");
        self.stats.checkpoints += 1;
        Ok(Captured { pid, comm, threads, regions, handles, process, mm, mm_id })
    }

    /// Give a captured process's address space back (the pages copied).
    pub fn finish_capture(&mut self, c: Captured<S>) {
        self.check_in(c.mm_id, c.mm);
    }

    /// Drop checkpoint `ckpt`'s references to open file descriptions.
    pub fn release_checkpoint<H: Host<Space = S>>(&mut self, host: &mut H, ckpt: u64) {
        for f in self.holds.remove(&ckpt).unwrap_or_default() {
            self.put_file(host, f);
        }
    }

    /// Checkpoints holding file descriptions (0 once all are dropped).
    pub fn checkpoint_holds(&self) -> usize {
        self.holds.len()
    }

    /// Validate a checkpoint image for installation as process `pid`
    /// (`replacing`: its current threads may be replaced; tids are kept), or
    /// as a new process with fresh tids (`replacing` is `None`).
    fn prepare(
        &self,
        ckpt: u64,
        threads: &[ThreadImage],
        handles: &[Handle],
        process: &[u8],
        replacing: Option<Id>,
    ) -> Result<Install, Errno> {
        let proc = ProcImage::decode(process)?;
        let held: BTreeSet<u64> = self.holds.get(&ckpt).ok_or(ENOENT)?.iter().copied().collect();
        let mut fds = BTreeMap::new();
        let mut offsets = Vec::new();
        for h in handles {
            let of = self.files.get(&h.file).filter(|_| held.contains(&h.file)).ok_or(EBADF)?;
            if kind_of(&of.obj).map(|k| k.0) != Some(h.kind) || !(0..MAX_FD).contains(&h.fd) || h.flags != of.flags {
                return Err(EBADF);
            }
            if fds.insert(h.fd, Fd { file: h.file, cloexec: h.cloexec }).is_some() {
                return Err(EBADF);
            }
            offsets.push((h.file, h.offset));
        }
        if let Some(w) = &proc.win32 {
            let files = crate::win32::files_of(w)?;
            if files.iter().any(|f| !held.contains(f)) {
                return Err(EBADF);
            }
        }
        if threads.is_empty() {
            return Err(EINVAL);
        }
        let mut out = Vec::with_capacity(threads.len());
        let mut seen = BTreeSet::new();
        for t in threads {
            let img = ContextImage::from_slice(&t.context).ok_or(EINVAL)?;
            let ctx = UserContext::from_image(&img, USER_TOP).map_err(|_| EINVAL)?;
            let st = ThreadState::decode(&t.state)?;
            if t.tid <= 0 || !seen.insert(t.tid) {
                return Err(EINVAL);
            }
            if let Some(pid) = replacing {
                // The tid must be free, or one of the threads being replaced.
                let mine = self.threads.get(&t.tid).is_some_and(|x| x.pid == pid);
                let taken = self.threads.contains_key(&t.tid) || self.procs.contains_key(&t.tid);
                if taken && !mine && t.tid != pid {
                    return Err(EBUSY);
                }
            }
            out.push((t.tid, ctx, st));
        }
        Ok(Install { proc, threads: out, fds, offsets })
    }

    /// Forget thread `tid` without ending its process (a restore replaces
    /// it): leave its wait queues, drop its call's jobs, wake its kernel
    /// thread so it exits.
    fn retire_thread(&mut self, tid: Id) {
        let Some(t) = self.threads.remove(&tid) else { return };
        self.finish_jobs(tid);
        match t.pending {
            Some(Pending { wait: Wait::Futex { key }, .. }) => self.futexes.leave(key, tid),
            Some(Pending { wait: Wait::NtSync { id }, .. }) => {
                self.ntsync.finish(id);
            }
            _ => {}
        }
        if let Some(h) = t.host {
            self.effects.wake.push(h);
        }
    }

    fn install_threads(&mut self, pid: Id, agent: ophanim_agent::AgentId, list: Vec<(Id, UserContext, ThreadState)>) {
        let name = self.procs[&pid].comm.clone();
        for (tid, ctx, st) in list {
            let mut t = Thread::new(pid, st.clear_tid);
            t.sig.mask = st.mask;
            t.sig.alt = st.alt;
            t.sigq = st.sigq;
            self.threads.insert(tid, t);
            self.procs.get_mut(&pid).expect("present").threads.insert(tid);
            self.effects.spawn.push(NewThread { tid, pid, agent, name: name.clone(), ctx });
            self.stats.threads += 1;
        }
    }

    /// Put a checkpoint's Win32 state in place (validated by `prepare`; a
    /// capability the process lost meanwhile leaves it without that state,
    /// logged).
    fn install_win32<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, ckpt: u64, image: Option<&[u8]>) {
        let Some(image) = image else { return };
        let held = self.holds.get(&ckpt).cloned().unwrap_or_default();
        if let Err(e) = self.win32_install(host, pid, image, &held) {
            host.log(format_args!("linux: pid {pid}: Win32 state not restored ({e})"));
        }
    }

    fn install_files(&mut self, fds: &BTreeMap<i32, Fd>, offsets: &[(u64, u64)]) {
        for f in fds.values() {
            self.files.get_mut(&f.file).expect("held").refs += 1;
        }
        for &(file, off) in offsets {
            let of = self.files.get_mut(&file).expect("held");
            of.off = off;
            of.listing = None;
        }
    }

    /// Replace frozen process `pid`'s image (every thread parked) with
    /// checkpoint `ckpt`: `mm` is its rebuilt address space. On error
    /// nothing changed (and `mm` is released).
    #[allow(clippy::too_many_arguments)]
    pub fn restore<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        ckpt: u64,
        threads: &[ThreadImage],
        handles: &[Handle],
        process: &[u8],
        mm: Mm<S>,
    ) -> Result<(), Errno> {
        let prepared = self.checkpointable(pid).and_then(|_| self.prepare(ckpt, threads, handles, process, Some(pid)));
        let inst = match prepared {
            Ok(i) => i,
            Err(e) => {
                self.deferred.release.push(mm);
                return Err(e);
            }
        };
        // The old threads go (their kernel threads exit when they wake).
        let old: Vec<Id> = self.procs[&pid].threads.iter().copied().collect();
        for t in old {
            self.retire_thread(t);
        }
        self.procs.get_mut(&pid).expect("present").threads.clear();
        self.win32_drop(host, pid);
        self.close_all(host, pid);
        self.install_files(&inst.fds, &inst.offsets);
        self.install_win32(host, pid, ckpt, inst.proc.win32.as_deref());
        let new_mm = self.install_mm(mm);
        let p = self.procs.get_mut(&pid).expect("present");
        let old_mm = core::mem::replace(&mut p.mm, new_mm);
        p.fds = inst.fds;
        p.cwd = inst.proc.cwd;
        p.umask = inst.proc.umask;
        p.comm = inst.proc.comm;
        p.exe = inst.proc.exe;
        p.cmdline = inst.proc.cmdline;
        p.exe_digest = inst.proc.exe_digest;
        p.actions = inst.proc.actions.into_iter().collect();
        p.mdwe = inst.proc.mdwe;
        // Never cleared, not even by a rewind to before it was set.
        p.no_new_privs |= inst.proc.no_new_privs;
        p.membarrier = inst.proc.membarrier;
        p.sigq = inst.proc.sigq;
        p.frozen = false;
        let agent = p.agent;
        self.put_mm(old_mm);
        self.install_threads(pid, agent, inst.threads);
        self.stats.restores += 1;
        Ok(())
    }

    /// Start a new process (parent: the kernel, which does not wait for it:
    /// it is reaped when it exits) from checkpoint `ckpt`; `mm` is its
    /// rebuilt address space. Threads get new tids (the first
    /// one, or the one that was the process's main thread, the new pid).
    #[allow(clippy::too_many_arguments)]
    pub fn fork_checkpoint<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        ckpt: u64,
        pid_then: Id,
        threads: &[ThreadImage],
        handles: &[Handle],
        process: &[u8],
        mm: Mm<S>,
    ) -> Result<Id, Errno> {
        let inst = match self.prepare(ckpt, threads, handles, process, None) {
            Ok(i) => i,
            Err(e) => {
                self.deferred.release.push(mm);
                return Err(e);
            }
        };
        let NewAgent {
            agent,
            to,
            vol,
            gpu,
            ntsync,
            blk,
            attest,
            input,
            power,
            net,
            netpolicy,
            app,
            logs,
            inet,
            klog,
            data,
            wx,
            intents,
            rights: _,
        } = match self.new_agent(host, &inst.proc.comm, inst.proc.rights, &crate::caps::Scope::default()) {
            Ok(a) => a,
            Err(e) => {
                self.deferred.release.push(mm);
                return Err(e);
            }
        };
        let pid = self.alloc_id();
        self.install_files(&inst.fds, &inst.offsets);
        let mm = self.install_mm(mm);
        let proc = Proc {
            ppid: 0,
            mm,
            fds: inst.fds,
            cwd: inst.proc.cwd,
            exe: inst.proc.exe,
            cmdline: inst.proc.cmdline,
            comm: inst.proc.comm,
            threads: BTreeSet::new(),
            children: BTreeSet::new(),
            waiters: BTreeSet::new(),
            agent,
            to_agent: to,
            vol,
            gpu,
            ntsync,
            blk,
            attest,
            input,
            power,
            net,
            netpolicy,
            app,
            logs,
            inet,
            klog,
            data,
            wx,
            intents,
            scope: crate::caps::Scope::initial(),
            scopes: Vec::new(),
            layers: 0,
            narrowed: false,
            exe_digest: inst.proc.exe_digest,
            session: None,
            actions: inst.proc.actions.into_iter().collect(),
            sigq: inst.proc.sigq,
            rights: inst.proc.rights,
            exiting: None,
            zombie: None,
            vfork_parent: None,
            autoreap: true,
            start_ns: host.now_ns(),
            cpu_exited: crate::linux::CpuTime::default(),
            cpu_children: crate::linux::CpuTime::default(),
            umask: inst.proc.umask,
            // A restored process leads its own session (and process group)
            // on the console.
            sid: pid,
            pgid: pid,
            ctty: crate::tty::Ctty::Console,
            execed: false,
            mdwe: inst.proc.mdwe,
            no_new_privs: inst.proc.no_new_privs,
            membarrier: inst.proc.membarrier,
            frozen: false,
            win32: None,
        };
        self.procs.insert(pid, proc);
        self.install_win32(host, pid, ckpt, inst.proc.win32.as_deref());
        // The main thread (tid = the old pid, else the first) gets the pid.
        let main = inst.threads.iter().position(|t| t.0 == pid_then).unwrap_or(0);
        let mut list = inst.threads;
        list.swap(0, main);
        let mut renamed = Vec::with_capacity(list.len());
        for (i, (_, ctx, st)) in list.into_iter().enumerate() {
            let tid = if i == 0 { pid } else { self.alloc_id() };
            renamed.push((tid, ctx, st));
        }
        self.install_threads(pid, agent, renamed);
        self.stats.processes += 1;
        self.stats.checkpoint_forks += 1;
        Ok(pid)
    }
}

#[cfg(test)]
mod image_tests {
    use super::*;

    #[test]
    fn process_image_carries_no_new_privs_and_refuses_other_values() {
        let img = ProcImage {
            rights: Rights::READ | Rights::WRITE,
            comm: "prog".into(),
            exe: "/bin/prog".into(),
            cmdline: b"prog\0".to_vec(),
            cwd: "/".into(),
            umask: 0o022,
            exe_digest: [7; 32],
            brk_start: 0x40_0000,
            brk: 0x40_1000,
            actions: Vec::new(),
            mdwe: 0,
            no_new_privs: true,
            membarrier: 0,
            sigq: crate::asig::Queue::default(),
            win32: None,
        };
        let mut b = img.encode();
        assert_eq!(ProcImage::decode(&b), Ok(img.clone()));
        // The flag is one byte (the only one that differs): 0 and 1 decode.
        let off = ProcImage { no_new_privs: false, ..img }.encode();
        let diff: Vec<usize> = (0..b.len()).filter(|&i| b[i] != off[i]).collect();
        assert_eq!((off.len(), diff.len()), (b.len(), 1));
        let at = diff[0];
        assert_eq!((b[at], off[at]), (1, 0));
        b[at] = 2;
        assert_eq!(ProcImage::decode(&b), Err(EINVAL));
        b[at] = 0;
        assert_eq!(ProcImage::decode(&b).map(|p| p.no_new_privs), Ok(false));
    }
}
