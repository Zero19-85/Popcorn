//! Native Win32 / NT fast paths for processes of this personality
//! (`virtue-win32`), and the personality's half of the "Virtue"
//! soft-start (`virtue-adapt`).
//!
//! Two system calls outside the Linux numbering reach the dispatcher
//! directly, with no Linux ABI translation in between:
//!
//! * [`WIN32_IMPORT`]`(dll, dll_len, symbol, symbol_len, hint, hint_len)`:
//!   `GetProcAddress`. Returns the import slot (names validated and
//!   canonicalized; `-EINVAL` otherwise).
//! * [`WIN32_CALL`]`(slot, args, argc | VALUES_ONLY?)`: call the slot with
//!   `argc` (at most 16) 64-bit arguments read from `args`. Returns the
//!   function's value (an `NTSTATUS`, a `BOOL`, or a shim's result).
//!
//! The process's handles are capabilities derived from its NT-sync, volume
//! and GPU capabilities (revoking those disables every handle at once);
//! waits are the kernel NT-sync engine's (queued, never spinning); memory
//! goes through the process's [`Mm`](crate::mm::Mm) with W^X absolute;
//! files are open file descriptions of AetherionFS like descriptors (volume
//! work is a job); presents and submissions use the process's GPU lanes.
//!
//! A symbol nothing implements is a structured `MissingSymbol`: with the
//! soft-start service attached ([`Linux::set_adapt`]) the calling thread
//! blocks and an [`AdaptEvent::Missing`] is queued for the kernel; without
//! it the call returns `STATUS_ENTRYPOINT_NOT_FOUND`. While a shim is on
//! trial the process is **sandboxed**: a fault or an exit request does not
//! end it but freezes and parks it (so it can still be rewound), a shim
//! trap blocks the calling thread, and each of those, like any capability
//! refusal, is reported as an [`AdaptEvent`].

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use ophanim_agent::ntsync::{NtSync, SyncObject, WaitId};
use ophanim_agent::{AgentId, AuditKind, Registry, Step};
use ophanim_snap::Section;
use ophanim_snap::wire::{Reader, Writer};
use seraph_frame::user::UserContext;
use virtue_win32::nt::status;
use virtue_win32::{
    Env, EnvResult, Fail, Import, Kind, MissingSymbol, OpenRequest, Opened, Outcome, Prot as WProt, Service, ShimRef,
    Win32Process, Win32Registry,
};

use crate::errno::*;
use crate::files::{AT_FDCWD, o};
use crate::jobs::{EDEFER, FsJob, FsVal, WriteAt};
use crate::linux::{Host, Id, Linux, Obj, Pending, Ret, SysResult, Wait};
use crate::mm::{Prot, UserSpace, VmaKind};
use crate::vfs::{self, Route};

/// `GetProcAddress` (not a Linux system call number).
pub const WIN32_IMPORT: u64 = 0x5732_0001;
/// Call an import slot (not a Linux system call number).
pub const WIN32_CALL: u64 = 0x5732_0002;
/// `WIN32_CALL` flag (in `argc`): the arguments are values only; natives
/// that write through pointers are refused.
pub const VALUES_ONLY: u64 = 1 << 63;

/// Something the soft-start service must hear about (the kernel forwards
/// these after dropping the personality lock).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdaptEvent {
    /// A thread of `pid` called `symbol`, which nothing implements; it is
    /// blocked until the symbol is bound or given up.
    Missing {
        /// Process.
        pid: Id,
        /// Symbol.
        symbol: MissingSymbol,
    },
    /// A sandboxed process faulted (contained: frozen and parked).
    Fault {
        /// Process.
        pid: Id,
    },
    /// A capability refused a sandboxed process something.
    Denied {
        /// Process.
        pid: Id,
    },
    /// A sandboxed process asked to exit (contained: frozen and parked).
    Exit {
        /// Process.
        pid: Id,
        /// Its exit status.
        code: i32,
    },
    /// A process with Win32 state is gone.
    Gone {
        /// Process.
        pid: Id,
    },
}

/// The Win32 side of a process.
#[derive(Debug)]
pub(crate) struct Win32State {
    pub proc: Win32Process,
    /// The NT-sync device its sync objects belong to.
    pub dev: u64,
    /// A shim is on trial: faults and exits are contained.
    pub sandbox: bool,
    /// Frozen by containment (thawed when it leaves the sandbox).
    pub contained: bool,
}

/// The [`Env`] of one call: the calling thread of a Linux process.
struct LxEnv<'a, S: UserSpace, H: Host<Space = S>> {
    lx: &'a mut Linux<S>,
    host: &'a mut H,
    tid: Id,
    pid: Id,
    agent: AgentId,
    caps: [Option<CapId>; 3],
    dev: u64,
    sandbox: bool,
    /// The call's queued wait from before a wake-up.
    pending: Option<Pending>,
    /// Set by [`Env::sync_block`].
    block: Option<Pending>,
}

fn st(e: Errno) -> Fail {
    if e == EDEFER {
        return Fail::Defer;
    }
    Fail::Status(match e {
        EFAULT => status::ACCESS_VIOLATION,
        ENOENT => status::OBJECT_NAME_NOT_FOUND,
        EEXIST => status::OBJECT_NAME_COLLISION,
        ENOTDIR => status::OBJECT_PATH_NOT_FOUND,
        EACCES | EPERM | EISDIR | EROFS => status::ACCESS_DENIED,
        ENOMEM | ENOSPC => status::NO_MEMORY,
        EBADF => status::INVALID_HANDLE,
        EINVAL => status::INVALID_PARAMETER,
        EBUSY => status::UNSUCCESSFUL,
        ENODEV => status::DEVICE_NOT_CONNECTED,
        EOPNOTSUPP => status::NOT_SUPPORTED,
        _ => status::UNSUCCESSFUL,
    })
}

fn lprot(p: WProt) -> Prot {
    Prot::from_bits(p.0 as u8)
}

impl<S: UserSpace, H: Host<Space = S>> LxEnv<'_, S, H> {
    fn lane_of(&self, file: u64) -> EnvResult<u64> {
        match self.lx.files.get(&file).map(|f| &f.obj) {
            Some(Obj::Lane { lane }) => Ok(*lane),
            _ => Err(Fail::Status(status::INVALID_HANDLE)),
        }
    }

    fn vol_file(&self, file: u64) -> EnvResult<(CapId, u64)> {
        match self.lx.files.get(&file) {
            Some(f) => match f.obj {
                Obj::Vol { cap, dir: false, .. } => Ok((cap, f.off)),
                _ => Err(Fail::Status(status::INVALID_HANDLE)),
            },
            None => Err(Fail::Status(status::INVALID_HANDLE)),
        }
    }
}

impl<S: UserSpace, H: Host<Space = S>> Env for LxEnv<'_, S, H> {
    type Waiter = Id;

    fn agent(&self) -> AgentId {
        self.agent
    }
    fn service_cap(&self, s: Service) -> Option<CapId> {
        match s {
            Service::Sync => self.caps[0],
            Service::Files => self.caps[1],
            Service::Gpu => self.caps[2],
        }
    }
    fn registry<R>(&mut self, f: impl FnOnce(&mut Registry) -> R) -> R {
        self.host.registry(f)
    }
    fn tid(&self) -> u32 {
        self.tid as u32
    }
    fn now_ns(&self) -> u64 {
        self.host.now_ns()
    }
    fn realtime_ns(&self) -> u64 {
        self.host.realtime_ns()
    }
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> EnvResult<()> {
        let mm = self.lx.mm(self.tid).map_err(st)?;
        mm.copy_in(addr, buf).map_err(|_| Fail::Status(status::ACCESS_VIOLATION))
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> EnvResult<()> {
        let mm = self.lx.mm(self.tid).map_err(st)?;
        mm.copy_out(addr, data).map_err(|_| Fail::Status(status::ACCESS_VIOLATION))
    }
    fn ntsync(&mut self) -> (&mut NtSync<Id>, Id, u64) {
        (&mut self.lx.ntsync, self.tid, self.dev)
    }
    fn sync_wake(&mut self) {
        let w = self.lx.ntsync.take_woken();
        self.lx.wake_all(w);
    }
    fn sync_pending(&mut self) -> Option<(WaitId, Option<u64>)> {
        match self.pending {
            Some(Pending { wait: Wait::NtSync { id }, deadline, .. }) => {
                self.pending = None;
                Some((id, deadline))
            }
            _ => None,
        }
    }
    fn sync_block(&mut self, id: WaitId, deadline: Option<u64>) -> Fail {
        self.block = Some(Pending { nr: WIN32_CALL, deadline, wait: Wait::NtSync { id } });
        Fail::Block
    }
    fn vm_map(&mut self, addr: u64, len: u64, prot: WProt) -> EnvResult<u64> {
        let mm = self.lx.mm(self.tid).map_err(st)?;
        let fixed = addr != 0;
        mm.map_anon(addr, len, lprot(prot), VmaKind::Anon, false, fixed).map_err(|e| {
            Fail::Status(match e {
                EEXIST => status::CONFLICTING_ADDRESSES,
                EACCES => status::DYNAMIC_CODE_BLOCKED,
                EINVAL => status::INVALID_PARAMETER,
                _ => status::NO_MEMORY,
            })
        })
    }
    fn vm_protect(&mut self, addr: u64, len: u64, prot: WProt) -> EnvResult<WProt> {
        let mm = self.lx.mm(self.tid).map_err(st)?;
        let old = mm.vma(addr).map(|(_, v)| v.prot).ok_or(Fail::Status(status::CONFLICTING_ADDRESSES))?;
        mm.mprotect(addr, len, lprot(prot)).map_err(|e| {
            Fail::Status(if e == EACCES { status::DYNAMIC_CODE_BLOCKED } else { status::CONFLICTING_ADDRESSES })
        })?;
        Ok(WProt(u32::from(old.bits())))
    }
    fn vm_unmap(&mut self, addr: u64, len: u64) -> EnvResult<()> {
        let mm = self.lx.mm(self.tid).map_err(st)?;
        mm.munmap(addr, len).map_err(|_| Fail::Status(status::MEMORY_NOT_ALLOCATED))
    }
    fn file_open(&mut self, path: &str, req: OpenRequest) -> EnvResult<Opened> {
        let abs = self.lx.abs_path(self.pid, AT_FDCWD, path).map_err(|_| Fail::Status(status::OBJECT_NAME_INVALID))?;
        if vfs::route(&abs).map_err(|_| Fail::Status(status::OBJECT_NAME_INVALID))? != Route::Volume {
            return Err(Fail::Status(status::OBJECT_PATH_NOT_FOUND));
        }
        let mut needed = Rights::NONE;
        if req.read {
            needed = needed | Rights::READ;
        }
        if req.write || req.create || req.truncate {
            needed = needed | Rights::WRITE;
        }
        self.lx.authorize(self.host, self.pid, needed, Some((&abs, false))).map_err(st)?;
        let scope = self.lx.scope_auth(self.pid, needed, &abs).map_err(st)?;
        let (agent, vol) =
            (self.lx.cfg.agent, self.lx.own_vol(&abs).ok_or(Fail::Status(status::DEVICE_NOT_CONNECTED))?);
        // Whether it exists decides CREATED vs OPENED / OVERWRITTEN.
        let exists = match self.lx.fs(FsJob::Stat { agent, vol, path: abs.clone() }) {
            Ok(_) => true,
            Err(ENOENT) => false,
            Err(e) => return Err(st(e)),
        };
        let mut flags = match (req.read, req.write) {
            (_, false) => o::RDONLY,
            (false, true) => o::WRONLY,
            (true, true) => o::RDWR,
        };
        if req.create {
            flags |= o::CREAT;
        }
        if req.exclusive {
            flags |= o::EXCL;
        }
        if req.truncate {
            flags |= o::TRUNC;
        }
        let FsVal::Opened { cap, stat, dir, changed } = self
            .lx
            .fs(FsJob::Open {
                agent,
                vol,
                path: abs.clone(),
                flags,
                mode: None,
                busy: self.lx.mapped_objects(true),
                scope,
            })
            .map_err(st)?
        else {
            return Err(Fail::Status(status::UNSUCCESSFUL));
        };
        if dir {
            self.lx.close_vol(cap, false);
            return Err(Fail::Status(status::ACCESS_DENIED));
        }
        let obj = Obj::Vol { cap, obj: stat.obj, dir, path: abs, written: changed };
        let file = self.lx.new_file(obj, flags & o::ACCMODE);
        Ok(Opened { file, created: !exists })
    }
    fn file_read(&mut self, file: u64, at: Option<u64>, buf: u64, len: usize) -> EnvResult<usize> {
        let (cap, pos) = self.vol_file(file)?;
        let off = at.unwrap_or(pos);
        let agent = self.lx.cfg.agent;
        let FsVal::Data(data) = self.lx.fs(FsJob::Read { agent, cap, off, len }).map_err(st)? else {
            return Err(Fail::Status(status::UNSUCCESSFUL));
        };
        self.write(buf, &data)?;
        if at.is_none()
            && let Some(f) = self.lx.files.get_mut(&file)
        {
            f.off = off + data.len() as u64;
        }
        Ok(data.len())
    }
    fn file_write(&mut self, file: u64, at: Option<u64>, buf: u64, len: usize) -> EnvResult<usize> {
        let (cap, pos) = self.vol_file(file)?;
        let mut data = alloc::vec![0u8; len];
        self.read(buf, &mut data)?;
        let agent = self.lx.cfg.agent;
        let at_ = WriteAt::At(at.unwrap_or(pos));
        let FsVal::Wrote { n, at: wrote_at } = self.lx.fs(FsJob::Write { agent, cap, at: at_, data }).map_err(st)?
        else {
            return Err(Fail::Status(status::UNSUCCESSFUL));
        };
        if let Some(f) = self.lx.files.get_mut(&file)
            && let Obj::Vol { written, .. } = &mut f.obj
        {
            *written = true;
            if at.is_none() {
                f.off = wrote_at + n as u64;
            }
        }
        Ok(n)
    }
    fn file_close(&mut self, file: u64) {
        self.lx.put_file(self.host, file);
    }
    fn file_dup(&mut self, file: u64) {
        if let Some(f) = self.lx.files.get_mut(&file) {
            f.refs += 1;
        }
    }
    fn lane_attach(&mut self, fd: i32) -> EnvResult<u64> {
        let file = self.lx.fd(self.pid, fd).map_err(|_| Fail::Status(status::INVALID_HANDLE))?;
        let lane = self.lane_of(file)?;
        if !self.lx.lanes.get(&lane).is_some_and(|l| l.is_gpu()) {
            return Err(Fail::Status(status::OBJECT_TYPE_MISMATCH));
        }
        self.file_dup(file);
        Ok(file)
    }
    fn lane_detach(&mut self, lane: u64) {
        self.lx.put_file(self.host, lane);
    }
    fn lane_dup(&mut self, lane: u64) {
        self.file_dup(lane);
    }
    fn present(&mut self, lane: u64, fb: u32, rect: [u32; 4]) -> EnvResult<()> {
        let lane = self.lane_of(lane)?;
        self.lx.present_job(lane, fb, rect).map(|_| ()).map_err(st)
    }
    fn submit(&mut self, lane: u64, max: u32) -> EnvResult<u64> {
        let lane = self.lane_of(lane)?;
        self.lx.lane_job(lane, max, true).map_err(st)
    }
    fn shim(&mut self, shim: u64, args: &[u64]) -> EnvResult<u64> {
        match self.lx.shim_job(self.pid, shim, args) {
            Ok(v) => Ok(v),
            Err(EDEFER) => Err(Fail::Defer),
            Err(e) => Err(Fail::Trap(-e)),
        }
    }
    fn denied(&mut self, handle: u64, s: u32) {
        let agent = self.agent;
        self.host.registry(|r| {
            let _ = r.record(agent, AuditKind::Win32Denied, handle, u64::from(s));
        });
        if self.sandbox {
            self.lx.adapt_events.push(AdaptEvent::Denied { pid: self.pid });
        }
    }
}

const MAX_NAME: u64 = 128;

impl<S: UserSpace> Linux<S> {
    /// Let missing symbols block for the soft-start service (`false`: they
    /// fail with `STATUS_ENTRYPOINT_NOT_FOUND` at once).
    pub fn set_adapt(&mut self, on: bool) {
        self.adapt_on = on;
    }

    /// Soft-start events queued since the last call.
    pub fn take_adapt_events(&mut self) -> Vec<AdaptEvent> {
        core::mem::take(&mut self.adapt_events)
    }

    /// The shims serving every process.
    pub fn win32_registry(&self) -> &Win32Registry {
        &self.win32
    }

    /// Whether process `pid` has a shim on trial.
    pub fn sandboxed(&self, pid: Id) -> bool {
        self.procs.get(&pid).and_then(|p| p.win32.as_ref()).is_some_and(|w| w.sandbox)
    }

    /// (processes with Win32 state, handles they hold): (0, 0) once every
    /// Win32 process is gone.
    pub fn win32_residue(&self) -> (usize, usize) {
        let w: Vec<&Win32State> = self.procs.values().filter_map(|p| p.win32.as_deref()).collect();
        (w.len(), w.iter().map(|s| s.proc.handles.len()).sum())
    }

    /// Statistics of process `pid`'s dispatcher.
    pub fn win32_stats(&self, pid: Id) -> Option<virtue_win32::Stats> {
        self.procs.get(&pid).and_then(|p| p.win32.as_ref()).map(|w| w.proc.stats())
    }

    fn wake_symbol_waiters(&mut self, pid: Option<Id>) {
        let tids: Vec<Id> = self
            .threads
            .iter()
            .filter(|(_, t)| pid.is_none_or(|p| t.pid == p))
            .filter(|(_, t)| matches!(t.pending, Some(Pending { wait: Wait::Symbol, .. })))
            .map(|(&tid, _)| tid)
            .collect();
        self.wake_all(tids);
    }

    /// Bind `shim` to `symbol` for `pid` only and put it on trial (in the
    /// sandbox); its threads waiting for the symbol resume.
    pub fn win32_bind(&mut self, pid: Id, symbol: &MissingSymbol, shim: ShimRef) -> Result<(), Errno> {
        let w = self.procs.get_mut(&pid).and_then(|p| p.win32.as_mut()).ok_or(ESRCH)?;
        w.proc.bind(symbol, shim);
        w.sandbox = true;
        self.wake_symbol_waiters(Some(pid));
        Ok(())
    }

    /// Drop `pid`'s binding of shim `id`.
    pub fn win32_unbind(&mut self, pid: Id, id: u64) {
        if let Some(w) = self.procs.get_mut(&pid).and_then(|p| p.win32.as_mut()) {
            w.proc.unbind(id);
        }
    }

    /// Take `pid` out of the sandbox; a contained exit or fault carries on
    /// (the process is thawed).
    pub fn win32_leave(&mut self, pid: Id) {
        let contained = match self.procs.get_mut(&pid).and_then(|p| p.win32.as_mut()) {
            Some(w) => {
                w.sandbox = false;
                core::mem::take(&mut w.contained)
            }
            None => false,
        };
        if contained {
            self.thaw(pid);
        }
    }

    /// What identifies process `pid` (program path, working directory,
    /// command name, arguments): text an exported shim bundle must never
    /// contain. `None`: no such process.
    pub fn identifiers(&self, pid: Id) -> Option<Vec<String>> {
        let p = self.procs.get(&pid)?;
        let mut out = alloc::vec![p.exe.clone(), p.cwd.clone(), p.comm.clone()];
        out.extend(
            p.cmdline.split(|&b| b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()),
        );
        Some(out)
    }

    /// The working directory of process `pid` (the scope of its soft-start
    /// checkpoints).
    pub fn cwd_of(&self, pid: Id) -> Option<String> {
        self.procs.get(&pid).map(|p| p.cwd.clone())
    }

    /// Soft-start gave up `symbol` for `pid`: its calls fail cleanly.
    pub fn win32_give_up(&mut self, pid: Id, symbol: &MissingSymbol) {
        if let Some(w) = self.procs.get_mut(&pid).and_then(|p| p.win32.as_mut()) {
            w.proc.give_up(symbol);
        }
        self.wake_symbol_waiters(Some(pid));
    }

    /// Serve `symbol` with `shim` in every process.
    pub fn win32_promote(&mut self, symbol: &MissingSymbol, shim: ShimRef) -> bool {
        let ok = self.win32.promote(symbol, shim);
        self.wake_symbol_waiters(None);
        ok
    }

    /// Stop serving shim `id` anywhere.
    pub fn win32_retire(&mut self, id: u64) {
        self.win32.retire(id);
        for p in self.procs.values_mut() {
            if let Some(w) = p.win32.as_mut() {
                w.proc.unbind(id);
            }
        }
    }

    /// A sandboxed process faulted: freeze it and park the thread (instead
    /// of killing it) so it can be rewound.
    pub(crate) fn contain_fault(&mut self, tid: Id, ctx: &UserContext) -> Option<Step> {
        let pid = self.threads.get(&tid)?.pid;
        if !self.sandboxed(pid) {
            return None;
        }
        self.contain(pid);
        self.adapt_events.push(AdaptEvent::Fault { pid });
        self.park_in_user(tid, ctx)
    }

    /// A sandboxed process asked to exit (`exit_group`, or `exit` of its
    /// last thread): freeze it and park the thread in the call, which is
    /// issued again when the process leaves the sandbox.
    pub(crate) fn contain_exit(&mut self, tid: Id, ctx: &UserContext) -> Option<Step> {
        use crate::syscalls::nr;
        let pid = self.threads.get(&tid)?.pid;
        let sc = ctx.syscall();
        let last = self.procs.get(&pid).is_some_and(|p| p.threads.len() == 1);
        if !self.sandboxed(pid) || !(sc.nr == nr::EXIT_GROUP || (sc.nr == nr::EXIT && last)) {
            return None;
        }
        self.contain(pid);
        self.adapt_events.push(AdaptEvent::Exit { pid, code: sc.args[0] as i32 });
        self.park_in_call(tid, ctx)
    }

    fn contain(&mut self, pid: Id) {
        if let Some(w) = self.procs.get_mut(&pid).and_then(|p| p.win32.as_mut()) {
            w.contained = true;
        }
        let _ = self.freeze(pid);
    }

    /// The Win32 state of `pid`, created on first use.
    fn win32_state(&mut self, pid: Id) -> Result<&mut Win32State, Errno> {
        let dev = self.next_obj;
        let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
        if p.win32.is_none() {
            p.win32 = Some(Box::new(Win32State { proc: Win32Process::new(), dev, sandbox: false, contained: false }));
            self.next_obj += 1;
        }
        Ok(self.procs.get_mut(&pid).and_then(|p| p.win32.as_mut()).expect("just made"))
    }

    fn user_name(&mut self, tid: Id, addr: u64, len: u64) -> Result<String, Errno> {
        if len > MAX_NAME {
            return Err(EINVAL);
        }
        let mut b = alloc::vec![0u8; len as usize];
        self.mm(tid)?.copy_in(addr, &mut b)?;
        String::from_utf8(b).map_err(|_| EINVAL)
    }

    /// `WIN32_IMPORT` / `WIN32_CALL`.
    pub(crate) fn win32<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        n: u64,
        a: [u64; 6],
        pending: Option<Pending>,
    ) -> SysResult {
        let pid = self.pid_of(tid)?;
        if n == WIN32_IMPORT {
            let dll = self.user_name(tid, a[0], a[1])?;
            let sym = self.user_name(tid, a[2], a[3])?;
            let hint = if a[5] == 0 { String::new() } else { self.user_name(tid, a[4], a[5])? };
            let w = self.win32_state(pid)?;
            return w.proc.import(&dll, &sym, &hint).map(|s| Ret::Val(i64::from(s))).map_err(|_| EINVAL);
        }
        let argc = a[2] & !VALUES_ONLY;
        if argc > virtue_win32::process::MAX_ARGS as u64 {
            return Err(EINVAL);
        }
        let mut raw = alloc::vec![0u8; argc as usize * 8];
        self.mm(tid)?.copy_in(a[1], &mut raw)?;
        let args: Vec<u64> = raw.as_chunks::<8>().0.iter().map(|w| u64::from_le_bytes(*w)).collect();
        let values_only = a[2] & VALUES_ONLY != 0;
        let fresh = pending.is_none();
        let mut state = {
            self.win32_state(pid)?;
            self.procs.get_mut(&pid).and_then(|p| p.win32.take()).expect("made")
        };
        let p = &self.procs[&pid];
        let caps = [p.ntsync, p.vol, p.gpu];
        let agent = p.agent;
        let reg = core::mem::take(&mut self.win32);
        let (r, block) = {
            let mut env = LxEnv {
                lx: self,
                host,
                tid,
                pid,
                agent,
                caps,
                dev: state.dev,
                sandbox: state.sandbox,
                pending,
                block: None,
            };
            let r = state.proc.call(&mut env, &reg, a[0] as u32, &args, values_only);
            (r, env.block)
        };
        self.win32 = reg;
        let sandbox = state.sandbox;
        if let Some(p) = self.procs.get_mut(&pid) {
            p.win32 = Some(state);
        }
        match r {
            Ok(Outcome::Return(v)) => Ok(Ret::Val(v as i64)),
            Ok(Outcome::Missing { slot, symbol }) => {
                if fresh {
                    let tag = symbol.tag();
                    host.registry(|r| {
                        let _ = r.record(agent, AuditKind::Win32Missing, u64::from(slot), tag);
                    });
                }
                if !self.adapt_on {
                    return Ok(Ret::Val(i64::from(status::ENTRYPOINT_NOT_FOUND)));
                }
                if fresh {
                    self.adapt_events.push(AdaptEvent::Missing { pid, symbol });
                }
                Ok(Ret::Block(Pending { nr: n, deadline: None, wait: Wait::Symbol }))
            }
            Err(Fail::Defer) => Err(EDEFER),
            Err(Fail::Block) => Ok(Ret::Block(block.expect("sync_block sets it"))),
            // A shim on trial failed: the thread waits for the rewind (the
            // soft-start service already heard of the trap).
            Err(Fail::Trap(_)) if sandbox => Ok(Ret::Block(Pending { nr: n, deadline: None, wait: Wait::Symbol })),
            Err(Fail::Trap(_)) => Ok(Ret::Val(i64::from(status::INTERNAL_ERROR))),
            Err(Fail::Status(s)) => Ok(Ret::Val(i64::from(s))),
        }
    }

    /// Release `pid`'s Win32 state (exit, exec, restore).
    pub(crate) fn win32_drop<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) {
        let Some(p) = self.procs.get_mut(&pid) else { return };
        let Some(mut state) = p.win32.take() else { return };
        let caps = [p.ntsync, p.vol, p.gpu];
        let agent = p.agent;
        let mut env = LxEnv {
            lx: self,
            host,
            tid: 0,
            pid,
            agent,
            caps,
            dev: state.dev,
            sandbox: false,
            pending: None,
            block: None,
        };
        state.proc.close_all(&mut env);
    }

    /// Encode `pid`'s Win32 state for a checkpoint; the open file
    /// descriptions its file handles name go to `held`. `EOPNOTSUPP` for
    /// GPU lane handles (device sessions).
    pub(crate) fn win32_capture(&self, pid: Id, held: &mut Vec<u64>) -> Result<Option<Vec<u8>>, Errno> {
        let Some(w) = self.procs.get(&pid).and_then(|p| p.win32.as_ref()) else { return Ok(None) };
        let mut out = Writer::default();
        out.u8(1);
        let imports = w.proc.imports();
        out.u32(imports.len() as u32);
        for i in imports {
            out.str(&i.symbol.dll);
            out.str(&i.symbol.symbol);
            out.str(&i.symbol.signature_hint);
            out.u8(u8::from(i.unavailable));
        }
        let allocs: Vec<(u64, u64)> = w.proc.allocations().collect();
        out.u32(allocs.len() as u32);
        for (b, l) in allocs {
            out.u64(b);
            out.u64(l);
        }
        out.u32(w.proc.handles.len() as u32);
        for (h, e) in w.proc.handles.iter() {
            out.u32(h);
            out.u8(e.kind.code());
            out.u8(e.rights.bits());
            out.u64(e.obj);
            match e.kind {
                Kind::Event | Kind::Semaphore | Kind::Mutant => {
                    let (t, x, y, z) = match self.ntsync.read(e.obj).map_err(|_| EBADF)? {
                        SyncObject::Semaphore { count, max } => (0u8, count, max, false),
                        SyncObject::Mutex { owner, count, ownerdead } => (1, owner, count, ownerdead),
                        SyncObject::Event { manual, signaled } => (2, u32::from(manual), u32::from(signaled), false),
                    };
                    out.u8(t);
                    out.u32(x);
                    out.u32(y);
                    out.u8(u8::from(z));
                }
                Kind::File => {
                    out.u64(self.files.get(&e.obj).ok_or(EBADF)?.off);
                    held.push(e.obj);
                }
                Kind::Lane => return Err(EOPNOTSUPP),
            }
        }
        Ok(Some(out.0))
    }

    /// Install a checkpoint's Win32 state as `pid`'s (any old state was
    /// dropped). File handles must name descriptions in `held`.
    pub(crate) fn win32_install<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        image: &[u8],
        held: &[u64],
    ) -> Result<(), Errno> {
        let img = decode(image)?;
        if img.handles.iter().any(|h| h.kind == Kind::File && !held.contains(&h.obj)) {
            return Err(EBADF);
        }
        let mut proc = Win32Process::new();
        proc.restore_parts(img.imports, img.allocations).map_err(|_| EINVAL)?;
        let dev = self.alloc_obj();
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let caps = [p.ntsync, p.vol, p.gpu];
        let agent = p.agent;
        let mut env =
            LxEnv { lx: self, host, tid: 0, pid, agent, caps, dev, sandbox: false, pending: None, block: None };
        // Objects shared by several handles are re-created once.
        let mut objs: alloc::collections::BTreeMap<u64, u64> = alloc::collections::BTreeMap::new();
        let mut result = Ok(());
        for h in &img.handles {
            let obj = match (h.kind, h.sync) {
                (Kind::File, _) => {
                    env.file_dup(h.obj);
                    h.obj
                }
                (_, Some(state)) => match objs.get(&h.obj) {
                    Some(&o) => {
                        let _ = env.lx.ntsync.add_ref(o);
                        o
                    }
                    None => match env.lx.ntsync.create(dev, state) {
                        Ok(o) => {
                            objs.insert(h.obj, o);
                            o
                        }
                        Err(_) => {
                            result = Err(EINVAL);
                            break;
                        }
                    },
                },
                _ => {
                    result = Err(EINVAL);
                    break;
                }
            };
            if proc.handles.insert_at(&mut env, Some(h.value), h.kind, obj, h.rights).is_err() {
                Win32Process::release_obj(&mut env, h.kind, obj);
                result = Err(EACCES);
                break;
            }
        }
        if result.is_err() {
            proc.close_all(&mut env);
            return result;
        }
        for h in img.handles.iter().filter(|h| h.kind == Kind::File) {
            if let Some(f) = self.files.get_mut(&h.obj) {
                f.off = h.offset;
            }
        }
        if let Some(p) = self.procs.get_mut(&pid) {
            p.win32 = Some(Box::new(Win32State { proc, dev, sandbox: false, contained: false }));
        }
        Ok(())
    }
}

/// The open file descriptions a checkpoint's Win32 state names (and
/// a full validation of the image).
pub(crate) fn files_of(image: &[u8]) -> Result<Vec<u64>, Errno> {
    Ok(decode(image)?.handles.iter().filter(|h| h.kind == Kind::File).map(|h| h.obj).collect())
}

/// One handle of a checkpoint image.
struct HandleImage {
    value: u32,
    kind: Kind,
    rights: Rights,
    obj: u64,
    sync: Option<SyncObject>,
    /// A file handle's offset (its open description's, shared with any
    /// descriptor naming the same description).
    offset: u64,
}

struct Image {
    imports: Vec<Import>,
    allocations: Vec<(u64, u64)>,
    handles: Vec<HandleImage>,
}

fn decode(b: &[u8]) -> Result<Image, Errno> {
    let bad = |_| EINVAL;
    let mut r = Reader::new(b, Section::Process);
    if r.u8().map_err(bad)? != 1 {
        return Err(EINVAL);
    }
    let n = r.count(13, virtue_win32::process::MAX_IMPORTS).map_err(bad)?;
    let mut imports = Vec::with_capacity(n);
    for _ in 0..n {
        let dll = r.str(64).map_err(bad)?;
        let symbol = r.str(128).map_err(bad)?;
        let hint = r.str(128).map_err(bad)?;
        let unavailable = r.u8().map_err(bad)? != 0;
        let m = MissingSymbol::new(&dll, &symbol, &hint).filter(|m| m.dll == dll && m.symbol == symbol);
        imports.push(Import { symbol: m.ok_or(EINVAL)?, unavailable });
    }
    let n = r.count(16, 1 << 16).map_err(bad)?;
    let mut allocations = Vec::with_capacity(n);
    for _ in 0..n {
        allocations.push((r.u64().map_err(bad)?, r.u64().map_err(bad)?));
    }
    let n = r.count(14, virtue_win32::handles::MAX_HANDLES).map_err(bad)?;
    let mut handles = Vec::with_capacity(n);
    for _ in 0..n {
        let value = r.u32().map_err(bad)?;
        let kind = Kind::from_code(r.u8().map_err(bad)?).ok_or(EINVAL)?;
        let rights = Rights::from_bits(r.u8().map_err(bad)?);
        let obj = r.u64().map_err(bad)?;
        let sync = if kind.is_sync() {
            let t = r.u8().map_err(bad)?;
            let (x, y, z) = (r.u32().map_err(bad)?, r.u32().map_err(bad)?, r.u8().map_err(bad)? != 0);
            let s = match (t, kind) {
                (0, Kind::Semaphore) if x <= y && y > 0 => SyncObject::Semaphore { count: x, max: y },
                (1, Kind::Mutant) if (x == 0) == (y == 0) => SyncObject::Mutex { owner: x, count: y, ownerdead: z },
                (2, Kind::Event) if x <= 1 && y <= 1 => SyncObject::Event { manual: x == 1, signaled: y == 1 },
                _ => return Err(EINVAL),
            };
            Some(s)
        } else {
            None
        };
        let offset = if kind == Kind::File { r.u64().map_err(bad)? } else { 0 };
        if rights.bits() & !(Rights::READ | Rights::WRITE | Rights::EXECUTE | Rights::GRANT).bits() != 0 {
            return Err(EINVAL);
        }
        handles.push(HandleImage { value, kind, rights, obj, sync, offset });
    }
    if !r.is_empty() {
        return Err(EINVAL);
    }
    Ok(Image { imports, allocations, handles })
}
