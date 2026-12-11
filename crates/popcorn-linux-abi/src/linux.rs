//! Personality state: processes, threads, open files, pipes, futexes.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use popcorn_agent::{AgentId, Budget, Object, Registry, Step};
use popcorn_cap::{CapId, Rights};
use popcorn_frame::user::UserContext;
use popcorn_fs::BlockDevice;
use popcorn_fs::service::Volume;

use crate::elf;
use crate::errno::*;
use crate::mm::{Access, Mm, PAGE, STACK_TOP, UserSpace};
use crate::stack::{self, at};
use crate::vfs::{Dev, Dirent, Kind};

/// Linux process / thread id.
pub type Id = i32;

/// What the kernel provides to the personality.
pub trait Host {
    /// User address spaces.
    type Space: UserSpace;
    /// The PopcornFS device.
    type Disk: BlockDevice;
    /// A fresh, empty user address space.
    fn new_space(&mut self) -> Result<Self::Space, Errno>;
    /// Monotonic nanoseconds (the scheduler's deadline clock).
    fn now_ns(&self) -> u64;
    /// Wall-clock nanoseconds since the Unix epoch.
    fn realtime_ns(&self) -> u64 {
        self.now_ns()
    }
    /// Random bytes.
    fn random(&mut self, buf: &mut [u8]);
    /// Write to the console.
    fn console(&mut self, data: &[u8]);
    /// A diagnostic line for the kernel log.
    fn log(&mut self, msg: core::fmt::Arguments<'_>);
    /// Run `f` on the mounted volume and the agent registry (`None`: no volume).
    fn fs<R>(&mut self, f: impl FnOnce(&mut Volume<Self::Disk>, &mut Registry) -> R) -> Option<R>;
    /// Run `f` on the agent registry.
    fn registry<R>(&mut self, f: impl FnOnce(&mut Registry) -> R) -> R;
    /// Machine facts for `/proc` and `uname`.
    fn system(&self) -> SystemInfo;
}

/// Machine facts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemInfo {
    /// Online CPUs.
    pub cpus: usize,
    /// Bytes of RAM managed.
    pub mem_total: u64,
    /// Bytes free.
    pub mem_free: u64,
    /// Nanoseconds since boot.
    pub uptime_ns: u64,
}

/// The personality's own authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Its agent (parent of every process agent).
    pub agent: AgentId,
    /// Capability to itself with SPAWN | BUDGET.
    pub auth: CapId,
    /// Volume capability (READ | WRITE | GRANT), if a volume is mounted.
    pub vol: Option<CapId>,
}

/// A thread the kernel must start.
#[derive(Clone, Debug)]
pub struct NewThread {
    /// Linux thread id.
    pub tid: Id,
    /// Its process.
    pub pid: Id,
    /// The agent of its process.
    pub agent: AgentId,
    /// Name (process `comm`).
    pub name: String,
    /// Initial user context.
    pub ctx: UserContext,
}

/// Work for the kernel after a call into the personality.
#[derive(Debug, Default)]
pub struct Effects {
    /// Scheduler ids of threads to wake.
    pub wake: Vec<u64>,
    /// Threads to start.
    pub spawn: Vec<NewThread>,
}

/// How a process ended (`wait` status semantics).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitStatus {
    /// `exit(code)`.
    Code(i32),
    /// Killed by a signal.
    Signal(i32),
}

impl ExitStatus {
    /// The `wstatus` encoding.
    pub fn wstatus(self) -> i32 {
        match self {
            ExitStatus::Code(c) => (c & 0xff) << 8,
            ExitStatus::Signal(s) => s & 0x7f,
        }
    }
}

/// A process as `ps` would show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcInfo {
    /// Pid.
    pub pid: Id,
    /// Parent pid (0: started by the kernel).
    pub ppid: Id,
    /// Command name.
    pub comm: String,
    /// Live threads.
    pub threads: usize,
    /// Pages of memory held.
    pub pages: usize,
    /// Its agent.
    pub agent: AgentId,
    /// Exit status, once it ended.
    pub exit: Option<ExitStatus>,
}

/// Counters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// System calls dispatched (restarts included).
    pub syscalls: u64,
    /// Calls that blocked.
    pub blocks: u64,
    /// Processes created (spawn, fork, vfork, clone).
    pub processes: u64,
    /// Threads created.
    pub threads: u64,
    /// Successful `execve`s.
    pub execs: u64,
    /// Demand-paging faults served.
    pub page_faults: u64,
    /// Processes killed by faults or signals.
    pub kills: u64,
    /// Calls answered with ENOSYS, by number.
    pub unknown: BTreeMap<u64, u64>,
    /// Calls by number.
    pub by_nr: BTreeMap<u64, u64>,
}

/// A file descriptor slot.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fd {
    pub file: u64,
    pub cloexec: bool,
}

/// What an open file description refers to.
#[derive(Debug)]
pub(crate) enum Obj {
    /// A PopcornFS file or directory (capability in the personality's table).
    Vol {
        cap: CapId,
        obj: u64,
        dir: bool,
        path: String,
        written: bool,
    },
    /// Pipe ends.
    PipeR(u64),
    PipeW(u64),
    /// A device.
    Dev(Dev, u64),
    /// A `/proc` or `/sys` file, generated at open.
    Synth {
        data: Vec<u8>,
        path: String,
    },
    /// A virtual directory (`/proc`, `/dev`, ...).
    SynthDir {
        path: String,
        entries: Vec<Dirent>,
    },
    /// An epoll instance: fd -> (events, data).
    Epoll {
        interest: BTreeMap<i32, (u32, u64)>,
    },
}

/// An open file description (shared by `dup` and `fork`).
#[derive(Debug)]
pub(crate) struct OpenFile {
    pub obj: Obj,
    pub off: u64,
    /// `O_ACCMODE | O_APPEND | O_NONBLOCK`.
    pub flags: u32,
    pub refs: usize,
    /// Directory listing snapshot for `getdents64`.
    pub listing: Option<Vec<Dirent>>,
}

/// Pipe capacity.
pub(crate) const PIPE_BUF_BYTES: usize = 64 << 10;

#[derive(Debug, Default)]
pub(crate) struct Pipe {
    pub buf: VecDeque<u8>,
    pub readers: usize,
    pub writers: usize,
    /// Threads waiting for any change.
    pub waiters: BTreeSet<Id>,
}

/// What a blocked call waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wait {
    /// Timer / I/O readiness (re-checked on restart).
    Other,
    /// A futex queue.
    Futex { key: (u64, u64) },
    /// A vfork child to exec or exit.
    Vfork { child: Id },
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Pending {
    pub nr: u64,
    pub deadline: Option<u64>,
    pub wait: Wait,
}

#[derive(Debug)]
pub(crate) struct Thread {
    pub pid: Id,
    pub host: Option<u64>,
    pub clear_tid: u64,
    pub killed: bool,
    pub pending: Option<Pending>,
    pub futex_woken: bool,
}

#[derive(Debug)]
pub(crate) struct Proc {
    pub ppid: Id,
    pub mm: u64,
    pub fds: BTreeMap<i32, Fd>,
    pub cwd: String,
    pub exe: String,
    pub cmdline: Vec<u8>,
    pub comm: String,
    pub threads: BTreeSet<Id>,
    pub children: BTreeSet<Id>,
    /// Threads in `wait4` for a child of this process.
    pub waiters: BTreeSet<Id>,
    pub agent: AgentId,
    pub to_agent: CapId,
    pub vol: Option<CapId>,
    pub rights: Rights,
    pub exiting: Option<ExitStatus>,
    pub zombie: Option<ExitStatus>,
    /// Parent thread blocked in vfork until this process execs or exits.
    pub vfork_parent: Option<Id>,
    /// Remove as soon as it is a zombie (nobody will wait for it).
    pub autoreap: bool,
    pub start_ns: u64,
    pub umask: u32,
}

pub(crate) struct MmSlot<S: UserSpace> {
    pub mm: Mm<S>,
    pub users: usize,
}

/// Result of a system-call handler.
#[derive(Debug)]
pub(crate) enum Ret {
    Val(i64),
    Block(Pending),
    Exit,
    /// The context was replaced (execve).
    Exec,
    Yield,
}

pub(crate) type SysResult = Result<Ret, Errno>;

/// The Linux personality.
pub struct Linux<S: UserSpace> {
    pub(crate) cfg: Config,
    pub(crate) procs: BTreeMap<Id, Proc>,
    pub(crate) threads: BTreeMap<Id, Thread>,
    pub(crate) mms: BTreeMap<u64, MmSlot<S>>,
    pub(crate) files: BTreeMap<u64, OpenFile>,
    pub(crate) pipes: BTreeMap<u64, Pipe>,
    pub(crate) futexes: BTreeMap<(u64, u64), VecDeque<(Id, u32)>>,
    pub(crate) next_id: Id,
    pub(crate) next_obj: u64,
    pub(crate) effects: Effects,
    pub(crate) stats: Stats,
    pub(crate) boot_ns: u64,
}

impl<S: UserSpace> core::fmt::Debug for Linux<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Linux({} processes, {} threads, {} files)", self.procs.len(), self.threads.len(), self.files.len())
    }
}

/// Signal numbers used here.
pub(crate) mod sig {
    pub const KILL: i32 = 9;
    pub const SEGV: i32 = 11;
    pub const ILL: i32 = 4;
    pub const FPE: i32 = 8;
    pub const BUS: i32 = 7;
    pub const TRAP: i32 = 5;
}

impl<S: UserSpace> Linux<S> {
    /// A personality acting with `cfg`'s authority.
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            procs: BTreeMap::new(),
            threads: BTreeMap::new(),
            mms: BTreeMap::new(),
            files: BTreeMap::new(),
            pipes: BTreeMap::new(),
            futexes: BTreeMap::new(),
            next_id: 1,
            next_obj: 1,
            effects: Effects::default(),
            stats: Stats::default(),
            boot_ns: 0,
        }
    }

    /// The authority it acts with.
    pub fn config(&self) -> Config {
        self.cfg
    }

    /// Effects queued since the last call (threads to wake / start).
    pub fn take_effects(&mut self) -> Effects {
        core::mem::take(&mut self.effects)
    }

    /// Record the scheduler id of a started thread.
    pub fn attach(&mut self, tid: Id, host: u64) {
        if let Some(t) = self.threads.get_mut(&tid) {
            t.host = Some(host);
        }
    }

    /// The address space thread `tid` runs in.
    pub fn space(&self, tid: Id) -> Option<&S> {
        let t = self.threads.get(&tid)?;
        let p = self.procs.get(&t.pid)?;
        self.mms.get(&p.mm).map(|m| m.mm.space())
    }

    /// Counters.
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// Processes (live and zombie).
    pub fn processes(&self) -> Vec<ProcInfo> {
        self.procs.iter().map(|(&pid, p)| self.info(pid, p)).collect()
    }

    fn info(&self, pid: Id, p: &Proc) -> ProcInfo {
        ProcInfo {
            pid,
            ppid: p.ppid,
            comm: p.comm.clone(),
            threads: p.threads.len(),
            pages: self.mms.get(&p.mm).map_or(0, |m| m.mm.pages()),
            agent: p.agent,
            exit: p.zombie,
        }
    }

    /// Live threads.
    pub fn thread_count(&self) -> usize {
        self.threads.len()
    }

    /// Open file descriptions, pipes and address spaces still held (0, 0, 0
    /// once every process is gone).
    pub fn residue(&self) -> (usize, usize, usize) {
        (self.files.len(), self.pipes.len(), self.mms.len())
    }

    /// Exit status of process `pid`, once it ended.
    pub fn exit_status(&self, pid: Id) -> Option<ExitStatus> {
        self.procs.get(&pid).and_then(|p| p.zombie)
    }

    /// Forget a zombie started by the kernel (its status was collected).
    pub fn reap(&mut self, pid: Id) -> Option<ExitStatus> {
        let st = self.procs.get(&pid)?.zombie?;
        self.procs.remove(&pid);
        Some(st)
    }

    pub(crate) fn alloc_id(&mut self) -> Id {
        while self.procs.contains_key(&self.next_id) || self.threads.contains_key(&self.next_id) {
            self.next_id += 1;
        }
        self.next_id += 1;
        self.next_id - 1
    }

    pub(crate) fn alloc_obj(&mut self) -> u64 {
        self.next_obj += 1;
        self.next_obj - 1
    }

    pub(crate) fn wake_tid(&mut self, tid: Id) {
        if let Some(h) = self.threads.get(&tid).and_then(|t| t.host) {
            self.effects.wake.push(h);
        }
    }

    pub(crate) fn wake_all(&mut self, tids: impl IntoIterator<Item = Id>) {
        for t in tids {
            self.wake_tid(t);
        }
    }

    pub(crate) fn pid_of(&self, tid: Id) -> Result<Id, Errno> {
        self.threads.get(&tid).map(|t| t.pid).ok_or(ESRCH)
    }

    pub(crate) fn proc(&self, tid: Id) -> Result<&Proc, Errno> {
        self.procs.get(&self.pid_of(tid)?).ok_or(ESRCH)
    }

    pub(crate) fn mm(&mut self, tid: Id) -> Result<&mut Mm<S>, Errno> {
        let id = self.proc(tid)?.mm;
        self.mms.get_mut(&id).map(|m| &mut m.mm).ok_or(EFAULT)
    }

    pub(crate) fn mm_id(&self, tid: Id) -> Result<u64, Errno> {
        Ok(self.proc(tid)?.mm)
    }

    /// Create the agent for a new process: a child of the personality's
    /// agent holding a volume capability with `rights`.
    pub(crate) fn new_agent<H: Host<Space = S>>(
        &self,
        host: &mut H,
        name: &str,
        rights: Rights,
    ) -> Result<(AgentId, CapId, Option<CapId>), Errno> {
        let cfg = self.cfg;
        host.registry(|r| {
            let (a, to) = r.spawn(cfg.agent, cfg.auth, name, Budget::ZERO, Rights::READ).map_err(|_| EAGAIN)?;
            let vol = match cfg.vol {
                Some(v) if rights != Rights::NONE => match r.delegate(cfg.agent, v, to, rights) {
                    Ok(c) => Some(c),
                    Err(_) => {
                        let _ = r.exit(a);
                        let _ = r.delete(cfg.agent, to);
                        r.forget(a);
                        return Err(EACCES);
                    }
                },
                _ => None,
            };
            Ok((a, to, vol))
        })
    }

    pub(crate) fn drop_agent<H: Host<Space = S>>(&self, host: &mut H, agent: AgentId, to: CapId) {
        let me = self.cfg.agent;
        host.registry(|r| {
            let _ = r.exit(agent);
            let _ = r.delete(me, to);
            r.forget(agent);
        });
    }

    /// Check that process `pid` may act on the volume with `needed`.
    pub(crate) fn authorize<H: Host<Space = S>>(&self, host: &mut H, pid: Id, needed: Rights) -> Result<(), Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, vol) = (p.agent, p.vol.ok_or(EACCES)?);
        match host.registry(|r| r.lookup(agent, vol, needed)) {
            Ok(Object::Volume(_)) => Ok(()),
            _ => Err(EACCES),
        }
    }

    /// Start a program as a new process (parent: the kernel). `rights` is
    /// its volume authority (e.g. READ | WRITE).
    pub fn spawn<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        path: &str,
        argv: &[&str],
        envp: &[&str],
        rights: Rights,
    ) -> Result<Id, Errno> {
        if self.boot_ns == 0 {
            self.boot_ns = host.now_ns().max(1);
        }
        let pid = self.alloc_id();
        let comm = comm_of(path);
        let (agent, to_agent, vol) = self.new_agent(host, &comm, rights)?;
        let mut proc = Proc {
            ppid: 0,
            mm: 0,
            fds: BTreeMap::new(),
            cwd: "/".into(),
            exe: String::new(),
            cmdline: Vec::new(),
            comm,
            threads: BTreeSet::new(),
            children: BTreeSet::new(),
            waiters: BTreeSet::new(),
            agent,
            to_agent,
            vol,
            rights,
            exiting: None,
            zombie: None,
            vfork_parent: None,
            autoreap: false,
            start_ns: host.now_ns(),
            umask: 0o022,
        };
        // stdin/stdout/stderr: the console.
        let console = self.new_file(Obj::Dev(Dev::Console, crate::vfs::makedev(5, 1)), 2);
        self.files.get_mut(&console).expect("just made").refs = 3;
        for fd in 0..3 {
            proc.fds.insert(fd, Fd { file: console, cloexec: false });
        }
        self.procs.insert(pid, proc);
        let argv: Vec<Vec<u8>> = argv.iter().map(|s| s.as_bytes().to_vec()).collect();
        let envp: Vec<Vec<u8>> = envp.iter().map(|s| s.as_bytes().to_vec()).collect();
        let loaded = match self.load_program(host, pid, path, argv, envp) {
            Ok(l) => l,
            Err(e) => {
                self.close_all(host, pid);
                self.procs.remove(&pid);
                self.drop_agent(host, agent, to_agent);
                return Err(e);
            }
        };
        let mm = self.install_mm(loaded.mm);
        let p = self.procs.get_mut(&pid).expect("inserted");
        p.mm = mm;
        p.exe = loaded.exe;
        p.cmdline = loaded.cmdline;
        p.threads.insert(pid);
        self.threads
            .insert(pid, Thread { pid, host: None, clear_tid: 0, killed: false, pending: None, futex_woken: false });
        let name = self.procs[&pid].comm.clone();
        self.effects.spawn.push(NewThread { tid: pid, pid, agent, name, ctx: loaded.ctx });
        self.stats.processes += 1;
        self.stats.threads += 1;
        Ok(pid)
    }

    pub(crate) fn install_mm(&mut self, mm: Mm<S>) -> u64 {
        let id = self.alloc_obj();
        self.mms.insert(id, MmSlot { mm, users: 1 });
        id
    }

    /// Drop one user of address space `id` (releasing it with the last).
    pub(crate) fn put_mm(&mut self, id: u64) {
        let last = match self.mms.get_mut(&id) {
            Some(slot) => {
                slot.users -= 1;
                slot.users == 0
            }
            None => false,
        };
        if last && let Some(slot) = self.mms.remove(&id) {
            // Futex waiters keyed on this space are gone with their threads.
            self.futexes.retain(|k, _| k.0 != id);
            drop(slot.mm.release());
        }
    }

    pub(crate) fn new_file(&mut self, obj: Obj, flags: u32) -> u64 {
        let id = self.alloc_obj();
        self.files.insert(id, OpenFile { obj, off: 0, flags, refs: 1, listing: None });
        id
    }

    /// Read a whole PopcornFS file for exec (process `pid`'s authority).
    fn read_program<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, path: &str) -> Result<Vec<u8>, Errno> {
        const MAX_PROGRAM: u64 = 64 << 20;
        self.authorize(host, pid, Rights::READ)?;
        if crate::vfs::route(path)? != crate::vfs::Route::Volume {
            return Err(EACCES);
        }
        let cfg = self.cfg;
        let vol = cfg.vol.ok_or(ENOENT)?;
        host.fs(|v, r| {
            let st = v.stat(r, cfg.agent, vol, path).map_err(from_service)?;
            if st.kind != popcorn_fs::ObjectKind::File {
                return Err(EACCES);
            }
            if st.size > MAX_PROGRAM {
                return Err(ENOMEM);
            }
            let cap = v.open(r, cfg.agent, vol, path, popcorn_fs::service::open::READ).map_err(from_service)?;
            let mut buf = alloc::vec![0u8; st.size as usize];
            let mut got = 0;
            let res = loop {
                if got == buf.len() {
                    break Ok(());
                }
                match v.read(r, cfg.agent, cap, got as u64, &mut buf[got..]) {
                    Ok(0) => break Err(EIO),
                    Ok(n) => got += n,
                    Err(e) => break Err(from_service(e)),
                }
            };
            let _ = r.delete(cfg.agent, cap);
            res.map(|()| buf)
        })
        .ok_or(ENOENT)?
    }

    /// Load `path` (following one `#!` line) into a fresh address space.
    pub(crate) fn load_program<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        path: &str,
        mut argv: Vec<Vec<u8>>,
        envp: Vec<Vec<u8>>,
    ) -> Result<Loaded<S>, Errno> {
        let mut path = String::from(path);
        let mut file = self.read_program(host, pid, &path)?;
        if file.starts_with(b"#!") {
            let line_end = file.iter().position(|&b| b == b'\n').unwrap_or(file.len()).min(256);
            let line = core::str::from_utf8(&file[2..line_end]).map_err(|_| ENOEXEC)?.trim();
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
            file = self.read_program(host, pid, &path)?;
        }
        let img = elf::parse(&file).map_err(|e| e.errno())?;
        let space = host.new_space()?;
        let mut mm = Mm::new(space);
        let built = (|| {
            mm.load_image(&img, &file)?;
            let mut random = [0u8; 16];
            host.random(&mut random);
            let aux = [
                (at::PHDR, img.phdr),
                (at::PHENT, 56),
                (at::PHNUM, img.phnum),
                (at::PAGESZ, PAGE),
                (at::BASE, 0),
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
            let e: Vec<&[u8]> = envp.iter().map(Vec::as_slice).collect();
            let st = stack::build(STACK_TOP, &a, &e, &aux, random, path.as_bytes())?;
            mm.load_stack(&st.bytes)?;
            Ok::<u64, Errno>(st.sp)
        })();
        let sp = match built {
            Ok(sp) => sp,
            Err(e) => {
                drop(mm.release());
                return Err(e);
            }
        };
        let mut cmdline = Vec::new();
        for a in &argv {
            cmdline.extend_from_slice(a);
            cmdline.push(0);
        }
        Ok(Loaded { mm, ctx: UserContext::new(img.entry, sp), exe: path, cmdline })
    }

    /// Release every descriptor of `pid`.
    pub(crate) fn close_all<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) {
        let fds: Vec<i32> = self.procs.get(&pid).map(|p| p.fds.keys().copied().collect()).unwrap_or_default();
        for fd in fds {
            let _ = self.close_fd(host, pid, fd);
        }
    }

    /// Ask every thread of `pid` but `except` to exit.
    pub(crate) fn kill_threads(&mut self, pid: Id, except: Option<Id>) {
        let tids: Vec<Id> = self.procs.get(&pid).map(|p| p.threads.iter().copied().collect()).unwrap_or_default();
        for t in tids.into_iter().filter(|&t| Some(t) != except) {
            if let Some(th) = self.threads.get_mut(&t) {
                th.killed = true;
            }
            self.wake_tid(t);
        }
    }

    /// End process `pid` with `status` (every thread exits at its next
    /// chance); `by` is the calling thread, which exits now.
    pub(crate) fn exit_group<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, status: ExitStatus, by: Option<Id>) {
        if let Some(p) = self.procs.get_mut(&pid) {
            if p.exiting.is_none() {
                p.exiting = Some(status);
            }
        } else {
            return;
        }
        self.kill_threads(pid, by);
        if let Some(t) = by {
            self.exit_thread(host, t);
        }
    }

    /// A thread is done: honour `clear_child_tid`, leave futex queues; the
    /// last thread finishes the process.
    pub(crate) fn exit_thread<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id) {
        let Some(t) = self.threads.remove(&tid) else { return };
        if let Some(Pending { wait: Wait::Futex { key }, .. }) = t.pending
            && let Some(q) = self.futexes.get_mut(&key)
        {
            q.retain(|w| w.0 != tid);
        }
        let Some(p) = self.procs.get_mut(&t.pid) else { return };
        p.threads.remove(&tid);
        let last = p.threads.is_empty();
        let mm = p.mm;
        if t.clear_tid != 0 && !last {
            // CLONE_CHILD_CLEARTID: zero the word and wake one joiner.
            if let Some(slot) = self.mms.get_mut(&mm)
                && slot.mm.write_u32(t.clear_tid, 0).is_ok()
            {
                self.futex_wake(mm, t.clear_tid, 1, u32::MAX);
            }
        }
        if last {
            self.finish_process(host, t.pid);
        }
    }

    /// The last thread of `pid` is gone: release everything it holds,
    /// release its vfork parent, reparent its children and leave a zombie.
    fn finish_process<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) {
        self.close_all(host, pid);
        let Some(p) = self.procs.get_mut(&pid) else { return };
        let status = p.exiting.unwrap_or(ExitStatus::Code(0));
        let (mm, agent, to, ppid) = (p.mm, p.agent, p.to_agent, p.ppid);
        let vfork = p.vfork_parent.take();
        let children: Vec<Id> = core::mem::take(&mut p.children).into_iter().collect();
        p.zombie = Some(status);
        p.mm = 0;
        self.put_mm(mm);
        self.drop_agent(host, agent, to);
        if let Some(parent) = vfork {
            self.wake_tid(parent);
        }
        // Orphans: nobody will wait for them any more.
        for c in children {
            let zombie = match self.procs.get_mut(&c) {
                Some(cp) => {
                    cp.ppid = 0;
                    cp.autoreap = true;
                    cp.zombie.is_some()
                }
                None => false,
            };
            if zombie {
                self.procs.remove(&c);
            }
        }
        let parent_alive = self.procs.get(&ppid).is_some_and(|pp| pp.zombie.is_none());
        let autoreap = self.procs.get(&pid).is_some_and(|p| p.autoreap);
        if parent_alive {
            let waiters: Vec<Id> = self
                .procs
                .get_mut(&ppid)
                .map(|pp| core::mem::take(&mut pp.waiters))
                .unwrap_or_default()
                .into_iter()
                .collect();
            self.wake_all(waiters);
        } else if autoreap || ppid != 0 {
            self.procs.remove(&pid);
        }
    }

    /// Kill process `pid` with signal `signo` (kernel use or `kill`).
    pub fn kill<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, signo: i32) {
        self.stats.kills += 1;
        self.exit_group(host, pid, ExitStatus::Signal(signo), None);
    }

    /// Thread `tid` faulted: serve demand paging or kill the process.
    pub fn fault<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        ctx: &mut UserContext,
        vector: u8,
        error_code: u64,
        cr2: u64,
    ) -> Step {
        if self.threads.get(&tid).is_none_or(|t| t.killed) {
            self.exit_thread(host, tid);
            return Step::Exit;
        }
        let Ok(pid) = self.pid_of(tid) else { return Step::Exit };
        let signo = match vector {
            14 => {
                let access = if error_code & 0x10 != 0 {
                    Access::Exec
                } else if error_code & 2 != 0 {
                    Access::Write
                } else {
                    Access::Read
                };
                let served = self.mm(tid).and_then(|m| m.fault(cr2, access));
                if served.is_ok() {
                    self.stats.page_faults += 1;
                    return Step::Resume;
                }
                sig::SEGV
            }
            0 | 16 | 19 => sig::FPE,
            6 => sig::ILL,
            1 | 3 => sig::TRAP,
            17 => sig::BUS,
            _ => sig::SEGV,
        };
        let comm = self.procs.get(&pid).map(|p| p.comm.clone()).unwrap_or_default();
        host.log(format_args!(
            "linux: pid {} ({}) killed by signal {}: vector {} at rip {:#x}, addr {:#x}, error {:#x}",
            pid, comm, signo, vector, ctx.regs.rip, cr2, error_code
        ));
        self.stats.kills += 1;
        self.exit_group(host, pid, ExitStatus::Signal(signo), Some(tid));
        Step::Exit
    }

    /// Thread `tid` was preempted: exit if its process is dying.
    pub fn preempted<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id) -> Step {
        if self.threads.get(&tid).is_none_or(|t| t.killed) {
            self.exit_thread(host, tid);
            return Step::Exit;
        }
        Step::Resume
    }

    /// The kernel thread for `tid` is ending (whatever the reason).
    pub fn thread_gone<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id) {
        if self.threads.contains_key(&tid) {
            let pid = self.threads[&tid].pid;
            if let Some(p) = self.procs.get_mut(&pid)
                && p.exiting.is_none()
            {
                p.exiting = Some(ExitStatus::Signal(sig::KILL));
            }
            self.exit_thread(host, tid);
        }
    }

    /// Wake up to `n` waiters on futex `(mm, addr)` whose bitset meets
    /// `mask`; returns how many.
    pub(crate) fn futex_wake(&mut self, mm: u64, addr: u64, n: u64, mask: u32) -> u64 {
        let mut woken = Vec::new();
        if let Some(q) = self.futexes.get_mut(&(mm, addr)) {
            let mut i = 0;
            while i < q.len() && (woken.len() as u64) < n {
                if q[i].1 & mask != 0 {
                    woken.push(q.remove(i).expect("in range").0);
                } else {
                    i += 1;
                }
            }
            if q.is_empty() {
                self.futexes.remove(&(mm, addr));
            }
        }
        for &t in &woken {
            if let Some(th) = self.threads.get_mut(&t) {
                th.futex_woken = true;
            }
            self.wake_tid(t);
        }
        woken.len() as u64
    }

    /// Dispatch the system call in `ctx` for thread `tid`.
    pub fn syscall<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id, ctx: &mut UserContext) -> Step {
        let Some(t) = self.threads.get_mut(&tid) else { return Step::Exit };
        if t.killed {
            self.exit_thread(host, tid);
            return Step::Exit;
        }
        let pending = t.pending.take();
        let sc = ctx.syscall();
        let pending = pending.filter(|p| p.nr == sc.nr);
        self.stats.syscalls += 1;
        if pending.is_none() {
            *self.stats.by_nr.entry(sc.nr).or_default() += 1;
        }
        let r = self.dispatch(host, tid, ctx, sc.nr, sc.args, pending);
        match r {
            Ok(Ret::Val(v)) => {
                ctx.set_return(v as u64);
                Step::Resume
            }
            Err(e) => {
                ctx.set_return((-e) as u64);
                Step::Resume
            }
            Ok(Ret::Block(p)) => {
                self.stats.blocks += 1;
                if let Some(t) = self.threads.get_mut(&tid) {
                    t.pending = Some(p);
                }
                Step::Block { deadline: p.deadline }
            }
            Ok(Ret::Exit) => Step::Exit,
            Ok(Ret::Exec) => Step::Resume,
            Ok(Ret::Yield) => {
                ctx.set_return(0);
                Step::Yield
            }
        }
    }
}

/// A program loaded into a fresh address space.
pub(crate) struct Loaded<S: UserSpace> {
    pub mm: Mm<S>,
    pub ctx: UserContext,
    pub exe: String,
    pub cmdline: Vec<u8>,
}

/// `comm` (at most 15 bytes of the base name).
pub(crate) fn comm_of(path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or(path);
    base.chars().take(15).collect()
}

pub(crate) fn from_service(e: popcorn_fs::service::ServiceError) -> Errno {
    crate::errno::from_service(e)
}

/// Kind of a PopcornFS object.
pub(crate) fn kind_of(k: popcorn_fs::ObjectKind) -> Kind {
    match k {
        popcorn_fs::ObjectKind::Dir => Kind::Dir,
        popcorn_fs::ObjectKind::File => Kind::File,
    }
}
