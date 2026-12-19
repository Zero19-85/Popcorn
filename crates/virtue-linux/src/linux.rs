//! Personality state: processes, threads, open files, pipes, futexes.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use cherub_fs::BlockDevice;
use cherub_fs::service::Volume;
use ophanim_agent::{AgentId, Budget, Object, Registry, Step};
use seraph_frame::user::UserContext;
use seraph_gpu::kms::{ClientId, GpuDevice, Kms, Node};

use crate::errno::*;
use crate::jobs::{Close, Deferred, Dispatch, EDEFER, JobLog, LoadJob};
use crate::mm::{Access, EFILL, Mm, UserSpace};
use crate::signals::FaultDelivery;
use crate::vfs::{Dev, Dirent, Kind};

/// Linux process / thread id.
pub type Id = i32;

/// What the kernel provides to the personality.
pub trait Host {
    /// User address spaces.
    type Space: UserSpace;
    /// The AetherionFS device.
    type Disk: BlockDevice;
    /// The GPU behind `/dev/dri` (its buffer memory is what user spaces map).
    type Gpu: GpuDevice<Memory = <Self::Space as UserSpace>::Shared>;
    /// The block device behind `/dev/nvme-lane`.
    type Blk: crate::lanes::BlockLanes<Memory = <Self::Space as UserSpace>::Shared>;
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
    /// Run `f` on the mounted volume and the agent registry (`None`: no
    /// volume). Only ever called from jobs and deferred work, i.e. without
    /// the personality lock (in the kernel this takes the storage lock, a
    /// sleeping mutex, and may wait for the disk).
    fn fs<R>(&mut self, f: impl FnOnce(&mut Volume<Self::Disk>, &mut Registry) -> R) -> Option<R>;
    /// The persistent `/data` volume's id (`Object::Volume(id)`), if the
    /// kernel serves one.
    fn data_volume(&self) -> Option<u64> {
        None
    }
    /// Run `f` on the `/data` volume (`None`: not served).
    fn data<R>(&mut self, f: impl FnOnce(&mut Volume<Self::Disk>, &mut Registry) -> R) -> Option<R> {
        let _ = f;
        None
    }
    /// Run `f` on the agent registry.
    fn registry<R>(&mut self, f: impl FnOnce(&mut Registry) -> R) -> R;
    /// Run `f` on the GPU's KMS core (`None`: no GPU). Like [`fs`](Self::fs),
    /// only from jobs and deferred work (in the kernel this takes the GPU
    /// lock, a sleeping mutex, and may wait for the device).
    fn gpu<R>(&mut self, f: impl FnOnce(&mut Kms<Self::Gpu>) -> R) -> Option<R>;
    /// Run `f` on the attestor (`None`: attestation is not running). Like
    /// [`fs`](Self::fs), only from jobs and deferred work (in the kernel this
    /// takes the attestation lock, a sleeping mutex: signing is slow).
    fn attest<R>(&mut self, f: impl FnOnce(&mut ophanim_attest::Attestor) -> R) -> Option<R>;
    /// The CPU's timestamp counter (quote / input timestamps).
    fn tsc(&self) -> u64 {
        0
    }
    /// Run `f` on the block-lane device (`None`: none). Like
    /// [`fs`](Self::fs), only from jobs and deferred work (in the kernel this
    /// takes the storage lock).
    fn blk<R>(&mut self, f: impl FnOnce(&mut Self::Blk) -> R) -> Option<R>;
    /// Fresh zeroed shared memory of `pages` pages (1..=512) that user
    /// spaces can map and the kernel reads as atomics (lane rings and data).
    fn new_shared(&mut self, pages: usize) -> Result<<Self::Space as UserSpace>::Shared, Errno>;
    /// Machine facts for `/proc` and `uname`.
    fn system(&self) -> SystemInfo;
    /// Call soft-start shim `shim` for process `pid` (a Win32 import bound
    /// to a provider's shim): its value, or a negative errno if it trapped
    /// or is gone. Like [`fs`](Self::fs), only from jobs (in the kernel this
    /// takes the soft-start lock and runs the shim under fuel).
    fn shim(&mut self, pid: Id, shim: u64, args: &[u64]) -> Result<u64, i64> {
        let _ = (pid, shim, args);
        Err(-38)
    }
    /// Restart, halt or power off the machine for a `reboot` the
    /// personality authorised (the process holds EXECUTE on its
    /// `Object::Power` capability). Only from jobs (in the kernel this
    /// commits the volume first, then does not return on success).
    fn power(&mut self, cmd: crate::power::PowerCmd) -> Result<(), Errno> {
        let _ = cmd;
        Err(ENOSYS)
    }
    /// A full memory barrier on every online CPU, returning once each one
    /// passed it (`membarrier`). Only from jobs.
    fn membarrier(&mut self) {}
    /// The kernel record log's (oldest kept, next) sequence numbers
    /// (`/dev/kmsg`). Cheap and lock-free: may be called with the
    /// personality lock held.
    fn klog_bounds(&self) -> (u64, u64) {
        (0, 0)
    }
    /// Kernel log record `seq`, its text copied into `text` (cut to its
    /// size). Lock-free, like [`klog_bounds`](Self::klog_bounds).
    fn klog_read(&self, seq: u64, text: &mut [u8]) -> crate::kmsg::KlogRead {
        let _ = (seq, text);
        crate::kmsg::KlogRead::End
    }
    /// Open a stream lane of the streaming mesh for `agent` (a process
    /// agent) through its `Object::Net` capability `net`, with Ring-3
    /// mappings: the ring (the user claim taken: Ring 3 submits and reaps),
    /// the stream's transmit area and the NIC's receive area. Only from jobs
    /// (in the kernel this takes the mesh lock).
    fn net_open(
        &mut self,
        agent: AgentId,
        net: CapId,
        spec: &crate::netdev::NetSpec,
    ) -> Result<crate::netdev::NetLane<<Self::Space as UserSpace>::Shared>, Errno> {
        let _ = (agent, net, spec);
        Err(ENODEV)
    }
    /// Close a stream [`net_open`](Self::net_open) opened (its capability
    /// handle in `agent`'s table). Only from deferred work.
    fn net_close(&mut self, agent: AgentId, stream: u64) {
        let _ = (agent, stream);
    }
    /// Mesh status through `agent`'s capability `net` (READ): NICs, streams,
    /// packets blackholed. Only from jobs.
    fn net_status(&mut self, agent: AgentId, net: CapId) -> Result<[u64; 3], Errno> {
        let _ = (agent, net);
        Err(ENODEV)
    }
    /// Wake the mesh's data plane (a Ring-3 lane submitted). Cheap: may be
    /// called with the personality lock held.
    fn net_kick(&mut self) {}
    /// NIC `nic`'s facts through `agent`'s capability `net` (READ). Only
    /// from jobs.
    fn net_nic_info(&mut self, agent: AgentId, net: CapId, nic: u32) -> Result<crate::netdev::NicFacts, Errno> {
        let _ = (agent, net, nic);
        Err(ENODEV)
    }
    /// A blackhole-policy request through `agent`'s `Object::NetPolicy`
    /// capability `pol` (WRITE to add / remove, READ to list; audited).
    /// Only from jobs.
    fn net_policy(
        &mut self,
        agent: AgentId,
        pol: CapId,
        op: crate::netdev::PolicyOp,
    ) -> Result<crate::netdev::PolicyOut, Errno> {
        let _ = (agent, pol, op);
        Err(ENODEV)
    }
    /// Raw lane `stream` gives its NIC address `ip` and gateway MAC `gw`
    /// (through `agent`'s mesh capability `net`, READ | WRITE | EXECUTE).
    /// Only from jobs.
    fn net_set_ipv4(
        &mut self,
        agent: AgentId,
        net: CapId,
        stream: u64,
        ip: [u8; 4],
        gw: Option<[u8; 6]>,
    ) -> Result<(), Errno> {
        let _ = (agent, net, stream, ip, gw);
        Err(ENODEV)
    }
    /// Read `len` bytes of log record file `file` at `off` (inside its size)
    /// through `agent`'s `Object::Logs` capability `cap` (READ). Only from
    /// jobs (in the kernel this takes the USB lock).
    fn log_read(&mut self, agent: AgentId, cap: CapId, file: u32, off: u64, len: usize) -> Result<Vec<u8>, Errno> {
        let _ = (agent, cap, file, off, len);
        Err(ENODEV)
    }
    /// Write `data` into log record file `file` at `off` (inside its size)
    /// through `agent`'s capability `cap` (WRITE), in place and synchronized
    /// to the medium before it returns. Only from jobs.
    fn log_write(&mut self, agent: AgentId, cap: CapId, file: u32, off: u64, data: &[u8]) -> Result<(), Errno> {
        let _ = (agent, cap, file, off, data);
        Err(ENODEV)
    }
    /// The USB devices enumerated now (`/sys/bus/usb/devices`; hot plug
    /// changes it). Cheap: called with the personality lock held.
    fn usb(&self) -> crate::sysfs::UsbTree {
        crate::sysfs::UsbTree::default()
    }
    /// (state, wrong passphrases since the last unlock, milliseconds before
    /// the next attempt) of the `/data` volume (`crate::datadev::state`).
    /// Cheap: called with the personality lock held.
    fn data_status(&self) -> (u32, u32, u64) {
        (crate::datadev::state::NONE, 0, 0)
    }
    /// Unlock the encrypted `/data` volume with `passphrase` through
    /// `agent`'s kind-14 capability `cap` (EXECUTE), and mount it. Only
    /// from jobs (in the kernel: Argon2id, then the mount).
    fn data_unlock(&mut self, agent: AgentId, cap: CapId, passphrase: &[u8]) -> Result<(), Errno> {
        let _ = (agent, cap, passphrase);
        Err(ENODEV)
    }
    /// Intent-bus work for `/dev/aetherion-bus` ([`crate::bus::run`] over the
    /// kernel's bus and registry). Only from jobs and deferred work.
    fn bus(&mut self, job: crate::bus::BusJob) -> Result<crate::bus::BusVal, Errno> {
        let _ = job;
        Err(ENODEV)
    }
    /// CPU time of host thread `host` (the id given to [`Linux::attach`])
    /// so far: user and system. Cheap: called with the personality lock held.
    fn thread_time(&self, host: u64) -> CpuTime {
        let _ = host;
        CpuTime::default()
    }
    /// User, system and idle time of every online CPU since boot
    /// (`/proc/stat`; empty: not measured).
    fn cpu_times(&self) -> Vec<CpuTime> {
        Vec::new()
    }
    /// The load average (1, 5, 15 minutes, in hundredths) and the context
    /// switches since boot.
    fn load(&self) -> ([u32; 3], u64) {
        ([0; 3], 0)
    }
}

/// CPU time, in nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuTime {
    /// Ring-3 code.
    pub user_ns: u64,
    /// The kernel (system calls, faults, jobs; for a CPU, everything else
    /// that was not idle).
    pub system_ns: u64,
    /// Halted with nothing to run (CPUs only).
    pub idle_ns: u64,
}

impl CpuTime {
    /// Field by field sum.
    pub fn plus(self, o: Self) -> Self {
        Self {
            user_ns: self.user_ns + o.user_ns,
            system_ns: self.system_ns + o.system_ns,
            idle_ns: self.idle_ns + o.idle_ns,
        }
    }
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
    /// GPU capability (`Object::Gpu`, READ | WRITE | EXECUTE | GRANT), if
    /// the machine has one: processes get it attenuated to their rights.
    pub gpu: Option<CapId>,
    /// NT synchronization capability (`Object::NtSync`, READ | WRITE |
    /// GRANT) behind `/dev/ntsync`.
    pub ntsync: Option<CapId>,
    /// Block-lane capability (`Object::BlockLane`, READ | WRITE | GRANT)
    /// behind `/dev/aetherion/nvme-lane`, if the machine serves one.
    pub blk: Option<CapId>,
    /// Attestation capability (`Object::Attest`, READ | EXECUTE | GRANT)
    /// behind `/dev/aetherion-attest`, if attestation runs.
    pub attest: Option<CapId>,
    /// Input capability (`Object::Input`, READ | GRANT) behind
    /// `/dev/input/event*`, if the machine has HID input.
    pub input: Option<CapId>,
    /// Power capability (`Object::Power`, EXECUTE | GRANT) for `reboot`.
    pub power: Option<CapId>,
    /// Mesh capability (`Object::Net`, READ | WRITE | EXECUTE | GRANT)
    /// behind `/dev/aetherion-net`, if a NIC is attached.
    pub net: Option<CapId>,
    /// Blackhole policy capability (`Object::NetPolicy`, READ | WRITE |
    /// GRANT) behind `/dev/aetherion-net`'s policy ioctls.
    pub netpolicy: Option<CapId>,
    /// The `app` intent namespace (`Object::Namespace`, WRITE | GRANT)
    /// behind `/dev/aetherion-bus`: writers register `app.*` intents.
    pub app: Option<CapId>,
    /// The boot disk's log record files (`Object::Logs`, READ | WRITE |
    /// GRANT) behind `/dev/aetherion-logs`, if the kernel serves them.
    pub logs: Option<CapId>,
    /// The network-provider seat (`Object::InetProvider`, EXECUTE | GRANT)
    /// behind `/dev/aetherion-inet`.
    pub inet: Option<CapId>,
    /// The kernel's record log (`Object::KernelLog`, READ | GRANT) behind
    /// `/dev/kmsg` and `syslog`.
    pub klog: Option<CapId>,
    /// The persistent `/data` volume (`Object::Volume`, READ | WRITE |
    /// EXECUTE | GRANT; capability kind 14), if the kernel serves one.
    pub data: Option<CapId>,
    /// The W^X compatibility opt-in (`Object::WxCompat`, EXECUTE | GRANT;
    /// capability kind 15, PUI-42): `prctl(PR_AETHERION_WX)` needs EXECUTE.
    pub wx: Option<CapId>,
    /// Kernel intents (`Object::Intent`, EXECUTE | GRANT) every process may
    /// call through `/dev/aetherion-bus` (`sys.status`, `agent.query`,
    /// `net.status`).
    pub kintents: [Option<CapId>; KINTENTS],
}

/// Kernel intents the personality can hand out.
pub const KINTENTS: usize = 4;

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
    /// Scheduler ids of threads a signal is waiting for: wake them if they
    /// are blocked, interrupt their Ring-3 run if they are running
    /// (`sched::interrupt`).
    pub interrupt: Vec<u64>,
    /// Threads to start.
    pub spawn: Vec<NewThread>,
}

/// Progress of a kernel-initiated call that may need a [`Job`](crate::Job).
#[derive(Debug)]
pub enum Progress<T, S: UserSpace> {
    /// Finished.
    Done(T),
    /// Run this job without the lock, [`Linux::job_done`] (caller 0), retry.
    Job(crate::Job<S>),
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
    /// Fills of file-backed pages run (faults, kernel copies, detaches).
    pub file_fills: u64,
    /// Fills that failed (I/O error, a program changed since it was measured).
    pub fill_errors: u64,
    /// Read-only program pages installed at `execve` from the bytes it
    /// measured (programs of at most [`PREFILL_MAX`](crate::jobs::PREFILL_MAX)
    /// bytes), without a fill.
    pub prefilled_pages: u64,
    /// Fill jobs that reused a pooled buffer set instead of allocating
    /// (and later freeing, with a TLB shootdown) two 64 KiB runs.
    pub fill_buffers_reused: u64,
    /// Processes killed by faults or signals.
    pub kills: u64,
    /// System calls redirected to a `SIGSYS` handler (Syscall User Dispatch).
    pub dispatched: u64,
    /// Synchronous faults delivered to a handler (`SIGSEGV`, `SIGBUS`, ...).
    pub fault_signals: u64,
    /// Successful `rt_sigreturn`s.
    pub sigreturns: u64,
    /// Asynchronous signals queued ([`crate::asig`]).
    pub signals_queued: u64,
    /// Asynchronous signals delivered to a handler.
    pub signals_delivered: u64,
    /// Blocking calls a signal ended with `EINTR`.
    pub interrupted: u64,
    /// Blocking calls a signal interrupted that run again (`SA_RESTART`).
    pub restarted: u64,
    /// Bypass lanes created.
    pub lanes_created: u64,
    /// Lanes torn down because their capability was revoked.
    pub lanes_revoked: u64,
    /// Lane `ENTER` batches served.
    pub lane_batches: u64,
    /// Lane entries completed.
    pub lane_entries: u64,
    /// Processes sealed into a game enclave.
    pub enclaves_sealed: u64,
    /// Accesses to a sealed enclave blocked (memory, debugger, /proc).
    pub enclave_denied: u64,
    /// Attempts to inject input as hardware refused.
    pub hid_spoof_denied: u64,
    /// Threads parked for a checkpoint.
    pub parks: u64,
    /// Processes captured into checkpoints.
    pub checkpoints: u64,
    /// Processes rewound to a checkpoint.
    pub restores: u64,
    /// Processes started from a checkpoint.
    pub checkpoint_forks: u64,
    /// `mremap` calls that moved a mapping (its pages carried, not copied).
    pub mremap_moves: u64,
    /// Processes that enabled the W^X compatibility opt-in (PUI-42).
    pub wx_enabled: u64,
    /// Processes killed because a page fault found no memory (PUI-43).
    pub oom_kills: u64,
    /// Faults that found no memory and slept to retry (PUI-43).
    pub oom_waits: u64,
    /// Futex waits queued on shared memory (keyed by the memory, not the
    /// address space: other processes mapping it wake them).
    pub shared_futex_waits: u64,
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
    /// An AetherionFS file or directory (capability in the personality's table).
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
    /// A `/dev/dri` node: a client of the GPU's KMS core.
    Drm {
        client: ClientId,
        node: Node,
        rdev: u64,
        /// Page-flip and vblank events ([`crate::drm`]).
        events: crate::drm::DrmEvents,
    },
    /// A virtual directory (`/proc`, `/dev`, ...).
    SynthDir {
        path: String,
        entries: Vec<Dirent>,
    },
    /// An epoll instance (`epoll.rs`).
    Epoll {
        set: crate::epoll::EpollSet,
    },
    /// An open `/dev/nvme-lane` (creates block lanes).
    BlkLanes,
    /// A bypass lane (block or GPU).
    Lane {
        lane: u64,
    },
    /// An open `/dev/ntsync` (an NT-sync device).
    NtSyncDev {
        dev: u64,
    },
    /// An NT-sync object of device `dev`.
    NtObject {
        obj: ophanim_agent::ntsync::ObjId,
        dev: u64,
    },
    /// An open `/dev/aetherion-attest`.
    AttestDev {
        /// The unread part of the last command's reply.
        reply: Vec<u8>,
    },
    /// An `AF_UNIX` socket ([`crate::unix`]).
    Unix(u64),
    /// A `memfd_create` file ([`crate::shm`]).
    Memfd(u64),
    /// An evdev node `/dev/input/eventN` ([`crate::input`]): this open
    /// description's own event queue.
    Input(crate::input::Reader),
    /// An open `/dev/aetherion-net` ([`crate::netdev`]).
    NetDev,
    /// A Ring-3 mesh stream lane ([`crate::netdev`]).
    NetLane(u64),
    /// The master of pseudo-terminal pair `n` ([`crate::pty`]).
    Ptm(u32),
    /// The slave of pseudo-terminal pair `n` (`/dev/pts/N`).
    Pts(u32),
    /// An open `/dev/aetherion-bus` ([`crate::bus`]).
    BusNode(u64),
    /// The registered network provider's `/dev/aetherion-inet`
    /// ([`crate::inetp`]).
    InetDev(u64),
    /// A Landlock ruleset being built ([`crate::landlock`]).
    Ruleset(crate::landlock::Ruleset),
    /// `/dev/kmsg` ([`crate::kmsg`]); the description's offset is the
    /// sequence number of its next record.
    Kmsg,
    /// An eventfd ([`crate::eventfd`]).
    EventFd(crate::eventfd::Counter),
    /// A timerfd ([`crate::eventfd`]).
    TimerFd(crate::eventfd::Timer),
    /// A log record file `/dev/aetherion-logs/<name>` ([`crate::logs`]).
    LogFile {
        file: u32,
    },
}

impl Obj {
    /// A pseudo-terminal end: (pair, is the master).
    pub(crate) fn pty(&self) -> Option<(u32, bool)> {
        match *self {
            Obj::Ptm(n) => Some((n, true)),
            Obj::Pts(n) => Some((n, false)),
            _ => None,
        }
    }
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
    /// Threads waiting for any change, and its edges (data written: read
    /// edge; data read: write edge).
    pub wq: crate::waitq::Waitq,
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
    /// An NT-sync wait queued in the core.
    NtSync { id: ophanim_agent::ntsync::WaitId },
    /// A Win32 symbol nothing implements yet (the soft-start service is
    /// finding a shim).
    Symbol,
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
    /// Signal mask and alternate stack.
    pub sig: crate::signals::ThreadSignals,
    /// Signals sent to this thread (`tkill`, `tgkill`) not taken yet.
    pub sigq: crate::asig::Queue,
    /// Stopped for a checkpoint (its process is frozen).
    pub parked: Option<crate::snap::Parked>,
}

impl Thread {
    /// A thread of `pid` with default signal state.
    pub(crate) fn new(pid: Id, clear_tid: u64) -> Self {
        Self {
            pid,
            host: None,
            clear_tid,
            killed: false,
            pending: None,
            futex_woken: false,
            sig: Default::default(),
            sigq: Default::default(),
            parked: None,
        }
    }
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
    /// The volume capability: the whole volume, or (restricted with
    /// directory scopes) the first scope, used for path lookups and `stat`.
    pub vol: Option<CapId>,
    /// Directory scopes replacing the whole-volume capability
    /// ([`crate::landlock`]); empty: unscoped.
    pub scopes: Vec<crate::landlock::DirScope>,
    /// Landlock layers applied (at most [`crate::landlock::MAX_LAYERS`]).
    pub layers: u8,
    /// GPU capability (`/dev/dri`), attenuated to `rights`.
    pub gpu: Option<CapId>,
    /// NT synchronization capability (`/dev/ntsync`).
    pub ntsync: Option<CapId>,
    /// Block-lane capability (`/dev/aetherion/nvme-lane`).
    pub blk: Option<CapId>,
    /// Attestation capability (`/dev/aetherion-attest`).
    pub attest: Option<CapId>,
    /// Input capability (`/dev/input/event*`).
    pub input: Option<CapId>,
    /// Power capability (`reboot`).
    pub power: Option<CapId>,
    /// Mesh capability (`/dev/aetherion-net`).
    pub net: Option<CapId>,
    /// Blackhole policy capability (`/dev/aetherion-net` policy ioctls).
    pub netpolicy: Option<CapId>,
    /// The `app` intent namespace (WRITE: register intents).
    pub app: Option<CapId>,
    /// Log record files (`/dev/aetherion-logs`).
    pub logs: Option<CapId>,
    /// The network-provider seat (`/dev/aetherion-inet`, EXECUTE).
    pub inet: Option<CapId>,
    /// The kernel's record log (`/dev/kmsg`, READ).
    pub klog: Option<CapId>,
    /// The `/data` volume (READ / WRITE / EXECUTE as the root volume's;
    /// `None` while directory scopes stand in for it).
    pub data: Option<CapId>,
    /// The W^X compatibility opt-in (kind 15, EXECUTE): kernel-started
    /// writers hold it; a forked child only under a child scope that keeps
    /// it (`SET_CHILD_SCOPE(15, EXECUTE)`).
    pub wx: Option<CapId>,
    /// Intents it may call (EXECUTE): the kernel's, granted and public ones.
    pub intents: Vec<CapId>,
    /// Masks for the capabilities of the processes it forks
    /// (`PR_AETHERION_CAPS`).
    pub scope: crate::caps::Scope,
    /// It holds fewer capabilities than a default process of its rights
    /// (restricted, or forked under a scope): not checkpointable.
    pub narrowed: bool,
    /// SHA-256 of the running program (measured at load).
    pub exe_digest: [u8; 32],
    /// The sealed-enclave session this process holds (it sealed itself).
    pub session: Option<u64>,
    /// Signal handlers.
    pub actions: crate::signals::Actions,
    /// Signals sent to the process not taken yet ([`crate::asig`]).
    pub sigq: crate::asig::Queue,
    pub rights: Rights,
    pub exiting: Option<ExitStatus>,
    pub zombie: Option<ExitStatus>,
    /// Parent thread blocked in vfork until this process execs or exits.
    pub vfork_parent: Option<Id>,
    /// Remove as soon as it is a zombie (nobody will wait for it).
    pub autoreap: bool,
    pub start_ns: u64,
    /// CPU time of its threads that exited.
    pub cpu_exited: CpuTime,
    /// CPU time of its reaped children (theirs and their own children's).
    pub cpu_children: CpuTime,
    pub umask: u32,
    /// The session it belongs to (its leader's pid), its process group
    /// (inherited at fork, `setpgid`, `setsid`) and its controlling terminal
    /// ([`crate::tty`]).
    pub sid: Id,
    pub pgid: Id,
    pub ctty: crate::tty::Ctty,
    /// It called `execve` since it was forked (`setpgid` from its parent
    /// then fails with `EACCES`).
    pub execed: bool,
    /// Memory-deny-write-execute flags (`PR_SET_MDWE`): kept across `fork`
    /// and `execve` unless `PR_MDWE_NO_INHERIT` is among them.
    pub mdwe: u8,
    /// `PR_SET_NO_NEW_PRIVS` (issue #39): once set, never cleared; kept by
    /// `fork`, `clone` and `execve`. Per process, as the Landlock scopes it
    /// precedes (Linux keeps it per thread, inherited by new threads).
    /// Aetherion has no set-uid programs or file capabilities, so it changes
    /// nothing else.
    pub no_new_privs: bool,
    /// `membarrier` registrations (the `MEMBARRIER_CMD_REGISTER_*` bits):
    /// copied by `fork`, cleared by `execve`, as Linux keeps them per mm.
    pub membarrier: u32,
    /// Frozen for a checkpoint: its threads park ([`crate::snap`]).
    pub frozen: bool,
    /// Native Win32 state ([`crate::win32`]), once it used the fast paths.
    pub win32: Option<alloc::boxed::Box<crate::win32::Win32State>>,
}

/// An address space shared by `users` processes (vfork / `CLONE_VM`).
pub(crate) struct MmSlot<S: UserSpace> {
    /// `None` while checked out by a job (a fork copy).
    pub mm: Option<Mm<S>>,
    /// The space itself (threads keep running in it while it is checked out).
    pub space: S,
    pub users: usize,
    /// Threads waiting for it to be checked in.
    pub waiters: BTreeSet<Id>,
    /// `clear_child_tid` words of threads that exited while it was out.
    pub clears: Vec<u64>,
    /// Sealed into a game enclave by this session: no other process may
    /// read, write or debug it (fork copies inherit the seal; exec leaves it).
    pub sealed: Option<u64>,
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
    /// Watched open file description -> the epoll descriptions watching it
    /// (their interest goes with the description's last close).
    pub(crate) epolls: BTreeMap<u64, BTreeSet<u64>>,
    pub(crate) futexes: crate::futex::FutexTable,
    pub(crate) next_id: Id,
    pub(crate) next_obj: u64,
    pub(crate) effects: Effects,
    pub(crate) deferred: Deferred<S>,
    /// Fill buffer sets kept for reuse (at most [`FILL_POOL`](crate::mm::FILL_POOL); emptied
    /// when no process is left).
    pub(crate) fill_pool: Vec<crate::mm::FillBufs>,
    /// Backings alive (leak accounting: [`Linux::backing_residue`]).
    pub(crate) tally: crate::mm::Tally,
    /// Whether `execve` installs the read-only pages of small programs at
    /// once ([`PREFILL_MAX`](crate::jobs::PREFILL_MAX)). Always on; host
    /// tests turn it off to exercise demand paging on small programs.
    pub(crate) prefill: bool,
    /// Job logs of calls in progress, by thread (0: kernel callers).
    pub(crate) logs: BTreeMap<Id, JobLog<S>>,
    /// Whose call is being dispatched (the thread; 0: a kernel caller).
    pub(crate) caller: Id,
    pub(crate) stats: Stats,
    pub(crate) boot_ns: u64,
    /// NT synchronization objects of every `/dev/ntsync` device.
    pub(crate) ntsync: ophanim_agent::ntsync::NtSync<Id>,
    /// Bypass lanes by id, and the rings they serve.
    pub(crate) lanes: BTreeMap<u64, alloc::sync::Arc<crate::lanes::LaneCore<S::Shared>>>,
    pub(crate) rings: dominion_ring::Rings,
    /// Open file descriptions held by checkpoints, by checkpoint id.
    pub(crate) holds: BTreeMap<u64, Vec<u64>>,
    /// Shims promoted to serve every process's Win32 imports.
    pub(crate) win32: virtue_win32::Win32Registry,
    /// Missing symbols block for the soft-start service.
    pub(crate) adapt_on: bool,
    /// Events for the soft-start service.
    pub(crate) adapt_events: Vec<crate::win32::AdaptEvent>,
    /// The clock at the start of the current dispatch (readiness of timed
    /// events: DRM page-flip / vblank completions).
    pub(crate) now: u64,
    /// Threads whose page fault found no memory, with when it first did
    /// (PUI-43: retried for [`OOM_GRACE_NS`] while other memory is released).
    pub(crate) oom_since: BTreeMap<Id, u64>,
    /// `AF_UNIX` sockets and their bound names.
    pub(crate) unix: crate::unix::Sockets,
    /// The Ring-3 network provider and its sockets' rings.
    pub(crate) inetp: crate::inetp::Provider<S::Shared>,
    /// POSIX and OFD record locks ([`crate::locks`]).
    pub(crate) locks: crate::locks::Locks,
    /// The kernel log's (oldest, next) record as the current system call
    /// found it (`/dev/kmsg` readiness).
    pub(crate) klog: (u64, u64),
    /// Shared memory objects (memfds, shared file caches).
    pub(crate) shm: crate::shm::ShmTable<S::Shared>,
    /// The console terminal (stdin line discipline) and the evdev devices.
    pub(crate) input: crate::input::InputState,
    /// Pseudo-terminal pairs.
    pub(crate) ptys: crate::pty::Ptys,
    /// Ring-3 mesh lanes.
    pub(crate) net: crate::netdev::NetLanes<S::Shared>,
    /// `/dev/aetherion-bus` descriptors, served intents and calls.
    pub(crate) ibus: crate::bus::BusState,
    /// A handler that returned "would block" asks to be woken by then
    /// (timed events: DRM reads).
    pub(crate) block_until: Option<u64>,
    /// The kernel's hardware inventory (`/sys`, `/proc/cpuinfo`).
    pub(crate) hw: crate::sysfs::Inventory,
    /// Log record files (`/dev/aetherion-logs`): name, bytes.
    pub(crate) log_files: Vec<(String, u64)>,
    /// The `/data` volume is encrypted and still locked ([`crate::datadev`]).
    pub(crate) data_locked: bool,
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
            epolls: BTreeMap::new(),
            futexes: crate::futex::FutexTable::default(),
            next_id: 1,
            next_obj: 1,
            effects: Effects::default(),
            deferred: Deferred::default(),
            fill_pool: Vec::new(),
            tally: crate::mm::Tally::default(),
            prefill: true,
            logs: BTreeMap::new(),
            caller: 0,
            stats: Stats::default(),
            boot_ns: 0,
            ntsync: ophanim_agent::ntsync::NtSync::new(),
            lanes: BTreeMap::new(),
            rings: dominion_ring::Rings::new(),
            holds: BTreeMap::new(),
            win32: virtue_win32::Win32Registry::new(),
            adapt_on: false,
            adapt_events: Vec::new(),
            now: 0,
            oom_since: BTreeMap::new(),
            unix: Default::default(),
            inetp: Default::default(),
            locks: Default::default(),
            klog: (0, 0),
            shm: Default::default(),
            input: Default::default(),
            hw: Default::default(),
            log_files: Vec::new(),
            data_locked: false,
            ptys: Default::default(),
            net: Default::default(),
            ibus: Default::default(),
            block_until: None,
        }
    }

    /// The authority it acts with.
    pub fn config(&self) -> Config {
        self.cfg
    }

    /// Hand the personality the mesh and blackhole-policy capabilities late
    /// (the kernel starts the mesh after the personality); processes spawned
    /// from then on get attenuated copies.
    pub fn set_net(&mut self, net: Option<CapId>, netpolicy: Option<CapId>) {
        self.cfg.net = net;
        self.cfg.netpolicy = netpolicy;
    }

    /// Hand the personality a kernel intent late (EXECUTE | GRANT; `net.status`
    /// once the mesh is up): processes spawned from then on may call it.
    /// `false`: no slot left.
    pub fn add_intent(&mut self, cap: CapId) -> bool {
        match self.cfg.kintents.iter_mut().find(|c| c.is_none()) {
            Some(slot) => {
                *slot = Some(cap);
                true
            }
            None => false,
        }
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
        self.mms.get(&p.mm).map(|m| &m.space)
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
            pages: self.mms.get(&p.mm).and_then(|m| m.mm.as_ref()).map_or(0, Mm::pages),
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

    /// CPU time of process `pid` (its live threads so far and those that
    /// exited) and of its reaped children.
    pub(crate) fn proc_cpu<H: Host<Space = S>>(&self, host: &H, pid: Id) -> (CpuTime, CpuTime) {
        let Some(p) = self.procs.get(&pid) else { return Default::default() };
        let live = p
            .threads
            .iter()
            .filter_map(|t| self.threads.get(t).and_then(|t| t.host))
            .fold(CpuTime::default(), |a, h| a.plus(host.thread_time(h)));
        (p.cpu_exited.plus(live), p.cpu_children)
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
        self.mms.get_mut(&id).and_then(|m| m.mm.as_mut()).ok_or(EFAULT)
    }

    pub(crate) fn mm_id(&self, tid: Id) -> Result<u64, Errno> {
        Ok(self.proc(tid)?.mm)
    }

    /// Create the agent for a new process: a child of the personality's
    /// agent holding a volume capability with `rights` (writers also get
    /// EXECUTE: directory snapshots). Every capability is derived from the
    /// personality's and masked by `limits` (a forking parent's own rights
    /// and child scope; [`Scope::default`](crate::caps::Scope) for a
    /// process the kernel starts).
    pub(crate) fn new_agent<H: Host<Space = S>>(
        &self,
        host: &mut H,
        name: &str,
        rights: Rights,
        limits: &crate::caps::Scope,
    ) -> Result<NewAgent, Errno> {
        use crate::caps::kind;
        let cfg = self.cfg;
        let rights = rights & limits.get(kind::VOLUME) & (Rights::READ | Rights::WRITE);
        host.registry(|r| {
            let (a, to) = r.spawn(cfg.agent, cfg.auth, name, Budget::ZERO, Rights::READ).map_err(|_| EAGAIN)?;
            let mut give = |cap: Option<CapId>, k: u32, rights: Rights| match cap {
                Some(c) if rights & limits.get(k) != Rights::NONE => {
                    r.delegate(cfg.agent, c, to, rights & limits.get(k)).map(Some).map_err(|_| ())
                }
                _ => Ok(None),
            };
            // The GPU, NT-sync and block-lane capabilities carry the same READ /
            // WRITE as the volume one (EXECUTE, 3D submission, is never
            // handed out implicitly). The volume is required; a device
            // capability the personality no longer holds (revoked) just
            // leaves the process without that device.
            let rw = rights & (Rights::READ | Rights::WRITE);
            let writer = rights.contains(Rights::READ | Rights::WRITE);
            let vol_rights = if writer { rights | Rights::EXECUTE } else { rights };
            let Ok(vol) = give(cfg.vol, kind::VOLUME, vol_rights) else {
                let _ = r.exit(a);
                let _ = r.delete(cfg.agent, to);
                r.forget(a);
                return Err(EACCES);
            };
            let mut device = |cap, k| give(cap, k, rw).ok().flatten();
            let (gpu, ntsync, blk) =
                (device(cfg.gpu, kind::GPU), device(cfg.ntsync, kind::NTSYNC), device(cfg.blk, kind::BLOCK_LANE));
            // Attestation: READ (quotes, input) and EXECUTE (seal oneself)
            // for every process that may read at all.
            let att = if rights.contains(Rights::READ) { Rights::READ | Rights::EXECUTE } else { Rights::NONE };
            let attest = give(cfg.attest, kind::ATTEST, att).ok().flatten();
            // Input devices: READ for readers. Power (reboot) and the mesh's
            // stream lanes only for processes that may also write; mesh
            // status (READ) for every reader.
            let input = give(cfg.input, kind::INPUT, rights & Rights::READ).ok().flatten();
            let power =
                give(cfg.power, kind::POWER, if writer { Rights::EXECUTE } else { Rights::NONE }).ok().flatten();
            let net_rights =
                if writer { Rights::READ | Rights::WRITE | Rights::EXECUTE } else { rights & Rights::READ };
            let net = give(cfg.net, kind::NET, net_rights).ok().flatten();
            // The blackhole table: writers may add (block-only) rules,
            // readers list them.
            let pol_rights = if writer { Rights::READ | Rights::WRITE } else { rights & Rights::READ };
            let netpolicy = give(cfg.netpolicy, kind::NET_POLICY, pol_rights).ok().flatten();
            // The bus: writers register `app.*` intents; every process may
            // call the kernel's intents.
            let app =
                give(cfg.app, kind::APP_NAMESPACE, if writer { Rights::WRITE } else { Rights::NONE }).ok().flatten();
            // Log record files: written in place by writers, read by readers.
            let logs = give(cfg.logs, kind::LOGS, rw).ok().flatten();
            // The network-provider seat: writers may register (the first
            // one does; PID 1 scopes it to the process meant to serve).
            let inet =
                give(cfg.inet, kind::INET_PROVIDER, if writer { Rights::EXECUTE } else { Rights::NONE }).ok().flatten();
            // The kernel log: writers only (it names devices and addresses).
            let klog =
                give(cfg.klog, kind::KERNEL_LOG, if writer { Rights::READ } else { Rights::NONE }).ok().flatten();
            // The `/data` volume: the same rights as the root volume.
            let data = give(cfg.data, kind::DATA_VOLUME, vol_rights).ok().flatten();
            // The W^X compatibility opt-in (PUI-42): writers only.
            let wx = give(cfg.wx, kind::WX_COMPAT, if writer { Rights::EXECUTE } else { Rights::NONE }).ok().flatten();
            let mut intents = Vec::new();
            for c in cfg.kintents.iter().copied() {
                if let Ok(Some(c)) = give(c, kind::INTENT, Rights::EXECUTE) {
                    intents.push(c);
                }
            }
            Ok(NewAgent {
                agent: a,
                to,
                rights,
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
            })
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

    /// Check that process `pid` may use the GPU with `needed`; returns the
    /// rights its GPU capability carries.
    pub(crate) fn authorize_gpu<H: Host<Space = S>>(
        &self,
        host: &mut H,
        pid: Id,
        needed: Rights,
    ) -> Result<Rights, Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, gpu) = (p.agent, p.gpu.ok_or(EACCES)?);
        host.registry(|r| match r.lookup(agent, gpu, needed) {
            Ok(Object::Gpu(_)) => Ok([Rights::READ, Rights::WRITE, Rights::EXECUTE]
                .into_iter()
                .filter(|&x| r.lookup(agent, gpu, x).is_ok())
                .fold(Rights::NONE, |acc, x| acc | x)),
            _ => Err(EACCES),
        })
    }

    /// Check that process `pid` may act on the volume with `needed`: on
    /// `at` (a canonical path; with `true`, its directory entry) or, with
    /// `None`, anywhere (a restricted process: its root scope). Returns the
    /// capability to present. For a scoped process the choice is lexical
    /// ([`crate::landlock::pick`]); AetherionFS checks it by object where the
    /// capability is used (or [`Linux::scope_auth`] hands it to the job).
    pub(crate) fn authorize<H: Host<Space = S>>(
        &self,
        host: &mut H,
        pid: Id,
        needed: Rights,
        at: Option<(&str, bool)>,
    ) -> Result<CapId, Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let agent = p.agent;
        let vol = match at {
            Some((path, entry)) => self.vol_cap(pid, needed, path, entry)?.1,
            None if p.scopes.is_empty() => p.vol.ok_or(EACCES)?,
            None => crate::landlock::pick(&p.scopes, "/", needed).ok_or(EACCES)?,
        };
        match host.registry(|r| r.lookup(agent, vol, needed)) {
            Ok(Object::Volume(_) | Object::VolumeDir { .. }) => Ok(vol),
            _ => Err(EACCES),
        }
    }

    /// The process's agent and the volume capability to present for
    /// `needed` on `path` (its directory entry with `entry`): the whole
    /// volume, or the scope that contains it lexically. No registry check
    /// (the job's AetherionFS call makes it, by object).
    pub(crate) fn vol_cap(&self, pid: Id, needed: Rights, path: &str, entry: bool) -> Result<(AgentId, CapId), Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        if p.scopes.is_empty() {
            let cap = if self.on_data(path) { p.data } else { p.vol };
            return Ok((p.agent, cap.ok_or(EACCES)?));
        }
        // Scopes are global paths: the deepest containing one is of the
        // path's own volume (`set_scopes` gives `/data` a scope of its own).
        let target = if entry { crate::landlock::parent(path) } else { path };
        Ok((p.agent, crate::landlock::pick(&p.scopes, target, needed).ok_or(EACCES)?))
    }

    /// For a job that acts with the personality's capability on behalf of a
    /// scoped process: the process's scope to check by object first
    /// (`None`: unscoped, its authority was checked already).
    pub(crate) fn scope_auth(
        &self,
        pid: Id,
        needed: Rights,
        path: &str,
    ) -> Result<Option<(AgentId, CapId, Rights)>, Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        if p.scopes.is_empty() {
            return Ok(None);
        }
        let (agent, cap) = self.vol_cap(pid, needed, path, false)?;
        Ok(Some((agent, cap, needed)))
    }

    /// Start a program as a new process (parent: the kernel). `rights` is
    /// its volume authority (e.g. READ | WRITE). Loading the program is a
    /// job: on [`Progress::Job`] run it without the lock, hand it to
    /// [`Linux::job_done`] with caller 0 and call `spawn` again with the same
    /// arguments.
    pub fn spawn<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        path: &str,
        argv: &[&str],
        envp: &[&str],
        rights: Rights,
    ) -> Progress<Result<Id, Errno>, S> {
        self.caller = 0;
        self.rewind_jobs(0);
        let r = self.spawn_inner(host, path, argv, envp, rights);
        match self.take_job(0) {
            Ok(Some(job)) => return Progress::Job(job),
            Ok(None) => {}
            Err(_) => return Progress::Done(Err(EAGAIN)),
        }
        self.finish_jobs(0);
        Progress::Done(match r {
            Err(EDEFER) => Err(EIO),
            r => r,
        })
    }

    /// [`Linux::spawn`] running its jobs in place (for hosts without a lock
    /// to drop, e.g. tests).
    pub fn spawn_now<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        path: &str,
        argv: &[&str],
        envp: &[&str],
        rights: Rights,
    ) -> Result<Id, Errno> {
        loop {
            match self.spawn(host, path, argv, envp, rights) {
                Progress::Done(r) => return r,
                Progress::Job(j) => {
                    let out = j.run(host);
                    self.job_done(0, out);
                }
            }
        }
    }

    fn spawn_inner<H: Host<Space = S>>(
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
        // The program is loaded first (a job, without the lock), with the
        // authority the process will get: its volume capability carries
        // exactly `rights`, so READ decides whether it may be read.
        if !rights.contains(Rights::READ) {
            return Err(EACCES);
        }
        let job = LoadJob {
            auth: None,
            scopes: None,
            agent: self.cfg.agent,
            vol: self.cfg.vol,
            data: self.cfg.data,
            path: path.into(),
            argv: argv.iter().map(|s| s.as_bytes().to_vec()).collect(),
            envp: envp.iter().map(|s| s.as_bytes().to_vec()).collect(),
            prefill: self.prefill,
        };
        let loaded = self.load_job(job)?;
        let pid = self.alloc_id();
        let comm = comm_of(path);
        let NewAgent {
            agent,
            to: to_agent,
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
            rights,
        } = match self.new_agent(host, &comm, rights, &crate::caps::Scope::default()) {
            Ok(a) => a,
            Err(e) => {
                self.deferred.release.push(loaded.mm);
                return Err(e);
            }
        };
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
            exe_digest: [0; 32],
            session: None,
            actions: Default::default(),
            sigq: Default::default(),
            rights,
            exiting: None,
            zombie: None,
            vfork_parent: None,
            autoreap: false,
            start_ns: host.now_ns(),
            cpu_exited: CpuTime::default(),
            cpu_children: CpuTime::default(),
            umask: 0o022,
            // Every process the kernel starts leads a session (and its
            // process group) on the console.
            sid: pid,
            pgid: pid,
            ctty: crate::tty::Ctty::Console,
            execed: false,
            mdwe: 0,
            no_new_privs: false,
            membarrier: 0,
            frozen: false,
            win32: None,
        };
        // stdin/stdout/stderr: the console.
        let console = self.new_file(Obj::Dev(Dev::Console, crate::vfs::makedev(5, 1)), 2);
        self.files.get_mut(&console).expect("just made").refs = 3;
        for fd in 0..3 {
            proc.fds.insert(fd, Fd { file: console, cloexec: false });
        }
        self.procs.insert(pid, proc);
        self.stats.prefilled_pages += loaded.mm.prefilled;
        let mm = self.install_mm(loaded.mm);
        let p = self.procs.get_mut(&pid).expect("inserted");
        p.mm = mm;
        p.exe = loaded.exe;
        p.exe_digest = loaded.digest;
        p.cmdline = loaded.cmdline;
        p.threads.insert(pid);
        self.threads.insert(pid, Thread::new(pid, 0));
        let name = self.procs[&pid].comm.clone();
        self.effects.spawn.push(NewThread { tid: pid, pid, agent, name, ctx: loaded.ctx });
        self.stats.processes += 1;
        self.stats.threads += 1;
        Ok(pid)
    }

    pub(crate) fn install_mm(&mut self, mm: Mm<S>) -> u64 {
        let id = self.alloc_obj();
        let space = mm.space().clone();
        self.mms.insert(
            id,
            MmSlot { mm: Some(mm), space, users: 1, waiters: BTreeSet::new(), clears: Vec::new(), sealed: None },
        );
        id
    }

    /// Drop one user of address space `id`; the last one releases it (after
    /// the lock is dropped). A space that is checked out stays until its job
    /// checks it in.
    pub(crate) fn put_mm(&mut self, id: u64) {
        let last = match self.mms.get_mut(&id) {
            Some(slot) => {
                slot.users -= 1;
                slot.users == 0 && slot.mm.is_some()
            }
            None => false,
        };
        if last && let Some(slot) = self.mms.remove(&id) {
            // Futex waiters keyed on this space are gone with their threads.
            self.futexes.forget_space(id);
            // Shared objects it mapped may have lost their last user.
            self.shm_note();
            if let Some(mm) = slot.mm {
                self.deferred.release.push(mm);
            }
        }
    }

    pub(crate) fn new_file(&mut self, obj: Obj, flags: u32) -> u64 {
        let id = self.alloc_obj();
        self.files.insert(id, OpenFile { obj, off: 0, flags, refs: 1, listing: None });
        id
    }

    /// Release every descriptor of `pid`.
    pub(crate) fn close_all<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) {
        let fds: Vec<i32> = self.procs.get(&pid).map(|p| p.fds.keys().copied().collect()).unwrap_or_default();
        for fd in fds {
            let _ = self.close_fd(host, pid, fd);
        }
        self.locks_exit(pid);
    }

    /// Held record locks and blocked `F_SETLKW` callers: `(0, 0)` once
    /// every process is gone.
    pub fn lock_residue(&self) -> (usize, usize) {
        self.locks.residue()
    }

    /// Futex wait queues (private and shared): 0 once every process is gone.
    pub fn futex_residue(&self) -> usize {
        self.futexes.queues()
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
        // Its CPU time stays with the process.
        let time = t.host.map_or_else(CpuTime::default, |h| host.thread_time(h));
        if let Some(p) = self.procs.get_mut(&t.pid) {
            p.cpu_exited = p.cpu_exited.plus(time);
        }
        self.finish_jobs(tid);
        match t.pending {
            Some(Pending { wait: Wait::Futex { key }, .. }) => self.futexes.leave(key, tid),
            Some(Pending { wait: Wait::NtSync { id }, .. }) => {
                self.ntsync.finish(id);
            }
            _ => {}
        }
        let Some(p) = self.procs.get_mut(&t.pid) else { return };
        p.threads.remove(&tid);
        let last = p.threads.is_empty();
        let mm = p.mm;
        if t.clear_tid != 0 && !last {
            // CLONE_CHILD_CLEARTID: zero the word and wake one joiner (when
            // the space comes back if a fork is copying it right now).
            if let Some(slot) = self.mms.get_mut(&mm) {
                match slot.mm.as_mut() {
                    Some(m) => {
                        if m.write_u32(t.clear_tid, 0).is_ok() {
                            // Linux wakes it as a shared futex.
                            let key = crate::futex::key(m, mm, t.clear_tid, false);
                            self.futex_wake(key, 1, u32::MAX);
                        }
                    }
                    None => slot.clears.push(t.clear_tid),
                }
            }
        }
        if last {
            self.finish_process(host, t.pid);
        }
    }

    /// The last thread of `pid` is gone: release everything it holds,
    /// release its vfork parent, reparent its children and leave a zombie.
    fn finish_process<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) {
        if self.procs.get(&pid).is_some_and(|p| p.win32.is_some()) {
            self.win32_drop(host, pid);
            if self.adapt_on {
                self.adapt_events.push(crate::win32::AdaptEvent::Gone { pid });
            }
        }
        self.session_gone(pid);
        self.close_all(host, pid);
        let Some(p) = self.procs.get_mut(&pid) else { return };
        let status = p.exiting.unwrap_or(ExitStatus::Code(0));
        let (mm, agent, to, ppid) = (p.mm, p.agent, p.to_agent, p.ppid);
        if let Some(session) = p.session.take() {
            self.deferred.close.push(crate::jobs::Close::Unseal { session });
        }
        let p = self.procs.get_mut(&pid).expect("still here");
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
            // SIGCHLD (ignored by default: dropped unless handled or blocked).
            self.post_signal(ppid, None, crate::asig::SIGCHLD, crate::asig::Info::child(pid, status));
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
        self.shm_sweep();
    }

    /// Thread `tid` faulted: serve demand paging (a file-backed page is a
    /// job: run it, hand it to [`Linux::job_done`], dispatch the fault
    /// again), deliver the fault signal to the thread's handler, or kill
    /// the process.
    pub fn fault<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        ctx: &mut UserContext,
        vector: u8,
        error_code: u64,
        cr2: u64,
    ) -> Dispatch<S> {
        let step = self.fault_step(host, tid, ctx, vector, error_code, cr2);
        match step {
            Err(job) => Dispatch::Job(*job),
            Ok(step) => Dispatch::Step(step),
        }
    }

    fn fault_step<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        ctx: &mut UserContext,
        vector: u8,
        error_code: u64,
        cr2: u64,
    ) -> Result<Step, alloc::boxed::Box<crate::Job<S>>> {
        if self.threads.get(&tid).is_none_or(|t| t.killed) {
            self.exit_thread(host, tid);
            return Ok(Step::Exit);
        }
        if let Some(step) = self.park_in_user(tid, ctx) {
            return Ok(step);
        }
        let Ok(pid) = self.pid_of(tid) else { return Ok(Step::Exit) };
        if vector == 14 && self.mm_busy(tid).is_some() {
            // A fork is copying this space: retry the access once it is back.
            return Ok(Step::Wait { deadline: None });
        }
        let mut mapped = false;
        let mut unreadable = false;
        let mut oom = false;
        if vector == 14 {
            let access = if error_code & 0x10 != 0 {
                Access::Exec
            } else if error_code & 2 != 0 {
                Access::Write
            } else {
                Access::Read
            };
            match self.mm(tid).and_then(|m| m.fault(cr2, access)) {
                Ok(()) => {
                    self.stats.page_faults += 1;
                    self.forget_oom(tid);
                    return Ok(Step::Resume);
                }
                Err(EFILL) => {
                    if let Some(job) = self.fault_fill(tid) {
                        return Err(alloc::boxed::Box::new(job));
                    }
                }
                Err(crate::errno::EIO) => unreadable = true,
                Err(crate::errno::ENOMEM) => oom = true,
                Err(_) => {}
            }
            mapped = self.mm(tid).is_ok_and(|m| m.covers(cr2));
        }
        if oom {
            // No page for an allowed access (the address space's page limit,
            // or the kernel's frame reserve). A process that just died may
            // still be giving its memory back (teardown runs after the lock,
            // and every frame is scrubbed): retry for a while, as Linux's
            // allocator does while an OOM victim exits. Then Linux's OOM
            // kill, never a signal the program could mistake for its own bug.
            let now = host.now_ns();
            let threads = &self.threads;
            self.oom_since.retain(|t, _| threads.contains_key(t));
            // (A fresh map once empty: a `BTreeMap` keeps its root node.)
            let since = *self.oom_since.entry(tid).or_insert(now);
            if now.saturating_sub(since) < OOM_GRACE_NS {
                self.stats.oom_waits += 1;
                return Ok(Step::Wait { deadline: Some(now + OOM_RETRY_NS) });
            }
            self.forget_oom(tid);
            let comm = self.procs.get(&pid).map(|p| p.comm.clone()).unwrap_or_default();
            host.log(format_args!(
                "linux: pid {pid} ({comm}) out of memory at {cr2:#x}: killed by signal 9 ({} private pages)",
                self.mm(tid).map_or(0, |m| m.private_pages())
            ));
            self.stats.kills += 1;
            self.stats.oom_kills += 1;
            self.exit_group(host, pid, ExitStatus::Signal(sig::KILL), Some(tid));
            return Ok(Step::Exit);
        }
        let mut f = crate::signals::classify(vector, cr2, ctx.regs.rip, mapped, ctx.x87_status(), ctx.mxcsr());
        if unreadable {
            // A file page that could not be read (I/O error, or a program
            // whose file no longer matches what was measured): Linux's
            // SIGBUS for a mapping it cannot fill.
            f = crate::signals::bus_adrerr(cr2);
        }
        // The program's own handler first (JavaScript engines, Rust's stack
        // overflow report; a process on a soft-start trial included).
        let trap = seraph_frame::signal::Trap { vector, error_code, cr2 };
        let (signo, why) = match self.fault_to_handler(tid, ctx, f, trap) {
            FaultDelivery::Delivered => return Ok(Step::Resume),
            FaultDelivery::Unhandled => (f.signo, None),
            FaultDelivery::NoFrame(at) => (sig::SEGV, Some(at)),
        };
        // A shim on trial: the process is kept (frozen) so it can be rewound.
        if let Some(step) = self.contain_fault(tid, ctx) {
            return Ok(step);
        }
        let comm = self.procs.get(&pid).map(|p| p.comm.clone()).unwrap_or_default();
        match why {
            None => host.log(format_args!(
                "linux: pid {} ({}) killed by signal {}: vector {} at rip {:#x}, addr {:#x}, error {:#x}",
                pid, comm, signo, vector, ctx.regs.rip, cr2, error_code
            )),
            Some(at) => host.log(format_args!(
                "linux: pid {} ({}) killed by signal {}: no room for the signal {} frame at {:#x} (vector {} at rip {:#x})",
                pid, comm, signo, f.signo, at, vector, ctx.regs.rip
            )),
        }
        self.stats.kills += 1;
        self.exit_group(host, pid, ExitStatus::Signal(signo), Some(tid));
        Ok(Step::Exit)
    }

    /// `tid`'s fault no longer waits for memory (a map that empties is
    /// replaced: a `BTreeMap` keeps its root node, a heap block).
    fn forget_oom(&mut self, tid: Id) {
        if self.oom_since.remove(&tid).is_some() && self.oom_since.is_empty() {
            self.oom_since = BTreeMap::new();
        }
    }

    /// Thread `tid`'s context cannot enter Ring 3 (e.g. a handler pointed
    /// RIP at the kernel half, which `rt_sigreturn` restored): Linux would
    /// fault the return, so the process ends by `SIGSEGV`.
    pub fn unenterable<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id, rip: u64) -> Step {
        if let Ok(pid) = self.pid_of(tid) {
            host.log(format_args!("linux: pid {pid}: cannot resume at rip {rip:#x}: killed by signal 11"));
            self.stats.kills += 1;
            self.exit_group(host, pid, ExitStatus::Signal(sig::SEGV), Some(tid));
        }
        Step::Exit
    }

    /// Thread `tid` was preempted: exit if its process is dying, park if it
    /// is frozen (`Step::Wait`: then ask [`Linux::resume_parked`] after
    /// every wake-up).
    pub fn preempted<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id, ctx: &mut UserContext) -> Step {
        if self.threads.get(&tid).is_none_or(|t| t.killed) {
            self.exit_thread(host, tid);
            return Step::Exit;
        }
        if let Some(step) = self.park_in_user(tid, ctx) {
            return step;
        }
        // An asynchronous signal (the sender interrupted this run).
        self.signal_on_return(host, tid, ctx).unwrap_or(Step::Resume)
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
    pub(crate) fn futex_wake(&mut self, key: crate::futex::Key, n: u64, mask: u32) -> u64 {
        let woken = self.futexes.wake(key, n, mask);
        for &t in &woken {
            if let Some(th) = self.threads.get_mut(&t) {
                th.futex_woken = true;
            }
            self.wake_tid(t);
        }
        woken.len() as u64
    }

    /// Dispatch the system call in `ctx` for thread `tid`. Slow work comes
    /// back as [`Dispatch::Job`]: run it without the lock, hand the result to
    /// [`Linux::job_done`] and call this again (the call is replayed with the
    /// result; see [`crate::jobs`]).
    pub fn syscall<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id, ctx: &mut UserContext) -> Dispatch<S> {
        let Some(t) = self.threads.get_mut(&tid) else { return Dispatch::Step(Step::Exit) };
        if t.killed {
            self.exit_thread(host, tid);
            return Dispatch::Step(Step::Exit);
        }
        // Frozen for a checkpoint: park before anything of the call happens.
        if let Some(step) = self.park_in_call(tid, ctx) {
            return Dispatch::Step(step);
        }
        // A shim on trial: an exit request is held so the process can still
        // be rewound.
        if let Some(step) = self.contain_exit(tid, ctx) {
            return Dispatch::Step(step);
        }
        let Some(t) = self.threads.get_mut(&tid) else { return Dispatch::Step(Step::Exit) };
        let pending = t.pending.take();
        let mut sc = ctx.syscall();
        if ctx.syscall_abi() == seraph_frame::user::SyscallAbi::Int80 {
            sc.nr = crate::i386::native(sc.nr);
        }
        let (pending, stale) = match pending {
            Some(p) if p.nr == sc.nr => (Some(p), None),
            other => (None, other),
        };
        // A wait abandoned for another call leaves its queue.
        if let Some(Pending { wait: Wait::NtSync { id }, .. }) = stale {
            self.ntsync.finish(id);
        }
        // The caller's address space is being copied by a fork: wait for it
        // (with the call's restart state kept).
        if self.mm_busy(tid).is_some() {
            if let Some(t) = self.threads.get_mut(&tid) {
                t.pending = pending;
            }
            return Dispatch::Step(Step::Block { deadline: None });
        }
        let again = self.replaying(tid) || self.refilled(tid);
        if !again {
            self.stats.syscalls += 1;
            if pending.is_none() {
                *self.stats.by_nr.entry(sc.nr).or_default() += 1;
            }
        }
        let fresh = pending.is_none() && !again;
        self.rewind_jobs(tid);
        self.caller = tid;
        self.now = host.now_ns();
        self.klog = host.klog_bounds();
        self.block_until = None;
        // Syscall User Dispatch first: a redirected call never runs.
        let redirected = if fresh { self.user_dispatch(host, tid, ctx) } else { None };
        let r = match redirected {
            Some(r) => r,
            None => self.dispatch(host, tid, ctx, sc.nr, sc.args, pending),
        };
        // A kernel copy met a file page not filled yet: fill it and run the
        // call again, whatever the handler made of the error.
        if let Some(job) = self.take_fill() {
            self.refill(tid);
            if let Some(t) = self.threads.get_mut(&tid) {
                t.pending = pending;
            }
            return Dispatch::Job(job);
        }
        if matches!(r, Err(crate::fill::EMMWAIT)) {
            // Needs an address space another thread's fork has out.
            if let Some(t) = self.threads.get_mut(&tid) {
                t.pending = pending;
            }
            return Dispatch::Step(Step::Block { deadline: None });
        }
        match self.take_job(tid) {
            Ok(Some(job)) => {
                if let Some(t) = self.threads.get_mut(&tid) {
                    t.pending = pending;
                }
                return Dispatch::Job(job);
            }
            Err(_mm) => {
                // Needs an address space another thread's fork has out.
                if let Some(t) = self.threads.get_mut(&tid) {
                    t.pending = pending;
                }
                return Dispatch::Step(Step::Block { deadline: None });
            }
            Ok(None) => {}
        }
        self.finish_jobs(tid);
        // Shared memory that lost its last user (a close, an munmap, an
        // exit) is released now.
        self.shm_sweep();
        let r = match r {
            Err(EDEFER) => {
                host.log(format_args!("linux: tid {tid}: system call {} deferred without a job", sc.nr));
                Err(EIO)
            }
            r => r,
        };
        // Back to Ring 3: an asynchronous signal's action runs first.
        Dispatch::Step(match r {
            Ok(Ret::Val(v)) => {
                ctx.set_return(v as u64);
                self.signal_on_return(host, tid, ctx).unwrap_or(Step::Resume)
            }
            Err(e) => {
                ctx.set_return((-e) as u64);
                self.signal_on_return(host, tid, ctx).unwrap_or(Step::Resume)
            }
            Ok(Ret::Block(p)) => {
                // A deliverable signal interrupts the call instead.
                if let Some(step) = self.interrupt_block(host, tid, ctx, p) {
                    return Dispatch::Step(step);
                }
                self.stats.blocks += 1;
                if let Some(t) = self.threads.get_mut(&tid) {
                    t.pending = Some(p);
                }
                Step::Block { deadline: p.deadline }
            }
            Ok(Ret::Exit) => Step::Exit,
            Ok(Ret::Exec) => self.signal_on_return(host, tid, ctx).unwrap_or(Step::Resume),
            Ok(Ret::Yield) => {
                ctx.set_return(0);
                Step::Yield
            }
        })
    }
}

/// A program loaded into a fresh address space.
pub(crate) struct Loaded<S: UserSpace> {
    pub mm: Mm<S>,
    pub ctx: UserContext,
    pub exe: String,
    pub cmdline: Vec<u8>,
    /// SHA-256 of the program file.
    pub digest: [u8; 32],
}

/// `comm` (at most 15 bytes of the base name).
pub(crate) fn comm_of(path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or(path);
    base.chars().take(15).collect()
}

pub(crate) fn from_service(e: cherub_fs::service::ServiceError) -> Errno {
    crate::errno::from_service(e)
}

/// How long a thread whose page fault finds no memory keeps retrying
/// before it is OOM-killed (PUI-43).
pub const OOM_GRACE_NS: u64 = 2_000_000_000;
/// Its sleep between retries.
pub const OOM_RETRY_NS: u64 = 10_000_000;

/// A process agent with its delegated capabilities.
pub(crate) struct NewAgent {
    pub agent: AgentId,
    pub to: CapId,
    pub vol: Option<CapId>,
    pub gpu: Option<CapId>,
    pub ntsync: Option<CapId>,
    pub blk: Option<CapId>,
    pub attest: Option<CapId>,
    pub input: Option<CapId>,
    pub power: Option<CapId>,
    pub net: Option<CapId>,
    pub netpolicy: Option<CapId>,
    pub app: Option<CapId>,
    pub logs: Option<CapId>,
    pub inet: Option<CapId>,
    pub klog: Option<CapId>,
    pub data: Option<CapId>,
    pub wx: Option<CapId>,
    pub intents: Vec<CapId>,
    /// The process's rights (READ / WRITE) after the limits.
    pub rights: Rights,
}

/// Queue the close of a volume file capability (committed first if it was
/// written).
impl<S: UserSpace> Linux<S> {
    /// Whether `path` (canonical) lies on the served `/data` volume.
    pub(crate) fn on_data(&self, path: &str) -> bool {
        self.cfg.data.is_some() && crate::jobs::data_rel(path).is_some()
    }

    /// The personality's capability of the volume holding `path`.
    pub(crate) fn own_vol(&self, path: &str) -> Option<CapId> {
        if self.on_data(path) { self.cfg.data } else { self.cfg.vol }
    }

    /// The personality's capability of the volume holding object `obj`
    /// (the personality's numbering: [`crate::jobs::DATA_OBJ`]).
    pub(crate) fn own_vol_of(&self, obj: u64) -> Option<CapId> {
        if obj & crate::jobs::DATA_OBJ != 0 { self.cfg.data } else { self.cfg.vol }
    }

    pub(crate) fn close_vol(&mut self, cap: CapId, written: bool) {
        let sync = written.then_some((self.cfg.vol, self.cfg.data));
        self.deferred.close.push(Close::Vol { agent: self.cfg.agent, sync, cap });
    }
}

/// Kind of an AetherionFS object.
pub(crate) fn kind_of(k: cherub_fs::ObjectKind) -> Kind {
    match k {
        cherub_fs::ObjectKind::Dir => Kind::Dir,
        cherub_fs::ObjectKind::File => Kind::File,
        cherub_fs::ObjectKind::Symlink => Kind::Link,
    }
}
