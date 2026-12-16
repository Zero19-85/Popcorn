//! Processes, threads and the scheduler: per-CPU run queues, blocking
//! wait/wake-up, deadlines, idle stealing; Ring-3 threads (see
//! [`crate::user`]) are preempted by the timer.
//!
//! A [`Process`] owns an address space (its own root table sharing the kernel
//! half). Each thread runs on a guard-paged `KernelStack` inside a frame
//! `Task`. Kernel code is never preempted: a thread runs until it yields,
//! blocks or returns. Ring-3 code is preempted at every timer tick and
//! wake-up IPI (`user::run` returns `Exit::Interrupted`; the user-thread
//! loop then calls [`preempt`]).
//!
//! Model:
//! * Every CPU has a run queue of ready threads and a **home** context: the
//!   one that was running when the CPU first switched (kmain on the BSP, the
//!   idle loop on an AP; tag 0). A home context is never queued: it runs
//!   whenever its CPU has nothing else to do, and is parked in its CPU's
//!   home slot otherwise. Idle APs enter the scheduler through the frame's
//!   idle hook ([`install_idle_hook`]).
//! * A thread is **pinned** (to the CPU that created it, the default for
//!   [`Process::spawn`]: deterministic round-robin with its creator) or
//!   **floating** ([`Placement::Any`]: placed on the least-loaded CPU on
//!   wake-up and stolen by idle CPUs).
//! * [`block`] parks the current thread until [`wake`] (or its deadline,
//!   checked by [`tick`]). A wake-up that races with blocking is never
//!   lost: it sets `wake_pending`, which makes the next [`block`] return at
//!   once, or (if the thread is mid-switch) makes the parking code queue it
//!   straight back. Callers re-check their condition after [`block`]
//!   returns (spurious wake-ups are allowed).
//!
//! * **Deadline work** ([`set_urgency`]): a thread that carries an absolute
//!   deadline (the CPU executor of the unified accelerator scheduler,
//!   dominion-npu) is picked ahead of ordinary threads on its CPU, earliest
//!   deadline first; ordinary threads keep FIFO order among themselves.
//! * **Gaming cores** ([`reserve_cores`], policy in [`crate::cores`]): while a
//!   reservation is active only threads of the foreground agents run on the
//!   reserved CPUs. Background threads queued there are moved to open CPUs
//!   at once, background threads running there are kicked (Ring 3: the wake
//!   IPI ends the run; kernel threads at their next yield or block) and leave
//!   at that switch, threads pinned there are re-pinned to an open CPU until
//!   [`release_cores`] puts the pins back. Placement, stealing and the
//!   preemption path all enforce [`cores::admits`]; foreground threads are
//!   pulled onto the reserved CPUs. Home contexts are exempt.
//!
//! * **CPU time** ([`crate::acct`]): every switch charges the CPU's previous
//!   occupant with its slice (TSC ticks), Ring-3 runs add user time
//!   ([`account_user`]) and halts add idle time, per CPU and per thread;
//!   [`cpu_times`], [`thread_times`] and [`load`] report them in nanoseconds
//!   at the TSC rate the kernel gave [`start_accounting`].
//!
//! One lock (`SCHED`, IRQ-safe) guards all queues and the thread table; it
//! is never held across a context switch. The tick handler takes it from
//! interrupt context, which is safe because holding it disables interrupts:
//! nothing reachable from it ([`wake`], placement) allocates.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use seraph_frame::paging::{AddressSpace, MapError};
use seraph_frame::smp;
use seraph_frame::stack::KernelStack;
use seraph_frame::sync::SpinLock;
use seraph_frame::task::{self, Task};

use core::sync::atomic::{AtomicU64, Ordering};

use crate::acct::{CpuClock, LoadAvg, ThreadTime, Times};
use crate::agent::AgentId;
use crate::cores::{self, CoreInfo, CpuSet, MAX_CPUS};

/// Thread identity (0 = a CPU's home context).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tid(pub u64);

/// Process identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(pub u64);

/// Thread lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadState {
    /// In a run queue.
    Ready,
    /// On a CPU.
    Running,
    /// Waiting for [`wake`] (or its deadline).
    Blocked,
    /// Entry function returned; stack freed.
    Exited,
}

/// Where a thread may run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// Only on this CPU.
    Pinned(usize),
    /// Any CPU that schedules (least loaded on wake-up; idle CPUs steal).
    Any,
}

/// Scheduler view of a thread.
#[derive(Clone, Debug)]
pub struct ThreadInfo {
    /// Identity.
    pub tid: Tid,
    /// Owning process.
    pub pid: Pid,
    /// Agent it runs for, if any.
    pub agent: Option<AgentId>,
    /// Name.
    pub name: String,
    /// State.
    pub state: ThreadState,
    /// `(guard page, bottom, top)` of its kernel stack.
    pub stack: (u64, u64, u64),
    /// Root table it was created with.
    pub root: u64,
    /// Times it was switched to.
    pub slices: u64,
    /// Where it may run.
    pub placement: Placement,
    /// CPU it last ran on.
    pub cpu: usize,
    /// Times it blocked.
    pub blocks: u64,
    /// Times Ring-3 code of it was preempted.
    pub preemptions: u64,
    /// CPUs it has run on (bit per CPU, first 64).
    pub cpus_seen: u64,
    /// Absolute deadline of the deadline work it is doing ([`set_urgency`]).
    pub urgency: Option<u64>,
    /// CPU time of its finished slices (TSC ticks).
    time: ThreadTime,
    wake_pending: bool,
    deadline: Option<u64>,
    /// Forget the record as soon as the thread exits.
    autoreap: bool,
}

type Entry = Box<dyn FnOnce() + Send>;

struct CpuRq {
    ready: VecDeque<Task>,
    home: Option<Task>,
    /// Running its home context with nothing queued (a wake-up target).
    idle: bool,
    /// Has entered the scheduler at least once (APs: idle hook installed).
    active: bool,
    /// The context this CPU runs now (0: its home context) and since when
    /// (TSC), for CPU-time accounting.
    running: u64,
    since: u64,
}

/// Ready-queue slots reserved per CPU up front: queuing a thread then does
/// not allocate under the scheduler lock, and the heap footprint does not
/// depend on which CPUs happened to queue work first.
const READY_RESERVE: usize = 16;

impl Default for CpuRq {
    fn default() -> Self {
        Self {
            ready: VecDeque::with_capacity(READY_RESERVE),
            home: None,
            idle: false,
            active: false,
            running: 0,
            since: 0,
        }
    }
}

/// An active gaming-core reservation.
struct Gaming {
    cpus: CpuSet,
    foreground: Vec<AgentId>,
    topo: Vec<CoreInfo>,
    /// Threads re-pinned off a reserved CPU: their original pin.
    displaced: BTreeMap<Tid, usize>,
}

/// Gaming-core counters (cumulative since boot, except `reserved`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GamingStats {
    /// CPUs reserved right now.
    pub reserved: CpuSet,
    /// Reservations made.
    pub reservations: u64,
    /// Background threads moved off a reserved CPU (queued, preempted or
    /// re-pinned).
    pub migrations: u64,
    /// Slices foreground threads ran on reserved CPUs.
    pub fg_reserved: u64,
    /// Slices foreground threads ran on open CPUs.
    pub fg_open: u64,
    /// Slices background threads ran on reserved CPUs (must stay 0).
    pub bg_reserved: u64,
    /// Deadline threads picked ahead of the queue order.
    pub urgent_picks: u64,
}

struct Sched {
    cpus: Vec<CpuRq>,
    threads: BTreeMap<Tid, ThreadInfo>,
    blocked: BTreeMap<Tid, Task>,
    sleepers: BTreeSet<(u64, Tid)>,
    entries: BTreeMap<Tid, Entry>,
    next_tid: u64,
    next_pid: u64,
    wakeups: u64,
    steals: u64,
    gaming: Option<Gaming>,
    gstats: GamingStats,
    /// CPUs to kick once the lock is dropped (bit per CPU).
    kicks: u64,
    /// Context switches (a CPU changed what it runs).
    switches: u64,
    /// The load average and when its next 5-second sample is due ([`tick`]'s
    /// clock).
    load: LoadAvg,
    next_load: u64,
}

/// Per-CPU time counters (lock-free; see [`crate::acct`]).
static CLOCKS: [CpuClock; MAX_CPUS] = [const { CpuClock::new() }; MAX_CPUS];
/// The TSC rate, and the TSC when accounting started ([`start_accounting`]).
static TSC_HZ: AtomicU64 = AtomicU64::new(0);
static ACCT_START: AtomicU64 = AtomicU64::new(0);

fn tsc() -> u64 {
    seraph_frame::cpu::rdtsc()
}

static SCHED: SpinLock<Sched> = SpinLock::new(Sched {
    cpus: Vec::new(),
    threads: BTreeMap::new(),
    blocked: BTreeMap::new(),
    sleepers: BTreeSet::new(),
    entries: BTreeMap::new(),
    next_tid: 1,
    next_pid: 1,
    wakeups: 0,
    steals: 0,
    gaming: None,
    gstats: GamingStats {
        reserved: CpuSet::EMPTY,
        reservations: 0,
        migrations: 0,
        fg_reserved: 0,
        fg_open: 0,
        bg_reserved: 0,
        urgent_picks: 0,
    },
    kicks: 0,
    switches: 0,
    load: LoadAvg::new(),
    next_load: 0,
});

impl Sched {
    fn rq(&mut self, cpu: usize) -> &mut CpuRq {
        if self.cpus.len() <= cpu {
            self.cpus.resize_with(cpu + 1, CpuRq::default);
        }
        &mut self.cpus[cpu]
    }

    fn mark(&mut self, tid: Tid, state: ThreadState, cpu: usize) {
        if state == ThreadState::Running {
            self.switch_in(tid, cpu);
        }
        if state == ThreadState::Running
            && tid.0 != 0
            && let Some(g) = &self.gaming
        {
            let (fg, reserved) = (self.fg(tid), g.cpus.contains(cpu));
            match (fg, reserved) {
                (true, true) => self.gstats.fg_reserved += 1,
                (true, false) => self.gstats.fg_open += 1,
                (false, true) => self.gstats.bg_reserved += 1,
                (false, false) => {}
            }
        }
        if let Some(t) = self.threads.get_mut(&tid) {
            if state == ThreadState::Running {
                t.slices += 1;
                t.cpu = cpu;
                if cpu < 64 {
                    t.cpus_seen |= 1 << cpu;
                }
            }
            t.state = state;
        }
    }

    /// `cpu` switches to `tid`: charge the context it ran so far with its
    /// slice (on-CPU time, and the Ring-3 part of it).
    fn switch_in(&mut self, tid: Tid, cpu: usize) {
        let now = tsc();
        let rq = self.rq(cpu);
        let (prev, since) = (rq.running, rq.since);
        rq.running = tid.0;
        rq.since = now;
        let user = CLOCKS.get(cpu).map_or(0, CpuClock::take_slice_user);
        if prev != tid.0 {
            self.switches += 1;
        }
        if prev != 0
            && let Some(t) = self.threads.get_mut(&Tid(prev))
        {
            t.time.charge(now.saturating_sub(since), user);
        }
    }

    fn floating(&self, tid: Tid) -> bool {
        self.threads.get(&tid).is_some_and(|t| t.placement == Placement::Any)
    }

    /// Is `tid` a thread of a foreground agent (while a reservation is active)?
    fn fg(&self, tid: Tid) -> bool {
        let Some(g) = &self.gaming else { return false };
        tid.0 != 0 && self.threads.get(&tid).and_then(|t| t.agent).is_some_and(|a| g.foreground.contains(&a))
    }

    /// May `tid` run on `cpu` now?
    fn allowed(&self, cpu: usize, tid: Tid) -> bool {
        tid.0 == 0 || self.gaming.as_ref().is_none_or(|g| cores::admits(g.cpus, cpu, self.fg(tid)))
    }

    /// Ready-queue lengths of the CPUs that schedule (no allocation: this
    /// runs from the tick).
    fn loads(&self) -> [Option<usize>; MAX_CPUS] {
        let mut l = [None; MAX_CPUS];
        for (c, rq) in self.cpus.iter().enumerate().take(MAX_CPUS) {
            if rq.active {
                l[c] = Some(rq.ready.len());
            }
        }
        l
    }

    fn idle_set(&self) -> CpuSet {
        self.cpus
            .iter()
            .enumerate()
            .take(MAX_CPUS)
            .filter(|(_, r)| r.active && r.idle)
            .fold(CpuSet::EMPTY, |s, (c, _)| s.with(c))
    }

    /// Open CPU for a background thread leaving reserved CPU `from`.
    fn evict_target(&self, from: usize) -> usize {
        let Some(g) = &self.gaming else { return from };
        cores::migrate_target(&g.topo, g.cpus, &self.loads(), from)
    }

    /// Queue `task` (thread `tid`) on `cpu` and remember to kick it.
    fn enqueue(&mut self, cpu: usize, task: Task) {
        let rq = self.rq(cpu);
        rq.ready.push_back(task);
        rq.idle = false;
        if cpu < MAX_CPUS {
            self.kicks |= 1 << cpu;
        }
    }

    /// Next context for `cpu`: from its own queue the admitted thread with
    /// the earliest urgency deadline, else the first admitted one (threads
    /// it may no longer run are moved off first); then (if `steal`) a
    /// floating thread it admits from the busiest other queue.
    fn pick(&mut self, cpu: usize, steal: bool) -> Option<Task> {
        if self.gaming.is_some() {
            self.evict_queued(cpu);
        }
        self.rq(cpu);
        let urgent = {
            let q = &self.cpus[cpu].ready;
            q.iter()
                .enumerate()
                .filter_map(|(i, t)| self.threads.get(&Tid(t.tag())).and_then(|th| th.urgency).map(|d| (d, i)))
                .min()
                .map(|(_, i)| i)
        };
        match urgent {
            Some(i) if i > 0 => {
                self.gstats.urgent_picks += 1;
                return self.rq(cpu).ready.remove(i);
            }
            _ => {}
        }
        if let Some(t) = self.rq(cpu).ready.pop_front() {
            return Some(t);
        }
        if !steal {
            return None;
        }
        let stealable = |s: &Self, from: usize, t: &Task| {
            let tid = Tid(t.tag());
            s.floating(tid) && s.allowed(cpu, tid) && !s.keeps(from, cpu, tid)
        };
        let victim = (0..self.cpus.len())
            .filter(|&c| c != cpu)
            .filter(|&c| self.cpus[c].ready.iter().any(|t| stealable(self, c, t)))
            .max_by_key(|&c| self.cpus[c].ready.len())?;
        let at = self.cpus[victim].ready.iter().rposition(|t| stealable(self, victim, t))?;
        self.steals += 1;
        self.cpus[victim].ready.remove(at)
    }

    /// Does reserved CPU `from` keep foreground thread `tid` from open CPU
    /// `to`? Gaming cores hold their foreground threads unless they are
    /// backed up (two or more queued): an idle open CPU must not pull the
    /// game off its low-jitter cores just because it woke first.
    fn keeps(&self, from: usize, to: usize, tid: Tid) -> bool {
        let Some(g) = &self.gaming else { return false };
        let queued = self.cpus.get(from).map_or(0, |r| r.ready.len());
        cores::keeps(g.cpus, from, to, self.fg(tid), queued)
    }

    /// Move every thread `cpu` may not run out of its queue.
    fn evict_queued(&mut self, cpu: usize) {
        while let Some(i) =
            self.cpus.get(cpu).and_then(|rq| rq.ready.iter().position(|t| !self.allowed(cpu, Tid(t.tag()))))
        {
            let Some(task) = self.cpus[cpu].ready.remove(i) else { break };
            let to = self.place(Tid(task.tag()));
            self.gstats.migrations += 1;
            self.enqueue(to, task);
        }
    }

    /// CPU to queue a woken thread on.
    fn place(&mut self, tid: Tid) -> usize {
        let me = smp::cpu_index();
        let (placement, last) = self.threads.get(&tid).map_or((Placement::Pinned(me), me), |t| (t.placement, t.cpu));
        if let Placement::Pinned(c) = placement {
            return if self.allowed(c, tid) { c } else { self.evict_target(c) };
        }
        if self.fg(tid)
            && let Some(g) = &self.gaming
            && let Some(c) = cores::foreground_target(g.cpus, &self.loads(), self.idle_set(), last)
        {
            return c;
        }
        let load = |s: &Self, c: usize| s.cpus.get(c).map_or(usize::MAX, |r| r.ready.len());
        let ok = |s: &Self, c: usize| s.cpus.get(c).is_some_and(|r| r.active) && s.allowed(c, tid);
        if ok(self, last) && self.cpus[last].idle {
            return last;
        }
        if let Some(c) = (0..self.cpus.len()).find(|&c| ok(self, c) && self.cpus[c].idle) {
            return c;
        }
        match (0..self.cpus.len()).filter(|&c| ok(self, c)).min_by_key(|&c| load(self, c)) {
            Some(c) => c,
            None if self.allowed(me, tid) => me,
            None => self.evict_target(me),
        }
    }

    /// Take the CPUs to kick.
    fn take_kicks(&mut self) -> u64 {
        core::mem::take(&mut self.kicks)
    }

    /// Make a blocked, parked thread ready; returns the CPU to kick.
    fn make_ready(&mut self, tid: Tid, task: Task) -> usize {
        if let Some(t) = self.threads.get_mut(&tid) {
            t.state = ThreadState::Ready;
            if let Some(d) = t.deadline.take() {
                self.sleepers.remove(&(d, tid));
            }
        }
        let cpu = self.place(tid);
        let rq = self.rq(cpu);
        rq.ready.push_back(task);
        rq.idle = false;
        self.wakeups += 1;
        cpu
    }

    /// The wake-up logic; returns a CPU to kick, if any.
    fn wake(&mut self, tid: Tid) -> Option<usize> {
        let t = self.threads.get_mut(&tid)?;
        match t.state {
            ThreadState::Blocked => match self.blocked.remove(&tid) {
                Some(task) => Some(self.make_ready(tid, task)),
                // Still switching away: `park` will queue it.
                None => {
                    t.wake_pending = true;
                    None
                }
            },
            ThreadState::Ready | ThreadState::Running => {
                t.wake_pending = true;
                None
            }
            ThreadState::Exited => None,
        }
    }
}

fn kick(cpu: usize) {
    if cpu != smp::cpu_index() {
        smp::kick(cpu);
    }
}

/// Kick every CPU in `mask` (after the lock is dropped).
fn kick_mask(mask: u64) {
    for cpu in (0..MAX_CPUS).filter(|&c| mask & (1 << c) != 0) {
        kick(cpu);
    }
}

/// An address space plus the threads running in it.
#[derive(Debug)]
pub struct Process {
    pid: Pid,
    name: String,
    space: AddressSpace,
    threads: Vec<Tid>,
}

/// A fresh process id (shared with [`Process`]).
pub fn new_pid() -> Pid {
    let mut s = SCHED.lock();
    s.next_pid += 1;
    Pid(s.next_pid - 1)
}

impl Process {
    /// A process with its own address space.
    pub fn new(name: &str) -> Result<Self, MapError> {
        Ok(Self::with_space(name, AddressSpace::new()?))
    }

    /// A process running in the kernel's own address space.
    pub fn kernel(name: &str) -> Self {
        Self::with_space(name, AddressSpace::kernel())
    }

    fn with_space(name: &str, space: AddressSpace) -> Self {
        Self { pid: new_pid(), name: name.into(), space, threads: Vec::new() }
    }

    /// Identity.
    pub fn pid(&self) -> Pid {
        self.pid
    }
    /// Name.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// Its address space.
    pub fn space(&self) -> &AddressSpace {
        &self.space
    }
    /// Threads created in it.
    pub fn threads(&self) -> &[Tid] {
        &self.threads
    }

    /// Start a thread running `f`, pinned to the calling CPU (queued; runs
    /// when the CPU is yielded).
    pub fn spawn(
        &mut self,
        name: &str,
        agent: Option<AgentId>,
        f: impl FnOnce() + Send + 'static,
    ) -> Result<Tid, MapError> {
        self.spawn_on(name, agent, Placement::Pinned(smp::cpu_index()), f)
    }

    /// Start a thread running `f` with `placement`. A floating thread is
    /// queued on the least-loaded scheduling CPU, which is kicked.
    pub fn spawn_on(
        &mut self,
        name: &str,
        agent: Option<AgentId>,
        placement: Placement,
        f: impl FnOnce() + Send + 'static,
    ) -> Result<Tid, MapError> {
        let tid = spawn_thread(self.pid, &self.space, name, agent, placement, Box::new(f))?;
        self.threads.push(tid);
        Ok(tid)
    }
}

/// Create a thread of process `pid` in `space` and queue it.
pub(crate) fn spawn_thread(
    pid: Pid,
    space: &AddressSpace,
    name: &str,
    agent: Option<AgentId>,
    placement: Placement,
    f: Entry,
) -> Result<Tid, MapError> {
    let stack = KernelStack::new()?;
    let bounds = (stack.guard(), stack.bottom(), stack.top());
    let tid = {
        let mut s = SCHED.lock();
        s.next_tid += 1;
        Tid(s.next_tid - 1)
    };
    let task = Task::spawn(stack, space.clone(), thread_main, tid.0 as usize, on_exit, tid.0)?;
    let me = smp::cpu_index();
    let info = ThreadInfo {
        tid,
        pid,
        agent,
        name: name.into(),
        state: ThreadState::Ready,
        stack: bounds,
        root: space.root(),
        slices: 0,
        placement,
        cpu: me,
        blocks: 0,
        preemptions: 0,
        cpus_seen: 0,
        urgency: None,
        time: ThreadTime::default(),
        wake_pending: false,
        deadline: None,
        autoreap: false,
    };
    let cpu = {
        let mut s = SCHED.lock();
        s.rq(me).active = true;
        s.threads.insert(tid, info);
        s.entries.insert(tid, f);
        let cpu = s.place(tid);
        let rq = s.rq(cpu);
        rq.ready.push_back(task);
        rq.idle = false;
        cpu
    };
    kick(cpu);
    Ok(tid)
}

/// The running thread (`Tid(0)` for a home context).
pub fn current() -> Tid {
    Tid(task::current_tag())
}

/// Switch to `next` (taken out of the queues under the lock, which the
/// caller has released).
fn switch(next: Task) {
    task::switch_to(next, park);
}

/// Give the CPU to the next ready context on this CPU, if any. Returns
/// `false` if there was nothing else to run.
pub fn yield_now() -> bool {
    let me = smp::cpu_index();
    let (next, kicks) = {
        let mut s = SCHED.lock();
        s.rq(me).active = true;
        let cur = current();
        let next = match s.pick(me, false) {
            Some(n) => n,
            // A thread this CPU may no longer run leaves even with nothing
            // else queued: the home context takes over and `park` moves it.
            None if !s.allowed(me, cur) => match s.rq(me).home.take() {
                Some(h) => {
                    s.rq(me).idle = true;
                    h
                }
                None => return false,
            },
            None => {
                let k = s.take_kicks();
                drop(s);
                kick_mask(k);
                return false;
            }
        };
        s.mark(cur, ThreadState::Ready, me);
        s.mark(Tid(next.tag()), ThreadState::Running, me);
        (next, s.take_kicks())
    };
    kick_mask(kicks);
    switch(next);
    true
}

/// [`yield_now`] with the C ABI (for register-preservation self-tests).
pub extern "C" fn yield_c() {
    yield_now();
}

/// Preemption point for Ring-3 threads (timer / wake-up IPI): count it and
/// yield if anything else is ready here.
pub fn preempt() -> bool {
    let cur = current();
    if let Some(t) = SCHED.lock().threads.get_mut(&cur) {
        t.preemptions += 1;
    }
    yield_now()
}

/// Block the current thread until [`wake`] or, if given, until `deadline`
/// (in [`tick`]'s clock) passes. Returns at once if a wake-up is pending.
/// Callers re-check their condition afterwards. From a home context (which
/// cannot block) this runs other work or waits for an interrupt once.
pub fn block(deadline: Option<u64>) {
    let me = smp::cpu_index();
    let cur = current();
    if cur.0 == 0 {
        if !run_pending() {
            wait_for_work();
        }
        return;
    }
    let next = {
        let mut s = SCHED.lock();
        let Some(t) = s.threads.get_mut(&cur) else { return };
        if core::mem::take(&mut t.wake_pending) {
            return;
        }
        t.state = ThreadState::Blocked;
        t.blocks += 1;
        if let Some(d) = deadline {
            t.deadline = Some(d);
            s.sleepers.insert((d, cur));
        }
        let next = match s.pick(me, true) {
            Some(n) => n,
            None => {
                let rq = s.rq(me);
                rq.idle = true;
                rq.home.take().expect("a thread runs while its CPU's home context is parked")
            }
        };
        s.mark(Tid(next.tag()), ThreadState::Running, me);
        (next, s.take_kicks())
    };
    kick_mask(next.1);
    switch(next.0);
}

/// Wake `tid` if it is blocked (or make its next [`block`] return).
pub fn wake(tid: Tid) {
    let target = SCHED.lock().wake(tid);
    if let Some(cpu) = target {
        kick(cpu);
    }
}

/// Wake `tid` if it is blocked; if it is running on another CPU, send
/// that CPU the wake IPI, which ends a Ring-3 run (`Exit::Interrupted`) so
/// its personality sees what changed (an asynchronous signal). A ready
/// thread needs nothing: it looks when it runs again.
pub fn interrupt(tid: Tid) {
    let target = {
        let mut s = SCHED.lock();
        let running = s.threads.get(&tid).filter(|t| t.state == ThreadState::Running).map(|t| t.cpu);
        let woken = s.wake(tid);
        running.or(woken)
    };
    if let Some(cpu) = target {
        kick(cpu);
    }
}

/// Clock hook (call from the timer tick with a monotonic time): wake
/// every sleeper whose deadline passed.
pub fn tick(now: u64) {
    let mut kicks = [usize::MAX; 4];
    {
        let mut s = SCHED.lock();
        if now >= s.next_load {
            s.next_load = now + LOAD_PERIOD_NS;
            let active =
                s.threads.values().filter(|t| matches!(t.state, ThreadState::Running | ThreadState::Ready)).count();
            s.load.sample(active);
        }
        while let Some(&(d, tid)) = s.sleepers.first() {
            if d > now {
                break;
            }
            s.sleepers.remove(&(d, tid));
            if let Some(t) = s.threads.get_mut(&tid) {
                t.deadline = None;
            }
            if let Some(cpu) = s.wake(tid)
                && let Some(slot) = kicks.iter_mut().find(|k| **k == usize::MAX || **k == cpu)
            {
                *slot = cpu;
            }
        }
    }
    for cpu in kicks.into_iter().filter(|&c| c != usize::MAX) {
        kick(cpu);
    }
}

/// Run the next ready context (own queue, else a stolen floating thread)
/// from a home context. Returns `false` if there was none.
pub fn run_pending() -> bool {
    let me = smp::cpu_index();
    let (next, kicks) = {
        let mut s = SCHED.lock();
        let rq = s.rq(me);
        rq.active = true;
        let Some(next) = s.pick(me, true) else {
            s.rq(me).idle = true;
            let k = s.take_kicks();
            drop(s);
            kick_mask(k);
            return false;
        };
        s.rq(me).idle = false;
        s.mark(Tid(next.tag()), ThreadState::Running, me);
        (next, s.take_kicks())
    };
    kick_mask(kicks);
    switch(next);
    true
}

/// Home context with nothing to do: halt until an interrupt (a kick that
/// queues work here ends it; so does the next tick).
fn wait_for_work() {
    seraph_frame::cpu::disable_interrupts();
    let me = smp::cpu_index();
    let empty = SCHED.lock().cpus.get(me).is_none_or(|r| r.ready.is_empty());
    if empty {
        let clock = CLOCKS.get(me);
        clock.inspect(|c| c.idle_from(tsc()));
        seraph_frame::cpu::wait_for_interrupt();
        clock.inspect(|c| c.idle_until(tsc()));
    } else {
        seraph_frame::cpu::enable_interrupts();
    }
}

/// Let idle APs run threads: installs the frame idle hook.
pub fn install_idle_hook() {
    smp::set_idle_hook(idle_hook);
}

/// Called by an idle AP with interrupts disabled. The frame halts when it
/// returns `false`: idle time runs from then until the next call.
fn idle_hook() -> bool {
    let clock = CLOCKS.get(smp::cpu_index());
    clock.inspect(|c| c.idle_until(tsc()));
    let ran = run_pending();
    if !ran {
        clock.inspect(|c| c.idle_from(tsc()));
    }
    ran
}

/// Home context: run threads until `done()` holds, halting when idle.
pub fn wait_until(mut done: impl FnMut() -> bool) {
    while !done() {
        if !run_pending() {
            wait_for_work();
        }
    }
}

/// Runs on the incoming context once the outgoing one is fully saved.
fn park(t: Task) {
    let me = smp::cpu_index();
    let tid = Tid(t.tag());
    let mut s = SCHED.lock();
    if tid.0 == 0 {
        let rq = s.rq(me);
        rq.home = Some(t);
        rq.idle = false;
        return;
    }
    let (blocked, pending) = s.threads.get_mut(&tid).map_or((false, false), |th| {
        let b = th.state == ThreadState::Blocked;
        (b, b && core::mem::take(&mut th.wake_pending))
    });
    if blocked && !pending {
        s.blocked.insert(tid, t);
    } else if blocked {
        let cpu = s.make_ready(tid, t);
        drop(s);
        kick(cpu);
    } else if s.gaming.is_some() {
        // Preempted or yielded under a reservation: a background thread
        // leaves a reserved CPU, a foreground one moves onto one.
        let cpu = s.place(tid);
        if cpu != me && !s.allowed(me, tid) {
            s.gstats.migrations += 1;
        }
        s.enqueue(cpu, t);
        let k = s.take_kicks();
        drop(s);
        kick_mask(k);
    } else {
        s.rq(me).ready.push_back(t);
    }
}

fn thread_main(arg: usize) {
    let entry = SCHED.lock().entries.remove(&Tid(arg as u64));
    if let Some(f) = entry {
        f();
    }
}

/// Runs on the exiting thread's stack after its entry returned.
fn on_exit() -> Task {
    let me = smp::cpu_index();
    let mut s = SCHED.lock();
    let cur = current();
    s.mark(cur, ThreadState::Exited, me);
    if let Some(d) = s.threads.get_mut(&cur).and_then(|t| t.deadline.take()) {
        s.sleepers.remove(&(d, cur));
    }
    if s.threads.get(&cur).is_some_and(|t| t.autoreap) {
        s.threads.remove(&cur);
    }
    let next = match s.pick(me, true) {
        Some(n) => n,
        None => {
            let rq = s.rq(me);
            rq.idle = true;
            rq.home.take().expect("exiting thread without a parked home context")
        }
    };
    s.mark(Tid(next.tag()), ThreadState::Running, me);
    next
}

/// Drop `tid`'s record as soon as it exits (user threads: nobody joins them).
pub(crate) fn set_autoreap(tid: Tid) {
    if let Some(t) = SCHED.lock().threads.get_mut(&tid) {
        t.autoreap = true;
    }
}

/// Snapshot of a thread.
pub fn thread(tid: Tid) -> Option<ThreadInfo> {
    SCHED.lock().threads.get(&tid).cloned()
}

/// Threads that have not exited.
pub fn live_threads() -> usize {
    SCHED.lock().threads.values().filter(|t| t.state != ThreadState::Exited).count()
}

/// Forget exited threads; returns how many.
pub fn reap() -> usize {
    let mut s = SCHED.lock();
    let before = s.threads.len();
    s.threads.retain(|_, t| t.state != ThreadState::Exited);
    before - s.threads.len()
}

/// Forget one exited thread; returns its last record.
pub fn reap_thread(tid: Tid) -> Option<ThreadInfo> {
    let mut s = SCHED.lock();
    if s.threads.get(&tid)?.state != ThreadState::Exited {
        return None;
    }
    s.threads.remove(&tid)
}

/// Load-average sampling period ([`tick`]'s clock, nanoseconds).
const LOAD_PERIOD_NS: u64 = 5_000_000_000;

/// Start CPU-time accounting with the calibrated TSC rate (`hz`): times
/// are reported from now on (earlier ones count from here).
pub fn start_accounting(hz: u64) {
    ACCT_START.store(tsc(), Ordering::Release);
    TSC_HZ.store(hz, Ordering::Release);
}

/// The current thread's Ring-3 code ran for `ticks` (TSC) on this CPU.
pub fn account_user(ticks: u64) {
    if let Some(c) = CLOCKS.get(smp::cpu_index()) {
        c.add_user(ticks);
    }
}

/// User, system and idle nanoseconds of every CPU that runs the scheduler,
/// since [`start_accounting`] (all zero before it).
pub fn cpu_times() -> Vec<Times> {
    let hz = TSC_HZ.load(Ordering::Acquire);
    if hz == 0 {
        return Vec::new();
    }
    let (start, now) = (ACCT_START.load(Ordering::Acquire), tsc());
    let s = SCHED.lock();
    s.cpus
        .iter()
        .enumerate()
        .filter(|(_, r)| r.active)
        .map(|(c, _)| CLOCKS.get(c).map_or_else(Times::default, |k| k.times(start, now)).to_ns(hz))
        .collect()
}

/// User and system nanoseconds of thread `tid` (a slice in progress
/// included), while its record exists.
pub fn thread_times(tid: Tid) -> Option<Times> {
    let hz = TSC_HZ.load(Ordering::Acquire);
    let now = tsc();
    let s = SCHED.lock();
    let t = s.threads.get(&tid)?;
    let (running, user) = s
        .cpus
        .iter()
        .enumerate()
        .find(|(_, r)| r.running == tid.0)
        .map_or((0, 0), |(c, r)| (now.saturating_sub(r.since), CLOCKS.get(c).map_or(0, CpuClock::slice_user)));
    Some(if hz == 0 { Times::default() } else { t.time.times(running, user).to_ns(hz) })
}

/// Scheduler load: the load average (1, 5, 15 minutes, in hundredths) and
/// the context switches since boot.
pub fn load() -> ([u32; 3], u64) {
    let s = SCHED.lock();
    (s.load.hundredths(), s.switches)
}

/// Scheduler counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchedStats {
    /// Threads made ready by [`wake`] / deadlines.
    pub wakeups: u64,
    /// Floating threads taken from another CPU's queue.
    pub steals: u64,
    /// Threads blocked right now.
    pub blocked: usize,
    /// Ready threads per CPU right now (first 8 CPUs).
    pub ready: [usize; 8],
}

/// Mark the current thread as doing deadline work due at `deadline` (in
/// [`tick`]'s clock), or as ordinary again (`None`). Its CPU picks it ahead
/// of ordinary threads, earliest deadline first.
pub fn set_urgency(deadline: Option<u64>) {
    let cur = current();
    if let Some(t) = SCHED.lock().threads.get_mut(&cur) {
        t.urgency = deadline;
    }
}

/// What [`reserve_cores`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reserved {
    /// Background threads moved out of reserved run queues.
    pub moved: usize,
    /// Threads pinned to a reserved CPU, re-pinned to an open one.
    pub repinned: usize,
    /// Reserved CPUs kicked because a background thread was running there.
    pub kicked: usize,
}

/// Reserve `cpus` for the threads of `foreground` (see the module docs).
/// `topo` describes every CPU (for migration targets). CPU 0 is dropped
/// from `cpus`. Replaces an active reservation (its pins are restored first).
pub fn reserve_cores(cpus: CpuSet, topo: Vec<CoreInfo>, foreground: Vec<AgentId>) -> Reserved {
    // CPU 0 is never reserved: it is where background work always may go.
    let cpus = CpuSet(cpus.0 & !1);
    release_cores();
    let mut s = SCHED.lock();
    s.gaming = Some(Gaming { cpus, foreground, topo, displaced: BTreeMap::new() });
    s.gstats.reserved = cpus;
    s.gstats.reservations += 1;
    let mut out = Reserved::default();
    // Re-pin background threads pinned to a reserved CPU.
    let pinned: Vec<(Tid, usize)> = s
        .threads
        .values()
        .filter_map(|t| match t.placement {
            Placement::Pinned(c) if cpus.contains(c) && t.state != ThreadState::Exited => Some((t.tid, c)),
            _ => None,
        })
        .filter(|&(tid, _)| !s.fg(tid))
        .collect();
    for (tid, c) in pinned {
        let to = s.evict_target(c);
        if let Some(t) = s.threads.get_mut(&tid) {
            t.placement = Placement::Pinned(to);
        }
        if let Some(g) = s.gaming.as_mut() {
            g.displaced.insert(tid, c);
        }
        out.repinned += 1;
        s.gstats.migrations += 1;
    }
    // Empty the reserved queues of background threads.
    let known = s.cpus.len();
    for c in cpus.iter().filter(|&c| c < known) {
        let before = s.gstats.migrations;
        s.evict_queued(c);
        out.moved += (s.gstats.migrations - before) as usize;
    }
    // Background threads running on a reserved CPU leave at their next switch.
    let running: Vec<usize> = s
        .threads
        .values()
        .filter(|t| t.state == ThreadState::Running && cpus.contains(t.cpu))
        .filter(|t| !s.fg(t.tid))
        .map(|t| t.cpu)
        .collect();
    for c in running {
        if c < MAX_CPUS {
            s.kicks |= 1 << c;
            out.kicked += 1;
        }
    }
    let k = s.take_kicks();
    drop(s);
    kick_mask(k);
    out
}

/// Change the foreground agents of the active reservation.
pub fn set_foreground(foreground: Vec<AgentId>) {
    let old = {
        let mut s = SCHED.lock();
        match s.gaming.as_mut() {
            Some(g) => core::mem::replace(&mut g.foreground, foreground),
            None => foreground,
        }
    };
    drop(old); // outside the lock
}

/// End the reservation (if any): put displaced pins back. Returns the CPUs
/// that were reserved.
pub fn release_cores() -> CpuSet {
    let gaming = {
        let mut s = SCHED.lock();
        let Some(g) = s.gaming.take() else { return CpuSet::EMPTY };
        for (tid, c) in &g.displaced {
            if let Some(t) = s.threads.get_mut(tid) {
                t.placement = Placement::Pinned(*c);
            }
        }
        s.gstats.reserved = CpuSet::EMPTY;
        g
    };
    let cpus = gaming.cpus;
    drop(gaming); // frees its vectors outside the lock
    cpus
}

/// Gaming-core counters.
pub fn gaming_stats() -> GamingStats {
    SCHED.lock().gstats
}

/// Current counters.
pub fn stats() -> SchedStats {
    let s = SCHED.lock();
    let mut ready = [0; 8];
    for (i, rq) in s.cpus.iter().take(8).enumerate() {
        ready[i] = rq.ready.len();
    }
    SchedStats { wakeups: s.wakeups, steals: s.steals, blocked: s.blocked.len(), ready }
}

/// Yield until every thread pinned to this CPU has exited (call from a home
/// context). Returns the number of yields.
pub fn run_until_idle() -> u64 {
    let mut yields = 0;
    while live_threads() > 0 && yield_now() {
        yields += 1;
    }
    yields
}
