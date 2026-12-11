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
//! One lock (`SCHED`, IRQ-safe) guards all queues and the thread table; it
//! is never held across a context switch. The tick handler takes it from
//! interrupt context, which is safe because holding it disables interrupts.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use popcorn_frame::paging::{AddressSpace, MapError};
use popcorn_frame::smp;
use popcorn_frame::stack::KernelStack;
use popcorn_frame::sync::SpinLock;
use popcorn_frame::task::{self, Task};

use crate::agent::AgentId;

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
}

/// Ready-queue slots reserved per CPU up front: queuing a thread then does
/// not allocate under the scheduler lock, and the heap footprint does not
/// depend on which CPUs happened to queue work first.
const READY_RESERVE: usize = 16;

impl Default for CpuRq {
    fn default() -> Self {
        Self { ready: VecDeque::with_capacity(READY_RESERVE), home: None, idle: false, active: false }
    }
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
});

impl Sched {
    fn rq(&mut self, cpu: usize) -> &mut CpuRq {
        if self.cpus.len() <= cpu {
            self.cpus.resize_with(cpu + 1, CpuRq::default);
        }
        &mut self.cpus[cpu]
    }

    fn mark(&mut self, tid: Tid, state: ThreadState, cpu: usize) {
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

    fn floating(&self, tid: Tid) -> bool {
        self.threads.get(&tid).is_some_and(|t| t.placement == Placement::Any)
    }

    /// Next context for `cpu`: its own queue first, then (if `steal`) a
    /// floating thread from the busiest other queue.
    fn pick(&mut self, cpu: usize, steal: bool) -> Option<Task> {
        if let Some(t) = self.rq(cpu).ready.pop_front() {
            return Some(t);
        }
        if !steal {
            return None;
        }
        let victim = (0..self.cpus.len())
            .filter(|&c| c != cpu)
            .filter(|&c| self.cpus[c].ready.iter().any(|t| self.floating(Tid(t.tag()))))
            .max_by_key(|&c| self.cpus[c].ready.len())?;
        let at = self.cpus[victim].ready.iter().rposition(|t| self.floating(Tid(t.tag())))?;
        self.steals += 1;
        self.cpus[victim].ready.remove(at)
    }

    /// CPU to queue a woken thread on.
    fn place(&mut self, tid: Tid) -> usize {
        let me = smp::cpu_index();
        let (placement, last) = self.threads.get(&tid).map_or((Placement::Pinned(me), me), |t| (t.placement, t.cpu));
        if let Placement::Pinned(c) = placement {
            return c;
        }
        let load = |s: &Self, c: usize| s.cpus.get(c).map_or(usize::MAX, |r| r.ready.len());
        let active = |s: &Self, c: usize| s.cpus.get(c).is_some_and(|r| r.active);
        if active(self, last) && self.cpus[last].idle {
            return last;
        }
        if let Some(c) = (0..self.cpus.len()).find(|&c| active(self, c) && self.cpus[c].idle) {
            return c;
        }
        (0..self.cpus.len()).filter(|&c| active(self, c)).min_by_key(|&c| load(self, c)).unwrap_or(me)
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
    let next = {
        let mut s = SCHED.lock();
        s.rq(me).active = true;
        let Some(next) = s.pick(me, false) else { return false };
        let cur = current();
        s.mark(cur, ThreadState::Ready, me);
        s.mark(Tid(next.tag()), ThreadState::Running, me);
        next
    };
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
        next
    };
    switch(next);
}

/// Wake `tid` if it is blocked (or make its next [`block`] return).
pub fn wake(tid: Tid) {
    let target = SCHED.lock().wake(tid);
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
    let next = {
        let mut s = SCHED.lock();
        let rq = s.rq(me);
        rq.active = true;
        let Some(next) = s.pick(me, true) else {
            s.rq(me).idle = true;
            return false;
        };
        s.rq(me).idle = false;
        s.mark(Tid(next.tag()), ThreadState::Running, me);
        next
    };
    switch(next);
    true
}

/// Home context with nothing to do: halt until an interrupt (a kick that
/// queues work here ends it; so does the next tick).
fn wait_for_work() {
    popcorn_frame::cpu::disable_interrupts();
    let me = smp::cpu_index();
    let empty = SCHED.lock().cpus.get(me).is_none_or(|r| r.ready.is_empty());
    if empty {
        popcorn_frame::cpu::wait_for_interrupt();
    } else {
        popcorn_frame::cpu::enable_interrupts();
    }
}

/// Let idle APs run threads: installs the frame idle hook.
pub fn install_idle_hook() {
    smp::set_idle_hook(idle_hook);
}

/// Called by an idle AP with interrupts disabled.
fn idle_hook() -> bool {
    run_pending()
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
