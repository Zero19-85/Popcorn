//! Processes, threads and the cooperative round-robin scheduler.
//!
//! A [`Process`] owns an address space (its own root table sharing the kernel
//! half). Each thread runs on a guard-paged `KernelStack` inside a frame
//! `Task`; switching between threads of different processes switches CR3.
//! Scheduling is cooperative: a thread runs until it calls [`yield_now`] or
//! returns. Single CPU; never hold a lock across `yield_now`.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use popcorn_frame::paging::{AddressSpace, MapError};
use popcorn_frame::stack::KernelStack;
use popcorn_frame::sync::SpinLock;
use popcorn_frame::task::{self, Task};

use crate::agent::AgentId;

/// Thread identity (0 = the boot context).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tid(pub u64);

/// Process identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(pub u64);

/// Thread lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadState {
    /// In the run queue.
    Ready,
    /// On the CPU.
    Running,
    /// Entry function returned; stack freed.
    Exited,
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
    /// Root table it runs with.
    pub root: u64,
    /// Times it was switched to.
    pub slices: u64,
}

type Entry = Box<dyn FnOnce() + Send>;

struct Sched {
    runq: VecDeque<Task>,
    threads: BTreeMap<Tid, ThreadInfo>,
    entries: BTreeMap<Tid, Entry>,
    next_tid: u64,
    next_pid: u64,
}

static SCHED: SpinLock<Sched> = SpinLock::new(Sched {
    runq: VecDeque::new(),
    threads: BTreeMap::new(),
    entries: BTreeMap::new(),
    next_tid: 1,
    next_pid: 1,
});

/// An address space plus the threads running in it.
#[derive(Debug)]
pub struct Process {
    pid: Pid,
    name: String,
    space: AddressSpace,
    threads: Vec<Tid>,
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
        let pid = {
            let mut s = SCHED.lock();
            s.next_pid += 1;
            Pid(s.next_pid - 1)
        };
        Self { pid, name: name.into(), space, threads: Vec::new() }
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

    /// Start a thread running `f` (queued; runs when the CPU is yielded).
    pub fn spawn(
        &mut self,
        name: &str,
        agent: Option<AgentId>,
        f: impl FnOnce() + Send + 'static,
    ) -> Result<Tid, MapError> {
        let stack = KernelStack::new()?;
        let bounds = (stack.guard(), stack.bottom(), stack.top());
        let tid = {
            let mut s = SCHED.lock();
            s.next_tid += 1;
            Tid(s.next_tid - 1)
        };
        let task = Task::spawn(stack, self.space.clone(), thread_main, tid.0 as usize, on_exit, tid.0)?;
        let info = ThreadInfo {
            tid,
            pid: self.pid,
            agent,
            name: name.into(),
            state: ThreadState::Ready,
            stack: bounds,
            root: self.space.root(),
            slices: 0,
        };
        let mut s = SCHED.lock();
        s.threads.insert(tid, info);
        s.entries.insert(tid, Box::new(f));
        s.runq.push_back(task);
        drop(s);
        self.threads.push(tid);
        Ok(tid)
    }
}

/// The running thread (`Tid(0)` for the boot context).
pub fn current() -> Tid {
    Tid(task::current_tag())
}

fn mark(s: &mut Sched, tid: Tid, state: ThreadState) {
    if let Some(t) = s.threads.get_mut(&tid) {
        if state == ThreadState::Running {
            t.slices += 1;
        }
        t.state = state;
    }
}

/// Give the CPU to the next ready context, if any. Returns `false` if there
/// was nothing else to run.
pub fn yield_now() -> bool {
    let next = {
        let mut s = SCHED.lock();
        let Some(next) = s.runq.pop_front() else { return false };
        mark(&mut s, current(), ThreadState::Ready);
        mark(&mut s, Tid(next.tag()), ThreadState::Running);
        next
    };
    task::switch_to(next, park);
    true
}

/// [`yield_now`] with the C ABI (for register-preservation self-tests).
pub extern "C" fn yield_c() {
    yield_now();
}

/// Runs on the incoming context once the outgoing one is fully saved.
fn park(t: Task) {
    SCHED.lock().runq.push_back(t);
}

fn thread_main(arg: usize) {
    let entry = SCHED.lock().entries.remove(&Tid(arg as u64));
    if let Some(f) = entry {
        f();
    }
}

/// Runs on the exiting thread's stack after its entry returned.
fn on_exit() -> Task {
    let mut s = SCHED.lock();
    mark(&mut s, current(), ThreadState::Exited);
    let next = s.runq.pop_front().expect("no runnable context after a thread exit");
    mark(&mut s, Tid(next.tag()), ThreadState::Running);
    next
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

/// Yield until every spawned thread has exited (call from the boot context).
/// Returns the number of yields.
pub fn run_until_idle() -> u64 {
    let mut yields = 0;
    while live_threads() > 0 && yield_now() {
        yields += 1;
    }
    yields
}
