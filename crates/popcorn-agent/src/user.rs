//! Ring-3 threads: first-class, preemptively scheduled user threads.
//!
//! A user thread is a scheduler thread whose body is the loop below: it
//! enters Ring 3 with its [`UserContext`] in the address space its
//! [`UserHandler`] names, and acts on every exit:
//!
//! * `SYSCALL` -> [`UserHandler::syscall`] (a personality: Popcorn native,
//!   Linux, ...). It may finish the call ([`Step::Resume`]), end the thread
//!   ([`Step::Exit`]) or block it ([`Step::Block`]): the thread sleeps in
//!   [`sched::block`] and the *same* system call is dispatched again after
//!   the wake-up (restart semantics: the handler keeps whatever state it
//!   needs to tell a restart from a new call).
//! * a user exception -> [`UserHandler::fault`] (demand paging, or kill; or
//!   [`Step::Wait`] to sleep and then retry the faulting instruction).
//! * the timer / a wake-up IPI -> [`sched::preempt`], then
//!   [`UserHandler::preempted`] (e.g. to notice a pending kill).
//!
//! The thread owns its context; the process (address space + capability
//! table, i.e. an agent) is the handler's business, so threads of one
//! process share them and `exec` can swap the address space underneath.

use alloc::boxed::Box;

use popcorn_frame::paging::{AddressSpace, MapError};
use popcorn_frame::user::{self, Exit, UserContext};

use crate::agent::AgentId;
use crate::sched::{self, Pid, Placement, Tid};

/// What a user thread does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Return to Ring 3 (the handler updated the context as needed).
    Resume,
    /// Sleep until woken (or `deadline`, in the scheduler tick's clock), then
    /// dispatch the same system call again.
    Block {
        /// Absolute deadline.
        deadline: Option<u64>,
    },
    /// Give the CPU away, then resume.
    Yield,
    /// Sleep until woken (or `deadline`), then return to Ring 3 *without*
    /// dispatching anything again (e.g. a fault that must wait for a
    /// resource: the faulting instruction simply runs again).
    Wait {
        /// Absolute deadline.
        deadline: Option<u64>,
    },
    /// End the thread.
    Exit,
}

/// A personality: decides what Ring-3 exits mean.
pub trait UserHandler: Send {
    /// Address space to run in now (looked up before every entry).
    fn space(&mut self) -> Option<AddressSpace>;
    /// `ctx` executed SYSCALL (number and arguments in its registers).
    fn syscall(&mut self, ctx: &mut UserContext) -> Step;
    /// `ctx` raised exception `vector`.
    fn fault(&mut self, ctx: &mut UserContext, vector: u8, error_code: u64, cr2: u64) -> Step;
    /// `ctx` was preempted (and has run again on some CPU's turn).
    fn preempted(&mut self, _ctx: &mut UserContext) -> Step {
        Step::Resume
    }
    /// `user::run` refused to enter Ring 3 with `ctx`.
    fn refused(&mut self, ctx: &mut UserContext, why: user::Refusal) -> Step;
    /// The thread is ending (after [`Step::Exit`]); release what it holds.
    fn exited(&mut self) {}
}

/// Counters of one user thread's run (returned when it ends).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserStats {
    /// System calls dispatched (restarts included).
    pub syscalls: u64,
    /// Times it blocked.
    pub blocks: u64,
    /// Timer / IPI preemptions.
    pub preemptions: u64,
    /// Exceptions.
    pub faults: u64,
}

/// Start a user thread for process `pid` (agent `agent`) running `ctx`
/// under `handler`. `placement` is usually [`Placement::Any`].
pub fn spawn_user(
    pid: Pid,
    name: &str,
    agent: Option<AgentId>,
    placement: Placement,
    ctx: UserContext,
    handler: Box<dyn UserHandler>,
) -> Result<Tid, MapError> {
    // The kernel thread itself runs in the kernel space: `user::run`
    // switches to the user space and back, so `exec` can replace it.
    sched::spawn_thread(
        pid,
        &AddressSpace::kernel(),
        name,
        agent,
        placement,
        Box::new(move || {
            run_thread(ctx, handler);
        }),
    )
    .inspect(|&tid| sched::set_autoreap(tid))
}

/// The body of every user thread.
pub fn run_thread(mut ctx: UserContext, mut handler: Box<dyn UserHandler>) -> UserStats {
    let mut st = UserStats::default();
    let mut step = Step::Resume;
    loop {
        match step {
            Step::Exit => break,
            Step::Yield => {
                sched::yield_now();
                step = Step::Resume;
                continue;
            }
            Step::Block { deadline } => {
                st.blocks += 1;
                sched::block(deadline);
                st.syscalls += 1;
                step = handler.syscall(&mut ctx);
                continue;
            }
            Step::Wait { deadline } => {
                st.blocks += 1;
                sched::block(deadline);
                step = Step::Resume;
                continue;
            }
            Step::Resume => {}
        }
        let Some(space) = handler.space() else { break };
        let t0 = popcorn_frame::cpu::rdtsc();
        let exit = user::run(&mut ctx, &space);
        // Ring 3 is preempted at every tick, so a run never spans a switch:
        // all of it was this thread's, on this CPU.
        sched::account_user(popcorn_frame::cpu::rdtsc().saturating_sub(t0));
        step = match exit {
            Exit::Syscall => {
                drop(space);
                st.syscalls += 1;
                handler.syscall(&mut ctx)
            }
            Exit::Fault { vector, error_code, cr2 } => {
                drop(space);
                st.faults += 1;
                handler.fault(&mut ctx, vector, error_code, cr2)
            }
            Exit::Interrupted { .. } => {
                drop(space);
                st.preemptions += 1;
                sched::preempt();
                handler.preempted(&mut ctx)
            }
            Exit::Refused(why) => handler.refused(&mut ctx, why),
        };
    }
    handler.exited();
    st
}
