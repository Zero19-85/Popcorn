//! Asynchronous signals (issue #31): `kill`, `tgkill`, the terminal's
//! `^C` / `^\` / `SIGWINCH` and a child's `SIGCHLD` reach handlers.
//!
//! * **Pending sets.** A process-directed signal is queued on the process
//!   ([`Proc::sigq`](crate::linux::Proc)), a thread-directed one (`tkill`,
//!   `tgkill`) on the thread. One instance per signal number, standard and
//!   real-time alike (a second one while the first is pending coalesces),
//!   with its `siginfo` (sender pid and `si_code`; `SIGCHLD`: the child's
//!   pid, `CLD_EXITED` / `CLD_KILLED` and status).
//! * **Sending** ([`Linux::post_signal`]): signal 0 checks only. `SIGKILL`
//!   and `SIGSTOP` (no job control: stop signals kill) end the process.
//!   An ignored signal (`SIG_IGN`, or `SIG_DFL` of `SIGCHLD`, `SIGCONT`,
//!   `SIGURG`, `SIGWINCH`) is dropped unless a thread blocks it or waits for
//!   it in `rt_sigtimedwait` (then it stays pending, as Linux keeps blocked
//!   signals). A default-fatal signal kills at once when a thread does not
//!   block it, and otherwise stays pending until one unblocks it. A handled
//!   signal is queued and one thread that can take it (a `rt_sigtimedwait`
//!   waiter first) is **interrupted**: woken if it is blocked, its CPU sent
//!   the wake IPI if it runs Ring-3 code there (`Effects::interrupt`,
//!   `sched::interrupt`), so its run ends as a preemption.
//! * **Delivery on return to Ring 3** ([`Linux::signal_on_return`]), after a
//!   system call and after every preemption: the lowest deliverable signal
//!   (thread queue first) runs its action; a handler gets an
//!   `rt_sigframe` through the frame's `deliver`. One handler per return:
//!   the next one comes on the next return (its `rt_sigreturn` included).
//! * **Interrupted calls** ([`Linux::interrupt_block`]): a call about to block
//!   (also when it is dispatched again after a wake-up and would block
//!   again) while a signal is deliverable leaves its wait queue and either
//!   fails with `EINTR` or, under `SA_RESTART` for a restartable call, is
//!   rewound to run again after the handler (`signal::restart_syscall`).
//!   `pause`, `rt_sigsuspend`, `rt_sigtimedwait`, `poll`, `ppoll`,
//!   `epoll_wait`/`pwait`/`pwait2`, `nanosleep`, `clock_nanosleep` and a
//!   `futex` wait with a timeout always answer `EINTR` (Linux's
//!   `-ERESTARTNOHAND` / `-ERESTART_RESTARTBLOCK` with a handler). A vfork
//!   parent's wait, a Win32 call and a thread waiting for a soft-start shim
//!   are not interrupted.
//! * `rt_sigsuspend` swaps the mask until a handler runs (its frame restores
//!   the old one), `rt_sigpending` reports pending & blocked,
//!   `rt_sigtimedwait` takes a signal of its set (or blocks until one, or its
//!   timeout: `EAGAIN`).
//! * Checkpoints carry both pending sets (personality `STATE_VERSION` 4).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use ophanim_agent::Step;
use ophanim_snap::wire::{Reader, Writer};
use seraph_frame::signal::{self as fsig, SigInfo, sa};
use seraph_frame::user::UserContext;

use crate::errno::*;
use crate::linux::{ExitStatus, Host, Id, Linux, Pending, Ret, SysResult, Wait, sig};
use crate::mm::UserSpace;
use crate::signals::{UMem, UNBLOCKABLE, bit};
use crate::syscalls::nr;

/// `si_code` of a signal sent by `kill`.
pub(crate) const SI_USER: i32 = 0;
/// `si_code` of a signal sent by `tkill` / `tgkill`.
pub(crate) const SI_TKILL: i32 = -6;
/// `si_code` of a signal the kernel sent (the terminal's `^C`, `SIGWINCH`).
pub(crate) const SI_KERNEL: i32 = 0x80;
/// `SIGCHLD` codes.
pub(crate) const CLD_EXITED: i32 = 1;
pub(crate) const CLD_KILLED: i32 = 2;
pub(crate) const SIGCHLD: i32 = 17;
pub(crate) const SIGWINCH: i32 = 28;

pub(crate) mod call {
    pub const RT_SIGPENDING: u64 = 127;
    pub const RT_SIGTIMEDWAIT: u64 = 128;
    pub const RT_SIGSUSPEND: u64 = 130;
}

/// What a pending signal carries into its `siginfo_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Info {
    pub code: i32,
    pub pid: Id,
    pub status: i32,
}

impl Info {
    /// Sent by process `pid` with `code`.
    pub fn from(code: i32, pid: Id) -> Self {
        Self { code, pid, status: 0 }
    }

    /// From the kernel (no sender).
    pub fn kernel() -> Self {
        Self::from(SI_KERNEL, 0)
    }

    /// Child `pid` ended with `status`.
    pub fn child(pid: Id, status: ExitStatus) -> Self {
        match status {
            ExitStatus::Code(c) => Self { code: CLD_EXITED, pid, status: c },
            ExitStatus::Signal(s) => Self { code: CLD_KILLED, pid, status: s },
        }
    }

    fn siginfo(&self, signo: i32) -> SigInfo {
        if signo == SIGCHLD && matches!(self.code, CLD_EXITED | CLD_KILLED) {
            SigInfo::child(self.pid, 0, self.code, self.status)
        } else {
            SigInfo::sender(signo as u32, self.code, self.pid, 0)
        }
    }
}

/// Pending signals of a process or a thread (one instance per number).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Queue {
    set: u64,
    info: BTreeMap<i32, Info>,
}

impl Queue {
    /// The pending set (bit `n - 1` for signal `n`).
    pub fn set(&self) -> u64 {
        self.set
    }

    /// Queue `signo` unless it is pending already.
    fn push(&mut self, signo: i32, info: Info) {
        if self.set & bit(signo) == 0 {
            self.set |= bit(signo);
            self.info.insert(signo, info);
        }
    }

    fn take(&mut self, signo: i32) -> Option<Info> {
        if self.set & bit(signo) == 0 {
            return None;
        }
        self.set &= !bit(signo);
        Some(self.info.remove(&signo).unwrap_or_default())
    }

    fn peek(&self, signo: i32) -> Option<Info> {
        (self.set & bit(signo) != 0).then(|| self.info.get(&signo).copied().unwrap_or_default())
    }

    /// Checkpoint encoding: the set, then each signal's info.
    pub fn encode(&self, w: &mut Writer) {
        w.u64(self.set);
        for s in signals(self.set) {
            let i = self.info.get(&s).copied().unwrap_or_default();
            w.i32(i.code);
            w.i32(i.pid);
            w.i32(i.status);
        }
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, Errno> {
        let bad = |_| EINVAL;
        let set = r.u64().map_err(bad)?;
        let mut info = BTreeMap::new();
        for s in signals(set) {
            let (code, pid, status) = (r.i32().map_err(bad)?, r.i32().map_err(bad)?, r.i32().map_err(bad)?);
            info.insert(s, Info { code, pid, status });
        }
        if set & UNBLOCKABLE != 0 {
            return Err(EINVAL);
        }
        Ok(Self { set, info })
    }
}

/// The signal numbers in `set`, ascending.
fn signals(set: u64) -> impl Iterator<Item = i32> {
    (1..=64).filter(move |&s| set & bit(s) != 0)
}

fn lowest(set: u64) -> Option<i32> {
    (set != 0).then(|| set.trailing_zeros() as i32 + 1)
}

/// Ignored when at `SIG_DFL`.
fn default_ignored(signo: i32) -> bool {
    matches!(signo, 17 | 18 | 23 | 28)
}

/// What [`Linux::post_signal`] made of a signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Post {
    /// Nothing to do (signal 0, ignored, no such process).
    Dropped,
    /// Pending.
    Queued,
    /// Its default action ends the process: the caller does it.
    Kill,
}

/// A call that is never restarted after a handler (`EINTR` even under
/// `SA_RESTART`).
fn never_restarts(p: &Pending) -> bool {
    matches!(
        p.nr,
        nr::PAUSE
            | call::RT_SIGSUSPEND
            | call::RT_SIGTIMEDWAIT
            | nr::POLL
            | nr::PPOLL
            | nr::EPOLL_WAIT
            | nr::EPOLL_PWAIT
            | nr::EPOLL_PWAIT2
            | nr::NANOSLEEP
            | nr::CLOCK_NANOSLEEP
    ) || (p.nr == nr::FUTEX && p.deadline.is_some())
}

impl<S: UserSpace> Linux<S> {
    /// Post `signo` to process `target` (`to`: one of its threads, for
    /// `tkill` / `tgkill`). Never ends anything itself: [`Post::Kill`] asks
    /// the caller to.
    pub(crate) fn post_signal(&mut self, target: Id, to: Option<Id>, signo: i32, info: Info) -> Post {
        let Some(p) = self.procs.get(&target).filter(|p| p.zombie.is_none() && p.exiting.is_none()) else {
            return Post::Dropped;
        };
        if signo == 0 {
            return Post::Dropped;
        }
        if matches!(signo, sig::KILL | 19) {
            return Post::Kill;
        }
        let act = p.actions.get(signo);
        let b = bit(signo);
        let threads: Vec<(Id, u64, u64)> = match to {
            Some(t) => self.threads.get(&t).map(|th| (t, th.sig.mask, th.sig.waiting)).into_iter().collect(),
            None => p
                .threads
                .iter()
                .filter_map(|t| self.threads.get(t).map(|th| (*t, th.sig.mask, th.sig.waiting)))
                .collect(),
        };
        let waiter = threads.iter().find(|t| t.2 & b != 0).map(|t| t.0);
        let open = threads.iter().find(|t| t.1 & b == 0).map(|t| t.0);
        let held = waiter.is_some() || threads.iter().any(|t| t.1 & b != 0);
        let ignored = act.handler == 1 || (act.handler == 0 && default_ignored(signo));
        if ignored && !held {
            return Post::Dropped;
        }
        if act.handler == 0 && !ignored && waiter.is_none() && open.is_some() {
            return Post::Kill;
        }
        match to {
            Some(t) => {
                if let Some(th) = self.threads.get_mut(&t) {
                    th.sigq.push(signo, info);
                }
            }
            None => {
                if let Some(p) = self.procs.get_mut(&target) {
                    p.sigq.push(signo, info);
                }
            }
        }
        self.stats.signals_queued += 1;
        if let Some(h) = waiter.or(open).and_then(|t| self.threads.get(&t)).and_then(|t| t.host) {
            self.effects.interrupt.push(h);
        }
        Post::Queued
    }

    /// Send `signo` to live process `target` (`info`: its sender), ending the
    /// process when its default action says so. `by` is the calling thread
    /// when `target` is its own process: it exits now. Whether `target`
    /// ends.
    pub(crate) fn deliver<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        target: Id,
        signo: i32,
        info: Info,
        by: Option<Id>,
    ) -> bool {
        self.deliver_to(host, target, None, signo, info, by)
    }

    /// [`Linux::deliver`] to thread `to` of `target` (`tkill`, `tgkill`).
    pub(crate) fn deliver_to<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        target: Id,
        to: Option<Id>,
        signo: i32,
        info: Info,
        by: Option<Id>,
    ) -> bool {
        match self.post_signal(target, to, signo, info) {
            Post::Kill => {
                self.stats.kills += 1;
                self.exit_group(host, target, ExitStatus::Signal(signo), by);
                true
            }
            Post::Dropped | Post::Queued => false,
        }
    }

    /// Signals thread `tid` can take now: pending for it or its process,
    /// not blocked, not what it waits for in `rt_sigtimedwait`.
    pub(crate) fn deliverable(&self, tid: Id) -> u64 {
        let Some(t) = self.threads.get(&tid) else { return 0 };
        let shared = self.procs.get(&t.pid).map_or(0, |p| p.sigq.set());
        (t.sigq.set() | shared) & !t.sig.mask & !t.sig.waiting
    }

    /// The signal [`Linux::take_signal`] would take from `allowed`.
    fn peek_signal(&self, tid: Id, allowed: u64) -> Option<(i32, Info)> {
        let t = self.threads.get(&tid)?;
        if let Some(s) = lowest(t.sigq.set() & allowed) {
            return t.sigq.peek(s).map(|i| (s, i));
        }
        let p = self.procs.get(&t.pid)?;
        let s = lowest(p.sigq.set() & allowed)?;
        p.sigq.peek(s).map(|i| (s, i))
    }

    /// Dequeue the lowest signal of `allowed` for `tid` (its own queue
    /// first, then its process's).
    fn take_signal(&mut self, tid: Id, allowed: u64) -> Option<(i32, Info)> {
        let t = self.threads.get_mut(&tid)?;
        if let Some(s) = lowest(t.sigq.set() & allowed) {
            return t.sigq.take(s).map(|i| (s, i));
        }
        let pid = t.pid;
        let p = self.procs.get_mut(&pid)?;
        let s = lowest(p.sigq.set() & allowed)?;
        p.sigq.take(s).map(|i| (s, i))
    }

    /// Thread `tid` is about to return to Ring 3 with `ctx`: run the action
    /// of its next deliverable signal (a handler: `ctx` now enters it).
    /// `Some(Step::Exit)`: the signal ended the process.
    pub(crate) fn signal_on_return<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        ctx: &mut UserContext,
    ) -> Option<Step> {
        loop {
            let allowed = self.deliverable(tid);
            // A fork is copying the address space: the frame waits.
            if allowed == 0 || self.mm_busy(tid).is_some() {
                return None;
            }
            let (signo, info) = self.take_signal(tid, allowed)?;
            let pid = self.pid_of(tid).ok()?;
            let act = self.procs.get(&pid)?.actions.get(signo);
            if act.handler == 1 || (act.handler == 0 && default_ignored(signo)) {
                continue;
            }
            let killer = if act.handler == 0 {
                signo
            } else {
                let st = self.threads.get(&tid)?.sig;
                // `rt_sigsuspend`: the frame restores the mask it replaced.
                let restore = st.saved.unwrap_or(st.mask);
                let mm = self.mm(tid).ok()?;
                match fsig::deliver(ctx, &mut UMem(mm), signo as u32, &info.siginfo(signo), &act, restore, st.alt) {
                    Ok(d) => {
                        self.entered_handler(tid, pid, signo, &act, st, d);
                        if let Some(t) = self.threads.get_mut(&tid) {
                            t.sig.saved = None;
                        }
                        self.stats.signals_delivered += 1;
                        return None;
                    }
                    Err(e) => {
                        host.log(format_args!(
                            "linux: pid {pid}: no room for the signal {signo} frame ({e:?}): killed by signal 11"
                        ));
                        sig::SEGV
                    }
                }
            };
            self.stats.kills += 1;
            self.exit_group(host, pid, ExitStatus::Signal(killer), Some(tid));
            return Some(Step::Exit);
        }
    }

    /// The call of `tid` in `ctx` is about to block on `p`: if a signal is
    /// deliverable it interrupts the call instead (the wait is left; `EINTR`,
    /// or the call rewound under `SA_RESTART`) and its action runs. `None`:
    /// block.
    pub(crate) fn interrupt_block<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        ctx: &mut UserContext,
        p: Pending,
    ) -> Option<Step> {
        if matches!(p.wait, Wait::Vfork { .. } | Wait::Symbol) || p.nr == crate::win32::WIN32_CALL {
            return None;
        }
        let act = loop {
            let allowed = self.deliverable(tid);
            if allowed == 0 || self.mm_busy(tid).is_some() {
                return None;
            }
            let (signo, _) = self.peek_signal(tid, allowed)?;
            let pid = self.pid_of(tid).ok()?;
            let act = self.procs.get(&pid)?.actions.get(signo);
            // Its action changed to "ignore" since it was queued: it never
            // interrupts anything.
            if act.handler == 1 || (act.handler == 0 && default_ignored(signo)) {
                self.take_signal(tid, bit(signo));
                continue;
            }
            break act;
        };
        self.abandon_wait(tid, p);
        if let Some(t) = self.threads.get_mut(&tid) {
            t.sig.waiting = 0;
        }
        if act.handler > 1 && act.flags & sa::RESTART != 0 && !never_restarts(&p) {
            fsig::restart_syscall(ctx, p.nr);
            self.stats.restarted += 1;
        } else {
            ctx.set_return((-EINTR) as u64);
            self.stats.interrupted += 1;
        }
        Some(self.signal_on_return(host, tid, ctx).unwrap_or(Step::Resume))
    }

    /// Leave the queue `p` waits in (an interrupted or abandoned call).
    pub(crate) fn abandon_wait(&mut self, tid: Id, p: Pending) {
        match p.wait {
            Wait::Futex { key } => {
                if let Some(q) = self.futexes.get_mut(&key) {
                    q.retain(|w| w.0 != tid);
                    if q.is_empty() {
                        self.futexes.remove(&key);
                    }
                }
            }
            Wait::NtSync { id } => {
                self.ntsync.finish(id);
            }
            Wait::Other | Wait::Vfork { .. } | Wait::Symbol => {}
        }
        self.locks_forget_waiter(tid);
    }

    /// `rt_sigsuspend(mask, sigsetsize)`: wait with `mask` until a handler
    /// runs (always `EINTR`).
    pub(crate) fn rt_sigsuspend(&mut self, tid: Id, set: u64, size: u64, pending: Option<Pending>) -> SysResult {
        if let Some(p) = pending {
            return Ok(Ret::Block(p));
        }
        if size != 8 {
            return Err(EINVAL);
        }
        let m = self.mm(tid)?.read_u64(set)?;
        let t = self.threads.get_mut(&tid).ok_or(ESRCH)?;
        t.sig.saved = Some(t.sig.mask);
        t.sig.mask = m & !UNBLOCKABLE;
        Ok(Ret::Block(Pending { nr: call::RT_SIGSUSPEND, deadline: None, wait: Wait::Other }))
    }

    /// `rt_sigpending(set, sigsetsize)`: pending signals the caller blocks.
    pub(crate) fn rt_sigpending(&mut self, tid: Id, set: u64, size: u64) -> SysResult {
        if size > 8 {
            return Err(EINVAL);
        }
        let t = self.threads.get(&tid).ok_or(ESRCH)?;
        let shared = self.procs.get(&t.pid).map_or(0, |p| p.sigq.set());
        let v = (t.sigq.set() | shared) & t.sig.mask;
        let b = v.to_le_bytes();
        self.mm(tid)?.copy_out(set, &b[..size as usize])?;
        Ok(Ret::Val(0))
    }

    /// `rt_sigtimedwait(set, info, timeout, sigsetsize)`.
    pub(crate) fn rt_sigtimedwait(&mut self, tid: Id, a: [u64; 6], pending: Option<Pending>) -> SysResult {
        let (set, info, timeout, size) = (a[0], a[1], a[2], a[3]);
        if size != 8 {
            return Err(EINVAL);
        }
        let want = self.mm(tid)?.read_u64(set)? & !UNBLOCKABLE;
        if let Some((signo, i)) = self.peek_signal(tid, want) {
            if info != 0 {
                let si = i.siginfo(signo);
                self.mm(tid)?.copy_out(info, si.bytes())?;
            }
            self.take_signal(tid, bit(signo));
            if let Some(t) = self.threads.get_mut(&tid) {
                t.sig.waiting = 0;
            }
            return Ok(Ret::Val(i64::from(signo)));
        }
        let deadline = match pending {
            Some(p) => p.deadline,
            None if timeout != 0 => {
                let mut b = [0u8; 16];
                self.mm(tid)?.copy_in(timeout, &mut b)?;
                let sec = i64::from_le_bytes(b[0..8].try_into().expect("8"));
                let nsec = i64::from_le_bytes(b[8..16].try_into().expect("8"));
                if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                    return Err(EINVAL);
                }
                let ns = (sec as u64).saturating_mul(1_000_000_000).saturating_add(nsec as u64);
                Some(self.now.saturating_add(ns))
            }
            None => None,
        };
        if deadline.is_some_and(|d| self.now >= d) {
            if let Some(t) = self.threads.get_mut(&tid) {
                t.sig.waiting = 0;
            }
            return Err(EAGAIN);
        }
        self.threads.get_mut(&tid).ok_or(ESRCH)?.sig.waiting = want;
        Ok(Ret::Block(Pending { nr: call::RT_SIGTIMEDWAIT, deadline, wait: Wait::Other }))
    }

    /// The window of terminal `fg`'s foreground group changed size.
    pub(crate) fn winch(&mut self, fg: Id) {
        if fg <= 0 {
            return;
        }
        for pid in self.group_members(fg) {
            self.post_signal(pid, None, SIGWINCH, Info::kernel());
        }
    }
}
