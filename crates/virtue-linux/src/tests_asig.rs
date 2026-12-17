//! Asynchronous signals ([`crate::asig`]): handlers for `kill`, `tgkill`,
//! `SIGCHLD`, `SIGWINCH` and `^C`, `EINTR` / `SA_RESTART`, `rt_sigsuspend`,
//! `rt_sigpending`, `rt_sigtimedwait`.

use super::*;
use crate::ExitStatus::Signal;

const SIGINT: u64 = 2;
const SIGUSR1: u64 = 10;
const SIGTERM: u64 = 15;
const SIGCHLD: u64 = 17;
const SIGWINCH: u64 = 28;
const SA_RESTART: u64 = 0x1000_0000;
const EINTR_RET: i64 = -4;

impl World {
    /// The handler `tid` runs returns (its frame is at RSP).
    fn sig_return(&mut self, tid: Id) -> Out {
        let frame = self.ctx[&tid].regs.rsp;
        self.ctx.get_mut(&tid).unwrap().regs.rsp = frame + 8;
        self.sys(tid, nr::RT_SIGRETURN, &[])
    }

    /// `tid` is in [`HANDLER`] for `signo`: its `siginfo_t`.
    fn in_handler(&mut self, tid: Id, signo: u64) -> Vec<u8> {
        let r = self.ctx[&tid].regs;
        assert_eq!((r.rip, r.rdi), (HANDLER, signo), "{tid} runs the handler of signal {signo}");
        self.peek(tid, r.rsi, 32)
    }

    /// A pipe: (read end, write end).
    fn pipe_pair(&mut self, tid: Id) -> (u64, u64) {
        let fds = self.scratch(tid, 4096);
        assert_eq!(self.call(tid, nr::PIPE2, &[fds, 0]), 0);
        let b = self.peek(tid, fds, 8);
        (u64::from(g32(&b, 0)), u64::from(g32(&b, 4)))
    }

    fn sigpending(&mut self, tid: Id) -> u64 {
        let a = self.scratch(tid, 4096);
        assert_eq!(self.call(tid, 127, &[a, 8]), 0);
        self.u64_at(tid, a)
    }

    fn block(&mut self, tid: Id, set: u64) {
        let a = self.scratch(tid, 4096);
        self.poke(tid, a, &set.to_le_bytes());
        assert_eq!(self.call(tid, nr::RT_SIGPROCMASK, &[0, a, 0, 8]), 0);
    }

    fn unblock(&mut self, tid: Id, set: u64) -> Out {
        let a = self.scratch(tid, 4096);
        self.poke(tid, a, &set.to_le_bytes());
        self.sys(tid, nr::RT_SIGPROCMASK, &[1, a, 0, 8])
    }
}

fn b(signo: u64) -> u64 {
    1 << (signo - 1)
}

#[test]
fn kill_runs_the_handler_on_return_and_a_blocked_read_gets_eintr_or_restarts() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.sigaction(pid, SIGUSR1, HANDLER, SA_SIGINFO_RESTORER, 0), 0);
    // Sent to itself: kill returns 0, then the handler runs.
    assert_eq!(w.sys(pid, nr::KILL, &[pid as u64, SIGUSR1]), Out::Val(0));
    let info = w.in_handler(pid, SIGUSR1);
    assert_eq!((g32(&info, 0), g32(&info, 8), g32(&info, 16)), (10, 0, pid as u32), "SI_USER from itself");
    assert_eq!(w.sigmask(pid), b(SIGUSR1), "the signal is blocked in its handler");
    assert_eq!(w.sig_return(pid), Out::Val(0), "kill's own result comes back");
    assert_eq!(w.sigmask(pid), 0);
    assert_eq!(w.l.stats().signals_delivered, 1);

    // A read on an empty pipe blocks; a signal from a child interrupts it.
    let (r, wr) = w.pipe_pair(pid);
    let buf = w.scratch(pid, 4096);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.sys(pid, nr::READ, &[r, buf, 16]), Out::Blocked(None));
    w.take_woken(pid);
    assert_eq!(w.call(child, nr::KILL, &[pid as u64, SIGUSR1]), 0);
    assert!(w.take_woken(pid), "the blocked reader is interrupted");
    assert_eq!(w.resume(pid), Out::Val(0), "into the handler");
    let info = w.in_handler(pid, SIGUSR1);
    assert_eq!(g32(&info, 16), child as u32, "si_pid = the sender");
    assert_eq!(w.sig_return(pid), Out::Val(EINTR_RET), "no SA_RESTART: EINTR");
    assert_eq!(w.l.stats().interrupted, 1);

    // SA_RESTART: the read is rewound and runs again after the handler.
    assert_eq!(w.sigaction(pid, SIGUSR1, HANDLER, SA_SIGINFO_RESTORER | SA_RESTART, 0), 0);
    let rip = w.ctx[&pid].regs.rip;
    assert_eq!(w.sys(pid, nr::READ, &[r, buf, 16]), Out::Blocked(None));
    assert_eq!(w.call(child, nr::KILL, &[pid as u64, SIGUSR1]), 0);
    assert_eq!(w.resume(pid), Out::Val(0));
    w.in_handler(pid, SIGUSR1);
    assert_eq!(w.sig_return(pid), Out::Val(nr::READ as i64), "RAX = the call number again");
    assert_eq!(w.ctx[&pid].regs.rip, rip - 2, "RIP back on the SYSCALL");
    assert_eq!(w.l.stats().restarted, 1);
    assert_eq!(w.resume(pid), Out::Blocked(None), "the read runs again");
    w.poke(child, buf, b"hi");
    assert_eq!(w.call(child, nr::WRITE, &[wr, buf, 2]), 2);
    assert_eq!(w.resume(pid), Out::Val(2));

    // A sleep never restarts.
    let ts = w.scratch(pid, 4096);
    w.poke(pid, ts, &[5u64.to_le_bytes(), 0u64.to_le_bytes()].concat());
    assert!(matches!(w.sys(pid, nr::NANOSLEEP, &[ts, 0]), Out::Blocked(Some(_))));
    assert_eq!(w.call(child, nr::KILL, &[pid as u64, SIGUSR1]), 0);
    assert_eq!(w.resume(pid), Out::Val(0));
    assert_eq!(w.sig_return(pid), Out::Val(EINTR_RET), "nanosleep: EINTR even under SA_RESTART");

    w.exit(child, 0);
    w.l.reap(child);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn default_actions_ignore_kill_or_wait_for_an_unblock() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // Ignored by default: nothing happens, nothing stays pending.
    for s in [SIGCHLD, SIGWINCH, 18, 23] {
        assert_eq!(w.call(pid, nr::KILL, &[pid as u64, s]), 0);
    }
    assert_eq!(w.sigpending(pid), 0);
    // Blocked: pending, then fatal at the unblock.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    w.block(child, b(SIGTERM) | b(SIGCHLD));
    assert_eq!(w.call(pid, nr::KILL, &[child as u64, SIGTERM]), 0);
    assert_eq!(w.call(pid, nr::KILL, &[child as u64, SIGCHLD]), 0);
    assert_eq!(w.sigpending(child), b(SIGTERM) | b(SIGCHLD), "a blocked signal stays pending, ignored or not");
    assert_eq!(w.unblock(child, b(SIGCHLD)), Out::Val(0), "SIGCHLD: ignored when it is taken");
    assert_eq!(w.sigpending(child), b(SIGTERM));
    assert_eq!(w.unblock(child, b(SIGTERM)), Out::Exit, "SIGTERM: fatal when it is taken");
    assert_eq!(w.l.reap(child), Some(Signal(15)));
    // Not blocked: fatal at once.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(pid, nr::KILL, &[child as u64, SIGTERM]), 0);
    assert_eq!(w.sys(child, nr::GETPID, &[]), Out::Exit, "ends at its next entry");
    assert_eq!(w.l.reap(child), Some(Signal(15)));
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn sigchld_reaches_a_handler_or_a_waiter() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.sigaction(pid, SIGCHLD, HANDLER, SA_SIGINFO_RESTORER, 0), 0);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    w.exit(child, 3);
    assert_eq!(w.sys(pid, nr::GETPID, &[]), Out::Val(0), "into the handler (RAX 0)");
    let info = w.in_handler(pid, SIGCHLD);
    assert_eq!((g32(&info, 8), g32(&info, 16), g32(&info, 24)), (1, child as u32, 3), "CLD_EXITED, pid, status");
    assert_eq!(w.sig_return(pid), Out::Val(i64::from(pid)));
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::WAIT4, &[child as u64, st, 0, 0]), i64::from(child), "still reaped by wait4");

    // Blocked and waited for: rt_sigtimedwait takes it with its siginfo.
    w.block(pid, b(SIGCHLD));
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(pid, nr::KILL, &[child as u64, 9]), 0);
    assert_eq!(w.sys(child, nr::GETPID, &[]), Out::Exit);
    let set = w.scratch(pid, 4096);
    w.poke(pid, set, &b(SIGCHLD).to_le_bytes());
    let info = set + 64;
    assert_eq!(w.call(pid, 128, &[set, info, 0, 8]), SIGCHLD as i64);
    let i = w.peek(pid, info, 32);
    assert_eq!((g32(&i, 8), g32(&i, 16), g32(&i, 24)), (2, child as u32, 9), "CLD_KILLED by SIGKILL");
    assert_eq!(w.sigpending(pid), 0);
    assert_eq!(w.call(pid, nr::WAIT4, &[child as u64, st, 0, 0]), i64::from(child));
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn rt_sigsuspend_waits_with_its_mask_and_its_frame_restores_the_old_one() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.sigaction(pid, SIGUSR1, HANDLER, SA_SIGINFO_RESTORER | SA_RESTART, 0), 0);
    w.block(pid, b(SIGUSR1));
    let zero = w.scratch(pid, 4096);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    // Suspended with nothing blocked; the signal comes from the child.
    assert_eq!(w.sys(pid, 130, &[zero, 8]), Out::Blocked(None));
    assert_eq!(w.call(child, nr::KILL, &[pid as u64, SIGUSR1]), 0);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(0));
    w.in_handler(pid, SIGUSR1);
    assert_eq!(w.sig_return(pid), Out::Val(EINTR_RET), "always EINTR, SA_RESTART or not");
    assert_eq!(w.sigmask(pid), b(SIGUSR1), "the mask from before rt_sigsuspend");
    // Pending already (blocked): rt_sigsuspend returns at once.
    assert_eq!(w.call(child, nr::KILL, &[pid as u64, SIGUSR1]), 0);
    assert_eq!(w.sigpending(pid), b(SIGUSR1));
    assert_eq!(w.sys(pid, 130, &[zero, 8]), Out::Val(0));
    w.in_handler(pid, SIGUSR1);
    assert_eq!(w.sig_return(pid), Out::Val(EINTR_RET));
    assert_eq!((w.sigmask(pid), w.sigpending(pid)), (b(SIGUSR1), 0));
    assert_eq!(w.call(pid, 130, &[zero, 4]), -22, "sigsetsize 8 only");
    w.exit(child, 0);
    w.l.reap(child);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn rt_sigtimedwait_takes_a_signal_blocks_or_times_out() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    w.block(pid, b(SIGUSR1));
    let set = w.scratch(pid, 4096);
    w.poke(pid, set, &b(SIGUSR1).to_le_bytes());
    let ts = set + 64;
    let info = set + 128;
    // A zero timeout polls.
    w.poke(pid, ts, &[0u64.to_le_bytes(), 0u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, 128, &[set, info, ts, 8]), -11, "EAGAIN");
    // One second: blocked until the signal comes.
    w.poke(pid, ts, &[1u64.to_le_bytes(), 0u64.to_le_bytes()].concat());
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.sys(pid, 128, &[set, info, ts, 8]), Out::Blocked(Some(w.h.now + 1_000_000_000)));
    assert_eq!(w.call(child, nr::TGKILL, &[pid as u64, pid as u64, SIGUSR1]), 0);
    assert!(w.take_woken(pid), "the waiter is woken although it blocks the signal");
    assert_eq!(w.resume(pid), Out::Val(SIGUSR1 as i64));
    let i = w.peek(pid, info, 32);
    assert_eq!((g32(&i, 8) as i32, g32(&i, 16)), (-6, child as u32), "SI_TKILL from the child");
    // Nothing comes: EAGAIN at the deadline.
    let d = match w.sys(pid, 128, &[set, info, ts, 8]) {
        Out::Blocked(Some(d)) => d,
        o => panic!("{o:?}"),
    };
    w.h.now = d;
    assert_eq!(w.resume(pid), Out::Val(-11));
    // Another (handled) signal interrupts the wait: EINTR.
    assert_eq!(w.sigaction(pid, SIGINT, HANDLER, SA_SIGINFO_RESTORER | SA_RESTART, 0), 0);
    assert!(matches!(w.sys(pid, 128, &[set, info, ts, 8]), Out::Blocked(Some(_))));
    assert_eq!(w.call(child, nr::KILL, &[pid as u64, SIGINT]), 0);
    assert_eq!(w.resume(pid), Out::Val(0));
    w.in_handler(pid, SIGINT);
    assert_eq!(w.sig_return(pid), Out::Val(EINTR_RET));
    assert_eq!(w.sigpending(pid), 0);
    w.exit(child, 0);
    w.l.reap(child);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn tgkill_picks_its_thread_and_a_futex_wait_leaves_its_queue() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.sigaction(pid, SIGUSR1, HANDLER, SA_SIGINFO_RESTORER | SA_RESTART, 0), 0);
    let mem = w.scratch(pid, 4096 * 4);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 4096 * 4, mem + 8, 0, 0]) as Id;
    // The thread waits on a futex; a signal for it interrupts the wait.
    assert_eq!(w.sys(t, nr::FUTEX, &[mem, 0, 0, 0, 0, 0]), Out::Blocked(None));
    assert!(!w.l.futexes.is_empty());
    assert_eq!(w.call(pid, nr::TGKILL, &[pid as u64, t as u64, SIGUSR1]), 0);
    assert_eq!(w.sigpending(pid), 0, "the main thread has nothing for it");
    assert_eq!(w.call(pid, nr::GETPID, &[]), i64::from(pid), "and runs no handler");
    assert!(w.take_woken(t));
    assert_eq!(w.resume(t), Out::Val(0));
    w.in_handler(t, SIGUSR1);
    assert!(w.l.futexes.is_empty(), "the interrupted wait left its queue");
    assert_eq!(w.sig_return(t), Out::Val(nr::FUTEX as i64), "a futex wait without timeout restarts");
    assert_eq!(w.resume(t), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::FUTEX, &[mem, 1, 1, 0, 0, 0]), 1);
    assert_eq!(w.resume(t), Out::Val(0));
    assert_eq!(w.call(pid, nr::TGKILL, &[pid as u64 + 1000, t as u64, SIGUSR1]), -3, "ESRCH: not its process");
    w.exit(pid, 0);
    assert_eq!(w.sys(t, nr::GETPID, &[]), Out::Exit);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn the_terminal_sends_sigint_and_sigwinch_to_handlers() {
    const TIOCSPGRP: u64 = 0x5410;
    const TIOCSWINSZ: u64 = 0x5414;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    w.l.attach_tty();
    let a = w.scratch(pid, 4096);
    w.poke(pid, a, &(pid as u32).to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[0, TIOCSPGRP, a]), 0);
    assert_eq!(w.sigaction(pid, SIGINT, HANDLER, SA_SIGINFO_RESTORER, 0), 0);
    assert_eq!(w.sigaction(pid, SIGWINCH, HANDLER, SA_SIGINFO_RESTORER, 0), 0);
    // ^C: a handler, not the end.
    w.l.tty_input(&mut w.h, &[3]);
    w.pump();
    assert_eq!(w.sys(pid, nr::GETPID, &[]), Out::Val(0));
    let info = w.in_handler(pid, SIGINT);
    assert_eq!(g32(&info, 8), 0x80, "SI_KERNEL");
    assert_eq!(w.sig_return(pid), Out::Val(i64::from(pid)));
    // A new window size: SIGWINCH to the foreground group; the same size
    // again sends nothing.
    w.poke(pid, a, &[40u16, 100, 0, 0].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>());
    assert_eq!(w.sys(pid, nr::IOCTL, &[0, TIOCSWINSZ, a]), Out::Val(0));
    w.in_handler(pid, SIGWINCH);
    assert_eq!(w.sig_return(pid), Out::Val(0));
    assert_eq!(w.sys(pid, nr::IOCTL, &[0, TIOCSWINSZ, a]), Out::Val(0));
    assert_ne!(w.ctx[&pid].regs.rip, HANDLER, "no SIGWINCH for an unchanged size");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn pending_queues_round_trip_through_their_checkpoint_encoding() {
    use crate::asig::Queue;
    let mut w = ophanim_snap::wire::Writer::default();
    Queue::default().encode(&mut w);
    assert_eq!(w.0.len(), 8, "empty: the set alone");
    // Fill one through the personality's own path: a blocked SIGUSR1 and
    // SIGCHLD of a process.
    let mut world = world();
    let pid = world.start("/bin/prog", &["prog"], rw());
    world.block(pid, b(SIGUSR1) | b(SIGCHLD));
    assert_eq!(world.call(pid, nr::KILL, &[pid as u64, SIGUSR1]), 0);
    let child = world.call(pid, nr::FORK, &[]) as Id;
    world.exit(child, 7);
    let q = world.l.procs[&pid].sigq.clone();
    assert_eq!(q.set(), b(SIGUSR1) | b(SIGCHLD));
    let mut w = ophanim_snap::wire::Writer::default();
    q.encode(&mut w);
    let mut r = ophanim_snap::wire::Reader::new(&w.0, ophanim_snap::Section::Process);
    assert_eq!(Queue::decode(&mut r).unwrap(), q);
    assert!(r.is_empty());
    // SIGKILL can never be pending.
    let mut bad = w.0.clone();
    bad[1] |= 1; // bit 8 = signal 9
    let mut r = ophanim_snap::wire::Reader::new(&bad, ophanim_snap::Section::Process);
    assert!(Queue::decode(&mut r).is_err());
    world.l.reap(child);
    world.exit(pid, 0);
    world.l.reap(pid);
    world.assert_no_leaks();
}

#[test]
fn a_blocked_waitid_gets_eintr_or_restarts() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.sigaction(pid, SIGUSR1, HANDLER, SA_SIGINFO_RESTORER, 0), 0);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    let info = w.scratch(pid, 4096);
    let args = [1, child as u64, info, 4, 0];
    assert_eq!(w.sys(pid, nr::WAITID, &args), Out::Blocked(None));
    assert_eq!(w.call(child, nr::KILL, &[pid as u64, SIGUSR1]), 0);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(0), "into the handler");
    w.in_handler(pid, SIGUSR1);
    assert_eq!(w.sig_return(pid), Out::Val(EINTR_RET), "no SA_RESTART: EINTR");
    // Under SA_RESTART the wait runs again and still collects the child.
    assert_eq!(w.sigaction(pid, SIGUSR1, HANDLER, SA_SIGINFO_RESTORER | SA_RESTART, 0), 0);
    assert_eq!(w.sys(pid, nr::WAITID, &args), Out::Blocked(None));
    assert_eq!(w.call(child, nr::KILL, &[pid as u64, SIGUSR1]), 0);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(0));
    w.in_handler(pid, SIGUSR1);
    w.sig_return(pid);
    assert_eq!(w.resume(pid), Out::Blocked(None), "the wait runs again");
    w.exit(child, 0);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(0));
    assert_eq!(g32(&w.peek(pid, info, 32), 16), child as u32);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
