//! Process groups ([`crate::tty`]): `setpgid` / `getpgid` / `getpgrp`,
//! `setsid`, `kill` to groups and to everyone, `wait4` by group, and `^C` /
//! `^\` to a terminal's whole foreground group.

use super::*;

const TIOCSPGRP: u64 = 0x5410;
const TIOCGPGRP: u64 = 0x540f;
const TIOCGPTN: u64 = 0x8004_5430;
const TIOCSPTLCK: u64 = 0x4004_5431;
const SIGTERM: u64 = 15;

/// Signal `signo` to `target` (a pid, 0, -1 or `-pgid`) from `tid`.
fn kill(w: &mut World, tid: Id, target: i64, signo: u64) -> i64 {
    w.call(tid, nr::KILL, &[target as u64, signo])
}

/// Let `pid`'s (only) thread notice that it was killed.
fn ends(w: &mut World, pid: Id) {
    assert_eq!(w.sys(pid, nr::GETPID, &[]), Out::Exit, "{pid} must end at its next entry");
}

fn stat_pgrp(w: &mut World, tid: Id, pid: Id) -> String {
    let stat = String::from_utf8(w.slurp(tid, &format!("/proc/{pid}/stat"))).unwrap();
    stat.rsplit_once(") ").unwrap().1.split(' ').nth(2).unwrap().to_string()
}

/// The issue's scenario: a session leader with two children and a
/// grandchild; one child moved to a group of its own; the leader's group
/// signalled from another session.
#[test]
fn a_group_is_inherited_moved_signalled_and_then_gone() {
    let mut w = world();
    // (The outsider first: pid 1 would make `kill(-leader)` `kill(-1)`.)
    let outsider = w.start("/bin/prog", &["prog"], rw());
    let leader = w.start("/bin/prog", &["prog"], rw());
    let (c1, c2) = (w.call(leader, nr::FORK, &[]) as Id, w.call(leader, nr::FORK, &[]) as Id);
    let grandchild = w.call(c1, nr::FORK, &[]) as Id;
    let mover = w.call(leader, nr::FORK, &[]) as Id;
    for p in [leader, c1, c2, grandchild, mover] {
        assert_eq!(w.call(outsider, nr::GETPGID, &[p as u64]), i64::from(leader), "{p} is in the leader's group");
        assert_eq!(w.call(p, nr::GETPGRP, &[]), i64::from(leader));
        assert_eq!(w.call(p, nr::GETPGID, &[0]), i64::from(leader));
    }
    assert_eq!(w.call(outsider, nr::GETPGRP, &[]), i64::from(outsider), "its own session and group");
    assert_eq!(stat_pgrp(&mut w, outsider, grandchild), leader.to_string(), "/proc/<pid>/stat field 5");
    assert_eq!(w.call(outsider, nr::GETPGID, &[99_999]), -ESRCH);

    // kill(0, 0) from a member: the caller's group exists.
    assert_eq!(kill(&mut w, grandchild, 0, 0), 0);
    // setpgid(child, child) moves only that child.
    assert_eq!(w.call(leader, nr::SETPGID, &[mover as u64, mover as u64]), 0);
    assert_eq!(w.call(outsider, nr::GETPGID, &[mover as u64]), i64::from(mover));
    for p in [leader, c1, c2, grandchild] {
        assert_eq!(w.call(outsider, nr::GETPGID, &[p as u64]), i64::from(leader), "{p} stays");
    }
    assert_eq!(stat_pgrp(&mut w, outsider, mover), mover.to_string());

    // kill(-leader, SIGTERM) ends all four, and only them.
    assert_eq!(kill(&mut w, outsider, -i64::from(leader), SIGTERM), 0);
    // (Children first: an orphan is reaped as soon as it ends.)
    for p in [grandchild, c1, c2, leader] {
        ends(&mut w, p);
        assert_eq!(w.l.exit_status(p), Some(ExitStatus::Signal(15)), "{p} ended by SIGTERM");
    }
    assert_eq!(w.call(mover, nr::GETPID, &[]), i64::from(mover), "the moved child lives on");
    assert_eq!(kill(&mut w, outsider, -i64::from(leader), SIGTERM), -ESRCH, "the group is gone");
    assert_eq!(kill(&mut w, outsider, -i64::from(mover), 0), 0);
    assert_eq!(kill(&mut w, outsider, -i64::from(mover), 9), 0);
    ends(&mut w, mover);
    assert_eq!(kill(&mut w, outsider, -i64::from(mover), 0), -ESRCH);
    assert_eq!(kill(&mut w, outsider, i64::from(i32::MIN), 0), -ESRCH);
    assert_eq!(kill(&mut w, outsider, 0, 65), -EINVAL, "the signal is checked first");
    w.l.reap(leader);
    w.exit(outsider, 0);
    w.l.reap(outsider);
    w.assert_no_leaks();
}

#[test]
fn kill_zero_includes_the_caller_last_and_sig_ign_is_honoured() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let child = w.call(pid, nr::FORK, &[]) as Id;
    let deaf = w.call(pid, nr::FORK, &[]) as Id;
    // `deaf` ignores SIGTERM (SIG_IGN = 1); SIGKILL cannot be ignored.
    assert_eq!(w.sigaction(deaf, SIGTERM, 1, 0, 0), 0);
    assert_eq!(w.sys(child, nr::KILL, &[0, SIGTERM]), Out::Exit, "the caller is in its own group: it ends too");
    ends(&mut w, pid);
    assert_eq!(w.l.exit_status(pid), Some(ExitStatus::Signal(15)));
    assert_eq!(w.call(deaf, nr::GETPID, &[]), i64::from(deaf), "SIG_IGN kept it");
    assert_eq!(kill(&mut w, deaf, i64::from(deaf), SIGTERM), 0, "ignored, also when sent to itself");
    assert_eq!(w.sys(deaf, nr::KILL, &[deaf as u64, 9]), Out::Exit, "SIGKILL is never ignored");
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn kill_minus_one_spares_pid_1_and_the_caller() {
    let mut w = world();
    let init = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(init, 1, "the first process is pid 1");
    let a = w.start("/bin/prog", &["prog"], rw());
    let b = w.call(a, nr::FORK, &[]) as Id;
    let caller = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(kill(&mut w, caller, -1, SIGTERM), 0);
    for p in [a, b] {
        ends(&mut w, p);
    }
    assert_eq!(w.call(init, nr::GETPID, &[]), 1, "init lives on");
    assert_eq!(w.call(caller, nr::GETPID, &[]), i64::from(caller), "so does the caller");
    w.exit(init, 0);
    assert_eq!(kill(&mut w, caller, -1, 0), -ESRCH, "nobody else is left");
    for p in [init, a] {
        w.l.reap(p);
    }
    w.exit(caller, 0);
    w.l.reap(caller);
    w.assert_no_leaks();
}

#[test]
fn setpgid_setsid_and_tiocspgrp_follow_linuxs_rules() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let other = w.start("/bin/prog", &["prog"], rw());
    let c = w.call(pid, nr::FORK, &[]) as Id;
    let d = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(pid, nr::SETPGID, &[0, 0]), -EPERM, "a session leader cannot move");
    assert_eq!(w.call(pid, nr::SETPGID, &[c as u64, u64::MAX]), -EINVAL, "negative group");
    assert_eq!(w.call(pid, nr::SETPGID, &[other as u64, 0]), -ESRCH, "not its child");
    assert_eq!(w.call(c, nr::SETPGID, &[0, other as u64]), -EPERM, "a group of another session");
    assert_eq!(w.call(c, nr::SETPGID, &[0, 4242]), -EPERM, "no such group");
    // A child makes a group; its sibling joins it.
    assert_eq!(w.call(c, nr::SETPGID, &[0, 0]), 0);
    assert_eq!(w.call(pid, nr::SETPGID, &[d as u64, c as u64]), 0);
    assert_eq!(w.call(d, nr::GETPGRP, &[]), i64::from(c));
    // A group leader cannot start a session; a member can.
    assert_eq!(w.call(c, nr::SETSID, &[]), -EPERM, "it leads a group");
    assert_eq!(w.call(d, nr::SETSID, &[]), i64::from(d));
    assert_eq!((w.call(d, nr::GETPGRP, &[]), w.call(d, nr::GETSID, &[0])), (i64::from(d), i64::from(d)));
    assert_eq!(w.call(pid, nr::SETPGID, &[d as u64, 0]), -EPERM, "another session now");
    assert_eq!(w.call(d, nr::SETSID, &[]), -EPERM);
    // After execve the parent can no longer move it.
    let e = w.call(pid, nr::FORK, &[]) as Id;
    let path = w.cstr(e, "/bin/prog");
    let a0 = w.cstr(e, "prog");
    let argv = w.scratch(e, 4096);
    w.poke(e, argv, &[a0.to_le_bytes(), [0; 8]].concat());
    let env = w.scratch(e, 4096);
    w.poke(e, env, &[0; 8]);
    assert!(matches!(w.sys(e, nr::EXECVE, &[path, argv, env]), Out::Val(_)));
    assert_eq!(w.call(pid, nr::SETPGID, &[e as u64, 0]), -EACCES);
    assert_eq!(w.call(e, nr::SETPGID, &[0, 0]), 0, "itself it still can");

    // TIOCSPGRP: only a live group of the caller's session.
    let b = w.scratch(pid, 4096);
    for (g, want) in [(c, 0), (other, -EPERM), (d, -EPERM), (4242, -EPERM)] {
        w.poke(pid, b, &(g as u32).to_le_bytes());
        assert_eq!(w.call(pid, nr::IOCTL, &[0, TIOCSPGRP, b]), want, "foreground group {g}");
    }
    w.poke(pid, b, &u32::MAX.to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[0, TIOCSPGRP, b]), -EINVAL);
    assert_eq!(w.call(pid, nr::IOCTL, &[0, TIOCGPGRP, b]), 0);
    assert_eq!(w.peek(pid, b, 4), (c as u32).to_le_bytes());
    for p in [c, d, e, other, pid] {
        w.exit(p, 0);
    }
    for p in [d, other, pid] {
        w.l.reap(p);
    }
    w.assert_no_leaks();
}

#[test]
fn wait4_by_process_group() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let same = w.call(pid, nr::FORK, &[]) as Id;
    let apart = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(apart, nr::SETPGID, &[0, 0]), 0);
    let st = w.scratch(pid, 4096);
    w.exit(apart, 7);
    assert_eq!(w.call(pid, nr::WAIT4, &[0, st, 1, 0]), 0, "WNOHANG: nobody of its own group has exited");
    assert_eq!(w.call(pid, nr::WAIT4, &[-i64::from(apart) as u64, st, 0, 0]), i64::from(apart));
    assert_eq!(w.peek(pid, st, 4), (7i32 << 8).to_le_bytes());
    assert_eq!(w.call(pid, nr::WAIT4, &[-i64::from(apart) as u64, st, 0, 0]), -ECHILD);
    assert_eq!(w.sys(pid, nr::WAIT4, &[0, st, 0, 0]), Out::Blocked(None));
    w.exit(same, 3);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(i64::from(same)));
    assert_eq!(w.call(pid, nr::WAIT4, &[0, st, 0, 0]), -ECHILD);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

/// `^C` on a pty ends the whole foreground group: a session leader and the
/// child it forked; `^\` sends SIGQUIT to a group, which a member that
/// ignores it survives.
#[test]
fn ctrl_c_and_ctrl_backslash_reach_the_whole_foreground_group() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let m = w.open(pid, "/dev/ptmx", O_RDWR) as u64;
    let b = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::IOCTL, &[m, TIOCGPTN, b]), 0);
    let n = u32::from_le_bytes(w.peek(pid, b, 4).try_into().unwrap());
    w.poke(pid, b, &0u32.to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[m, TIOCSPTLCK, b]), 0);
    // `lxtest setsid sh`: a session leader on the slave, with a child.
    let sh = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(sh, nr::SETSID, &[]), i64::from(sh));
    assert!(w.open(sh, &format!("/dev/pts/{n}"), O_RDWR) >= 0);
    let child = w.call(sh, nr::FORK, &[]) as Id;
    let sb = w.scratch(child, 4096);
    assert_eq!(w.call(child, nr::IOCTL, &[3, TIOCGPGRP, sb]), 0);
    assert_eq!(w.peek(child, sb, 4), (sh as u32).to_le_bytes(), "the leader's group is in front");
    assert_eq!(w.write_str(pid, m as i64, b"\x03"), 1);
    w.pump();
    // (The child first: once its parent is gone it is reaped at its end.)
    for p in [child, sh] {
        ends(&mut w, p);
        assert_eq!(w.l.exit_status(p), Some(ExitStatus::Signal(2)), "{p}: SIGINT");
    }
    w.l.reap(sh);

    // ^\ on the console: SIGQUIT to its foreground group, echoed as ^\.
    w.l.attach_tty();
    let g1 = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(g1, nr::SETPGID, &[0, 0]), 0);
    let g2 = w.call(g1, nr::FORK, &[]) as Id;
    assert_eq!(w.sigaction(g2, 3, 1, 0, 0), 0, "g2 ignores SIGQUIT");
    w.poke(pid, b, &(g1 as u32).to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[0, TIOCSPGRP, b]), 0);
    w.l.tty_input(&mut w.h, b"ab\x1c");
    w.pump();
    ends(&mut w, g1);
    assert_eq!(w.l.exit_status(g1), Some(ExitStatus::Signal(3)), "SIGQUIT");
    assert_eq!(w.call(g2, nr::GETPID, &[]), i64::from(g2), "it ignores SIGQUIT");
    assert!(w.h.console.ends_with(b"ab^\\\n"), "echo: {:?}", String::from_utf8_lossy(&w.h.console));
    // ^C reaches it (it does not ignore SIGINT).
    w.l.tty_input(&mut w.h, &[3]);
    w.pump();
    ends(&mut w, g2); // (an orphan now: reaped as it ends)
    w.l.reap(g1);
    assert_eq!(w.call(pid, nr::CLOSE, &[m]), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
