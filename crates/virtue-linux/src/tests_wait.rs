//! `waitid` (system call 247) as Linux answers it: id types, options,
//! the `SIGCHLD` `siginfo_t`, `WNOWAIT`, `WNOHANG`, blocking, refusals.

use super::*;

const P_ALL: u64 = 0;
const P_PID: u64 = 1;
const P_PGID: u64 = 2;
const P_PIDFD: u64 = 3;
const WNOHANG: u64 = 1;
const WSTOPPED: u64 = 2;
const WEXITED: u64 = 4;
const WCONTINUED: u64 = 8;
const WNOWAIT: u64 = 0x0100_0000;
const WALL: u64 = 0x4000_0000;
const CLD_EXITED: u32 = 1;
const CLD_KILLED: u32 = 2;

impl World {
    /// A `siginfo_t` filled with 0xAA, so untouched bytes show.
    fn info_buf(&mut self, tid: Id) -> u64 {
        let info = self.scratch(tid, 4096);
        self.poke(tid, info, &[0xAA; 128]);
        info
    }

    /// (si_signo, si_errno, si_code, si_pid, si_uid, si_status).
    fn info(&mut self, tid: Id, info: u64) -> [u32; 6] {
        let b = self.peek(tid, info, 128);
        assert_eq!(&b[12..16], &[0xAA; 4], "the padding is never written");
        assert!(b[28..].iter().all(|&x| x == 0xAA), "nothing past si_status is written");
        [g32(&b, 0), g32(&b, 4), g32(&b, 8), g32(&b, 16), g32(&b, 20), g32(&b, 24)]
    }
}

#[test]
fn waitid_reports_exited_and_killed_children_and_reaps_them() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let child = w.call(pid, nr::FORK, &[]) as Id;
    w.exit(child, 0x1ff);
    let info = w.info_buf(pid);
    assert_eq!(w.call(pid, nr::WAITID, &[P_PID, child as u64, info, WEXITED, 0]), 0, "0, not the pid");
    assert_eq!(w.info(pid, info), [17, 0, CLD_EXITED, child as u32, 0, 0xff], "SIGCHLD, CLD_EXITED, status & 0xff");
    assert_eq!(w.call(pid, nr::WAITID, &[P_PID, child as u64, info, WEXITED, 0]), -ECHILD, "reaped");

    // Killed by a signal: CLD_KILLED with the signal number.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(pid, nr::KILL, &[child as u64, 9]), 0);
    assert_eq!(w.sys(child, nr::GETPID, &[]), Out::Exit);
    let info = w.info_buf(pid);
    assert_eq!(w.call(pid, nr::WAITID, &[P_ALL, 0, info, WEXITED | WALL, 0]), 0);
    assert_eq!(w.info(pid, info), [17, 0, CLD_KILLED, child as u32, 0, 9]);

    // A NULL infop is allowed (the child is still reaped).
    let child = w.call(pid, nr::FORK, &[]) as Id;
    w.exit(child, 0);
    assert_eq!(w.call(pid, nr::WAITID, &[P_ALL, 0, 0, WEXITED, 0]), 0);
    assert_eq!(w.call(pid, nr::WAITID, &[P_ALL, 0, 0, WEXITED, 0]), -ECHILD);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn waitid_wnowait_leaves_the_zombie_and_wnohang_answers_zeroed() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let child = w.call(pid, nr::FORK, &[]) as Id;
    // Nothing has exited: WNOHANG answers 0 with the fields zeroed.
    let info = w.info_buf(pid);
    assert_eq!(w.call(pid, nr::WAITID, &[P_PID, child as u64, info, WEXITED | WNOHANG, 0]), 0);
    assert_eq!(w.info(pid, info), [0; 6], "si_signo and si_pid 0: nobody");
    w.exit(child, 5);
    for _ in 0..2 {
        let info = w.info_buf(pid);
        assert_eq!(w.call(pid, nr::WAITID, &[P_PID, child as u64, info, WEXITED | WNOWAIT, 0]), 0);
        assert_eq!(w.info(pid, info), [17, 0, CLD_EXITED, child as u32, 0, 5], "WNOWAIT: reported again");
    }
    // WSTOPPED / WCONTINUED alone never match an exited child (there is no
    // job control): WNOHANG says nobody, without it the call blocks.
    let info = w.info_buf(pid);
    assert_eq!(w.call(pid, nr::WAITID, &[P_ALL, 0, info, WSTOPPED | WCONTINUED | WNOHANG, 0]), 0);
    assert_eq!(w.info(pid, info), [0; 6]);
    assert_eq!(w.sys(pid, nr::WAITID, &[P_ALL, 0, info, WSTOPPED, 0]), Out::Blocked(None));
    // wait4 still collects it, with its time added to the parent's.
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::WAIT4, &[child as u64, st, 0, 0]), i64::from(child));
    assert_eq!(w.peek(pid, st, 4), (5i32 << 8).to_le_bytes());
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn waitid_blocks_until_a_child_exits_and_selects_by_group() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let same = w.call(pid, nr::FORK, &[]) as Id;
    let apart = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(apart, nr::SETPGID, &[0, 0]), 0);
    let info = w.info_buf(pid);
    // P_PGID 0: the caller's own group; `apart` is not in it.
    assert_eq!(w.sys(pid, nr::WAITID, &[P_PGID, 0, info, WEXITED, 0]), Out::Blocked(None));
    w.exit(apart, 7);
    if w.take_woken(pid) {
        assert_eq!(w.resume(pid), Out::Blocked(None), "a child of another group does not end the wait");
    }
    w.exit(same, 3);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(0));
    assert_eq!(w.info(pid, info), [17, 0, CLD_EXITED, same as u32, 0, 3]);
    // P_PGID of the other group, with its rusage.
    let info = w.info_buf(pid);
    let ru = w.scratch(pid, 4096);
    w.poke(pid, ru, &[0xAA; 144]);
    assert_eq!(w.call(pid, nr::WAITID, &[P_PGID, apart as u64, info, WEXITED, ru]), 0);
    assert_eq!(w.info(pid, info), [17, 0, CLD_EXITED, apart as u32, 0, 7]);
    assert!(w.peek(pid, ru, 144).iter().all(|&b| b == 0), "rusage written (no CPU time charged here)");
    assert_eq!(w.call(pid, nr::WAITID, &[P_ALL, 0, info, WEXITED, 0]), -ECHILD);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn waitid_refusals() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let info = w.info_buf(pid);
    assert_eq!(w.call(pid, nr::WAITID, &[P_ALL, 0, info, WEXITED, 0]), -ECHILD, "no child at all");
    let child = w.call(pid, nr::FORK, &[]) as Id;
    let c = child as u64;
    for (args, want, what) in [
        ([P_PID, c, info, 0, 0], -EINVAL, "none of WEXITED / WSTOPPED / WCONTINUED"),
        ([P_PID, c, info, WNOHANG, 0], -EINVAL, "WNOHANG alone"),
        ([P_PID, c, info, WEXITED | 0x10, 0], -EINVAL, "an unknown option"),
        ([P_PID, 0, info, WEXITED, 0], -EINVAL, "P_PID 0"),
        ([P_PID, u64::MAX, info, WEXITED, 0], -EINVAL, "P_PID -1"),
        ([P_PGID, u64::MAX, info, WEXITED, 0], -EINVAL, "P_PGID -1"),
        ([4, c, info, WEXITED, 0], -EINVAL, "an unknown id type"),
        ([P_PIDFD, 3, info, WEXITED, 0], -EBADF, "no pidfds"),
        ([P_PID, c + 100, info, WEXITED, 0], -ECHILD, "not a child"),
        ([P_PGID, 4242, info, WEXITED, 0], -ECHILD, "no child in that group"),
    ] {
        assert_eq!(w.call(pid, nr::WAITID, &args), want, "{what}");
    }
    assert_eq!(w.info(pid, info), [0xAAAA_AAAA; 6], "nothing written by a refusal");
    // An unwritable siginfo_t: EFAULT, and the zombie stays to be collected.
    w.exit(child, 1);
    assert_eq!(w.call(pid, nr::WAITID, &[P_PID, c, 0x10, WEXITED, 0]), -EFAULT);
    assert_eq!(w.call(pid, nr::WAITID, &[P_PID, c, info, WEXITED, 0]), 0);
    assert_eq!(w.info(pid, info), [17, 0, CLD_EXITED, child as u32, 0, 1]);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
