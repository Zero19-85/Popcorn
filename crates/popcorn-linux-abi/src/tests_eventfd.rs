//! `eventfd` and `timerfd` ([`crate::eventfd`]).

use super::*;

const EFD_SEMAPHORE: u64 = 1;
const O_NONBLOCK: u64 = 0o4000;
const MS: u64 = 1_000_000;

fn read_u64(w: &mut World, tid: Id, fd: i64, buf: u64) -> i64 {
    w.call(tid, nr::READ, &[fd as u64, buf, 8])
}

fn write_u64(w: &mut World, tid: Id, fd: i64, v: u64) -> i64 {
    let b = w.scratch(tid, 4096);
    w.poke(tid, b, &v.to_le_bytes());
    w.call(tid, nr::WRITE, &[fd as u64, b, 8])
}

/// `timerfd_settime(fd, flags, {interval, value}, old)`.
fn settime(w: &mut World, tid: Id, fd: i64, flags: u64, interval: u64, value: u64, old: u64) -> i64 {
    let b = w.scratch(tid, 4096);
    let ts = |ns: u64| [(ns / 1_000_000_000).to_le_bytes(), (ns % 1_000_000_000).to_le_bytes()].concat();
    w.poke(tid, b, &[ts(interval), ts(value)].concat());
    w.call(tid, nr::TIMERFD_SETTIME, &[fd as u64, flags, b, old])
}

/// `timerfd_gettime`: (interval, value) in nanoseconds.
fn gettime(w: &mut World, tid: Id, fd: i64) -> (u64, u64) {
    let b = w.scratch(tid, 4096);
    assert_eq!(w.call(tid, nr::TIMERFD_GETTIME, &[fd as u64, b]), 0);
    let v: Vec<u64> = (0..4).map(|i| w.u64_at(tid, b + i * 8)).collect();
    (v[0] * 1_000_000_000 + v[1], v[2] * 1_000_000_000 + v[3])
}

/// End `pid` (exit_group) and its other thread `t`.
fn end_with_thread(w: &mut World, pid: Id, t: Id) {
    w.exit(pid, 0);
    assert_eq!(w.sys(t, nr::GETPID, &[]), Out::Exit, "the thread ends at its next entry");
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn eventfd_counts_blocks_and_wakes_both_sides() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::EVENTFD2, &[0, 0x40]), -EINVAL, "unknown flag");
    // Counter mode: a read takes everything.
    let fd = w.call(pid, nr::EVENTFD2, &[3, O_CLOEXEC]);
    assert!(fd >= 0);
    assert_eq!(w.call(pid, nr::FCNTL, &[fd as u64, 1]), 1, "EFD_CLOEXEC");
    assert_eq!(write_u64(&mut w, pid, fd, 4), 8);
    assert_eq!(read_u64(&mut w, pid, fd, buf), 8);
    assert_eq!(w.u64_at(pid, buf), 7);
    assert_eq!(w.call(pid, nr::READ, &[fd as u64, buf, 7]), -EINVAL, "a buffer under 8 bytes");
    assert_eq!(w.call(pid, nr::WRITE, &[fd as u64, buf, 4]), -EINVAL);
    assert_eq!(w.call(pid, nr::PREAD64, &[fd as u64, buf, 8, 0]), -ESPIPE);
    // Empty: EAGAIN without blocking, through fcntl's O_NONBLOCK.
    assert_eq!(w.call(pid, nr::FCNTL, &[fd as u64, 4, O_NONBLOCK]), 0);
    assert_eq!(read_u64(&mut w, pid, fd, buf), -EAGAIN);
    assert_eq!(w.call(pid, nr::FCNTL, &[fd as u64, 4, 0]), 0);
    // A blocked reader is woken by a write from another thread.
    let mem = w.scratch(pid, 2 * 4096);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 2 * 4096, mem, 0, 0]) as Id;
    let tbuf = w.scratch(t, 4096);
    assert_eq!(w.sys(t, nr::READ, &[fd as u64, tbuf, 8]), Out::Blocked(None));
    assert_eq!(write_u64(&mut w, pid, fd, 2), 8);
    assert!(w.take_woken(t), "the write wakes the reader");
    assert_eq!(w.resume(t), Out::Val(8));
    assert_eq!(w.u64_at(t, tbuf), 2);
    // The overflow limit: u64::MAX is invalid, u64::MAX - 1 fits, one more
    // blocks until a read makes room.
    assert_eq!(write_u64(&mut w, pid, fd, u64::MAX), -EINVAL);
    assert_eq!(write_u64(&mut w, pid, fd, u64::MAX - 1), 8);
    let one = w.scratch(t, 4096);
    w.poke(t, one, &1u64.to_le_bytes());
    assert_eq!(w.sys(t, nr::WRITE, &[fd as u64, one, 8]), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::FCNTL, &[fd as u64, 4, O_NONBLOCK]), 0);
    assert_eq!(write_u64(&mut w, pid, fd, 1), -EAGAIN);
    assert_eq!(read_u64(&mut w, pid, fd, buf), 8);
    assert_eq!(w.u64_at(pid, buf), u64::MAX - 1);
    assert!(w.take_woken(t), "the read wakes the blocked writer");
    assert_eq!(w.resume(t), Out::Val(8));
    assert_eq!(read_u64(&mut w, pid, fd, buf), 8);
    assert_eq!(w.u64_at(pid, buf), 1);
    // Semaphore mode: one at a time; `eventfd` (284) has no flags.
    let sem = w.call(pid, nr::EVENTFD2, &[2, EFD_SEMAPHORE | O_NONBLOCK]);
    for _ in 0..2 {
        assert_eq!(read_u64(&mut w, pid, sem, buf), 8);
        assert_eq!(w.u64_at(pid, buf), 1);
    }
    assert_eq!(read_u64(&mut w, pid, sem, buf), -EAGAIN);
    let plain = w.call(pid, nr::EVENTFD, &[5]);
    assert_eq!(w.call(pid, nr::FCNTL, &[plain as u64, 1]), 0, "no CLOEXEC");
    // The description is shared by dup and fork; /proc shows its kind.
    let dup = w.call(pid, nr::DUP, &[plain as u64]);
    assert_eq!(read_u64(&mut w, pid, dup, buf), 8);
    assert_eq!(w.u64_at(pid, buf), 5);
    assert_eq!(w.call(pid, nr::FCNTL, &[plain as u64, 4, O_NONBLOCK]), 0);
    assert_eq!(read_u64(&mut w, pid, plain, buf), -EAGAIN, "the dup's read emptied the shared counter");
    let path = w.cstr(pid, &format!("/proc/self/fd/{plain}"));
    let lb = w.scratch(pid, 4096);
    let n = w.call(pid, nr::READLINK, &[path, lb, 4096]);
    assert_eq!(w.peek(pid, lb, n as usize), b"anon_inode:[eventfd]");
    let child = w.call(pid, nr::FORK, &[]) as Id;
    let cbuf = w.scratch(child, 4096);
    assert_eq!(write_u64(&mut w, child, plain, 9), 8);
    assert_eq!(read_u64(&mut w, pid, dup, buf), 8);
    assert_eq!(w.u64_at(pid, buf), 9, "the child's write reaches the parent");
    assert_eq!(read_u64(&mut w, child, plain, cbuf), -EAGAIN);
    w.exit(child, 0);
    w.call(pid, nr::WAIT4, &[u64::MAX, 0, 0, 0]);
    end_with_thread(&mut w, pid, t);
}

#[test]
fn eventfd_readiness_in_both_directions() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.call(pid, nr::EVENTFD2, &[0, 0]) as u64;
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    let ev = w.scratch(pid, 4096);
    w.poke(pid, ev, &[(1u32 | 4).to_le_bytes().as_slice(), &7u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 1, fd, ev]), 0);
    let out = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::EPOLL_WAIT, &[ep, out, 8, 0]), 1);
    assert_eq!(u32::from_le_bytes(w.peek(pid, out, 4).try_into().unwrap()), 4, "EPOLLOUT only while empty");
    // Interest in EPOLLIN alone: an empty counter blocks the waiter, a
    // write from another thread wakes it (a tokio-style waker).
    w.poke(pid, ev, &1u32.to_le_bytes());
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 3, fd, ev]), 0);
    let mem = w.scratch(pid, 2 * 4096);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 2 * 4096, mem, 0, 0]) as Id;
    assert_eq!(w.sys(pid, nr::EPOLL_WAIT, &[ep, out, 8, u64::MAX]), Out::Blocked(None));
    assert_eq!(write_u64(&mut w, t, fd as i64, 1), 8);
    assert!(w.take_woken(pid), "the waker's write wakes the epoll waiter");
    assert_eq!(w.resume(pid), Out::Val(1));
    assert_eq!(u32::from_le_bytes(w.peek(pid, out, 4).try_into().unwrap()), 1, "EPOLLIN");
    // A full counter is readable and not writable.
    assert_eq!(write_u64(&mut w, t, fd as i64, u64::MAX - 2), 8);
    let pfd = w.scratch(pid, 4096);
    w.poke(pid, pfd, &[(fd as i32).to_le_bytes().as_slice(), &5u16.to_le_bytes(), &0u16.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::POLL, &[pfd, 1, 0]), 1);
    assert_eq!(u16::from_le_bytes(w.peek(pid, pfd + 6, 2).try_into().unwrap()), 1, "POLLIN, no POLLOUT");
    end_with_thread(&mut w, pid, t);
}

#[test]
fn timerfd_one_shot_periodic_absolute_and_disarm() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::TIMERFD_CREATE, &[3, 0]), -EINVAL, "CLOCK_THREAD_CPUTIME_ID");
    assert_eq!(w.call(pid, nr::TIMERFD_CREATE, &[1, 1]), -EINVAL, "unknown flag");
    let fd = w.call(pid, nr::TIMERFD_CREATE, &[1, O_CLOEXEC]);
    assert!(fd >= 0);
    assert_eq!(gettime(&mut w, pid, fd), (0, 0), "disarmed");
    assert_eq!(settime(&mut w, pid, fd, 2, 0, MS, 0), -EINVAL, "TFD_TIMER_CANCEL_ON_SET");
    let efd = w.call(pid, nr::EVENTFD2, &[0, 0]);
    assert_eq!(settime(&mut w, pid, efd, 0, 0, MS, 0), -EINVAL, "not a timerfd");
    assert_eq!(write_u64(&mut w, pid, fd, 1), -EINVAL, "a timerfd is not writable");
    // One-shot, 5 ms: a read sleeps until the expiry.
    let t0 = w.h.now;
    assert_eq!(settime(&mut w, pid, fd, 0, 0, 5 * MS, 0), 0);
    assert_eq!(gettime(&mut w, pid, fd), (0, 5 * MS));
    assert_eq!(w.sys(pid, nr::READ, &[fd as u64, buf, 8]), Out::Blocked(Some(t0 + 5 * MS)));
    w.h.now = t0 + 5 * MS;
    assert_eq!(w.resume(pid), Out::Val(8));
    assert_eq!(w.u64_at(pid, buf), 1);
    assert_eq!(gettime(&mut w, pid, fd), (0, 0), "a fired one-shot is disarmed");
    assert_eq!(w.call(pid, nr::FCNTL, &[fd as u64, 4, O_NONBLOCK]), 0);
    assert_eq!(read_u64(&mut w, pid, fd, buf), -EAGAIN);
    // Periodic 10 ms: missed periods are counted, the phase is kept.
    let t1 = w.h.now;
    let old = w.scratch(pid, 4096);
    assert_eq!(settime(&mut w, pid, fd, 0, 10 * MS, 10 * MS, old), 0);
    assert_eq!(w.peek(pid, old, 32), vec![0u8; 32], "the old value: disarmed");
    w.h.now = t1 + 100 * MS;
    assert_eq!(read_u64(&mut w, pid, fd, buf), 8);
    assert_eq!(w.u64_at(pid, buf), 10, "ten periods in 100 ms");
    w.h.now = t1 + 125 * MS;
    assert_eq!(gettime(&mut w, pid, fd), (10 * MS, 5 * MS), "the next expiry is at 130 ms");
    assert_eq!(read_u64(&mut w, pid, fd, buf), 8);
    assert_eq!(w.u64_at(pid, buf), 2);
    assert_eq!(read_u64(&mut w, pid, fd, buf), -EAGAIN);
    // Readiness follows the clock: epoll sleeps until the next expiry.
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    let ev = w.scratch(pid, 4096);
    w.poke(pid, ev, &[1u32.to_le_bytes().as_slice(), &3u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 1, fd as u64, ev]), 0);
    let out = w.scratch(pid, 4096);
    assert_eq!(w.sys(pid, nr::EPOLL_WAIT, &[ep, out, 4, u64::MAX]), Out::Blocked(Some(t1 + 130 * MS)));
    w.h.now = t1 + 130 * MS;
    assert_eq!(w.resume(pid), Out::Val(1));
    // Absolute times: a deadline in the past is due at once; the old
    // value reports the periodic timer it replaced.
    assert_eq!(settime(&mut w, pid, fd, 1, 0, t1, old), 0);
    assert_eq!(w.u64_at(pid, old), 0);
    assert_eq!(w.u64_at(pid, old + 8), 10 * MS, "old it_interval");
    assert_eq!(read_u64(&mut w, pid, fd, buf), 8);
    assert_eq!(w.u64_at(pid, buf), 1, "the counter restarted at the new setting");
    let t2 = w.h.now;
    assert_eq!(settime(&mut w, pid, fd, 1, 0, t2 + 7 * MS, 0), 0);
    assert_eq!(gettime(&mut w, pid, fd), (0, 7 * MS));
    // A zero value disarms, whatever the interval.
    assert_eq!(settime(&mut w, pid, fd, 0, MS, 0, 0), 0);
    assert_eq!(gettime(&mut w, pid, fd), (0, 0));
    w.h.now += 50 * MS;
    assert_eq!(read_u64(&mut w, pid, fd, buf), -EAGAIN);
    // CLOCK_REALTIME and CLOCK_BOOTTIME; /proc names the kind.
    let rt = w.call(pid, nr::TIMERFD_CREATE, &[0, O_NONBLOCK]);
    let now = w.h.now;
    assert_eq!(settime(&mut w, pid, rt, 1, 0, now + 2 * MS, 0), 0);
    assert_eq!(gettime(&mut w, pid, rt), (0, 2 * MS), "the test host's realtime clock is its monotonic one");
    assert!(w.call(pid, nr::TIMERFD_CREATE, &[7, 0]) >= 0);
    let path = w.cstr(pid, &format!("/proc/self/fd/{rt}"));
    let lb = w.scratch(pid, 4096);
    let n = w.call(pid, nr::READLINK, &[path, lb, 4096]);
    assert_eq!(w.peek(pid, lb, n as usize), b"anon_inode:[timerfd]");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn a_timer_set_while_a_reader_waits_wakes_it() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.call(pid, nr::TIMERFD_CREATE, &[1, 0]);
    let mem = w.scratch(pid, 2 * 4096);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 2 * 4096, mem, 0, 0]) as Id;
    let tbuf = w.scratch(t, 4096);
    assert_eq!(w.sys(t, nr::READ, &[fd as u64, tbuf, 8]), Out::Blocked(None), "disarmed: no deadline");
    assert_eq!(settime(&mut w, pid, fd, 0, 0, MS, 0), 0);
    assert!(w.take_woken(t), "setting the timer wakes the reader to pick up the deadline");
    let now = w.h.now;
    assert_eq!(w.resume(t), Out::Blocked(Some(now + MS)));
    w.h.now += MS;
    assert_eq!(w.resume(t), Out::Val(8));
    end_with_thread(&mut w, pid, t);
}
