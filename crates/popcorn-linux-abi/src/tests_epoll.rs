//! epoll ([`crate::epoll`]): wake-ups on `EPOLL_CTL_ADD` / `MOD`, edge
//! triggering per object kind, `ONESHOT`, `EXCLUSIVE`, and interest keyed by
//! the open file description (issue #22).

use super::*;

const ADD: u64 = 1;
const DEL: u64 = 2;
const MOD: u64 = 3;
const IN: u32 = 0x1;
const PRI: u32 = 0x2;
const OUT: u32 = 0x4;
const ERR: u32 = 0x8;
const HUP: u32 = 0x10;
const RDNORM: u32 = 0x40;
const EXCLUSIVE: u32 = 1 << 28;
const ONESHOT: u32 = 1 << 30;
const ET: u32 = 1 << 31;
const MS: u64 = 1_000_000;

/// `epoll_ctl(ep, op, fd, {events, data})`.
fn ctl(w: &mut World, tid: Id, ep: u64, op: u64, fd: u64, events: u32, data: u64) -> i64 {
    let b = w.scratch(tid, 4096);
    w.poke(tid, b, &[events.to_le_bytes().as_slice(), &data.to_le_bytes()].concat());
    w.call(tid, nr::EPOLL_CTL, &[ep, op, fd, b])
}

/// The events of a completed `epoll_wait` that wrote `n` of them at `out`.
fn events_at(w: &mut World, tid: Id, out: u64, n: i64) -> Vec<(u32, u64)> {
    let b = w.peek(tid, out, n as usize * 12);
    b.chunks(12)
        .map(|e| (u32::from_le_bytes(e[..4].try_into().unwrap()), u64::from_le_bytes(e[4..].try_into().unwrap())))
        .collect()
}

/// `epoll_wait(ep, .., 16, 0)`: what is reported now.
fn poll_now(w: &mut World, tid: Id, ep: u64) -> Vec<(u32, u64)> {
    let out = w.scratch(tid, 4096);
    let n = w.call(tid, nr::EPOLL_WAIT, &[ep, out, 16, 0]);
    assert!(n >= 0, "epoll_wait: {n}");
    events_at(w, tid, out, n)
}

fn pipe(w: &mut World, tid: Id) -> (u64, u64) {
    let fds = w.scratch(tid, 4096);
    assert_eq!(w.call(tid, nr::PIPE2, &[fds, 0]), 0);
    let b = w.peek(tid, fds, 8);
    (u32::from_le_bytes(b[..4].try_into().unwrap()) as u64, u32::from_le_bytes(b[4..].try_into().unwrap()) as u64)
}

fn socketpair(w: &mut World, tid: Id, ty: u64) -> (u64, u64) {
    let sv = w.scratch(tid, 4096);
    assert_eq!(w.call(tid, nr::SOCKETPAIR, &[1, ty, 0, sv]), 0);
    let b = w.peek(tid, sv, 8);
    (u32::from_le_bytes(b[..4].try_into().unwrap()) as u64, u32::from_le_bytes(b[4..].try_into().unwrap()) as u64)
}

fn write_u64(w: &mut World, tid: Id, fd: u64, v: u64) {
    let b = w.scratch(tid, 4096);
    w.poke(tid, b, &v.to_le_bytes());
    assert_eq!(w.call(tid, nr::WRITE, &[fd, b, 8]), 8);
}

fn thread(w: &mut World, pid: Id) -> Id {
    let mem = w.scratch(pid, 2 * 4096);
    w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 2 * 4096, mem, 0, 0]) as Id
}

/// End `pid` and its other thread `t`; nothing may be left, the epoll
/// reverse index included.
fn end(w: &mut World, pid: Id, t: Option<Id>) {
    w.exit(pid, 0);
    if let Some(t) = t {
        assert_eq!(w.sys(t, nr::GETPID, &[]), Out::Exit);
    }
    w.l.reap(pid);
    assert_eq!(w.l.epoll_residue(), 0);
    w.assert_no_leaks();
}

/// The `EPOLLET` sequence for one object: ready -> 1, nothing new -> 0,
/// a new edge while still ready -> 1, then 0 again.
fn edge_sequence(w: &mut World, pid: Id, fd: u64, events: u32, mut edge: impl FnMut(&mut World)) {
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    assert_eq!(ctl(w, pid, ep, ADD, fd, events | ET, 5), 0);
    assert_eq!(poll_now(w, pid, ep), [], "not ready yet");
    edge(w);
    let first = poll_now(w, pid, ep);
    assert_eq!(first.len(), 1, "the first edge");
    assert_eq!(first[0].1, 5);
    assert_eq!(poll_now(w, pid, ep), [], "still ready, no new edge: nothing");
    assert_eq!(poll_now(w, pid, ep), [], "and nothing again");
    edge(w);
    assert_eq!(poll_now(w, pid, ep).len(), 1, "a new edge while still ready");
    assert_eq!(poll_now(w, pid, ep), []);
    // MOD re-arms: the entry reports the level it finds once.
    assert_eq!(ctl(w, pid, ep, MOD, fd, events | ET, 6), 0);
    assert_eq!(poll_now(w, pid, ep), [(first[0].0, 6)]);
    assert_eq!(poll_now(w, pid, ep), []);
    assert_eq!(w.call(pid, nr::CLOSE, &[ep]), 0);
}

#[test]
fn ctl_from_another_thread_wakes_a_blocked_waiter() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let t = thread(&mut w, pid);
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    let out = w.scratch(pid, 4096);
    // ADD of a descriptor that is readable already: it makes no wake-up of
    // its own, the ADD must.
    let efd = w.call(pid, nr::EVENTFD2, &[1, 0]) as u64;
    assert_eq!(w.sys(pid, nr::EPOLL_WAIT, &[ep, out, 8, u64::MAX]), Out::Blocked(None));
    assert_eq!(ctl(&mut w, t, ep, ADD, efd, IN, 1), 0);
    assert!(w.take_woken(pid), "ADD wakes the waiter");
    assert_eq!(w.resume(pid), Out::Val(1));
    assert_eq!(events_at(&mut w, pid, out, 1), [(IN, 1)]);
    // MOD widening the mask to what is ready.
    assert_eq!(ctl(&mut w, t, ep, MOD, efd, PRI, 2), 0);
    assert_eq!(w.sys(pid, nr::EPOLL_WAIT, &[ep, out, 8, u64::MAX]), Out::Blocked(None));
    assert_eq!(ctl(&mut w, t, ep, MOD, efd, PRI | IN, 3), 0);
    assert!(w.take_woken(pid), "MOD wakes the waiter");
    assert_eq!(w.resume(pid), Out::Val(1));
    assert_eq!(events_at(&mut w, pid, out, 1), [(IN, 3)]);
    // ADD of a descriptor that is not ready yet, while blocked: the waiter
    // re-checks and sleeps again, now also on the pipe, whose later write
    // wakes it.
    assert_eq!(ctl(&mut w, t, ep, DEL, efd, 0, 0), 0);
    let (r, wr) = pipe(&mut w, pid);
    assert_eq!(w.sys(pid, nr::EPOLL_WAIT, &[ep, out, 8, u64::MAX]), Out::Blocked(None));
    assert_eq!(ctl(&mut w, t, ep, ADD, r, IN, 4), 0);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Blocked(None), "nothing ready yet");
    assert_eq!(w.write_str(t, wr as i64, b"x"), 1);
    assert!(w.take_woken(pid), "the write reaches the waiter through the new entry");
    assert_eq!(w.resume(pid), Out::Val(1));
    assert_eq!(events_at(&mut w, pid, out, 1), [(IN, 4)]);
    // DEL wakes no one; a timeout of 0 still answers at once.
    assert_eq!(ctl(&mut w, t, ep, DEL, r, 0, 0), 0);
    assert_eq!(poll_now(&mut w, pid, ep), []);
    end(&mut w, pid, Some(t));
}

#[test]
fn edge_triggered_reports_each_new_edge_once() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // Pipe: every write is an edge, the unread bytes stay.
    let (r, wr) = pipe(&mut w, pid);
    edge_sequence(&mut w, pid, r, IN, |w| assert_eq!(w.write_str(pid, wr as i64, b"ab"), 2));
    // Its write end: a read that frees room is an edge; a write is not.
    let (r2, wr2) = pipe(&mut w, pid);
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    assert_eq!(ctl(&mut w, pid, ep, ADD, wr2, OUT | ET, 9), 0);
    assert_eq!(poll_now(&mut w, pid, ep), [(OUT, 9)]);
    assert_eq!(w.write_str(pid, wr2 as i64, b"cd"), 2);
    assert_eq!(poll_now(&mut w, pid, ep), [], "a write is no write edge");
    let b = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::READ, &[r2, b, 1]), 1);
    assert_eq!(poll_now(&mut w, pid, ep), [(OUT, 9)], "the reader made room");
    assert_eq!(poll_now(&mut w, pid, ep), []);
    // AF_UNIX stream and datagram sockets.
    let (a, s) = socketpair(&mut w, pid, 1);
    edge_sequence(&mut w, pid, s, IN, |w| assert_eq!(w.write_str(pid, a as i64, b"hi"), 2));
    let (a, s) = socketpair(&mut w, pid, 2);
    edge_sequence(&mut w, pid, s, IN, |w| assert_eq!(w.write_str(pid, a as i64, b"dg"), 2));
    // eventfd: every write.
    let efd = w.call(pid, nr::EVENTFD2, &[0, 0]) as u64;
    edge_sequence(&mut w, pid, efd, IN, |w| write_u64(w, pid, efd, 1));
    // timerfd: every expiry, counted from the clock.
    let tfd = w.call(pid, nr::TIMERFD_CREATE, &[1, 0]) as u64;
    let ts = w.scratch(pid, 4096);
    w.poke(
        pid,
        ts,
        &[0u64.to_le_bytes(), (10 * MS).to_le_bytes(), 0u64.to_le_bytes(), (10 * MS).to_le_bytes()].concat(),
    );
    assert_eq!(w.call(pid, nr::TIMERFD_SETTIME, &[tfd, 0, ts, 0]), 0);
    edge_sequence(&mut w, pid, tfd, IN, |w| w.h.now += 10 * MS);
    // Re-setting drops the unread expirations; the next one is still a
    // new edge (the edge count never goes back).
    let ept = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    assert_eq!(ctl(&mut w, pid, ept, ADD, tfd, IN | ET, 11), 0);
    assert_eq!(poll_now(&mut w, pid, ept), [(IN, 11)], "two unread expirations");
    assert_eq!(w.call(pid, nr::TIMERFD_SETTIME, &[tfd, 0, ts, 0]), 0);
    assert_eq!(poll_now(&mut w, pid, ept), [], "nothing due after the reset");
    w.h.now += 10 * MS;
    assert_eq!(poll_now(&mut w, pid, ept), [(IN, 11)], "the first expiry after the reset");
    assert_eq!(w.call(pid, nr::CLOSE, &[ept]), 0);
    // A pty master: the slave's output.
    let m = w.open(pid, "/dev/ptmx", 2) as u64;
    let nb = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::IOCTL, &[m, 0x8004_5430, nb]), 0);
    let n = u32::from_le_bytes(w.peek(pid, nb, 4).try_into().unwrap());
    w.poke(pid, nb, &0u32.to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[m, 0x4004_5431, nb]), 0);
    let s = w.open(pid, &format!("/dev/pts/{n}"), 2 | 0o400) as u64;
    edge_sequence(&mut w, pid, m, IN, |w| assert_eq!(w.write_str(pid, s as i64, b"out"), 3));
    for fd in [r, wr, r2, wr2, ep, efd, tfd, m, s] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    }
    end(&mut w, pid, None);
}

#[test]
fn an_undrained_edge_triggered_waker_lets_the_waiter_sleep() {
    // tokio's waker: an ET eventfd that is never drained. After it reported
    // once, a wait with a timeout sleeps to its deadline instead of spinning,
    // and the next write wakes it.
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let t = thread(&mut w, pid);
    let efd = w.call(pid, nr::EVENTFD2, &[0, 0]) as u64;
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    assert_eq!(ctl(&mut w, pid, ep, ADD, efd, IN | OUT | ET, 0x77), 0);
    assert_eq!(poll_now(&mut w, pid, ep), [(OUT, 0x77)]);
    write_u64(&mut w, t, efd, 1);
    assert_eq!(poll_now(&mut w, pid, ep), [(IN | OUT, 0x77)]);
    let out = w.scratch(pid, 4096);
    let now = w.h.now;
    assert_eq!(w.sys(pid, nr::EPOLL_WAIT, &[ep, out, 8, 1000]), Out::Blocked(Some(now + 1000 * MS)));
    w.h.now += 1000 * MS;
    assert_eq!(w.resume(pid), Out::Val(0), "the timeout, not a spin");
    assert_eq!(w.sys(pid, nr::EPOLL_WAIT, &[ep, out, 8, u64::MAX]), Out::Blocked(None));
    write_u64(&mut w, t, efd, 1);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(1));
    assert_eq!(events_at(&mut w, pid, out, 1), [(IN | OUT, 0x77)]);
    end(&mut w, pid, Some(t));
}

#[test]
fn level_triggered_oneshot_and_two_instances() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let efd = w.call(pid, nr::EVENTFD2, &[1, 0]) as u64;
    // Level-triggered: reported for as long as it is ready.
    let lt = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    assert_eq!(ctl(&mut w, pid, lt, ADD, efd, IN | RDNORM, 1), 0);
    for _ in 0..3 {
        assert_eq!(poll_now(&mut w, pid, lt), [(IN | RDNORM, 1)]);
    }
    // Two edge-triggered instances on one eventfd see the same edges.
    let e1 = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    let e2 = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    assert_eq!(ctl(&mut w, pid, e1, ADD, efd, IN | ET, 10), 0);
    assert_eq!(ctl(&mut w, pid, e2, ADD, efd, IN | ET, 20), 0);
    assert_eq!(poll_now(&mut w, pid, e1), [(IN, 10)]);
    assert_eq!(poll_now(&mut w, pid, e1), []);
    write_u64(&mut w, pid, efd, 1);
    assert_eq!(poll_now(&mut w, pid, e2), [(IN, 20)], "its own first report");
    assert_eq!(poll_now(&mut w, pid, e2), []);
    assert_eq!(poll_now(&mut w, pid, e1), [(IN, 10)], "the write is an edge for e1 too");
    assert_eq!(w.l.epoll_residue(), 3, "one description watched by three instances");
    // ONESHOT: once, then disabled whatever happens, until MOD re-arms.
    let os = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    assert_eq!(ctl(&mut w, pid, os, ADD, efd, IN | ONESHOT, 30), 0);
    assert_eq!(poll_now(&mut w, pid, os), [(IN, 30)]);
    assert_eq!(poll_now(&mut w, pid, os), []);
    write_u64(&mut w, pid, efd, 1);
    assert_eq!(poll_now(&mut w, pid, os), [], "disabled");
    assert_eq!(ctl(&mut w, pid, os, ADD, efd, IN, 0), -EEXIST, "still registered");
    assert_eq!(ctl(&mut w, pid, os, MOD, efd, IN | ONESHOT, 31), 0);
    assert_eq!(poll_now(&mut w, pid, os), [(IN, 31)]);
    // ERR and HUP need no asking.
    let (r, wr) = pipe(&mut w, pid);
    assert_eq!(ctl(&mut w, pid, os, ADD, r, 0, 40), 0);
    assert_eq!(poll_now(&mut w, pid, os), []);
    assert_eq!(w.call(pid, nr::CLOSE, &[wr]), 0);
    assert_eq!(poll_now(&mut w, pid, os), [(HUP, 40)]);
    let (r2, wr2) = pipe(&mut w, pid);
    assert_eq!(ctl(&mut w, pid, os, ADD, wr2, 0, 41), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[r2]), 0);
    assert_eq!(poll_now(&mut w, pid, os), [(HUP, 40), (ERR, 41)], "level-triggered: the HUP stays");
    end(&mut w, pid, None);
}

#[test]
fn exclusive_is_checked_as_on_linux() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let efd = w.call(pid, nr::EVENTFD2, &[1, 0]) as u64;
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    let inner = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    assert_eq!(ctl(&mut w, pid, ep, ADD, efd, IN | EXCLUSIVE | ONESHOT, 0), -EINVAL, "ONESHOT is not allowed with it");
    assert_eq!(ctl(&mut w, pid, ep, ADD, efd, IN | PRI | EXCLUSIVE, 0), -EINVAL, "nor PRI");
    assert_eq!(ctl(&mut w, pid, ep, ADD, inner, IN | EXCLUSIVE, 0), -EINVAL, "nor an epoll target");
    assert_eq!(ctl(&mut w, pid, ep, ADD, efd, IN | ET | EXCLUSIVE, 1), 0);
    assert_eq!(poll_now(&mut w, pid, ep), [(IN, 1)]);
    assert_eq!(ctl(&mut w, pid, ep, MOD, efd, IN | EXCLUSIVE, 2), -EINVAL, "never on MOD");
    assert_eq!(ctl(&mut w, pid, ep, MOD, efd, IN, 2), -EINVAL, "nor of an exclusive entry");
    assert_eq!(ctl(&mut w, pid, ep, 4, efd, IN, 2), -EINVAL, "unknown op");
    assert_eq!(ctl(&mut w, pid, ep, DEL, efd, 0, 0), 0);
    // A nested epoll is accepted and never reported (its readiness is 0).
    assert_eq!(ctl(&mut w, pid, ep, ADD, inner, IN, 3), 0);
    assert_eq!(poll_now(&mut w, pid, ep), []);
    assert_eq!(ctl(&mut w, pid, efd, ADD, inner, IN, 3), -EINVAL, "not an epoll");
    end(&mut w, pid, None);
}

#[test]
fn interest_belongs_to_the_open_file_description() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    // close() without DEL: the entry goes with the description, so the
    // number reused for another description adds without EEXIST.
    let (r, wr) = pipe(&mut w, pid);
    assert_eq!(ctl(&mut w, pid, ep, ADD, r, IN, 1), 0);
    assert_eq!(w.l.epoll_residue(), 1);
    assert_eq!(w.call(pid, nr::CLOSE, &[r]), 0);
    assert_eq!(w.l.epoll_residue(), 0, "the last close drops the interest");
    let efd = w.call(pid, nr::EVENTFD2, &[1, 0]) as u64;
    assert_eq!(efd, r, "the lowest free number again");
    assert_eq!(ctl(&mut w, pid, ep, ADD, efd, IN, 2), 0, "no stale EEXIST");
    assert_eq!(poll_now(&mut w, pid, ep), [(IN, 2)]);
    assert_eq!(w.call(pid, nr::CLOSE, &[efd]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[wr]), 0);
    // A dup keeps the description, and so the entry, alive: it still
    // reports under the closed number's data, as on Linux; the closed
    // number itself is EBADF.
    let (r, wr) = pipe(&mut w, pid);
    assert_eq!(ctl(&mut w, pid, ep, ADD, r, IN, 7), 0);
    let d = w.call(pid, nr::DUP, &[r]) as u64;
    assert_eq!(w.call(pid, nr::CLOSE, &[r]), 0);
    assert_eq!(w.write_str(pid, wr as i64, b"x"), 1);
    assert_eq!(poll_now(&mut w, pid, ep), [(IN, 7)]);
    assert_eq!(ctl(&mut w, pid, ep, DEL, r, 0, 0), -EBADF);
    // The dup's number names the description too, as a separate entry.
    assert_eq!(ctl(&mut w, pid, ep, ADD, d, IN, 8), 0);
    assert_eq!(poll_now(&mut w, pid, ep).len(), 2);
    assert_eq!(w.l.epoll_residue(), 1, "one description, one instance");
    assert_eq!(ctl(&mut w, pid, ep, DEL, d, 0, 0), 0);
    assert_eq!(w.l.epoll_residue(), 1, "the closed number's entry still watches it");
    // A fork's copy keeps it alive as well; the child's exit lets it go.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(pid, nr::CLOSE, &[d]), 0);
    assert_eq!(poll_now(&mut w, pid, ep), [(IN, 7)], "the child holds the description");
    w.exit(child, 0);
    assert!(w.call(pid, nr::WAIT4, &[u64::MAX, 0, 0, 0]) > 0);
    assert_eq!(poll_now(&mut w, pid, ep), []);
    assert_eq!(w.l.epoll_residue(), 0);
    // Closing the epoll itself: the index forgets it, and a thread blocked
    // in it re-checks and gets EBADF.
    let efd = w.call(pid, nr::EVENTFD2, &[0, 0]) as u64;
    assert_eq!(ctl(&mut w, pid, ep, ADD, efd, IN, 9), 0);
    let t = thread(&mut w, pid);
    let out = w.scratch(t, 4096);
    assert_eq!(w.sys(t, nr::EPOLL_WAIT, &[ep, out, 8, u64::MAX]), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::CLOSE, &[ep]), 0);
    assert_eq!(w.l.epoll_residue(), 0);
    assert!(w.take_woken(t));
    assert_eq!(w.resume(t), Out::Val(-EBADF));
    end(&mut w, pid, Some(t));
}
