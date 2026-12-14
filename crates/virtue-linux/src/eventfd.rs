//! `eventfd` and `timerfd`: readiness from a file descriptor.
//!
//! * `eventfd2(initval, flags)` / `eventfd(initval)`: a 64-bit counter
//!   ([`Counter`]). A read of at least 8 bytes returns the counter and
//!   resets it (`EFD_SEMAPHORE`: returns 1 and decrements it); at 0 it
//!   blocks, or fails with `EAGAIN` under `O_NONBLOCK`. A write of at least
//!   8 bytes adds its first 8; `u64::MAX` is `EINVAL`, an add that would
//!   pass [`COUNTER_MAX`] blocks (or `EAGAIN`). `EPOLLIN` while the counter
//!   is above 0, `EPOLLOUT` while 1 can still be added. Reads and writes
//!   wake the other side's waiters.
//! * `timerfd_create(clock, flags)` / `timerfd_settime` / `timerfd_gettime`
//!   ([`Timer`]): `CLOCK_REALTIME`, `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME`
//!   (the same as monotonic here), one-shot or periodic, relative or
//!   `TFD_TIMER_ABSTIME`. Nothing runs when a timer expires: expirations
//!   are counted *on demand* from the personality's clock ([`Linux::now`],
//!   set at every system call), so a timer costs no kernel timer. A blocked
//!   read, `poll` or `epoll_wait` sleeps until the next expiry (the
//!   scheduler's deadline). `TFD_TIMER_CANCEL_ON_SET` is refused
//!   (`EINVAL`): Aetherion's realtime clock is never set.
//!
//! Both are ordinary open file descriptions: shared by `dup` and `fork`,
//! closed on `exec` with their `CLOEXEC` flag, `O_NONBLOCK` toggled by
//! `fcntl`, shown as `anon_inode:[eventfd]` / `anon_inode:[timerfd]` in
//! `/proc/<pid>/fd`. A checkpoint refuses them (`EOPNOTSUPP`).

use crate::waitq::{Edge, Waitq};

use crate::errno::*;
use crate::files::ev;
use crate::files::o;
use crate::linux::{Host, Id, Linux, Obj, Ret, SysResult};
use crate::mm::UserSpace;

/// The largest value an eventfd counter holds.
pub(crate) const COUNTER_MAX: u64 = u64::MAX - 1;

/// `EFD_SEMAPHORE`.
const EFD_SEMAPHORE: u32 = 1;
/// `TFD_TIMER_ABSTIME`.
const TFD_TIMER_ABSTIME: u64 = 1;

/// Clocks a timer may use.
const CLOCK_REALTIME: u32 = 0;
const CLOCK_MONOTONIC: u32 = 1;
const CLOCK_BOOTTIME: u32 = 7;

/// An eventfd.
#[derive(Debug, Default)]
pub(crate) struct Counter {
    pub count: u64,
    pub semaphore: bool,
    /// Threads blocked reading or writing (and pollers); a write is a read
    /// edge, a read a write edge.
    pub wq: Waitq,
}

impl Counter {
    pub(crate) fn readiness(&self) -> u32 {
        (if self.count > 0 { ev::IN } else { 0 }) | (if self.count < COUNTER_MAX { ev::OUT } else { 0 })
    }
}

/// A timerfd: armed while `next` is set (monotonic nanoseconds).
#[derive(Debug, Default)]
pub(crate) struct Timer {
    pub clock: u32,
    /// The first expiry not yet read.
    pub next: Option<u64>,
    /// The period (0: one-shot).
    pub interval: u64,
    /// Threads blocked reading (and pollers): woken when the timer is set.
    pub wq: Waitq,
    /// Expirations read since the timer was created (with the ones due
    /// now, its read edges: an expiry needs no wake-up to be an edge).
    pub fired: u64,
}

impl Timer {
    /// Expirations at `now` that have not been read.
    pub(crate) fn due(&self, now: u64) -> u64 {
        match self.next {
            // One-shot: 1; periodic: one per whole period since the first.
            Some(n) if now >= n => (now - n).checked_div(self.interval).map_or(1, |k| k.saturating_add(1)),
            _ => 0,
        }
    }

    /// Read them: the count, and the timer moves past `now`.
    fn consume(&mut self, now: u64) -> u64 {
        let k = self.due(now);
        self.fired = self.fired.wrapping_add(k);
        if k > 0 {
            self.next = match self.next {
                Some(n) if self.interval > 0 => n.checked_add(k.saturating_mul(self.interval)),
                _ => None,
            };
        }
        k
    }

    /// `(it_interval, it_value)` as `timerfd_gettime` reports them at `now`:
    /// the time to the next expiry (0 when disarmed or a one-shot fired).
    pub(crate) fn current(&self, now: u64) -> (u64, u64) {
        let Some(n) = self.next else { return (self.interval, 0) };
        let k = self.due(now);
        let upcoming = if k == 0 {
            Some(n)
        } else if self.interval > 0 {
            n.checked_add(k.saturating_mul(self.interval))
        } else {
            None
        };
        (self.interval, upcoming.map_or(0, |u| u.saturating_sub(now)))
    }

    pub(crate) fn readiness(&self, now: u64) -> u32 {
        if self.due(now) > 0 { ev::IN } else { 0 }
    }

    /// Read and write edges at `now`: every expiry is a read edge.
    pub(crate) fn edges(&self, now: u64) -> (u64, u64) {
        let (r, w) = self.wq.seq();
        (r.wrapping_add(self.fired).wrapping_add(self.due(now)), w)
    }

    /// The next expiry after `now` (a poller's deadline: an expiry that is
    /// due already is reported, or was, by an edge-triggered entry).
    pub(crate) fn next_after(&self, now: u64) -> Option<u64> {
        let n = self.next?;
        if n > now {
            return Some(n);
        }
        if self.interval == 0 {
            return None;
        }
        n.checked_add(self.due(now).saturating_mul(self.interval))
    }
}

fn itimerspec(interval: u64, value: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&crate::syscalls::ts_bytes(interval));
    b[16..].copy_from_slice(&crate::syscalls::ts_bytes(value));
    b
}

impl<S: UserSpace> Linux<S> {
    /// `eventfd2(initval, flags)` (`eventfd` is flags 0).
    pub(crate) fn eventfd<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, init: u32, flags: u32) -> SysResult {
        if flags & !(o::CLOEXEC | o::NONBLOCK | EFD_SEMAPHORE) != 0 {
            return Err(EINVAL);
        }
        let c = Counter { count: u64::from(init), semaphore: flags & EFD_SEMAPHORE != 0, wq: Waitq::default() };
        let file = self.new_file(Obj::EventFd(c), o::RDWR | (flags & o::NONBLOCK));
        let fd = self.install_new(host, pid, file, flags & o::CLOEXEC != 0)?;
        Ok(Ret::Val(i64::from(fd)))
    }

    /// `timerfd_create(clockid, flags)`.
    pub(crate) fn timerfd_create<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        clock: u32,
        flags: u32,
    ) -> SysResult {
        if !matches!(clock, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME)
            || flags & !(o::CLOEXEC | o::NONBLOCK) != 0
        {
            return Err(EINVAL);
        }
        let t = Timer { clock, ..Timer::default() };
        let file = self.new_file(Obj::TimerFd(t), o::RDWR | (flags & o::NONBLOCK));
        let fd = self.install_new(host, pid, file, flags & o::CLOEXEC != 0)?;
        Ok(Ret::Val(i64::from(fd)))
    }

    fn timer_file(&self, pid: Id, fd: i32) -> Result<u64, Errno> {
        let id = self.fd(pid, fd)?;
        match self.files.get(&id).map(|f| &f.obj) {
            Some(Obj::TimerFd(_)) => Ok(id),
            Some(_) => Err(EINVAL),
            None => Err(EBADF),
        }
    }

    fn timer_mut(&mut self, id: u64) -> Result<&mut Timer, Errno> {
        match self.files.get_mut(&id).map(|f| &mut f.obj) {
            Some(Obj::TimerFd(t)) => Ok(t),
            _ => Err(EBADF),
        }
    }

    /// `timerfd_settime(fd, flags, new, old)`.
    pub(crate) fn timerfd_settime<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        fd: i32,
        flags: u64,
        new: u64,
        old: u64,
    ) -> SysResult {
        let pid = self.pid_of(tid)?;
        let id = self.timer_file(pid, fd)?;
        if flags & !TFD_TIMER_ABSTIME != 0 {
            return Err(EINVAL);
        }
        let mut b = [0u8; 32];
        self.mm(tid)?.copy_in(new, &mut b)?;
        let interval = crate::syscalls::timespec(b[..16].try_into().expect("16"))?;
        let value = crate::syscalls::timespec(b[16..].try_into().expect("16"))?;
        let now = self.now;
        let (clock, cur) = {
            let t = self.timer_mut(id)?;
            (t.clock, t.current(now))
        };
        if old != 0 {
            self.mm(tid)?.copy_out(old, &itimerspec(cur.0, cur.1))?;
        }
        let next = if value == 0 {
            None
        } else if flags & TFD_TIMER_ABSTIME != 0 {
            Some(if clock == CLOCK_REALTIME {
                // A realtime deadline on the monotonic clock (the realtime
                // clock only ever runs with it).
                value.saturating_sub(host.realtime_ns().saturating_sub(host.now_ns()))
            } else {
                value
            })
        } else {
            Some(now.saturating_add(value))
        };
        let t = self.timer_mut(id)?;
        // Expirations the new setting drops still count as edges: the
        // counter `edges` reports must never go back.
        t.fired = t.fired.wrapping_add(t.due(now));
        t.next = next;
        t.interval = if next.is_some() { interval } else { 0 };
        // Setting (or disarming) the timer is a change readers re-check.
        let waiters = t.wq.wake(Edge::Read);
        self.wake_all(waiters);
        Ok(Ret::Val(0))
    }

    /// `timerfd_gettime(fd, cur)`.
    pub(crate) fn timerfd_gettime(&mut self, tid: Id, fd: i32, cur: u64) -> SysResult {
        let pid = self.pid_of(tid)?;
        let id = self.timer_file(pid, fd)?;
        let now = self.now;
        let (interval, value) = self.timer_mut(id)?.current(now);
        self.mm(tid)?.copy_out(cur, &itimerspec(interval, value))?;
        Ok(Ret::Val(0))
    }

    /// `read` of an eventfd or a timerfd (`len`: the buffers' total).
    pub(crate) fn counter_read(
        &mut self,
        tid: Id,
        id: u64,
        iov: &[(u64, usize)],
        len: usize,
        nonblock: bool,
    ) -> Result<Option<usize>, Errno> {
        if len < 8 {
            return Err(EINVAL);
        }
        let now = self.now;
        let val = match self.files.get_mut(&id).map(|f| &mut f.obj) {
            Some(Obj::EventFd(c)) => {
                if c.count == 0 {
                    if nonblock {
                        return Err(EAGAIN);
                    }
                    c.wq.wait(tid);
                    return Ok(None);
                }
                if c.semaphore { 1 } else { c.count }
            }
            Some(Obj::TimerFd(t)) => {
                let k = t.due(now);
                if k == 0 {
                    if nonblock {
                        return Err(EAGAIN);
                    }
                    t.wq.wait(tid);
                    self.block_until = t.next;
                    return Ok(None);
                }
                k
            }
            _ => return Err(EBADF),
        };
        // Copy out first: a fault leaves the counter as it was.
        if self.scatter(tid, iov, &val.to_le_bytes())? != 8 {
            return Err(EFAULT);
        }
        match self.files.get_mut(&id).map(|f| &mut f.obj) {
            Some(Obj::EventFd(c)) => {
                c.count -= val;
                let waiters = c.wq.wake(Edge::Write);
                self.wake_all(waiters);
            }
            Some(Obj::TimerFd(t)) => {
                t.consume(now);
            }
            _ => {}
        }
        Ok(Some(8))
    }

    /// `write` of an eventfd (a timerfd is not writable: `EINVAL`).
    pub(crate) fn counter_write(
        &mut self,
        tid: Id,
        id: u64,
        iov: &[(u64, usize)],
        nonblock: bool,
    ) -> Result<Option<usize>, Errno> {
        if !matches!(self.files.get(&id).map(|f| &f.obj), Some(Obj::EventFd(_))) {
            return Err(EINVAL);
        }
        if iov.iter().fold(0usize, |a, v| a.saturating_add(v.1)) < 8 {
            return Err(EINVAL);
        }
        let data = self.gather(tid, iov, 8)?;
        let Ok(raw) = <[u8; 8]>::try_from(data.as_slice()) else { return Err(EFAULT) };
        let add = u64::from_le_bytes(raw);
        if add == u64::MAX {
            return Err(EINVAL);
        }
        let Some(Obj::EventFd(c)) = self.files.get_mut(&id).map(|f| &mut f.obj) else { return Err(EBADF) };
        if COUNTER_MAX - c.count < add {
            if nonblock {
                return Err(EAGAIN);
            }
            c.wq.wait(tid);
            return Ok(None);
        }
        c.count += add;
        let waiters = c.wq.wake(Edge::Read);
        self.wake_all(waiters);
        Ok(Some(8))
    }
}
