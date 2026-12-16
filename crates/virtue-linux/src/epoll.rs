//! epoll instances: `epoll_create1`, `epoll_ctl`, `epoll_wait` /
//! `epoll_pwait`, as Linux runs them.
//!
//! * **Interest** is keyed by (descriptor number, open file description),
//!   as Linux keys it by (fd, `struct file`): a `dup` of a watched
//!   descriptor keeps reporting after the watched number is closed, and
//!   the interest goes away only with the description's *last* close
//!   ([`Linux::epolls`] is the reverse index `put_file` follows). Adding a
//!   reused number for another description is no `EEXIST`.
//! * **Wake-ups:** a blocked `epoll_wait` waits on every watched object
//!   *and* on the instance itself, so an `EPOLL_CTL_ADD` / `MOD` from
//!   another thread re-runs it at once (an object that is ready already
//!   produces no new wake-up of its own).
//! * **`EPOLLET`:** an entry remembers the object's read / write edge
//!   counters ([`crate::waitq::Waitq`]) when it last reported, and is
//!   reported again only when a counter of a direction that is ready has
//!   moved: every new write is an edge, a readable object that nobody
//!   writes to stays quiet. `ADD` and `MOD` re-arm it.
//! * `EPOLLERR` / `EPOLLHUP` are always watched (ORed in at `ADD` / `MOD`);
//!   `EPOLLONESHOT` disables an entry after it fired (only its flag bits
//!   stay) until `MOD` re-arms it. `EPOLLEXCLUSIVE` is accepted on `ADD`
//!   with Linux's checks (every waiter is woken: allowed, exclusivity only
//!   saves wake-ups) and refused with `EINVAL` by `MOD`, as is a `MOD` of an
//!   entry added with it. `EPOLLWAKEUP` is dropped (no suspend here).
//! * A nested epoll's readiness is 0 (never reported), and an epoll cannot
//!   watch itself (`EINVAL`).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::errno::*;
use crate::files::ev;
use crate::linux::{Host, Id, Linux, Obj, Pending, Ret, SysResult, Wait};
use crate::mm::UserSpace;
use crate::vfs::Dev;
use crate::waitq::Waitq;

/// `EPOLL_CTL_ADD`.
const ADD: u32 = 1;
/// `EPOLL_CTL_DEL`.
const DEL: u32 = 2;
/// `EPOLL_CTL_MOD`.
const MOD: u32 = 3;

const RDNORM: u32 = 0x40;
const WRNORM: u32 = 0x100;
const WRBAND: u32 = 0x200;
const EXCLUSIVE: u32 = 1 << 28;
const WAKEUP: u32 = 1 << 29;
/// Flag bits that are not readiness (what a fired `ONESHOT` keeps).
const PRIVATE: u32 = ev::ET | ev::ONESHOT | EXCLUSIVE | WAKEUP;
/// What `EPOLLEXCLUSIVE` may come with.
const EXCLUSIVE_OK: u32 = ev::IN | ev::OUT | ev::ERR | ev::HUP | WAKEUP | ev::ET | EXCLUSIVE;
/// Readiness that belongs to the write direction (`ERR` to both).
const WRITE_BITS: u32 = ev::OUT | WRNORM | WRBAND | ev::ERR;
/// Size of a packed `struct epoll_event`.
const EVENT: usize = 12;

/// One watched (descriptor, description).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Entry {
    /// Requested events, `ERR | HUP` included, plus the flag bits.
    pub events: u32,
    pub data: u64,
    /// `EPOLLET`: the (read, write) edges when it last reported; `None`
    /// when (re-)armed.
    seen: Option<(u64, u64)>,
}

/// The state of one epoll description.
#[derive(Debug, Default)]
pub(crate) struct EpollSet {
    /// (descriptor, open file description) -> entry.
    pub(crate) interest: BTreeMap<(i32, u64), Entry>,
    /// Threads blocked in `epoll_wait` on it (woken by `ADD` / `MOD`).
    wq: Waitq,
}

impl EpollSet {
    pub(crate) fn wait(&mut self, tid: Id) {
        self.wq.wait(tid);
    }
}

impl<S: UserSpace> Linux<S> {
    /// Read and write edge counters of an open description (`EPOLLET`).
    /// Objects that never wake anyone (regular files, `/dev/null`) have
    /// none: such an entry reports once.
    pub(crate) fn edges(&self, file: u64) -> (u64, u64) {
        let Some(f) = self.files.get(&file) else { return (0, 0) };
        match &f.obj {
            Obj::PipeR(p) | Obj::PipeW(p) => self.pipes.get(p).map_or((0, 0), |p| p.wq.seq()),
            Obj::Unix(s) => self.sock_edges(*s),
            Obj::EventFd(c) => c.wq.seq(),
            Obj::TimerFd(t) => t.edges(self.now),
            Obj::Dev(Dev::Console, _) => self.input.tty.wq.seq(),
            Obj::Ptm(n) => self.pty_edges((*n, true)),
            Obj::Pts(n) => self.pty_edges((*n, false)),
            Obj::Input(r) => r.wq.seq(),
            Obj::NetLane(l) => self.netlane_edges(*l),
            Obj::BusNode(d) => self.bus_node_edges(*d),
            Obj::InetDev(_) => self.inet_dev_edges(),
            // A record more: a read edge.
            Obj::Kmsg => (self.klog.1, 0),
            Obj::Drm { events, .. } => (events.edges(self.now), 0),
            _ => (0, 0),
        }
    }

    pub(crate) fn epoll_ctl(&mut self, tid: Id, pid: Id, epfd: i32, op: u32, fd: i32, event: u64) -> SysResult {
        let ev = if op == DEL {
            None
        } else {
            let mut b = [0u8; EVENT];
            self.mm(tid)?.copy_in(event, &mut b)?;
            let events = u32::from_le_bytes(b[..4].try_into().expect("4")) & !WAKEUP;
            Some((events, u64::from_le_bytes(b[4..].try_into().expect("8"))))
        };
        let ep = self.fd(pid, epfd)?;
        let file = self.fd(pid, fd)?;
        if !matches!(self.files.get(&ep).map(|f| &f.obj), Some(Obj::Epoll { .. })) {
            return Err(EINVAL);
        }
        let target_epoll = matches!(self.files.get(&file).map(|f| &f.obj), Some(Obj::Epoll { .. }));
        if let Some((events, _)) = ev
            && events & EXCLUSIVE != 0
            && (op == MOD || op == ADD && (target_epoll || events & !EXCLUSIVE_OK != 0))
        {
            return Err(EINVAL);
        }
        if ep == file {
            return Err(EINVAL);
        }
        let Some(Obj::Epoll { set }) = self.files.get_mut(&ep).map(|f| &mut f.obj) else { unreachable!("checked") };
        let key = (fd, file);
        match (op, ev) {
            (ADD, Some((events, data))) => {
                if set.interest.contains_key(&key) {
                    return Err(EEXIST);
                }
                set.interest.insert(key, Entry { events: events | ev::ERR | ev::HUP, data, seen: None });
                let w = set.wq.wake(crate::waitq::Edge::None);
                self.epolls.entry(file).or_default().insert(ep);
                self.wake_all(w);
            }
            (MOD, Some((events, data))) => {
                let e = set.interest.get_mut(&key).ok_or(ENOENT)?;
                if e.events & EXCLUSIVE != 0 {
                    return Err(EINVAL);
                }
                *e = Entry { events: events | ev::ERR | ev::HUP, data, seen: None };
                let w = set.wq.wake(crate::waitq::Edge::None);
                self.wake_all(w);
            }
            (DEL, None) => {
                set.interest.remove(&key).ok_or(ENOENT)?;
                let still = set.interest.keys().any(|k| k.1 == file);
                if !still {
                    self.unwatch(ep, file);
                }
            }
            _ => return Err(EINVAL),
        }
        Ok(Ret::Val(0))
    }

    fn unwatch(&mut self, ep: u64, file: u64) {
        if let Some(eps) = self.epolls.get_mut(&file) {
            eps.remove(&ep);
            if eps.is_empty() {
                self.epolls.remove(&file);
            }
        }
    }

    /// The last close of description `id` (already out of `files`): every
    /// epoll forgets its entries for it, and if it was an epoll itself, the
    /// reverse index forgets it and its waiters re-check (`EBADF`).
    pub(crate) fn epoll_closed(&mut self, id: u64, obj: &mut Obj) {
        if let Some(eps) = self.epolls.remove(&id) {
            for ep in eps {
                if let Some(Obj::Epoll { set }) = self.files.get_mut(&ep).map(|f| &mut f.obj) {
                    set.interest.retain(|k, _| k.1 != id);
                }
            }
        }
        if let Obj::Epoll { set } = obj {
            let watched: Vec<u64> = set.interest.keys().map(|k| k.1).collect();
            for file in watched {
                self.unwatch(id, file);
            }
            let w = core::mem::take(&mut set.wq).into_waiters();
            self.wake_all(w);
        }
    }

    /// (watched description, epoll) pairs left: 0 once every process is
    /// gone (leak accounting).
    pub fn epoll_residue(&self) -> usize {
        self.epolls.values().map(|e| e.len()).sum()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn epoll_wait<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        n: u64,
        epfd: i32,
        events: u64,
        max: i32,
        timeout: Option<u64>,
        pending: Option<Pending>,
    ) -> SysResult {
        if max <= 0 || max > 4096 {
            return Err(EINVAL);
        }
        let pid = self.pid_of(tid)?;
        let ep = self.fd(pid, epfd)?;
        let Some(Obj::Epoll { set }) = self.files.get(&ep).map(|f| &f.obj) else { return Err(EINVAL) };
        let entries: Vec<((i32, u64), Entry)> = set.interest.iter().map(|(&k, &e)| (k, e)).collect();
        let mut out = Vec::new();
        // Entries reported: their new edge marks (`ET`) or disarming
        // (`ONESHOT`), applied once the events reached the caller.
        let mut fired = Vec::new();
        let mut files = Vec::new();
        for (key, e) in entries {
            let want = e.events & !PRIVATE;
            if want == 0 {
                continue; // a fired ONESHOT
            }
            files.push(key.1);
            let mut raw = self.readiness(key.1);
            if raw & ev::NVAL != 0 {
                continue;
            }
            // As Linux's poll methods: IN comes with RDNORM, OUT with WRNORM.
            if raw & ev::IN != 0 {
                raw |= RDNORM;
            }
            if raw & ev::OUT != 0 {
                raw |= WRNORM;
            }
            let r = raw & want;
            if r == 0 {
                continue;
            }
            let mut seen = None;
            if e.events & ev::ET != 0 {
                let now = self.edges(key.1);
                if let Some((rs, ws)) = e.seen {
                    let read = r & (!WRITE_BITS | ev::ERR) != 0;
                    let write = r & WRITE_BITS != 0;
                    if !(read && now.0 != rs || write && now.1 != ws) {
                        continue;
                    }
                }
                seen = Some(now);
            }
            if out.len() < max as usize * EVENT {
                out.extend_from_slice(&r.to_le_bytes());
                out.extend_from_slice(&e.data.to_le_bytes());
                fired.push((key, seen));
            }
        }
        let deadline = pending.and_then(|p| p.deadline).or_else(|| timeout.map(|t| host.now_ns().saturating_add(t)));
        if !out.is_empty() || timeout == Some(0) || deadline.is_some_and(|d| host.now_ns() >= d) {
            self.mm(tid)?.copy_out(events, &out)?;
            if let Some(Obj::Epoll { set }) = self.files.get_mut(&ep).map(|f| &mut f.obj) {
                for (key, seen) in fired {
                    if let Some(e) = set.interest.get_mut(&key) {
                        if seen.is_some() {
                            e.seen = seen;
                        }
                        if e.events & ev::ONESHOT != 0 {
                            e.events &= PRIVATE;
                        }
                    }
                }
            }
            return Ok(Ret::Val((out.len() / EVENT) as i64));
        }
        files.push(ep);
        self.wait_on(tid, &files);
        Ok(Ret::Block(Pending { nr: n, deadline: self.wake_at(deadline, &files), wait: Wait::Other }))
    }
}
