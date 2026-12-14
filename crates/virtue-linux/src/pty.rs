//! Unix98 pseudo-terminals.
//!
//! * `/dev/ptmx` (char 5:2): every open creates a pair (at most
//!   [`MAX_PTYS`]; then `ENOSPC`) and returns its master, locked:
//!   `TIOCGPTN` names its index `N`, `TIOCSPTLCK` (0) unlocks it.
//! * `/dev/pts/N` (char 136:N, listed while pair `N` exists): the slave.
//!   Opening a locked pair or one whose master closed fails with `EIO`.
//!   Without `O_NOCTTY` the opener becomes the session's controlling
//!   terminal if it leads a session that has none (as `TIOCSCTTY` does).
//! * Each slave has its own instance of the console's line discipline
//!   ([`crate::tty`]): termios, canonical editing and echo, `^C` / `^\`
//!   (`ISIG`) to its own foreground group, `^D`, window size. Bytes the master writes
//!   are its typed input; what the slave writes (`\n` as `\r\n` under the
//!   default `OPOST | ONLCR`) and the echo are what the master reads. Each
//!   direction holds [`TTY_BUF`] bytes: a writer to a full side waits (or
//!   gets `EAGAIN` with `O_NONBLOCK`); `poll`/`epoll` report both ends.
//! * Hang-up: once the master closes, slave reads see end of file, slave
//!   writes fail with `EIO` and the pair is no session's controlling
//!   terminal any more. Once every slave description has closed (after one
//!   was opened), master reads fail with `EIO` and `poll` reports `HUP`. The
//!   pair is freed when both sides are closed.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::errno::*;
use crate::files::ev;
use crate::linux::{Host, Id, Linux, Obj};
use crate::mm::UserSpace;
use crate::tty::{TTY_BUF, Term, Tty, Winsize};
use crate::waitq::{Edge, Waitq};

/// Pairs that can exist at once.
pub const MAX_PTYS: u32 = 64;

/// One master/slave pair.
#[derive(Debug)]
pub(crate) struct Pair {
    /// The slave's line discipline (its waiters: slave readers, and slave
    /// writers waiting for room).
    pub(crate) tty: Tty,
    /// Slave output and echo, for the master to read.
    out: VecDeque<u8>,
    /// Master readers, and master writers waiting for room.
    /// Read edges: slave output (and echo); write edges: room in the
    /// slave's input.
    master_wq: Waitq,
    locked: bool,
    /// The master description is open.
    master: bool,
    /// Open slave descriptions.
    slaves: usize,
    /// A slave was opened at least once.
    opened: bool,
    /// The session whose controlling terminal this is (its leader; 0: none).
    pub(crate) session: Id,
}

impl Pair {
    /// Every slave description closed after one was opened.
    fn slave_gone(&self) -> bool {
        self.opened && self.slaves == 0
    }
}

/// All pairs, by index.
#[derive(Debug, Default)]
pub(crate) struct Ptys {
    pub(crate) pairs: BTreeMap<u32, Pair>,
}

impl<S: UserSpace> Linux<S> {
    /// Pairs still allocated (0 once every master and slave is closed).
    pub fn pty_residue(&self) -> usize {
        self.ptys.pairs.len()
    }

    /// Whether slave `n` exists (`/dev/pts/N`).
    pub(crate) fn pts_exists(&self, n: u32) -> bool {
        self.ptys.pairs.contains_key(&n)
    }

    /// Indexes of the pairs (`/dev/pts`).
    pub(crate) fn pts_list(&self) -> Vec<u32> {
        self.ptys.pairs.keys().copied().collect()
    }

    /// `open("/dev/ptmx")`: a new locked pair; its master.
    pub(crate) fn open_ptmx(&mut self) -> Result<Obj, Errno> {
        let n = (0..MAX_PTYS).find(|n| !self.ptys.pairs.contains_key(n)).ok_or(ENOSPC)?;
        let tty = Tty { attached: true, winsize: Winsize { rows: 0, cols: 0, xpixel: 0, ypixel: 0 }, ..Tty::default() };
        let pair = Pair {
            tty,
            out: VecDeque::new(),
            master_wq: Waitq::default(),
            locked: true,
            master: true,
            slaves: 0,
            opened: false,
            session: 0,
        };
        self.ptys.pairs.insert(n, pair);
        Ok(Obj::Ptm(n))
    }

    /// `open("/dev/pts/N")` by process `pid`.
    pub(crate) fn open_pts(&mut self, pid: Id, n: u32, noctty: bool) -> Result<Obj, Errno> {
        let p = self.ptys.pairs.get_mut(&n).ok_or(ENOENT)?;
        if p.locked || !p.master {
            return Err(EIO);
        }
        p.slaves += 1;
        p.opened = true;
        if !noctty {
            self.attach_ctty(pid, Term::Pty(n));
        }
        Ok(Obj::Pts(n))
    }

    /// The last reference to a master or slave description is gone.
    pub(crate) fn pty_closed(&mut self, n: u32, master: bool) {
        let Some(p) = self.ptys.pairs.get_mut(&n) else { return };
        let mut woken: Vec<Id> = Vec::new();
        if master {
            // Hang-up: slave readers see end of file, writers EIO.
            p.master = false;
            p.tty.attached = false;
            woken.extend(p.tty.wq.wake(Edge::Both));
        } else {
            p.slaves -= 1;
            if p.slaves == 0 {
                woken.extend(p.master_wq.wake(Edge::Both));
            }
        }
        let free = !p.master && p.slaves == 0;
        if master {
            self.detach_ctty(n);
        }
        if free {
            self.ptys.pairs.remove(&n);
        }
        self.wake_all(woken);
    }

    /// Wake whoever waits on pair `n`'s master side (`edge`: what changed
    /// for it).
    pub(crate) fn pty_wake_master(&mut self, n: u32, edge: Edge) {
        if let Some(p) = self.ptys.pairs.get_mut(&n) {
            let w = p.master_wq.wake(edge);
            self.wake_all(w);
        }
    }

    fn pty_wake_slave(&mut self, n: u32, edge: Edge) {
        if let Some(p) = self.ptys.pairs.get_mut(&n) {
            let w = p.tty.wq.wake(edge);
            self.wake_all(w);
        }
    }

    /// Read and write edges of a master or slave description (`EPOLLET`).
    pub(crate) fn pty_edges(&self, (n, master): (u32, bool)) -> (u64, u64) {
        self.ptys.pairs.get(&n).map_or((0, 0), |p| if master { p.master_wq.seq() } else { p.tty.wq.seq() })
    }

    /// Read from a master (slave output and echo) or a slave (its input).
    /// `Ok(None)`: would block (waiter registered).
    pub(crate) fn pty_read(
        &mut self,
        tid: Id,
        (n, master): (u32, bool),
        iov: &[(u64, usize)],
        nonblock: bool,
    ) -> Result<Option<usize>, Errno> {
        if !master {
            return self.term_read(tid, Term::Pty(n), iov, nonblock);
        }
        let room = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1));
        let p = self.ptys.pairs.get_mut(&n).ok_or(EIO)?;
        if room == 0 {
            return Ok(Some(0));
        }
        if p.out.is_empty() {
            if p.slave_gone() {
                return Err(EIO);
            }
            if nonblock {
                return Err(EAGAIN);
            }
            p.master_wq.wait(tid);
            return Ok(None);
        }
        let data: Vec<u8> = p.out.iter().take(room).copied().collect();
        let k = self.scatter(tid, iov, &data)?;
        if let Some(p) = self.ptys.pairs.get_mut(&n) {
            p.out.drain(..k);
        }
        // Room for the slave's writers.
        self.pty_wake_slave(n, Edge::Write);
        Ok(Some(k))
    }

    /// Write to a master (typed input for the slave) or a slave (output for
    /// the master). `Ok(None)`: would block (waiter registered).
    pub(crate) fn pty_write<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        (n, master): (u32, bool),
        iov: &[(u64, usize)],
        len: usize,
        nonblock: bool,
    ) -> Result<Option<usize>, Errno> {
        let p = self.ptys.pairs.get_mut(&n).ok_or(EIO)?;
        if len == 0 {
            return Ok(Some(0));
        }
        if master {
            if p.slave_gone() {
                return Err(EIO);
            }
            if p.tty.full() {
                if nonblock {
                    return Err(EAGAIN);
                }
                p.master_wq.wait(tid);
                return Ok(None);
            }
            let data = self.gather(tid, iov, len)?;
            let p = self.ptys.pairs.get_mut(&n).ok_or(EIO)?;
            let mut echo = Vec::new();
            let fed = p.tty.feed(&data, &mut echo, true);
            let onlcr = p.tty.termios.onlcr();
            for b in echo {
                if p.out.len() >= TTY_BUF {
                    break; // nobody reads the master: drop the echo
                }
                if b == b'\n' && onlcr {
                    p.out.push_back(b'\r');
                }
                p.out.push_back(b);
            }
            let (input, output, fg) = (!p.tty.ready.is_empty(), !p.out.is_empty(), p.tty.fg);
            if input {
                self.pty_wake_slave(n, Edge::Read);
            }
            if output {
                // Echo for the master to read.
                self.pty_wake_master(n, Edge::Read);
            }
            for signo in fed.signals() {
                self.signal_group(host, fg, signo);
            }
            return Ok(Some(fed.used));
        }
        if !p.master {
            return Err(EIO);
        }
        let room = TTY_BUF.saturating_sub(p.out.len());
        if room == 0 {
            if nonblock {
                return Err(EAGAIN);
            }
            p.tty.wq.wait(tid);
            return Ok(None);
        }
        let data = self.gather(tid, iov, len.min(room))?;
        let p = self.ptys.pairs.get_mut(&n).ok_or(EIO)?;
        let onlcr = p.tty.termios.onlcr();
        let mut used = 0;
        for &b in &data {
            let crlf = b == b'\n' && onlcr;
            if p.out.len() + 1 + usize::from(crlf) > TTY_BUF {
                break;
            }
            if crlf {
                p.out.push_back(b'\r');
            }
            p.out.push_back(b);
            used += 1;
        }
        if used == 0 {
            // Only a `\r\n` was left to fit: wait for the master to read.
            if nonblock {
                return Err(EAGAIN);
            }
            p.tty.wq.wait(tid);
            return Ok(None);
        }
        self.pty_wake_master(n, Edge::Read);
        Ok(Some(used))
    }

    /// poll/epoll bits of a master or slave description.
    pub(crate) fn pty_readiness(&self, (n, master): (u32, bool)) -> u32 {
        if master {
            self.ptys.pairs.get(&n).map_or(ev::HUP, |p| {
                (if p.out.is_empty() { 0 } else { ev::IN })
                    | (if p.slave_gone() { ev::IN | ev::HUP } else { 0 })
                    | (if p.tty.full() { 0 } else { ev::OUT })
            })
        } else {
            self.ptys.pairs.get(&n).map_or(ev::HUP, |p| {
                if !p.master {
                    return ev::IN | ev::OUT | ev::HUP;
                }
                (if p.tty.ready.is_empty() { 0 } else { ev::IN }) | (if p.out.len() < TTY_BUF { ev::OUT } else { 0 })
            })
        }
    }

    /// Register `tid` to be woken by the next change on that side.
    pub(crate) fn pty_wait(&mut self, tid: Id, (n, master): (u32, bool)) {
        if let Some(p) = self.ptys.pairs.get_mut(&n) {
            if master {
                p.master_wq.wait(tid);
            } else {
                p.tty.wq.wait(tid);
            }
        }
    }

    /// Bytes ready to read (`FIONREAD`).
    pub(crate) fn pty_pending(&self, (n, master): (u32, bool)) -> usize {
        self.ptys.pairs.get(&n).map_or(0, |p| if master { p.out.len() } else { p.tty.pending() })
    }

    /// Master-only ioctls: `TIOCGPTN`, `TIOCSPTLCK`, `TIOCGPTLCK` (`None`:
    /// not one of them).
    pub(crate) fn ptm_ioctl(&mut self, tid: Id, n: u32, req: u32, arg: u64) -> Option<Result<(), Errno>> {
        const TIOCGPTN: u32 = 0x8004_5430;
        const TIOCSPTLCK: u32 = 0x4004_5431;
        const TIOCGPTLCK: u32 = 0x8004_5439;
        Some(match req {
            TIOCGPTN => self.mm(tid).and_then(|m| m.write_u32(arg, n)),
            TIOCSPTLCK => self.mm(tid).and_then(|m| m.read_u32(arg)).and_then(|v| {
                let p = self.ptys.pairs.get_mut(&n).ok_or(EIO)?;
                p.locked = v != 0;
                Ok(())
            }),
            TIOCGPTLCK => {
                let locked = self.ptys.pairs.get(&n).is_some_and(|p| p.locked);
                self.mm(tid).and_then(|m| m.write_u32(arg, u32::from(locked)))
            }
            _ => return None,
        })
    }
}
