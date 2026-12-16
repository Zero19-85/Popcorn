//! POSIX advisory record locks (issue #38): `fcntl` `F_GETLK` / `F_SETLK` /
//! `F_SETLKW` (owned by the process) and `F_OFD_GETLK` / `F_OFD_SETLK` /
//! `F_OFD_SETLKW` (owned by the open file description), as Linux keeps them.
//!
//! * Locks are byte ranges `[start, end)` of a file (`end` = [`EOF`]: to
//!   the end, however far it grows), read (shared) or write (exclusive).
//!   A file is its AetherionFS object, its memfd, or (anything else) its
//!   open file description.
//! * One owner's locks never conflict with each other: a new lock replaces
//!   the owner's overlapping ranges (splitting them) and merges with its
//!   adjacent or overlapping ranges of the same type. Two owners conflict
//!   when their ranges overlap and either is a write lock; a process's
//!   POSIX locks and an OFD's are different owners, as on Linux.
//! * `F_GETLK` writes back the first conflicting lock (`l_type`,
//!   `SEEK_SET`, `l_start`, `l_len` (0 = to the end), `l_pid`: the owner's
//!   pid, -1 for an OFD lock) or, when nothing conflicts, `F_UNLCK` and
//!   nothing else. SQLite's WAL index (`unixLockSharedMemory`) asks
//!   exactly that before it initialises a `-shm` file.
//! * `F_SETLK` answers `EAGAIN` on a conflict; `F_SETLKW` blocks (the
//!   thread re-checks whenever a lock is released or downgraded) and
//!   answers `EDEADLK` when the owner holding the range waits, directly or
//!   through a chain of POSIX owners, for one of the caller's.
//! * A process's locks on a file all go when it closes *any* descriptor of
//!   that file (POSIX), and at exit; an OFD's when its description's last
//!   descriptor closes. `fork` children inherit no POSIX lock (OFD locks
//!   travel with the shared description). Checkpoints do not carry locks.
//! * Locks are advisory: `read` / `write` never look at them.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::errno::*;
use crate::linux::{Host, Id, Linux, Obj, Pending, Ret, SysResult, Wait};
use crate::mm::UserSpace;

/// `end` of a lock that runs to the end of the file (`l_len` 0).
pub const EOF: u64 = u64::MAX;

/// `F_RDLCK` / `F_WRLCK` / `F_UNLCK`.
pub const F_RDLCK: i16 = 0;
pub const F_WRLCK: i16 = 1;
pub const F_UNLCK: i16 = 2;

/// `fcntl` commands.
pub const F_GETLK: u32 = 5;
pub const F_SETLK: u32 = 6;
pub const F_SETLKW: u32 = 7;
pub const F_OFD_GETLK: u32 = 36;
pub const F_OFD_SETLK: u32 = 37;
pub const F_OFD_SETLKW: u32 = 38;

/// `sizeof(struct flock)` on x86-64.
const FLOCK: usize = 32;

/// The file a lock is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Key {
    /// An AetherionFS object.
    Vol(u64),
    /// A memfd.
    Shm(u64),
    /// Anything else: its open file description.
    Desc(u64),
}

/// Who holds a lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Owner {
    /// A process (`F_SETLK`).
    Proc(Id),
    /// An open file description (`F_OFD_SETLK`).
    Ofd(u64),
}

/// One held range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Lock {
    pub owner: Owner,
    pub write: bool,
    pub start: u64,
    pub end: u64,
}

impl Lock {
    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.start < end && start < self.end
    }
}

/// Every record lock, and the threads waiting in `F_SETLKW`.
#[derive(Debug, Default)]
pub(crate) struct Locks {
    table: BTreeMap<Key, Vec<Lock>>,
    /// Blocked `F_SETLKW` callers: thread -> (its owner, the owner it waits for).
    waiting: BTreeMap<Id, (Owner, Owner)>,
}

impl Locks {
    /// The first lock of another owner that conflicts with `owner` taking
    /// `[start, end)` (`write`: exclusively).
    pub(crate) fn conflict(&self, key: Key, owner: Owner, write: bool, start: u64, end: u64) -> Option<Lock> {
        self.table
            .get(&key)?
            .iter()
            .filter(|l| l.owner != owner && (write || l.write) && l.overlaps(start, end))
            .min_by_key(|l| l.start)
            .copied()
    }

    /// Set (`Some(write)`) or clear (`None`) `owner`'s lock on
    /// `[start, end)`, splitting and merging its ranges. The caller checked
    /// for conflicts. Returns whether a lock was given up or weakened (so
    /// waiters may now succeed).
    pub(crate) fn set(&mut self, key: Key, owner: Owner, kind: Option<bool>, start: u64, end: u64) -> bool {
        let v = self.table.entry(key).or_default();
        let mut eased = false;
        let mut out = Vec::with_capacity(v.len() + 2);
        for l in v.drain(..) {
            if l.owner != owner || !l.overlaps(start, end) {
                out.push(l);
                continue;
            }
            // The part under the new range goes (or changes type).
            if kind != Some(true) || !l.write {
                eased |= kind.is_none() || l.write;
            }
            if l.start < start {
                out.push(Lock { end: start, ..l });
            }
            if l.end > end {
                out.push(Lock { start: end, ..l });
            }
        }
        if let Some(write) = kind {
            let (mut s, mut e) = (start, end);
            out.retain(|l| {
                let joins = l.owner == owner && l.write == write && l.start <= e && s <= l.end;
                if joins {
                    s = s.min(l.start);
                    e = e.max(l.end);
                }
                !joins
            });
            out.push(Lock { owner, write, start: s, end: e });
        }
        out.sort_by_key(|l| (l.start, l.owner));
        if out.is_empty() {
            self.table.remove(&key);
        } else {
            *v = out;
        }
        eased
    }

    /// Drop every lock `owner` holds on `key`; whether there was one.
    pub(crate) fn release(&mut self, key: Key, owner: Owner) -> bool {
        let Some(v) = self.table.get_mut(&key) else { return false };
        let before = v.len();
        v.retain(|l| l.owner != owner);
        let gone = v.len() != before;
        if v.is_empty() {
            self.table.remove(&key);
        }
        gone
    }

    /// Drop every lock `owner` holds anywhere; whether there was one.
    pub(crate) fn release_all(&mut self, owner: Owner) -> bool {
        let keys: Vec<Key> = self.table.keys().copied().collect();
        keys.into_iter().fold(false, |any, k| self.release(k, owner) | any)
    }

    /// Whether `owner` waiting for `blocker` would close a cycle of POSIX
    /// owners (each waiting for the next's lock).
    fn deadlock(&self, owner: Owner, blocker: Owner) -> bool {
        let mut cur = blocker;
        for _ in 0..=self.waiting.len() {
            if cur == owner {
                return true;
            }
            let Owner::Proc(_) = cur else { return false };
            match self.waiting.values().find(|(w, _)| *w == cur) {
                Some(&(_, next)) => cur = next,
                None => return false,
            }
        }
        false
    }

    /// Held locks and blocked waiters (both 0 once every process is gone).
    pub(crate) fn residue(&self) -> (usize, usize) {
        (self.table.values().map(Vec::len).sum(), self.waiting.len())
    }
}

fn i16_at(b: &[u8], o: usize) -> i16 {
    i16::from_le_bytes([b[o], b[o + 1]])
}

fn i64_at(b: &[u8], o: usize) -> i64 {
    i64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"))
}

impl<S: UserSpace> Linux<S> {
    /// The lock key of open file description `file`.
    pub(crate) fn lock_key(&self, file: u64) -> Option<Key> {
        Some(match &self.files.get(&file)?.obj {
            Obj::Vol { obj, .. } => Key::Vol(*obj),
            Obj::Memfd(m) => Key::Shm(*m),
            _ => Key::Desc(file),
        })
    }

    /// Release `owner`'s locks on `key` and let blocked `F_SETLKW` callers
    /// look again.
    pub(crate) fn locks_release(&mut self, key: Key, owner: Owner) {
        if self.locks.release(key, owner) {
            self.wake_lock_waiters();
        }
    }

    /// A process is gone: its locks (it closed every descriptor already)
    /// and its threads' waits.
    pub(crate) fn locks_exit(&mut self, pid: Id) {
        self.locks.waiting.retain(|_, (w, _)| *w != Owner::Proc(pid));
        if self.locks.release_all(Owner::Proc(pid)) {
            self.wake_lock_waiters();
        }
    }

    /// Thread `tid` no longer waits in `F_SETLKW` (a signal interrupted it).
    pub(crate) fn locks_forget_waiter(&mut self, tid: Id) {
        self.locks.waiting.remove(&tid);
    }

    fn wake_lock_waiters(&mut self) {
        let tids: Vec<Id> = core::mem::take(&mut self.locks.waiting).into_keys().collect();
        let live: Vec<Id> = tids.into_iter().filter(|t| self.threads.contains_key(t)).collect();
        self.wake_all(live);
    }

    /// The size `SEEK_END` counts from (0 for what has none).
    fn lseek_size<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, fd: i32) -> Result<i64, Errno> {
        Ok(match &self.file(pid, fd)?.obj {
            Obj::Vol { dir: false, .. } => self.fstat_file(host, pid, fd)?.size as i64,
            Obj::Synth { data, .. } => data.len() as i64,
            Obj::Memfd(m) => self.shm_size(*m) as i64,
            Obj::LogFile { file } => self.log_size(*file) as i64,
            _ => 0,
        })
    }

    /// `fcntl(fd, F_*LK*, &flock)`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn fcntl_lock<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        n: u64,
        fd: i32,
        cmd: u32,
        arg: u64,
    ) -> SysResult {
        let file = self.fd(pid, fd)?;
        let mut b = [0u8; FLOCK];
        self.mm(tid)?.copy_in(arg, &mut b)?;
        let (ty, whence, l_start, l_len) = (i16_at(&b, 0), i16_at(&b, 2), i64_at(&b, 8), i64_at(&b, 16));
        let ofd = matches!(cmd, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW);
        if ofd && i32::from_le_bytes(b[24..28].try_into().expect("4 bytes")) != 0 {
            return Err(EINVAL);
        }
        let write = match ty {
            F_RDLCK => Some(false),
            F_WRLCK => Some(true),
            F_UNLCK => None,
            _ => return Err(EINVAL),
        };
        let base = match whence {
            0 => 0,
            1 => self.files.get(&file).map_or(0, |f| f.off) as i64,
            2 => self.lseek_size(host, pid, fd)?,
            _ => return Err(EINVAL),
        };
        let at = base.checked_add(l_start).ok_or(EOVERFLOW)?;
        let (start, end) = match l_len {
            0 => (at, None),
            len if len > 0 => (at, Some(at.checked_add(len).ok_or(EOVERFLOW)?)),
            len => (at.checked_add(len).ok_or(EINVAL)?, Some(at)),
        };
        if start < 0 {
            return Err(EINVAL);
        }
        let (start, end) = (start as u64, end.map_or(EOF, |e| e as u64));
        let key = self.lock_key(file).ok_or(EBADF)?;
        let owner = if ofd { Owner::Ofd(file) } else { Owner::Proc(pid) };
        match cmd {
            F_GETLK | F_OFD_GETLK => {
                let Some(write) = write else { return Err(EINVAL) };
                match self.locks.conflict(key, owner, write, start, end) {
                    None => self.mm(tid)?.copy_out(arg, &F_UNLCK.to_le_bytes())?,
                    Some(l) => {
                        let mut out = b;
                        out[0..2].copy_from_slice(&(if l.write { F_WRLCK } else { F_RDLCK }).to_le_bytes());
                        out[2..4].copy_from_slice(&0i16.to_le_bytes());
                        out[8..16].copy_from_slice(&(l.start as i64).to_le_bytes());
                        let len = if l.end == EOF { 0 } else { (l.end - l.start) as i64 };
                        out[16..24].copy_from_slice(&len.to_le_bytes());
                        let who = match l.owner {
                            Owner::Proc(p) => p,
                            Owner::Ofd(_) => -1,
                        };
                        out[24..28].copy_from_slice(&who.to_le_bytes());
                        self.mm(tid)?.copy_out(arg, &out)?;
                    }
                }
                Ok(Ret::Val(0))
            }
            F_SETLK | F_SETLKW | F_OFD_SETLK | F_OFD_SETLKW => {
                let acc = self.files.get(&file).map_or(0, |f| f.flags & crate::files::o::ACCMODE);
                match write {
                    Some(false) if acc == crate::files::o::WRONLY => return Err(EBADF),
                    Some(true) if acc == crate::files::o::RDONLY => return Err(EBADF),
                    _ => {}
                }
                if let Some(w) = write
                    && let Some(l) = self.locks.conflict(key, owner, w, start, end)
                {
                    if !matches!(cmd, F_SETLKW | F_OFD_SETLKW) {
                        return Err(EAGAIN);
                    }
                    if !ofd && self.locks.deadlock(owner, l.owner) {
                        self.locks.waiting.remove(&tid);
                        return Err(EDEADLK);
                    }
                    self.locks.waiting.insert(tid, (owner, l.owner));
                    return Ok(Ret::Block(Pending { nr: n, deadline: None, wait: Wait::Other }));
                }
                self.locks.waiting.remove(&tid);
                if self.locks.set(key, owner, write, start, end) {
                    self.wake_lock_waiters();
                }
                Ok(Ret::Val(0))
            }
            _ => Err(EINVAL),
        }
    }
}
