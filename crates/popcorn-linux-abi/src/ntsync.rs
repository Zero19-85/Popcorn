//! `/dev/ntsync`: Windows NT synchronization objects with Linux's ntsync
//! ioctl ABI (`include/uapi/linux/ntsync.h`), over
//! [`popcorn_agent::ntsync`].
//!
//! * Opening `/dev/ntsync` needs READ on the process's `Object::NtSync`
//!   capability; each open file description is a *device*. Its ioctls
//!   `CREATE_SEM` / `CREATE_MUTEX` / `CREATE_EVENT` (WRITE) return a new
//!   object descriptor (`O_RDWR | O_CLOEXEC`), and `WAIT_ANY` / `WAIT_ALL`
//!   (READ) wait on up to 64 object descriptors of the same device plus an
//!   optional alert event, with an absolute `CLOCK_MONOTONIC` (or, with
//!   `NTSYNC_WAIT_REALTIME`, `CLOCK_REALTIME`) timeout; `u64::MAX` waits
//!   forever.
//! * Object descriptors take `SEM_RELEASE`, `MUTEX_UNLOCK`, `MUTEX_KILL`,
//!   `EVENT_SET` / `RESET` / `PULSE` (WRITE) and `SEM_READ`, `MUTEX_READ`,
//!   `EVENT_READ` (READ). The capability is checked on every call, so a
//!   revocation takes effect at once.
//! * Waiting never spins and never leaves the kernel: a wait that cannot be
//!   satisfied queues itself and returns `Ret::Block`; whichever thread
//!   changes an object's state acquires it for the queued waiters (in the
//!   core, under the personality lock) and wakes them through the scheduler;
//!   the restarted call collects the result (or `ETIMEDOUT` at its deadline).
//!   A dying thread's queued wait is dropped with it.
//! * Results: `0` with the object index written back, `EOWNERDEAD` (index
//!   written too, mutex acquired) for an abandoned mutex, `ETIMEDOUT`;
//!   `EINVAL` for bad arguments, foreign or duplicate (wait-all) objects;
//!   `EOVERFLOW` / `EPERM` from release / unlock; `ENOTTY` for unknown
//!   requests. Every request size is checked against the uapi layouts.

use alloc::vec::Vec;

use popcorn_agent::Object;
use popcorn_agent::ntsync::{MAX_WAIT_COUNT, NtError, ObjId, SyncObject, WaitStart, Woken};
use popcorn_cap::Rights;

use crate::errno::*;
use crate::files::o;
use crate::linux::{Host, Id, Linux, Obj, Pending, Ret, SysResult, Wait};
use crate::mm::UserSpace;

/// Request codes (`'N'` ioctls).
#[allow(missing_docs)]
pub mod ioc {
    const fn io(dir: u32, nr: u32, size: u32) -> u32 {
        (dir << 30) | (size << 16) | ((b'N' as u32) << 8) | nr
    }
    const W: u32 = 1;
    const R: u32 = 2;
    pub const CREATE_SEM: u32 = io(W, 0x80, 8);
    pub const SEM_RELEASE: u32 = io(W | R, 0x81, 4);
    pub const WAIT_ANY: u32 = io(W | R, 0x82, 40);
    pub const WAIT_ALL: u32 = io(W | R, 0x83, 40);
    pub const CREATE_MUTEX: u32 = io(W, 0x84, 8);
    pub const MUTEX_UNLOCK: u32 = io(W | R, 0x85, 8);
    pub const MUTEX_KILL: u32 = io(W, 0x86, 4);
    pub const CREATE_EVENT: u32 = io(W, 0x87, 8);
    pub const EVENT_SET: u32 = io(R, 0x88, 4);
    pub const EVENT_RESET: u32 = io(R, 0x89, 4);
    pub const EVENT_PULSE: u32 = io(R, 0x8a, 4);
    pub const SEM_READ: u32 = io(R, 0x8b, 8);
    pub const MUTEX_READ: u32 = io(R, 0x8c, 8);
    pub const EVENT_READ: u32 = io(R, 0x8d, 8);
}

/// `NTSYNC_WAIT_REALTIME`.
const WAIT_REALTIME: u32 = 1;
/// Offset of `index` in `struct ntsync_wait_args`.
const WAIT_INDEX: u64 = 20;

fn nt_errno(e: NtError) -> Errno {
    match e {
        NtError::Invalid | NtError::NoObject => EINVAL,
        NtError::Overflow => EOVERFLOW,
        NtError::NotOwner => EPERM,
    }
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn pair(a: u32, b: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&a.to_le_bytes());
    out[4..].copy_from_slice(&b.to_le_bytes());
    out
}

impl<S: UserSpace> Linux<S> {
    /// Check process `pid`'s NT-sync capability for `needed`.
    pub(crate) fn authorize_ntsync<H: Host<Space = S>>(
        &self,
        host: &mut H,
        pid: Id,
        needed: Rights,
    ) -> Result<(), Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, cap) = (p.agent, p.ntsync.ok_or(EACCES)?);
        match host.registry(|r| r.lookup(agent, cap, needed)) {
            Ok(Object::NtSync(_)) => Ok(()),
            _ => Err(EACCES),
        }
    }

    /// Open `/dev/ntsync`: a new device.
    pub(crate) fn open_ntsync<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) -> Result<Obj, Errno> {
        self.authorize_ntsync(host, pid, Rights::READ)?;
        let dev = self.alloc_obj();
        Ok(Obj::NtSyncDev { dev })
    }

    /// Wake whoever the core satisfied.
    fn ntsync_wake(&mut self) {
        let woken = self.ntsync.take_woken();
        self.wake_all(woken);
    }

    /// An ioctl on a `/dev/ntsync` descriptor.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ntsync_dev_ioctl<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        dev: u64,
        req: u32,
        arg: u64,
        pending: Option<Pending>,
    ) -> SysResult {
        match req {
            ioc::CREATE_SEM | ioc::CREATE_MUTEX | ioc::CREATE_EVENT => {
                self.authorize_ntsync(host, pid, Rights::WRITE)?;
                let mut b = [0u8; 8];
                self.mm(tid)?.copy_in(arg, &mut b)?;
                let (x, y) = (u32_at(&b, 0), u32_at(&b, 4));
                let state = match req {
                    ioc::CREATE_SEM => SyncObject::Semaphore { count: x, max: y },
                    ioc::CREATE_MUTEX => SyncObject::Mutex { owner: x, count: y, ownerdead: false },
                    _ => SyncObject::Event { manual: x != 0, signaled: y != 0 },
                };
                let obj = self.ntsync.create(dev, state).map_err(nt_errno)?;
                let file = self.new_file(Obj::NtObject { obj, dev }, o::RDWR);
                self.install_new(host, pid, file, true).map(|fd| Ret::Val(i64::from(fd)))
            }
            ioc::WAIT_ANY | ioc::WAIT_ALL => self.ntsync_wait(host, tid, pid, dev, req == ioc::WAIT_ALL, arg, pending),
            _ => Err(ENOTTY),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn ntsync_wait<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        dev: u64,
        all: bool,
        arg: u64,
        pending: Option<Pending>,
    ) -> SysResult {
        // A restarted wait: collect the result, or keep sleeping.
        if let Some(p @ Pending { wait: Wait::NtSync { id }, .. }) = pending {
            if let Some(w) = self.ntsync.poll(id) {
                self.ntsync.finish(id);
                return self.wait_result(tid, arg, w);
            }
            if p.deadline.is_some_and(|d| host.now_ns() >= d) {
                self.ntsync.finish(id);
                return Err(ETIMEDOUT);
            }
            return Ok(Ret::Block(p));
        }
        self.authorize_ntsync(host, pid, Rights::READ)?;
        let mut b = [0u8; 40];
        self.mm(tid)?.copy_in(arg, &mut b)?;
        let timeout = u64::from_le_bytes(b[0..8].try_into().expect("8"));
        let objs = u64::from_le_bytes(b[8..16].try_into().expect("8"));
        let (count, flags, owner, alert, pad) =
            (u32_at(&b, 16), u32_at(&b, 24), u32_at(&b, 28), u32_at(&b, 32), u32_at(&b, 36));
        if pad != 0 || flags & !WAIT_REALTIME != 0 || count as usize > MAX_WAIT_COUNT {
            return Err(EINVAL);
        }
        let mut raw = alloc::vec![0u8; count as usize * 4];
        self.mm(tid)?.copy_in(objs, &mut raw)?;
        let fds: Vec<i32> = raw.as_chunks::<4>().0.iter().map(|c| i32::from_le_bytes(*c)).collect();
        let mut ids = Vec::with_capacity(fds.len());
        for fd in fds {
            ids.push(self.ntsync_obj_of(pid, fd, dev)?);
        }
        let alert = if alert != 0 { Some(self.ntsync_obj_of(pid, alert as i32, dev)?) } else { None };
        let deadline = (timeout != u64::MAX).then(|| {
            if flags & WAIT_REALTIME != 0 {
                timeout.saturating_sub(host.realtime_ns().saturating_sub(host.now_ns()))
            } else {
                timeout
            }
        });
        match self.ntsync.wait(tid, dev, &ids, alert, owner, all).map_err(nt_errno)? {
            WaitStart::Done(w) => self.wait_result(tid, arg, w),
            WaitStart::Queued(id) => {
                if deadline.is_some_and(|d| host.now_ns() >= d) {
                    self.ntsync.finish(id);
                    return Err(ETIMEDOUT);
                }
                let nr = crate::syscalls::nr::IOCTL;
                Ok(Ret::Block(Pending { nr, deadline, wait: Wait::NtSync { id } }))
            }
        }
    }

    fn wait_result(&mut self, tid: Id, arg: u64, w: Woken) -> SysResult {
        self.mm(tid)?.write_u32(arg + WAIT_INDEX, w.index)?;
        if w.ownerdead { Err(EOWNERDEAD) } else { Ok(Ret::Val(0)) }
    }

    /// The object behind descriptor `fd`, which must belong to device `dev`.
    fn ntsync_obj_of(&self, pid: Id, fd: i32, dev: u64) -> Result<ObjId, Errno> {
        match self.file(pid, fd).map_err(|_| EINVAL)?.obj {
            Obj::NtObject { obj, dev: d } if d == dev => Ok(obj),
            _ => Err(EINVAL),
        }
    }

    /// An ioctl on an object descriptor.
    pub(crate) fn ntsync_obj_ioctl<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        obj: ObjId,
        req: u32,
        arg: u64,
    ) -> SysResult {
        let reads = matches!(req, ioc::SEM_READ | ioc::MUTEX_READ | ioc::EVENT_READ);
        let known = reads
            || matches!(
                req,
                ioc::SEM_RELEASE
                    | ioc::MUTEX_UNLOCK
                    | ioc::MUTEX_KILL
                    | ioc::EVENT_SET
                    | ioc::EVENT_RESET
                    | ioc::EVENT_PULSE
            );
        if !known {
            return Err(ENOTTY);
        }
        self.authorize_ntsync(host, pid, if reads { Rights::READ } else { Rights::WRITE })?;
        let st = self.ntsync.read(obj).map_err(nt_errno)?;
        let r = match req {
            ioc::SEM_RELEASE => {
                let n = self.mm(tid)?.read_u32(arg)?;
                let prev = self.ntsync.sem_release(obj, n).map_err(nt_errno);
                self.ntsync_wake();
                self.mm(tid)?.write_u32(arg, prev?)?;
                0
            }
            ioc::MUTEX_UNLOCK => {
                let mut b = [0u8; 8];
                self.mm(tid)?.copy_in(arg, &mut b)?;
                let prev = self.ntsync.mutex_unlock(obj, u32_at(&b, 0)).map_err(nt_errno);
                self.ntsync_wake();
                self.mm(tid)?.write_u32(arg + 4, prev?)?;
                0
            }
            ioc::MUTEX_KILL => {
                let owner = self.mm(tid)?.read_u32(arg)?;
                let r = self.ntsync.mutex_kill(obj, owner).map_err(nt_errno);
                self.ntsync_wake();
                r?;
                0
            }
            ioc::EVENT_SET | ioc::EVENT_RESET | ioc::EVENT_PULSE => {
                let prev = match req {
                    ioc::EVENT_SET => self.ntsync.event_set(obj),
                    ioc::EVENT_RESET => self.ntsync.event_reset(obj),
                    _ => self.ntsync.event_pulse(obj),
                }
                .map_err(nt_errno);
                self.ntsync_wake();
                self.mm(tid)?.write_u32(arg, u32::from(prev?))?;
                0
            }
            _ => {
                let (bytes, dead) = match (req, st) {
                    (ioc::SEM_READ, SyncObject::Semaphore { count, max }) => (pair(count, max), false),
                    (ioc::MUTEX_READ, SyncObject::Mutex { owner, count, ownerdead }) => (pair(owner, count), ownerdead),
                    (ioc::EVENT_READ, SyncObject::Event { manual, signaled }) => {
                        (pair(u32::from(manual), u32::from(signaled)), false)
                    }
                    _ => return Err(EINVAL),
                };
                self.mm(tid)?.copy_out(arg, &bytes)?;
                if dead {
                    return Err(EOWNERDEAD);
                }
                0
            }
        };
        Ok(Ret::Val(r))
    }

    /// NT-sync objects and queued waits still alive (both 0 once every
    /// descriptor is closed and every waiter is gone).
    pub fn ntsync_residue(&self) -> (usize, usize) {
        (self.ntsync.objects(), self.ntsync.waits())
    }

    /// NT-sync counters.
    pub fn ntsync_stats(&self) -> popcorn_agent::ntsync::NtStats {
        self.ntsync.stats()
    }
}
