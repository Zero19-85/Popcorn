//! File descriptors and file I/O.
//!
//! Path operations are authorised against the *calling process's* volume
//! capability (its agent's table); the resulting open file description is
//! a PopcornFS file capability in the personality's table, shared by `dup`
//! and `fork` like a Linux open file description, and deleted when its
//! last descriptor closes. Writes are committed (a PopcornFS transaction)
//! when a written file is closed or synced, and after directory changes.

use alloc::string::String;
use alloc::vec::Vec;

use popcorn_cap::Rights;
use popcorn_fs::service::open;

use crate::errno::*;
use crate::linux::{Fd, Host, Id, Linux, Obj, OpenFile, PIPE_BUF_BYTES, Pipe, from_service, kind_of};
use crate::mm::UserSpace;
use crate::procfs;
use crate::vfs::{self, DEVICES, Dev, Dirent, Kind, Route, StatBuf};

/// `open` flags (the full Linux table, some only for reference).
#[allow(missing_docs, dead_code)]
pub mod o {
    pub const ACCMODE: u32 = 3;
    pub const RDONLY: u32 = 0;
    pub const WRONLY: u32 = 1;
    pub const RDWR: u32 = 2;
    pub const CREAT: u32 = 0o100;
    pub const EXCL: u32 = 0o200;
    pub const NOCTTY: u32 = 0o400;
    pub const TRUNC: u32 = 0o1000;
    pub const APPEND: u32 = 0o2000;
    pub const NONBLOCK: u32 = 0o4000;
    pub const DIRECTORY: u32 = 0o200000;
    pub const NOFOLLOW: u32 = 0o400000;
    pub const CLOEXEC: u32 = 0o2000000;
    pub const PATH: u32 = 0o10000000;
    pub const TMPFILE: u32 = 0o20000000;
}

/// Readiness bits (poll and epoll share them).
#[allow(missing_docs, dead_code)]
pub mod ev {
    pub const IN: u32 = 0x1;
    pub const PRI: u32 = 0x2;
    pub const OUT: u32 = 0x4;
    pub const ERR: u32 = 0x8;
    pub const HUP: u32 = 0x10;
    pub const NVAL: u32 = 0x20;
    pub const RDHUP: u32 = 0x2000;
    pub const ONESHOT: u32 = 1 << 30;
    pub const ET: u32 = 1 << 31;
}

/// Descriptors per process.
pub const MAX_FDS: i32 = 1024;
/// `AT_FDCWD`.
pub const AT_FDCWD: i32 = -100;
/// Most bytes moved by one read/write call.
const MAX_IO: usize = 1 << 20;
/// Device number of PopcornFS / the virtual trees in `stat`.
const DEV_VOLUME: u64 = 0x0801;
const DEV_PROC: u64 = 0x0004;

impl<S: UserSpace> Linux<S> {
    pub(crate) fn fd(&self, pid: Id, fd: i32) -> Result<u64, Errno> {
        self.procs.get(&pid).and_then(|p| p.fds.get(&fd)).map(|f| f.file).ok_or(EBADF)
    }

    pub(crate) fn file(&self, pid: Id, fd: i32) -> Result<&OpenFile, Errno> {
        self.files.get(&self.fd(pid, fd)?).ok_or(EBADF)
    }

    pub(crate) fn file_mut(&mut self, pid: Id, fd: i32) -> Result<&mut OpenFile, Errno> {
        let id = self.fd(pid, fd)?;
        self.files.get_mut(&id).ok_or(EBADF)
    }

    /// Install `file` (one reference, already counted) at the lowest free
    /// descriptor `>= min`.
    pub(crate) fn install(&mut self, pid: Id, file: u64, cloexec: bool, min: i32) -> Result<i32, Errno> {
        let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
        let mut fd = min.max(0);
        while p.fds.contains_key(&fd) {
            fd += 1;
        }
        if fd >= MAX_FDS {
            return Err(EMFILE);
        }
        p.fds.insert(fd, Fd { file, cloexec });
        Ok(fd)
    }

    /// Install a freshly created description, releasing it on failure.
    pub(crate) fn install_new<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        file: u64,
        cloexec: bool,
    ) -> Result<i32, Errno> {
        self.install(pid, file, cloexec, 0).inspect_err(|_| self.put_file(host, file))
    }

    pub(crate) fn close_fd<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, fd: i32) -> Result<(), Errno> {
        let f = self.procs.get_mut(&pid).and_then(|p| p.fds.remove(&fd)).ok_or(EBADF)?;
        self.put_file(host, f.file);
        Ok(())
    }

    /// Drop one reference to an open file description.
    pub(crate) fn put_file<H: Host<Space = S>>(&mut self, host: &mut H, id: u64) {
        let last = self.files.get_mut(&id).is_some_and(|f| {
            f.refs -= 1;
            f.refs == 0
        });
        if !last {
            return;
        }
        let f = self.files.remove(&id).expect("present");
        match f.obj {
            Obj::Vol { cap, written, .. } => {
                let (agent, vol) = (self.cfg.agent, self.cfg.vol);
                host.fs(|v, r| {
                    if written && let Some(vol) = vol {
                        let _ = v.sync(r, agent, vol);
                    }
                    let _ = r.delete(agent, cap);
                });
            }
            Obj::PipeR(p) | Obj::PipeW(p) => {
                let reader = matches!(f.obj, Obj::PipeR(_));
                let mut waiters = Vec::new();
                let gone = match self.pipes.get_mut(&p) {
                    Some(pipe) => {
                        if reader {
                            pipe.readers -= 1;
                        } else {
                            pipe.writers -= 1;
                        }
                        waiters.extend(core::mem::take(&mut pipe.waiters));
                        pipe.readers == 0 && pipe.writers == 0
                    }
                    None => false,
                };
                if gone {
                    self.pipes.remove(&p);
                }
                self.wake_all(waiters);
            }
            _ => {}
        }
    }

    /// Base directory for a path relative to `dirfd`.
    pub(crate) fn base_dir(&self, pid: Id, dirfd: i32) -> Result<String, Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        if dirfd == AT_FDCWD {
            return Ok(p.cwd.clone());
        }
        match &self.file(pid, dirfd)?.obj {
            Obj::Vol { dir: true, path, .. } | Obj::SynthDir { path, .. } => Ok(path.clone()),
            _ => Err(ENOTDIR),
        }
    }

    pub(crate) fn abs_path(&self, pid: Id, dirfd: i32, path: &str) -> Result<String, Errno> {
        let base = if path.starts_with('/') { String::from("/") } else { self.base_dir(pid, dirfd)? };
        vfs::resolve(&base, path)
    }

    /// Metadata of a normalised path, as process `pid` sees it.
    pub(crate) fn stat_path<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        path: &str,
    ) -> Result<StatBuf, Errno> {
        match vfs::route(path)? {
            Route::Volume => {
                let p = self.procs.get(&pid).ok_or(ESRCH)?;
                let (agent, vol) = (p.agent, p.vol.ok_or(EACCES)?);
                let st = host.fs(|v, r| v.stat(r, agent, vol, path)).ok_or(ENOENT)?.map_err(from_service)?;
                Ok(StatBuf::new(DEV_VOLUME, st.obj, kind_of(st.kind), st.size))
            }
            Route::Proc(rest) => {
                let node = procfs::lookup(self, host, pid, &rest)?;
                Ok(StatBuf::new(DEV_PROC, node.ino, node.kind, node.size))
            }
            Route::Sys(rest) => {
                let node = procfs::sys_lookup(host, &rest)?;
                Ok(StatBuf::new(DEV_PROC + 1, node.ino, node.kind, node.size))
            }
            Route::DevDir => Ok(StatBuf::new(DEV_PROC + 2, 1, Kind::Dir, 0)),
            Route::Dev(_, rdev) => {
                let mut st = StatBuf::new(DEV_PROC + 2, rdev, Kind::Char, 0);
                st.rdev = rdev;
                Ok(st)
            }
        }
    }

    /// `openat`.
    pub(crate) fn open_path<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        dirfd: i32,
        path: &str,
        flags: u32,
    ) -> Result<i32, Errno> {
        if flags & o::TMPFILE == o::TMPFILE {
            return Err(EOPNOTSUPP);
        }
        let path = self.abs_path(pid, dirfd, path)?;
        let acc = flags & o::ACCMODE;
        let wants_write = acc != o::RDONLY || flags & (o::CREAT | o::TRUNC) != 0;
        let status = flags & (o::ACCMODE | o::APPEND | o::NONBLOCK);
        let cloexec = flags & o::CLOEXEC != 0;
        let obj = match vfs::route(&path)? {
            Route::Volume => return self.open_volume(host, pid, path, flags),
            Route::Proc(rest) => {
                if wants_write {
                    return Err(EACCES);
                }
                match procfs::open(self, host, pid, &rest)? {
                    procfs::Opened::File(data) => Obj::Synth { data, path },
                    procfs::Opened::Dir(entries) => Obj::SynthDir { path, entries },
                    // `/proc/<pid>/exe`: open the executable itself.
                    procfs::Opened::Follow(target) => return self.open_volume(host, pid, target, flags),
                }
            }
            Route::Sys(rest) => {
                if wants_write {
                    return Err(EACCES);
                }
                match procfs::sys_open(host, &rest)? {
                    procfs::Opened::Dir(entries) => Obj::SynthDir { path, entries },
                    procfs::Opened::File(data) => Obj::Synth { data, path },
                    procfs::Opened::Follow(_) => return Err(ENOENT),
                }
            }
            Route::DevDir => {
                if wants_write {
                    return Err(EISDIR);
                }
                let entries = DEVICES
                    .iter()
                    .map(|d| Dirent { ino: vfs::makedev(d.2, d.3), kind: Kind::Char, name: d.0.into() })
                    .collect();
                Obj::SynthDir { path, entries }
            }
            Route::Dev(d, rdev) => {
                if flags & o::DIRECTORY != 0 {
                    return Err(ENOTDIR);
                }
                Obj::Dev(d, rdev)
            }
        };
        if flags & o::DIRECTORY != 0 && !matches!(obj, Obj::SynthDir { .. }) {
            return Err(ENOTDIR);
        }
        let id = self.new_file(obj, status);
        self.install_new(host, pid, id, cloexec)
    }

    fn open_volume<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        path: String,
        flags: u32,
    ) -> Result<i32, Errno> {
        let acc = flags & o::ACCMODE;
        let mut needed = Rights::READ;
        if acc != o::RDONLY || flags & (o::CREAT | o::TRUNC) != 0 {
            needed = needed | Rights::WRITE;
        }
        if acc == o::WRONLY && flags & o::CREAT == 0 {
            needed = Rights::WRITE;
        }
        self.authorize(host, pid, needed)?;
        let (agent, vol) = (self.cfg.agent, self.cfg.vol.ok_or(ENOENT)?);
        let existing = host.fs(|v, r| v.stat(r, agent, vol, &path)).ok_or(ENOENT)?;
        let (exists, is_dir) = match existing {
            Ok(st) => (true, st.kind == popcorn_fs::ObjectKind::Dir),
            Err(popcorn_fs::service::ServiceError::Fs(popcorn_fs::FsError::NotFound)) => (false, false),
            Err(e) => return Err(from_service(e)),
        };
        if exists && flags & o::CREAT != 0 && flags & o::EXCL != 0 {
            return Err(EEXIST);
        }
        if !exists && flags & o::CREAT == 0 {
            return Err(ENOENT);
        }
        if is_dir && acc != o::RDONLY {
            return Err(EISDIR);
        }
        if !is_dir && flags & o::DIRECTORY != 0 {
            return Err(if exists { ENOTDIR } else { ENOENT });
        }
        // The process's authority was checked above; the personality's own
        // handle always reads (fstat, O_APPEND) and the descriptor's access
        // mode is enforced on every read and write.
        let mut f = open::READ;
        if acc != o::RDONLY {
            f |= open::WRITE;
        }
        if flags & o::CREAT != 0 {
            f |= open::CREATE;
        }
        if flags & o::TRUNC != 0 && acc != o::RDONLY {
            f |= open::TRUNCATE;
        }
        let changed = !exists || f & open::TRUNCATE != 0;
        let (cap, st) = host
            .fs(|v, r| {
                let cap = v.open(r, agent, vol, &path, f)?;
                match v.fstat(r, agent, cap) {
                    Ok(st) => Ok((cap, st)),
                    Err(e) => {
                        let _ = r.delete(agent, cap);
                        Err(e)
                    }
                }
            })
            .ok_or(ENOENT)?
            .map_err(from_service)?;
        let obj = Obj::Vol { cap, obj: st.obj, dir: is_dir, path, written: changed };
        let id = self.new_file(obj, flags & (o::ACCMODE | o::APPEND | o::NONBLOCK));
        self.install_new(host, pid, id, flags & o::CLOEXEC != 0)
    }

    /// Commit PopcornFS (after directory changes and on `sync`).
    pub(crate) fn commit<H: Host<Space = S>>(&self, host: &mut H) -> Result<(), Errno> {
        let (agent, Some(vol)) = (self.cfg.agent, self.cfg.vol) else { return Ok(()) };
        host.fs(|v, r| v.sync(r, agent, vol)).unwrap_or(Ok(0)).map(|_| ()).map_err(from_service)
    }

    /// Read up to `len` bytes from `fd` into user memory at `buf`
    /// (`at`: pread offset). `Ok(None)`: would block (waiter registered).
    pub(crate) fn read_fd<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        fd: i32,
        buf: u64,
        len: usize,
        at: Option<u64>,
    ) -> Result<Option<usize>, Errno> {
        let pid = self.pid_of(tid)?;
        let len = len.min(MAX_IO);
        let id = self.fd(pid, fd)?;
        let f = self.files.get(&id).ok_or(EBADF)?;
        if f.flags & o::ACCMODE == o::WRONLY {
            return Err(EBADF);
        }
        let off = at.unwrap_or(f.off);
        let data: Vec<u8> = match &f.obj {
            Obj::Vol { dir: true, .. } | Obj::SynthDir { .. } => return Err(EISDIR),
            Obj::Vol { cap, .. } => {
                let (agent, cap) = (self.cfg.agent, *cap);
                let mut b = alloc::vec![0u8; len];
                let n = host.fs(|v, r| v.read(r, agent, cap, off, &mut b)).ok_or(EIO)?.map_err(from_service)?;
                b.truncate(n);
                b
            }
            Obj::Synth { data, .. } => {
                let s = (off as usize).min(data.len());
                data[s..(s + len).min(data.len())].to_vec()
            }
            Obj::Dev(Dev::Null | Dev::Console, _) => Vec::new(),
            Obj::Dev(Dev::Zero | Dev::Full, _) => alloc::vec![0u8; len],
            Obj::Dev(Dev::Random, _) => {
                let mut b = alloc::vec![0u8; len];
                host.random(&mut b);
                b
            }
            Obj::PipeR(p) => {
                if at.is_some() {
                    return Err(ESPIPE);
                }
                let nonblock = f.flags & o::NONBLOCK != 0;
                let p = *p;
                let pipe = self.pipes.get_mut(&p).ok_or(EBADF)?;
                if pipe.buf.is_empty() {
                    if pipe.writers == 0 || len == 0 {
                        return Ok(Some(0));
                    }
                    if nonblock {
                        return Err(EAGAIN);
                    }
                    pipe.waiters.insert(tid);
                    return Ok(None);
                }
                let n = len.min(pipe.buf.len());
                // Copy out before consuming, so a bad buffer loses nothing.
                let data: Vec<u8> = pipe.buf.iter().take(n).copied().collect();
                self.mm(tid)?.copy_out(buf, &data)?;
                let pipe = self.pipes.get_mut(&p).expect("present");
                pipe.buf.drain(..n);
                let waiters: Vec<Id> = core::mem::take(&mut pipe.waiters).into_iter().collect();
                self.wake_all(waiters);
                return Ok(Some(n));
            }
            Obj::PipeW(_) | Obj::Epoll { .. } => return Err(EBADF),
        };
        self.mm(tid)?.copy_out(buf, &data)?;
        if at.is_none()
            && let Some(f) = self.files.get_mut(&id)
            && !matches!(f.obj, Obj::Dev(..))
        {
            f.off = off + data.len() as u64;
        }
        Ok(Some(data.len()))
    }

    /// Write `len` bytes from user memory at `buf` to `fd`.
    pub(crate) fn write_fd<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        fd: i32,
        buf: u64,
        len: usize,
        at: Option<u64>,
    ) -> Result<Option<usize>, Errno> {
        let pid = self.pid_of(tid)?;
        let len = len.min(MAX_IO);
        let id = self.fd(pid, fd)?;
        let f = self.files.get(&id).ok_or(EBADF)?;
        if f.flags & o::ACCMODE == o::RDONLY && !matches!(f.obj, Obj::Dev(..) | Obj::PipeW(_)) {
            return Err(EBADF);
        }
        if let Obj::PipeW(p) = f.obj {
            if at.is_some() {
                return Err(ESPIPE);
            }
            let nonblock = f.flags & o::NONBLOCK != 0;
            let pipe = self.pipes.get(&p).ok_or(EBADF)?;
            if pipe.readers == 0 {
                return Err(EPIPE);
            }
            let room = PIPE_BUF_BYTES - pipe.buf.len();
            if room == 0 && len > 0 {
                if nonblock {
                    return Err(EAGAIN);
                }
                self.pipes.get_mut(&p).expect("present").waiters.insert(tid);
                return Ok(None);
            }
            let mut data = alloc::vec![0u8; len.min(room)];
            self.mm(tid)?.copy_in(buf, &mut data)?;
            let pipe = self.pipes.get_mut(&p).expect("present");
            pipe.buf.extend(&data);
            let waiters: Vec<Id> = core::mem::take(&mut pipe.waiters).into_iter().collect();
            self.wake_all(waiters);
            return Ok(Some(data.len()));
        }
        let mut data = alloc::vec![0u8; len];
        self.mm(tid)?.copy_in(buf, &mut data)?;
        let f = self.files.get(&id).ok_or(EBADF)?;
        let append = f.flags & o::APPEND != 0;
        let n = match &f.obj {
            Obj::Vol { dir: true, .. } => return Err(EISDIR),
            Obj::Vol { cap, .. } => {
                let (agent, cap, off0) = (self.cfg.agent, *cap, f.off);
                let n = host
                    .fs(|v, r| {
                        let off = match (at, append) {
                            (Some(o), _) => o,
                            (None, true) => v.fstat(r, agent, cap)?.size,
                            (None, false) => off0,
                        };
                        v.write(r, agent, cap, off, &data).map(|n| (n, off))
                    })
                    .ok_or(EIO)?
                    .map_err(from_service)?;
                if let Some(f) = self.files.get_mut(&id)
                    && let Obj::Vol { written, .. } = &mut f.obj
                {
                    *written = true;
                    if at.is_none() {
                        f.off = n.1 + n.0 as u64;
                    }
                }
                n.0
            }
            Obj::Dev(Dev::Console, _) => {
                host.console(&data);
                data.len()
            }
            Obj::Dev(Dev::Null | Dev::Zero | Dev::Random, _) => data.len(),
            Obj::Dev(Dev::Full, _) => return Err(ENOSPC),
            _ => return Err(EBADF),
        };
        Ok(Some(n))
    }

    /// `fstat` of an open description.
    pub(crate) fn fstat_file<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, fd: i32) -> Result<StatBuf, Errno> {
        let f = self.file(pid, fd)?;
        Ok(match &f.obj {
            Obj::Vol { cap, dir, .. } => {
                let (agent, cap, dir) = (self.cfg.agent, *cap, *dir);
                let st = host.fs(|v, r| v.fstat(r, agent, cap)).ok_or(EIO)?.map_err(from_service)?;
                StatBuf::new(DEV_VOLUME, st.obj, if dir { Kind::Dir } else { Kind::File }, st.size)
            }
            Obj::Synth { data, path } => StatBuf::new(DEV_PROC, procfs::ino(path), Kind::File, data.len() as u64),
            Obj::SynthDir { path, .. } => StatBuf::new(DEV_PROC, procfs::ino(path), Kind::Dir, 0),
            Obj::Dev(_, rdev) => {
                let mut st = StatBuf::new(DEV_PROC + 2, *rdev, Kind::Char, 0);
                st.rdev = *rdev;
                st
            }
            Obj::PipeR(p) | Obj::PipeW(p) => StatBuf::new(DEV_PROC + 3, *p, Kind::Fifo, 0),
            Obj::Epoll { .. } => StatBuf::new(DEV_PROC + 4, 0, Kind::File, 0),
        })
    }

    /// `lseek`.
    pub(crate) fn seek<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        fd: i32,
        off: i64,
        whence: u32,
    ) -> Result<i64, Errno> {
        let size = match &self.file(pid, fd)?.obj {
            Obj::Vol { dir: false, .. } => self.fstat_file(host, pid, fd)?.size as i64,
            Obj::Vol { dir: true, .. } | Obj::SynthDir { .. } => 0,
            Obj::Synth { data, .. } => data.len() as i64,
            Obj::Dev(..) => return Ok(0),
            _ => return Err(ESPIPE),
        };
        let f = self.file_mut(pid, fd)?;
        let base = match whence {
            0 => 0,
            1 => f.off as i64,
            2 => size,
            _ => return Err(EINVAL),
        };
        let new = base.checked_add(off).filter(|&n| n >= 0).ok_or(EINVAL)?;
        f.off = new as u64;
        if new == 0 {
            f.listing = None; // rewinddir
        }
        Ok(new)
    }

    /// `getdents64`: entries of a directory into user memory.
    pub(crate) fn getdents<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        fd: i32,
        buf: u64,
        len: usize,
    ) -> Result<i64, Errno> {
        let pid = self.pid_of(tid)?;
        let id = self.fd(pid, fd)?;
        let f = self.files.get(&id).ok_or(EBADF)?;
        let listing = match (&f.listing, &f.obj) {
            (Some(l), _) => l.clone(),
            (None, Obj::Vol { dir: true, path, obj, .. }) => {
                let (agent, vol) = (self.cfg.agent, self.cfg.vol.ok_or(EBADF)?);
                let path = path.clone();
                let obj = *obj;
                let entries = host.fs(|v, r| v.readdir(r, agent, vol, &path)).ok_or(EIO)?.map_err(from_service)?;
                let mut l = alloc::vec![
                    Dirent { ino: obj, kind: Kind::Dir, name: ".".into() },
                    Dirent { ino: obj, kind: Kind::Dir, name: "..".into() },
                ];
                l.extend(entries.into_iter().map(|e| Dirent { ino: e.obj, kind: kind_of(e.kind), name: e.name }));
                if path == "/" {
                    for (n, ino) in [("dev", 2), ("proc", 3), ("sys", 4)] {
                        if !l.iter().any(|e| e.name == n) {
                            l.push(Dirent { ino: 0x7000_0000 + ino, kind: Kind::Dir, name: n.into() });
                        }
                    }
                }
                l
            }
            (None, Obj::SynthDir { entries, path }) => {
                let me = procfs::ino(path);
                let mut l = alloc::vec![
                    Dirent { ino: me, kind: Kind::Dir, name: ".".into() },
                    Dirent { ino: me, kind: Kind::Dir, name: "..".into() },
                ];
                l.extend(entries.iter().cloned());
                l
            }
            _ => return Err(ENOTDIR),
        };
        let start = f.off as usize;
        let mut out = Vec::new();
        let mut next = start;
        for e in listing.iter().skip(start) {
            if !vfs::put_dirent64(&mut out, len, e, next as u64 + 1) {
                break;
            }
            next += 1;
        }
        if out.is_empty() && next < listing.len() {
            return Err(EINVAL); // buffer too small for one entry
        }
        self.mm(tid)?.copy_out(buf, &out)?;
        let f = self.files.get_mut(&id).expect("present");
        f.off = next as u64;
        f.listing = Some(listing);
        Ok(out.len() as i64)
    }

    /// `pipe2`.
    pub(crate) fn pipe<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, flags: u32) -> Result<[i32; 2], Errno> {
        if flags & !(o::CLOEXEC | o::NONBLOCK) != 0 {
            return Err(EINVAL);
        }
        let p = self.alloc_obj();
        self.pipes.insert(p, Pipe { readers: 1, writers: 1, ..Pipe::default() });
        let nb = flags & o::NONBLOCK;
        let r = self.new_file(Obj::PipeR(p), o::RDONLY | nb);
        let w = self.new_file(Obj::PipeW(p), o::WRONLY | nb);
        let cloexec = flags & o::CLOEXEC != 0;
        let rfd = match self.install(pid, r, cloexec, 0) {
            Ok(fd) => fd,
            Err(e) => {
                self.put_file(host, r);
                self.put_file(host, w);
                return Err(e);
            }
        };
        let wfd = match self.install(pid, w, cloexec, 0) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = self.close_fd(host, pid, rfd);
                self.put_file(host, w);
                return Err(e);
            }
        };
        Ok([rfd, wfd])
    }

    /// `dup` / `dup2` / `dup3` / `F_DUPFD`: `to` exact (closing what is
    /// there) or the lowest free `>= min`.
    pub(crate) fn dup<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        fd: i32,
        to: Option<i32>,
        min: i32,
        cloexec: bool,
    ) -> Result<i32, Errno> {
        let file = self.fd(pid, fd)?;
        if let Some(t) = to {
            if !(0..MAX_FDS).contains(&t) {
                return Err(EBADF);
            }
            if t == fd {
                return Ok(t);
            }
            if self.procs[&pid].fds.contains_key(&t) {
                self.close_fd(host, pid, t)?;
            }
            self.files.get_mut(&file).expect("open").refs += 1;
            self.procs.get_mut(&pid).ok_or(ESRCH)?.fds.insert(t, Fd { file, cloexec });
            return Ok(t);
        }
        if !(0..MAX_FDS).contains(&min) {
            return Err(EINVAL);
        }
        self.files.get_mut(&file).expect("open").refs += 1;
        self.install(pid, file, cloexec, min).inspect_err(|_| {
            if let Some(f) = self.files.get_mut(&file) {
                f.refs -= 1;
            }
        })
    }

    /// Readiness of an open description (poll/epoll bits).
    pub(crate) fn readiness(&self, file: u64) -> u32 {
        let Some(f) = self.files.get(&file) else { return ev::NVAL };
        match &f.obj {
            Obj::PipeR(p) => self.pipes.get(p).map_or(ev::HUP, |pipe| {
                (if pipe.buf.is_empty() { 0 } else { ev::IN }) | (if pipe.writers == 0 { ev::HUP } else { 0 })
            }),
            Obj::PipeW(p) => self.pipes.get(p).map_or(ev::ERR, |pipe| {
                (if pipe.buf.len() < PIPE_BUF_BYTES { ev::OUT } else { 0 })
                    | (if pipe.readers == 0 { ev::ERR } else { 0 })
            }),
            Obj::Dev(Dev::Console, _) => ev::OUT,
            Obj::Epoll { .. } => 0,
            _ => ev::IN | ev::OUT,
        }
    }

    /// Register `tid` as a waiter on every pipe behind `files`.
    pub(crate) fn wait_on(&mut self, tid: Id, files: &[u64]) {
        for f in files {
            if let Some(Obj::PipeR(p) | Obj::PipeW(p)) = self.files.get(f).map(|f| &f.obj)
                && let Some(pipe) = self.pipes.get_mut(p)
            {
                pipe.waiters.insert(tid);
            }
        }
    }

    /// `readlink`: only `/proc` has links.
    pub(crate) fn readlink_path<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        path: &str,
    ) -> Result<String, Errno> {
        match vfs::route(path)? {
            Route::Proc(rest) => procfs::readlink(self, pid, &rest),
            _ => {
                self.stat_path(host, pid, path)?;
                Err(EINVAL)
            }
        }
    }

    /// `mkdir` / `unlink` / `rmdir` (authorised by the process's volume capability).
    pub(crate) fn dir_op<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        path: &str,
        op: DirOp,
    ) -> Result<(), Errno> {
        if vfs::route(path)? != Route::Volume {
            return Err(if op == DirOp::Mkdir { EEXIST } else { EACCES });
        }
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, vol) = (p.agent, p.vol.ok_or(EACCES)?);
        if op != DirOp::Mkdir {
            let st = self.stat_path(host, pid, path)?;
            match (op, st.mode & 0o170000 == 0o040000) {
                (DirOp::Unlink, true) => return Err(EISDIR),
                (DirOp::Rmdir, false) => return Err(ENOTDIR),
                _ => {}
            }
        }
        host.fs(|v, r| match op {
            DirOp::Mkdir => v.mkdir(r, agent, vol, path).map(|_| ()),
            DirOp::Unlink | DirOp::Rmdir => v.unlink(r, agent, vol, path),
        })
        .ok_or(EROFS)?
        .map_err(from_service)?;
        self.commit(host)
    }

    /// `ftruncate`.
    pub(crate) fn truncate_fd<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        fd: i32,
        size: u64,
    ) -> Result<(), Errno> {
        let f = self.file(pid, fd)?;
        if f.flags & o::ACCMODE == o::RDONLY {
            return Err(EINVAL);
        }
        let Obj::Vol { cap, dir: false, .. } = f.obj else { return Err(EINVAL) };
        let agent = self.cfg.agent;
        host.fs(|v, r| v.truncate(r, agent, cap, size)).ok_or(EIO)?.map_err(from_service)?;
        if let Ok(f) = self.file_mut(pid, fd)
            && let Obj::Vol { written, .. } = &mut f.obj
        {
            *written = true;
        }
        Ok(())
    }
}

/// Directory-changing operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirOp {
    Mkdir,
    Unlink,
    Rmdir,
}
