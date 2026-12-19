//! File descriptors and file I/O.
//!
//! Path operations are authorised against the *calling process's* volume
//! capability (its agent's table); the resulting open file description is
//! an AetherionFS file capability in the personality's table, shared by `dup`
//! and `fork` like a Linux open file description, and deleted when its
//! last descriptor closes. Writes are committed (an AetherionFS transaction)
//! when a written file is closed or synced, and after directory changes.
//!
//! Every volume operation is a [`FsJob`](crate::jobs::FsJob) run without the
//! personality lock (see [`crate::jobs`]); handlers commit their changes to
//! descriptors and offsets only after their last job.

use alloc::string::String;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};

use crate::errno::*;
use crate::jobs::{FsJob, FsVal, WalkEnd, WriteAt};
use crate::linux::{Fd, Host, Id, Linux, Obj, OpenFile, PIPE_BUF_BYTES, Pipe, Proc, kind_of};
use crate::mm::UserSpace;
use crate::procfs;
use crate::tty::Ctty;
use crate::vfs::{self, DEVICES, Dev, Dirent, Kind, Route, StatBuf};
use crate::waitq::Edge;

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
/// Device number of AetherionFS / the virtual trees in `stat`.
const DEV_VOLUME: u64 = 0x0801;
/// Device number of the `/data` volume.
const DEV_DATA: u64 = 0x0802;
const DEV_PROC: u64 = 0x0004;

/// `stat`'s device and inode of volume object `obj` (the personality's
/// numbering, [`crate::jobs::DATA_OBJ`] marking `/data`).
fn vol_ino(obj: u64) -> (u64, u64) {
    if obj & crate::jobs::DATA_OBJ != 0 { (DEV_DATA, obj & !crate::jobs::DATA_OBJ) } else { (DEV_VOLUME, obj) }
}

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
        // POSIX record locks go with any close of the file by the process.
        if let Some(key) = self.lock_key(f.file) {
            self.locks_release(key, crate::locks::Owner::Proc(pid));
        }
        self.put_file(host, f.file);
        Ok(())
    }

    /// `close_range(first, last, flags)`: close (or, with
    /// `CLOSE_RANGE_CLOEXEC`, mark close-on-exec) every descriptor in
    /// `first..=last`. `CLOSE_RANGE_UNSHARE` is honoured as Linux does it
    /// for a table nobody else uses: a process's threads share one table
    /// here, so a process with other threads gets `EINVAL` rather than
    /// closing their descriptors too.
    pub(crate) fn close_range<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        a: [u64; 6],
    ) -> crate::linux::SysResult {
        const UNSHARE: u64 = 2;
        const CLOEXEC: u64 = 4;
        let (first, last, flags) = (a[0] as u32, a[1] as u32, a[2]);
        if flags & !(UNSHARE | CLOEXEC) != 0 || first > last {
            return Err(EINVAL);
        }
        let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
        if flags & UNSHARE != 0 && p.threads.len() > 1 {
            return Err(EINVAL);
        }
        // Descriptors are non-negative `i32`s: `first` past `i32::MAX`
        // names none.
        let Ok(lo) = i32::try_from(first) else { return Ok(crate::linux::Ret::Val(0)) };
        let hi = i32::try_from(last).unwrap_or(i32::MAX);
        if flags & CLOEXEC != 0 {
            for (_, f) in p.fds.range_mut(lo..=hi) {
                f.cloexec = true;
            }
            return Ok(crate::linux::Ret::Val(0));
        }
        let gone: Vec<i32> = p.fds.range(lo..=hi).map(|(&fd, _)| fd).collect();
        for fd in gone {
            self.close_fd(host, pid, fd)?;
        }
        Ok(crate::linux::Ret::Val(0))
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
        // OFD locks go with the description's last close.
        if let Some(key) = self.lock_key(id) {
            self.locks_release(key, crate::locks::Owner::Ofd(id));
        }
        let mut f = self.files.remove(&id).expect("present");
        self.epoll_closed(id, &mut f.obj);
        match f.obj {
            Obj::Vol { cap, written, obj, .. } => {
                if self.file_cache(obj).is_some() {
                    self.shm_note();
                }
                self.close_vol(cap, written)
            }
            Obj::Unix(sock) => self.close_sock(host, sock),
            Obj::Memfd(_) => self.shm_note(),
            Obj::Input(_) => self.input_closed(id),
            Obj::Ptm(n) => self.pty_closed(n, true),
            Obj::Pts(n) => self.pty_closed(n, false),
            Obj::NetLane(lane) => self.close_netlane(lane),
            Obj::BusNode(desc) => self.close_bus_node(desc),
            Obj::InetDev(token) => self.close_inet_dev(token),
            Obj::Kmsg => {}
            Obj::Drm { client, .. } => self.deferred.close.push(crate::jobs::Close::Gpu { client }),
            Obj::NtObject { obj, .. } => {
                self.ntsync.put(obj);
            }
            Obj::Lane { lane } => self.drop_lane(host, lane),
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
                        // The other end sees a hang-up (readers) or an error (writers).
                        waiters.extend(pipe.wq.wake(Edge::Both));
                        pipe.readers == 0 && pipe.writers == 0
                    }
                    None => false,
                };
                if gone {
                    self.pipes.remove(&p);
                }
                self.wake_all(waiters);
            }
            // Threads still waiting through another reference: let them
            // see the descriptor gone.
            Obj::EventFd(crate::eventfd::Counter { wq, .. }) | Obj::TimerFd(crate::eventfd::Timer { wq, .. }) => {
                self.wake_all(wq.into_waiters())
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

    /// Lexical absolute form of `path` relative to `dirfd` (no link
    /// followed): for names that are not looked up on the volume.
    pub(crate) fn abs_path(&self, pid: Id, dirfd: i32, path: &str) -> Result<String, Errno> {
        let base = if path.starts_with('/') { String::from("/") } else { self.base_dir(pid, dirfd)? };
        vfs::resolve(&base, path)
    }

    /// Canonical absolute form of `path` relative to `dirfd`, as Linux's
    /// path walk finds it: on the volume one component at a time through
    /// its symbolic links (the last only with `follow`; `..` physically,
    /// `ELOOP` after 40 links), a job; in `/proc`, `/sys` and `/dev`
    /// lexically. A path that never touches the volume (no `..`, under a
    /// mount point) takes no job. The last component need not exist.
    pub(crate) fn path_at(&mut self, pid: Id, dirfd: i32, path: &str, follow: bool) -> Result<String, Errno> {
        self.path_at_hops(pid, dirfd, path, follow, 0)
    }

    /// [`path_at`](Self::path_at) after `proc_hops` of `/proc`'s links.
    fn path_at_hops(&mut self, pid: Id, dirfd: i32, path: &str, follow: bool, proc_hops: u32) -> Result<String, Errno> {
        let lexical = self.abs_path(pid, dirfd, path)?;
        if !vfs::has_dotdot(path) && vfs::route(&lexical).is_ok_and(|r| r != Route::Volume) {
            // `/proc`'s magic links (`self`, `exe`, `cwd`) lead elsewhere.
            if let Ok(Route::Proc(rest)) = vfs::route(&lexical)
                && let Some(next) = procfs::follow(self, pid, &rest, follow)
            {
                if proc_hops >= cherub_fs::MAX_HOPS {
                    return Err(ELOOP);
                }
                return self.path_at_hops(pid, AT_FDCWD, &next, follow, proc_hops + 1);
            }
            return Ok(lexical);
        }
        let mut raw = if path.starts_with('/') {
            String::from(path)
        } else {
            let mut b = self.base_dir(pid, dirfd)?;
            b.push('/');
            b.push_str(path);
            b
        };
        // One walk per volume the path passes through: the root's ends at
        // the `/data` mount point, `/data`'s where a link or `..` leaves it
        // (the links followed so far carry over).
        let mut hops = 0;
        for _ in 0..=cherub_fs::MAX_HOPS + 1 {
            let on_data = self.cfg.data.is_some().then(|| data_first(&raw)).flatten();
            if let Some(d) = on_data.clone() {
                raw = d;
            }
            let p = self.procs.get(&pid).ok_or(ESRCH)?;
            let Some(vol) = self.walk_cap(p, on_data.is_some()) else { return vfs::resolve("/", &raw) };
            let agent = p.agent;
            match self.fs(FsJob::Walk { agent, vol, path: core::mem::take(&mut raw), follow, hops })? {
                FsVal::Walked { path, end: WalkEnd::Here, .. } => return Ok(path),
                FsVal::Walked { path, end: WalkEnd::Mount, hops: h }
                    if self.cfg.data.is_some() && data_first(&path).is_some() =>
                {
                    (raw, hops) = (path, h);
                }
                FsVal::Walked { path, end: WalkEnd::Mount, .. } => return vfs::resolve("/", &path),
                FsVal::Walked { path, end: WalkEnd::Escape, hops: h } => (raw, hops) = (path, h),
                _ => return Err(EIO),
            }
        }
        Err(ELOOP)
    }

    /// The capability a path walk of process `p` presents on the root
    /// volume or (`data`) the `/data` volume: its own, or a directory scope
    /// of that volume (any: walking is metadata).
    pub(crate) fn walk_cap(&self, p: &Proc, data: bool) -> Option<CapId> {
        if p.scopes.is_empty() {
            return if data { p.data } else { p.vol };
        }
        p.scopes.iter().find(|s| crate::jobs::data_rel(&s.path).is_some() == data).map(|s| s.cap)
    }
}

/// `raw` (absolute, unnormalised) as a `/data/...` path when its first
/// component is `data` (the walk then starts on the `/data` volume).
fn data_first(raw: &str) -> Option<String> {
    let rest = raw.trim_start_matches('/').strip_prefix("data")?;
    (rest.is_empty() || rest.starts_with('/')).then(|| alloc::format!("/data{rest}"))
}

/// `struct statfs` (x86-64, 120 bytes) of a filesystem with Linux magic
/// `magic`: `(block size, blocks, free blocks, fsid)`.
fn statfs_buf(magic: u64, (bsize, blocks, free, fsid): (u64, u64, u64, u64)) -> [u8; 120] {
    let mut b = [0u8; 120];
    let mut put = |at: usize, v: u64| b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    put(0, magic);
    put(8, bsize);
    put(16, blocks);
    put(24, free); // f_bfree
    put(32, free); // f_bavail: no blocks are reserved for root
    put(56, fsid);
    put(64, 255); // f_namelen
    put(72, bsize); // f_frsize
    b
}

/// `statfs` magic numbers (Linux's `magic.h`).
mod magic {
    /// AetherionFS (`AETH`).
    pub const AETHERION: u64 = 0x4854_4541;
    pub const PROC: u64 = 0x9fa0;
    pub const SYSFS: u64 = 0x6265_6572;
    /// `/dev` (devtmpfs reports tmpfs's) and memfds (shmem).
    pub const TMPFS: u64 = 0x0102_1994;
    pub const PIPEFS: u64 = 0x5049_5045;
    pub const SOCKFS: u64 = 0x534f_434b;
    pub const ANON_INODE: u64 = 0x0904_1934;
}

impl<S: UserSpace> Linux<S> {
    /// `statfs` / `fstatfs` of what `st` describes (from `stat` / `fstat`,
    /// so a missing path or descriptor failed already). The volumes report
    /// their blocks (a job: the volume is the kernel's; used blocks count
    /// garbage until the next collection), the virtual trees 0 as Linux's
    /// do.
    pub(crate) fn statfs_of(&mut self, st: &StatBuf) -> Result<[u8; 120], Errno> {
        const PAGE: u64 = crate::mm::PAGE;
        let (magic, counts) = match st.dev {
            DEV_VOLUME | DEV_DATA => {
                let vol = if st.dev == DEV_DATA { self.cfg.data } else { self.cfg.vol };
                let (agent, vol) = (self.cfg.agent, vol.ok_or(ENOSYS)?);
                let FsVal::Statfs(i) = self.fs(FsJob::Statfs { agent, vol })? else { return Err(EIO) };
                let bsize = cherub_fs::BLOCK_SIZE as u64;
                let mut id = [0u8; 8];
                id.copy_from_slice(&i.uuid[..8]);
                let free = i.total_blocks.saturating_sub(i.used_blocks);
                (magic::AETHERION, (bsize, i.total_blocks, free, u64::from_le_bytes(id)))
            }
            DEV_PROC => (magic::PROC, (PAGE, 0, 0, 0)),
            d if d == DEV_PROC + 1 => (magic::SYSFS, (PAGE, 0, 0, 0)),
            d if d == DEV_PROC + 2 || d == DEV_PROC + 8 => (magic::TMPFS, (PAGE, 0, 0, 0)),
            d if d == DEV_PROC + 3 => (magic::PIPEFS, (PAGE, 0, 0, 0)),
            d if d == DEV_PROC + 7 => (magic::SOCKFS, (PAGE, 0, 0, 0)),
            _ => (magic::ANON_INODE, (PAGE, 0, 0, 0)),
        };
        Ok(statfs_buf(magic, counts))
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
                // A bound AF_UNIX name (the personality's namespace).
                if let Some(&sock) = self.unix.names.get(path.as_bytes()) {
                    return Ok(StatBuf::new(DEV_PROC + 7, sock, Kind::Sock, 0));
                }
                let p = self.procs.get(&pid).ok_or(ESRCH)?;
                let (agent, vol) = (p.agent, self.walk_cap(p, self.on_data(path)).ok_or(EACCES)?);
                let FsVal::Stat(st) = self.fs(FsJob::Stat { agent, vol, path: path.into() })? else { return Err(EIO) };
                let size = self.file_cache(st.obj).map_or(st.size, |c| self.shm_size(c));
                let (dev, ino) = vol_ino(st.obj);
                Ok(StatBuf::new(dev, ino, kind_of(st.kind), size)
                    .with_perm(st.mode)
                    .with_mtime(st.mtime)
                    .with_nlink(st.nlink))
            }
            Route::Proc(rest) => {
                let node = procfs::lookup(self, host, pid, &rest)?;
                Ok(StatBuf::new(DEV_PROC, node.ino, node.kind, node.size))
            }
            Route::Sys(rest) => {
                let node = self.sys_lookup(host, &rest)?;
                Ok(StatBuf::new(DEV_PROC + 1, node.ino, node.kind, node.size).with_perm(sys_perm(node.kind)))
            }
            Route::DevDir => Ok(StatBuf::new(DEV_PROC + 2, 1, Kind::Dir, 0)),
            Route::DriDir => Ok(StatBuf::new(DEV_PROC + 2, 2, Kind::Dir, 0)),
            Route::InputDir => Ok(StatBuf::new(DEV_PROC + 2, 3, Kind::Dir, 0)),
            Route::PtsDir => Ok(StatBuf::new(DEV_PROC + 2, 4, Kind::Dir, 0)),
            Route::LogsDir if self.logs_served() => {
                Ok(StatBuf::new(DEV_PROC + 2, 5, Kind::Dir, 0).with_perm(Some(0o755)))
            }
            Route::LogsDir => Err(ENOENT),
            Route::Log(name) => {
                let (file, size) = self.log_file(&name).ok_or(ENOENT)?;
                Ok(StatBuf::new(DEV_PROC + 2, crate::logs::INO_BASE + u64::from(file), Kind::File, size)
                    .with_perm(Some(0o644)))
            }
            Route::Pts(n) if !self.pts_exists(n) => Err(ENOENT),
            Route::Pts(n) => {
                let rdev = vfs::makedev(136, n);
                let mut st = StatBuf::new(DEV_PROC + 2, rdev, Kind::Char, 0);
                st.rdev = rdev;
                Ok(st)
            }
            Route::Dev(_, rdev) | Route::Dri(_, rdev) => {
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
        mode: u32,
    ) -> Result<i32, Errno> {
        if flags & o::TMPFILE == o::TMPFILE {
            return Err(EOPNOTSUPP);
        }
        // O_NOFOLLOW and O_CREAT|O_EXCL leave a last link unfollowed (the
        // open then fails ELOOP / EEXIST on it).
        let follow = flags & o::NOFOLLOW == 0 && flags & (o::CREAT | o::EXCL) != (o::CREAT | o::EXCL);
        let path = self.path_at(pid, dirfd, path, follow)?;
        let acc = flags & o::ACCMODE;
        let wants_write = acc != o::RDONLY || flags & (o::CREAT | o::TRUNC) != 0;
        let status = flags & (o::ACCMODE | o::APPEND | o::NONBLOCK);
        let cloexec = flags & o::CLOEXEC != 0;
        let mut start = None;
        let obj = match vfs::route(&path)? {
            Route::Volume if self.unix.names.contains_key(path.as_bytes()) => return Err(ENXIO),
            Route::Volume => return self.open_volume(host, pid, path, flags, mode),
            Route::Proc(rest) => {
                // A sealed enclave's memory, layout and environment are not
                // for other processes to see (or to write: `/proc/<pid>/mem`
                // opened for writing is a tampering attempt).
                if let Some((target, file)) = procfs::pid_path(self, pid, &rest)
                    && matches!(file.as_str(), "mem" | "maps" | "environ")
                    && self.sealed_against(pid, target)
                {
                    use crate::attest::EnclaveOp;
                    let op = if wants_write && file == "mem" { EnclaveOp::WriteMemory } else { EnclaveOp::Introspect };
                    self.enclave_denied(host, pid, target, op);
                    return Err(EACCES);
                }
                if wants_write {
                    return Err(EACCES);
                }
                match procfs::open(self, host, pid, &rest)? {
                    procfs::Opened::File(data) => Obj::Synth { data, path },
                    procfs::Opened::Dir(entries) => Obj::SynthDir { path, entries },
                    // `/proc/<pid>/exe`: open the executable itself.
                    procfs::Opened::Follow(target) => return self.open_volume(host, pid, target, flags, 0),
                }
            }
            Route::Sys(rest) => {
                if wants_write {
                    return Err(EACCES);
                }
                match self.sys_open(host, pid, &rest)? {
                    procfs::Opened::Dir(entries) => Obj::SynthDir { path, entries },
                    procfs::Opened::File(data) => Obj::Synth { data, path },
                    procfs::Opened::Follow(_) => return Err(ENOENT),
                }
            }
            Route::DevDir => {
                if wants_write {
                    return Err(EISDIR);
                }
                let mut entries: Vec<Dirent> = DEVICES
                    .iter()
                    .map(|d| Dirent { ino: vfs::makedev(d.2, d.3), kind: Kind::Char, name: d.0.into() })
                    .collect();
                entries.push(Dirent { ino: 2, kind: Kind::Dir, name: "dri".into() });
                entries.push(Dirent { ino: 3, kind: Kind::Dir, name: "input".into() });
                entries.push(Dirent { ino: 4, kind: Kind::Dir, name: "pts".into() });
                if self.logs_served() {
                    entries.push(Dirent { ino: 5, kind: Kind::Dir, name: "aetherion-logs".into() });
                }
                Obj::SynthDir { path, entries }
            }
            Route::PtsDir => {
                if wants_write {
                    return Err(EISDIR);
                }
                let entries = self
                    .pts_list()
                    .into_iter()
                    .map(|n| Dirent { ino: vfs::makedev(136, n), kind: Kind::Char, name: alloc::format!("{n}") })
                    .collect();
                Obj::SynthDir { path, entries }
            }
            Route::Pts(n) => {
                if flags & o::DIRECTORY != 0 {
                    return Err(ENOTDIR);
                }
                self.open_pts(pid, n, flags & o::NOCTTY != 0)?
            }
            Route::LogsDir => {
                if !self.logs_served() {
                    return Err(if flags & o::CREAT != 0 { EROFS } else { ENOENT });
                }
                if wants_write {
                    return Err(EISDIR);
                }
                Obj::SynthDir { path, entries: self.log_dirents() }
            }
            Route::Log(name) => self.open_log(host, pid, &name, flags)?,
            Route::InputDir => {
                if wants_write {
                    return Err(EISDIR);
                }
                let entries = vfs::INPUT_NODES
                    .iter()
                    .map(|d| Dirent { ino: vfs::makedev(d.2, d.3), kind: Kind::Char, name: d.0.into() })
                    .collect();
                Obj::SynthDir { path, entries }
            }
            Route::DriDir => {
                if wants_write {
                    return Err(EISDIR);
                }
                let entries = vfs::DRI_NODES
                    .iter()
                    .map(|d| Dirent { ino: vfs::makedev(d.2, d.3), kind: Kind::Char, name: d.0.into() })
                    .collect();
                Obj::SynthDir { path, entries }
            }
            Route::Dri(node, rdev) => {
                if flags & o::DIRECTORY != 0 {
                    return Err(ENOTDIR);
                }
                // The process's GPU capability decides: READ to open at all;
                // the client gets exactly the rights the capability carries.
                let rights = self.authorize_gpu(host, pid, Rights::READ)?;
                let owner = self.procs.get(&pid).map_or(0, |p| p.agent.get());
                let crate::jobs::GpuVal::Client(client) =
                    self.gpu(crate::jobs::GpuJob::Open { node, rights, owner })?
                else {
                    return Err(EIO);
                };
                Obj::Drm { client, node, rdev, events: Default::default() }
            }
            Route::Dev(d, rdev) => {
                if flags & o::DIRECTORY != 0 {
                    return Err(ENOTDIR);
                }
                if d == Dev::NtSync {
                    self.open_ntsync(host, pid)?
                } else if d == Dev::NvmeLane {
                    self.open_blk_lanes(host, pid)?
                } else if d == Dev::Attest {
                    self.open_attest(host, pid)?
                } else if d == Dev::Net {
                    self.open_netdev(host, pid)?
                } else if d == Dev::Bus {
                    self.open_bus_node()?
                } else if d == Dev::Data {
                    self.open_data_dev(host, pid)?;
                    Obj::Dev(d, rdev)
                } else if d == Dev::Inet {
                    self.open_inet_dev(host, pid)?
                } else if d == Dev::Kmsg {
                    let (obj, first) = self.open_kmsg(host, pid)?;
                    start = Some(first);
                    obj
                } else if let Dev::Input(dev) = d {
                    self.open_input(host, pid, dev)?
                } else if d == Dev::Ptmx {
                    self.open_ptmx()?
                } else if d == Dev::Tty {
                    // The opener's controlling terminal.
                    match self.procs.get(&pid).map(|p| p.ctty) {
                        Some(Ctty::Console) => Obj::Dev(Dev::Console, rdev),
                        Some(Ctty::Pty(n)) => self.open_pts(pid, n, true)?,
                        _ => return Err(ENXIO),
                    }
                } else {
                    Obj::Dev(d, rdev)
                }
            }
        };
        if flags & o::DIRECTORY != 0 && !matches!(obj, Obj::SynthDir { .. }) {
            return Err(ENOTDIR);
        }
        let id = self.new_file(obj, status);
        if let (Some(off), Some(f)) = (start, self.files.get_mut(&id)) {
            f.off = off;
        }
        self.install_new(host, pid, id, cloexec)
    }

    fn open_volume<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        path: String,
        flags: u32,
        mode: u32,
    ) -> Result<i32, Errno> {
        let acc = flags & o::ACCMODE;
        let mut needed = Rights::READ;
        if acc != o::RDONLY || flags & (o::CREAT | o::TRUNC) != 0 {
            needed = needed | Rights::WRITE;
        }
        if acc == o::WRONLY && flags & o::CREAT == 0 {
            needed = Rights::WRITE;
        }
        self.authorize(host, pid, needed, Some((&path, false)))?;
        let scope = self.scope_auth(pid, needed, &path)?;
        // O_CREAT: the new file's mode is `mode & ~umask`.
        let umask = self.procs.get(&pid).ok_or(ESRCH)?.umask;
        let mode = (flags & o::CREAT != 0).then_some(mode & !umask & 0o7777);
        let (agent, vol) = (self.cfg.agent, self.own_vol(&path).ok_or(ENOENT)?);
        let FsVal::Opened { cap, stat, dir, changed } = self.fs(FsJob::Open {
            agent,
            vol,
            path: path.clone(),
            flags,
            mode,
            busy: self.mapped_objects(true),
            scope,
        })?
        else {
            return Err(EIO);
        };
        // O_TRUNC of a file whose shared cache lives: the cache is the file.
        if flags & o::TRUNC != 0
            && acc != o::RDONLY
            && let Some(c) = self.file_cache(stat.obj)
        {
            self.shm_truncate(host, c, 0)?;
        }
        let obj = Obj::Vol { cap, obj: stat.obj, dir, path, written: changed };
        let id = self.new_file(obj, flags & (o::ACCMODE | o::APPEND | o::NONBLOCK));
        self.install_new(host, pid, id, flags & o::CLOEXEC != 0)
    }

    /// Commit AetherionFS (after directory changes and on `sync`): the
    /// root volume, then `/data`.
    pub(crate) fn commit(&mut self) -> Result<(), Errno> {
        let agent = self.cfg.agent;
        for vol in [self.cfg.vol, self.cfg.data].into_iter().flatten() {
            self.fs(FsJob::Sync { agent, vol })?;
        }
        Ok(())
    }

    /// Read from `fd` into the user buffers `iov` (`(address, length)`
    /// pairs, filled in order; `at`: pread offset). `Ok(None)`: would block
    /// (waiter registered). Data is copied out before anything is consumed,
    /// so a bad buffer loses nothing.
    pub(crate) fn read_fd<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        fd: i32,
        iov: &[(u64, usize)],
        at: Option<u64>,
    ) -> Result<Option<usize>, Errno> {
        let pid = self.pid_of(tid)?;
        let len = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1)).min(MAX_IO);
        let id = self.fd(pid, fd)?;
        let f = self.files.get(&id).ok_or(EBADF)?;
        if f.flags & o::ACCMODE == o::WRONLY {
            return Err(EBADF);
        }
        let off = at.unwrap_or(f.off);
        let nonblock = f.flags & o::NONBLOCK != 0;
        // Shared objects: a memfd, or a volume file with a shared cache.
        let shared = match &f.obj {
            Obj::Memfd(m) => Some(*m),
            Obj::Vol { obj, dir: false, .. } => self.file_cache(*obj),
            _ => None,
        };
        if let Some(m) = shared {
            let n = self.shm_read(tid, m, off, iov)?;
            if at.is_none()
                && let Some(f) = self.files.get_mut(&id)
            {
                f.off = off + n as u64;
            }
            return Ok(Some(n));
        }
        let data: Vec<u8> = match &f.obj {
            Obj::Vol { dir: true, .. } | Obj::SynthDir { .. } => return Err(EISDIR),
            Obj::Drm { .. } => return if at.is_some() { Err(ESPIPE) } else { self.drm_read(tid, id, iov) },
            Obj::Unix(_) => return if at.is_some() { Err(ESPIPE) } else { self.sock_read(host, tid, fd, iov) },
            Obj::Input(_) => return if at.is_some() { Err(ESPIPE) } else { self.input_read(tid, id, iov) },
            Obj::Dev(Dev::Console, _) => return self.tty_read(tid, iov, nonblock),
            Obj::Ptm(n) => {
                return if at.is_some() { Err(ESPIPE) } else { self.pty_read(tid, (*n, true), iov, nonblock) };
            }
            Obj::Pts(n) => {
                return if at.is_some() { Err(ESPIPE) } else { self.pty_read(tid, (*n, false), iov, nonblock) };
            }
            Obj::NetDev
            | Obj::NetLane(_)
            | Obj::Dev(Dev::Net | Dev::Bus | Dev::Inet | Dev::Kmsg | Dev::Input(_), _) => {
                return Err(EINVAL);
            }
            Obj::InetDev(t) => {
                let t = *t;
                return if at.is_some() { Err(ESPIPE) } else { self.inet_dev_read(tid, t, iov, nonblock) };
            }
            Obj::Kmsg => return if at.is_some() { Err(ESPIPE) } else { self.kmsg_read(host, tid, id, iov, nonblock) },
            Obj::Dev(Dev::Data, _) => self.data_dev_read(host, len)?,
            Obj::BusNode(_) => return if at.is_some() { Err(ESPIPE) } else { self.bus_node_read(tid, id, iov) },
            Obj::EventFd(_) | Obj::TimerFd(_) => {
                let total = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1));
                return if at.is_some() { Err(ESPIPE) } else { self.counter_read(tid, id, iov, total, nonblock) };
            }
            Obj::Memfd(_) => return Err(EBADF),
            Obj::Ruleset(_) => return Err(EINVAL),
            Obj::NtSyncDev { .. } | Obj::NtObject { .. } | Obj::Dev(Dev::NtSync, _) => return Err(EINVAL),
            Obj::BlkLanes | Obj::Lane { .. } | Obj::Dev(Dev::NvmeLane, _) => return Err(EINVAL),
            Obj::Dev(Dev::Attest, _) => return Err(EINVAL),
            // Resolved at open: never a description's object.
            Obj::Dev(Dev::Tty | Dev::Ptmx, _) => return Err(EINVAL),
            Obj::AttestDev { .. } => self.attest_reply(id, len),
            Obj::LogFile { file } => {
                let file = *file;
                self.log_read(host, pid, file, off, len)?
            }
            Obj::Vol { cap, .. } => {
                let (agent, cap) = (self.cfg.agent, *cap);
                let FsVal::Data(b) = self.fs(FsJob::Read { agent, cap, off, len })? else { return Err(EIO) };
                b
            }
            Obj::Synth { data, .. } => {
                let s = (off as usize).min(data.len());
                data[s..(s + len).min(data.len())].to_vec()
            }
            Obj::Dev(Dev::Null, _) => Vec::new(),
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
                    pipe.wq.wait(tid);
                    return Ok(None);
                }
                let n = len.min(pipe.buf.len());
                let data: Vec<u8> = pipe.buf.iter().take(n).copied().collect();
                let n = self.scatter(tid, iov, &data)?;
                let pipe = self.pipes.get_mut(&p).expect("present");
                pipe.buf.drain(..n);
                let waiters = pipe.wq.wake(Edge::Write);
                self.wake_all(waiters);
                return Ok(Some(n));
            }
            Obj::PipeW(_) | Obj::Epoll { .. } => return Err(EBADF),
        };
        let n = self.scatter(tid, iov, &data)?;
        if at.is_none()
            && let Some(f) = self.files.get_mut(&id)
            && !matches!(f.obj, Obj::Dev(..))
        {
            f.off = off + n as u64;
        }
        Ok(Some(n))
    }

    /// Copy `data` into the user buffers `iov` in order; returns the bytes
    /// copied (`EFAULT` only if the very first byte cannot be written).
    pub(crate) fn scatter(&mut self, tid: Id, iov: &[(u64, usize)], data: &[u8]) -> Result<usize, Errno> {
        let mut done = 0;
        for &(addr, len) in iov {
            if done == data.len() {
                break;
            }
            let k = len.min(data.len() - done);
            if let Err(e) = self.mm(tid)?.copy_out(addr, &data[done..done + k]) {
                return if done == 0 { Err(e) } else { Ok(done) };
            }
            done += k;
        }
        Ok(done)
    }

    /// Copy up to `max` bytes out of the user buffers `iov`, in order
    /// (`EFAULT` only if the very first byte cannot be read).
    pub(crate) fn gather(&mut self, tid: Id, iov: &[(u64, usize)], max: usize) -> Result<Vec<u8>, Errno> {
        let mut out = Vec::new();
        for &(addr, len) in iov {
            let k = len.min(max - out.len());
            if k == 0 {
                break;
            }
            let mut b = alloc::vec![0u8; k];
            if let Err(e) = self.mm(tid)?.copy_in(addr, &mut b) {
                // A page still to be filled is not a short write: the call
                // runs again once it is (nothing was written yet).
                if out.is_empty() || e == crate::mm::EFILL {
                    return Err(e);
                }
                break;
            }
            out.extend_from_slice(&b);
        }
        Ok(out)
    }

    /// Write the user buffers `iov` (in order) to `fd`.
    pub(crate) fn write_fd<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        fd: i32,
        iov: &[(u64, usize)],
        at: Option<u64>,
    ) -> Result<Option<usize>, Errno> {
        let pid = self.pid_of(tid)?;
        let len = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1)).min(MAX_IO);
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
                self.pipes.get_mut(&p).expect("present").wq.wait(tid);
                return Ok(None);
            }
            let data = self.gather(tid, iov, len.min(room))?;
            let pipe = self.pipes.get_mut(&p).expect("present");
            pipe.buf.extend(&data);
            let waiters = pipe.wq.wake(Edge::Read);
            self.wake_all(waiters);
            return Ok(Some(data.len()));
        }
        if matches!(f.obj, Obj::EventFd(_) | Obj::TimerFd(_)) {
            if at.is_some() {
                return Err(ESPIPE);
            }
            let nonblock = f.flags & o::NONBLOCK != 0;
            return self.counter_write(tid, id, iov, nonblock);
        }
        if matches!(f.obj, Obj::Unix(_)) {
            if at.is_some() {
                return Err(ESPIPE);
            }
            return self.sock_send(host, tid, pid, fd, iov, 0, None, Vec::new());
        }
        if let Some(end) = f.obj.pty() {
            if at.is_some() {
                return Err(ESPIPE);
            }
            let nonblock = f.flags & o::NONBLOCK != 0;
            return self.pty_write(host, tid, end, iov, len, nonblock);
        }
        let shared = match &f.obj {
            Obj::Memfd(m) => Some(*m),
            Obj::Vol { obj, dir: false, .. } => self.file_cache(*obj),
            _ => None,
        };
        if let Some(m) = shared {
            let pos = match (at, f.flags & o::APPEND != 0) {
                (Some(o), _) => Some(o),
                (None, true) => None,
                (None, false) => Some(f.off),
            };
            let (n, wrote_at) = self.shm_write(host, tid, m, pos, iov)?;
            if let Some(f) = self.files.get_mut(&id) {
                if at.is_none() {
                    f.off = wrote_at + n as u64;
                }
                if let Obj::Vol { written, .. } = &mut f.obj {
                    *written = true;
                }
            }
            return Ok(Some(n));
        }
        if matches!(f.obj, Obj::Input(_) | Obj::NetDev | Obj::NetLane(_) | Obj::Drm { .. }) {
            return Err(EINVAL);
        }
        if matches!(self.files.get(&id).map(|f| &f.obj), Some(Obj::Kmsg)) {
            // Ring 3 adds no kernel records.
            return Err(EPERM);
        }
        let mut data = self.gather(tid, iov, len)?;
        let f = self.files.get(&id).ok_or(EBADF)?;
        if matches!(f.obj, Obj::Dev(Dev::Data, _)) {
            // One command per write; the passphrase in it is wiped here.
            let whole = len >= data.len() && iov.iter().fold(0usize, |a, v| a.saturating_add(v.1)) == data.len();
            let r = if whole { self.data_dev_write(host, pid, &data) } else { Err(EINVAL) };
            cherub_crypto::secret::Wipe::wipe(&mut data);
            return r.map(Some);
        }
        if matches!(f.obj, Obj::AttestDev { .. }) {
            if at.is_some() {
                return Err(ESPIPE);
            }
            return self.attest_command(host, pid, id, &data).map(Some);
        }
        if let Obj::InetDev(token) = f.obj {
            if at.is_some() {
                return Err(ESPIPE);
            }
            if len < data.len() || iov.iter().fold(0usize, |a, v| a.saturating_add(v.1)) != data.len() {
                return Err(EINVAL);
            }
            return self.inet_dev_write(token, &data).map(Some);
        }
        if let Obj::BusNode(desc) = f.obj {
            if at.is_some() {
                return Err(ESPIPE);
            }
            // One record per write: a partial record is refused whole.
            if len < data.len() || iov.iter().fold(0usize, |a, v| a.saturating_add(v.1)) != data.len() {
                return Err(EINVAL);
            }
            return self.bus_node_write(host, pid, desc, &data).map(Some);
        }
        if let Obj::LogFile { file } = f.obj {
            let off = match (at, f.flags & o::APPEND != 0) {
                (Some(o), _) => o,
                (None, true) => self.log_size(file),
                (None, false) => f.off,
            };
            let n = self.log_write(host, pid, file, off, &data)?;
            if at.is_none()
                && let Some(f) = self.files.get_mut(&id)
            {
                f.off = off + n as u64;
            }
            return Ok(Some(n));
        }
        let append = f.flags & o::APPEND != 0;
        let n = match &f.obj {
            Obj::Vol { dir: true, .. } => return Err(EISDIR),
            Obj::Vol { cap, .. } => {
                let (agent, cap) = (self.cfg.agent, *cap);
                let pos = match (at, append) {
                    (Some(o), _) => WriteAt::At(o),
                    (None, true) => WriteAt::End,
                    (None, false) => WriteAt::At(f.off),
                };
                let FsVal::Wrote { n, at: wrote_at } = self.fs(FsJob::Write { agent, cap, at: pos, data })? else {
                    return Err(EIO);
                };
                if let Some(f) = self.files.get_mut(&id)
                    && let Obj::Vol { written, .. } = &mut f.obj
                {
                    *written = true;
                    if at.is_none() {
                        f.off = wrote_at + n as u64;
                    }
                }
                n
            }
            Obj::Dev(Dev::Console, _) => {
                self.input.out.feed(&data);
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
    pub(crate) fn fstat_file<H: Host<Space = S>>(&mut self, _host: &mut H, pid: Id, fd: i32) -> Result<StatBuf, Errno> {
        let file_ino = self.fd(pid, fd)?;
        let f = self.file(pid, fd)?;
        let chardev = |rdev: u64| {
            let mut st = StatBuf::new(DEV_PROC + 2, rdev, Kind::Char, 0);
            st.rdev = rdev;
            st
        };
        Ok(match &f.obj {
            Obj::Vol { cap, dir, obj, .. } => {
                let (agent, cap, dir, obj) = (self.cfg.agent, *cap, *dir, *obj);
                let FsVal::Stat(st) = self.fs(FsJob::Fstat { agent, cap })? else { return Err(EIO) };
                // A shared cache is the file: its size wins.
                let size = self.file_cache(obj).map_or(st.size, |c| self.shm_size(c));
                StatBuf::new(vol_ino(st.obj).0, vol_ino(st.obj).1, if dir { Kind::Dir } else { Kind::File }, size)
                    .with_perm(st.mode)
                    .with_mtime(st.mtime)
                    .with_nlink(st.nlink)
            }
            Obj::Unix(s) => StatBuf::new(DEV_PROC + 7, *s, Kind::Sock, 0),
            Obj::Memfd(m) => StatBuf::new(DEV_PROC + 8, *m, Kind::File, self.shm_size(*m)),
            Obj::Input(r) => chardev(vfs::makedev(13, 64 + u32::from(r.dev))),
            Obj::Ptm(_) => chardev(vfs::makedev(5, 2)),
            Obj::Pts(n) => chardev(vfs::makedev(136, *n)),
            Obj::NetDev => chardev(vfs::makedev(10, 242)),
            Obj::BusNode(_) => chardev(vfs::makedev(10, 243)),
            Obj::InetDev(_) => chardev(vfs::makedev(10, 244)),
            Obj::Kmsg => chardev(vfs::makedev(1, 11)),
            Obj::EventFd(_) | Obj::TimerFd(_) | Obj::Ruleset(_) => StatBuf::new(DEV_PROC + 10, file_ino, Kind::File, 0),
            Obj::NetLane(l) => StatBuf::new(DEV_PROC + 9, *l, Kind::File, 0),
            // `/sys` files report a sysfs attribute's size, as `stat` does.
            Obj::Synth { path, .. } if path.starts_with("/sys/") => {
                StatBuf::new(DEV_PROC + 1, procfs::ino(path), Kind::File, crate::sysfs::ATTR_SIZE)
                    .with_perm(sys_perm(Kind::File))
            }
            Obj::SynthDir { path, .. } if path == "/sys" || path.starts_with("/sys/") => {
                StatBuf::new(DEV_PROC + 1, procfs::ino(path), Kind::Dir, 0).with_perm(sys_perm(Kind::Dir))
            }
            Obj::Synth { data, path } => StatBuf::new(DEV_PROC, procfs::ino(path), Kind::File, data.len() as u64),
            Obj::SynthDir { path, .. } => StatBuf::new(DEV_PROC, procfs::ino(path), Kind::Dir, 0),
            Obj::Dev(_, rdev) | Obj::Drm { rdev, .. } => {
                let mut st = StatBuf::new(DEV_PROC + 2, *rdev, Kind::Char, 0);
                st.rdev = *rdev;
                st
            }
            Obj::PipeR(p) | Obj::PipeW(p) => StatBuf::new(DEV_PROC + 3, *p, Kind::Fifo, 0),
            Obj::Epoll { .. } => StatBuf::new(DEV_PROC + 4, 0, Kind::File, 0),
            Obj::NtSyncDev { .. } => {
                let rdev = vfs::makedev(10, 125);
                let mut st = StatBuf::new(DEV_PROC + 2, rdev, Kind::Char, 0);
                st.rdev = rdev;
                st
            }
            Obj::NtObject { obj, .. } => StatBuf::new(DEV_PROC + 5, *obj, Kind::File, 0),
            Obj::BlkLanes => {
                let rdev = vfs::makedev(10, 240);
                let mut st = StatBuf::new(DEV_PROC + 2, rdev, Kind::Char, 0);
                st.rdev = rdev;
                st
            }
            Obj::Lane { lane } => StatBuf::new(DEV_PROC + 6, *lane, Kind::File, 0),
            Obj::LogFile { file } => {
                StatBuf::new(DEV_PROC + 2, crate::logs::INO_BASE + u64::from(*file), Kind::File, self.log_size(*file))
                    .with_perm(Some(0o644))
            }
            Obj::AttestDev { .. } => {
                let rdev = vfs::makedev(10, 241);
                let mut st = StatBuf::new(DEV_PROC + 2, rdev, Kind::Char, 0);
                st.rdev = rdev;
                st
            }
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
            Obj::Memfd(m) => self.shm_size(*m) as i64,
            Obj::LogFile { file } => self.log_size(*file) as i64,
            Obj::Kmsg => return self.kmsg_seek(host, pid, fd, off, whence),
            Obj::Dev(..) | Obj::Drm { .. } => return Ok(0),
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
        _host: &mut H,
        tid: Id,
        fd: i32,
        buf: u64,
        len: usize,
    ) -> Result<i64, Errno> {
        let pid = self.pid_of(tid)?;
        let id = self.fd(pid, fd)?;
        enum Src {
            Cached(Vec<Dirent>),
            Vol(String, u64),
            Synth(Vec<Dirent>, String),
        }
        let f = self.files.get(&id).ok_or(EBADF)?;
        let start = f.off as usize;
        let src = match (f.listing.clone(), &f.obj) {
            (Some(l), _) => Src::Cached(l),
            (None, Obj::Vol { dir: true, path, obj, .. }) => Src::Vol(path.clone(), *obj),
            (None, Obj::SynthDir { entries, path }) => Src::Synth(entries.clone(), path.clone()),
            _ => return Err(ENOTDIR),
        };
        let listing = match src {
            Src::Cached(l) => l,
            Src::Vol(path, obj) => {
                let (agent, vol) = (self.cfg.agent, self.own_vol(&path).ok_or(EBADF)?);
                let FsVal::Entries(entries) = self.fs(FsJob::Readdir { agent, vol, path: path.clone() })? else {
                    return Err(EIO);
                };
                // `d_ino` is `stat`'s inode number (untagged).
                let ino = vol_ino(obj).1;
                let mut l = alloc::vec![
                    Dirent { ino, kind: Kind::Dir, name: ".".into() },
                    Dirent { ino, kind: Kind::Dir, name: "..".into() },
                ];
                l.extend(entries.into_iter().map(|e| Dirent {
                    ino: vol_ino(e.obj).1,
                    kind: kind_of(e.kind),
                    name: e.name,
                }));
                if path == "/" {
                    for (n, ino) in [("dev", 2), ("proc", 3), ("sys", 4)] {
                        if !l.iter().any(|e| e.name == n) {
                            l.push(Dirent { ino: 0x7000_0000 + ino, kind: Kind::Dir, name: n.into() });
                        }
                    }
                    // `/data` is a mount point whether or not the root
                    // volume holds a directory of that name.
                    if self.data_visible() {
                        l.retain(|e| e.name != "data");
                        l.push(Dirent { ino: cherub_fs::ROOT_OBJECT, kind: Kind::Dir, name: "data".into() });
                    }
                }
                l
            }
            Src::Synth(entries, path) => {
                let me = procfs::ino(&path);
                let mut l = alloc::vec![
                    Dirent { ino: me, kind: Kind::Dir, name: ".".into() },
                    Dirent { ino: me, kind: Kind::Dir, name: "..".into() },
                ];
                l.extend(entries);
                l
            }
        };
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
            Obj::Dev(Dev::Console, _) => self.tty_readiness(),
            Obj::Ptm(n) => self.pty_readiness((*n, true)),
            Obj::Pts(n) => self.pty_readiness((*n, false)),
            Obj::Epoll { .. } | Obj::NetDev => 0,
            Obj::Unix(s) => self.sock_readiness(*s),
            Obj::Input(_) => self.input_readiness(file),
            Obj::NetLane(l) => self.netlane_readiness(*l),
            Obj::BusNode(d) => self.bus_node_readiness(*d),
            Obj::InetDev(t) => self.inet_dev_readiness(*t),
            Obj::Kmsg => self.files.get(&file).map_or(ev::NVAL, |f| self.kmsg_readiness(f.off)),
            Obj::EventFd(c) => c.readiness(),
            Obj::TimerFd(t) => t.readiness(self.now),
            Obj::Drm { events, .. } => {
                if events.ready(self.now) {
                    ev::IN
                } else {
                    0
                }
            }
            _ => ev::IN | ev::OUT,
        }
    }

    /// Register `tid` as a waiter on everything behind `files` that wakes
    /// its waiters (pipes, sockets, evdev, the terminal, mesh lanes).
    pub(crate) fn wait_on(&mut self, tid: Id, files: &[u64]) {
        for &f in files {
            match self.files.get(&f).map(|f| &f.obj) {
                Some(Obj::PipeR(p) | Obj::PipeW(p)) => {
                    let p = *p;
                    if let Some(pipe) = self.pipes.get_mut(&p) {
                        pipe.wq.wait(tid);
                    }
                }
                Some(Obj::Unix(s)) => {
                    let s = *s;
                    self.sock_wait(tid, s);
                }
                Some(Obj::Input(_)) => self.input_wait(tid, f),
                Some(Obj::Dev(Dev::Console, _)) => self.tty_wait(tid),
                Some(Obj::Ptm(n)) => {
                    let n = *n;
                    self.pty_wait(tid, (n, true));
                }
                Some(Obj::Pts(n)) => {
                    let n = *n;
                    self.pty_wait(tid, (n, false));
                }
                Some(Obj::BusNode(d)) => {
                    let d = *d;
                    self.bus_node_wait(tid, d);
                }
                Some(Obj::InetDev(_)) => self.inet_dev_wait(tid),
                Some(Obj::NetLane(l)) => {
                    let l = *l;
                    self.netlane_wait(tid, l);
                }
                Some(_) => match self.files.get_mut(&f).map(|f| &mut f.obj) {
                    Some(Obj::EventFd(crate::eventfd::Counter { wq, .. }))
                    | Some(Obj::TimerFd(crate::eventfd::Timer { wq, .. })) => wq.wait(tid),
                    Some(Obj::Epoll { set }) => set.wait(tid),
                    _ => {}
                },
                None => {}
            }
        }
    }

    /// The earliest time after now that a timed event behind `files`
    /// becomes ready (DRM page-flip / vblank completions, timer expiries):
    /// a poller's deadline. One that is due already is not a deadline: a
    /// level-triggered poller reports it at once, and an edge-triggered
    /// entry that reported it must not wake again until the next one.
    pub(crate) fn timed_deadline(&self, files: &[u64]) -> Option<u64> {
        let now = self.now;
        files
            .iter()
            .filter_map(|f| match self.files.get(f).map(|f| &f.obj) {
                Some(Obj::Drm { events, .. }) => events.next_after(now),
                Some(Obj::TimerFd(t)) => t.next_after(now),
                // New kernel records make no wake-up: look again soon.
                Some(Obj::Kmsg) if self.files.get(f).is_some_and(|d| self.kmsg_readiness(d.off) == 0) => {
                    Some(now.saturating_add(crate::kmsg::POLL_NS))
                }
                _ => None,
            })
            .min()
    }

    /// `readlink`: only `/proc` has links.
    pub(crate) fn readlink_path<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        path: &str,
    ) -> Result<String, Errno> {
        match vfs::route(path)? {
            // Anything else that exists is not a link (`EINVAL`, which
            // musl's `realpath` asks of every component, `/proc` included).
            Route::Proc(rest) => procfs::readlink(self, pid, &rest).or_else(|e| {
                self.stat_path(host, pid, path)?;
                Err(if e == ENOENT { EINVAL } else { e })
            }),
            Route::Sys(rest) => self.sys_readlink(host, &rest),
            Route::Volume if !self.unix.names.contains_key(path.as_bytes()) => {
                let p = self.procs.get(&pid).ok_or(ESRCH)?;
                let (agent, vol) = (p.agent, self.walk_cap(p, self.on_data(path)).ok_or(EACCES)?);
                match self.fs(FsJob::Readlink { agent, vol, path: path.into() })? {
                    FsVal::Link(t) => Ok(t),
                    _ => Err(EIO),
                }
            }
            _ => {
                self.stat_path(host, pid, path)?;
                Err(EINVAL)
            }
        }
    }

    /// `mkdir` / `unlink` / `rmdir` (authorised by the process's volume capability).
    pub(crate) fn dir_op<H: Host<Space = S>>(
        &mut self,
        _host: &mut H,
        pid: Id,
        path: &str,
        op: DirOp,
        mode: u32,
    ) -> Result<(), Errno> {
        if vfs::route(path)? != Route::Volume {
            return Err(if op == DirOp::Mkdir { EEXIST } else { EACCES });
        }
        // A bound socket name lives in the personality, not on the volume.
        if self.unix.names.contains_key(path.as_bytes()) {
            return match op {
                DirOp::Mkdir => Err(EEXIST),
                DirOp::Rmdir => Err(ENOTDIR),
                DirOp::Unlink => {
                    self.authorize(_host, pid, Rights::WRITE, Some((path, true)))?;
                    self.unbind_path(path);
                    Ok(())
                }
            };
        }
        let (agent, vol) = self.vol_cap(pid, Rights::WRITE, path, true)?;
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let commit = (self.cfg.agent, self.own_vol(path).ok_or(EROFS)?);
        let mode = (op == DirOp::Mkdir).then_some(mode & !p.umask & 0o7777);
        // An unlinked file keeps what processes mapped of it.
        let doomed = if op == DirOp::Unlink { self.before_removal(agent, vol, path)? } else { None };
        self.fs(FsJob::Dir { agent, vol, path: path.into(), op, mode, commit })?;
        self.after_removal(doomed);
        Ok(())
    }

    /// `symlink` / `symlinkat`: a link at canonical `path` (its last
    /// component unfollowed) holding `target` verbatim (never resolved: it
    /// may dangle). WRITE on the process's volume capability; committed at
    /// once. Outside the volume or over a socket name: `EEXIST` / `EPERM`.
    pub(crate) fn symlink_path(&mut self, pid: Id, target: &str, path: &str) -> Result<(), Errno> {
        if target.is_empty() {
            return Err(ENOENT);
        }
        if target.len() >= vfs::PATH_MAX {
            return Err(ENAMETOOLONG);
        }
        match vfs::route(path) {
            Ok(Route::Volume) => {}
            Ok(Route::Proc(_) | Route::Sys(_)) => return Err(EPERM),
            _ => return Err(EEXIST),
        }
        if self.unix.names.contains_key(path.as_bytes()) {
            return Err(EEXIST);
        }
        let (agent, vol) = self.vol_cap(pid, Rights::WRITE, path, true)?;
        let commit = (self.cfg.agent, self.own_vol(path).ok_or(EROFS)?);
        self.fs(FsJob::Symlink { agent, vol, path: path.into(), target: target.into(), commit })?;
        Ok(())
    }

    /// `link` / `linkat`: a second name `to` (canonical, its last component
    /// not followed) for the file or symbolic link at canonical `from`, on
    /// the volume with the process's authority (WRITE through one
    /// capability: across the root and `/data`, or two directory scopes,
    /// `EXDEV`), committed at once. A directory is `EPERM`, an existing
    /// `to` `EEXIST`, `/proc`, `/sys` and `/dev` `EXDEV` (other file
    /// systems, as Linux answers); bound socket names live in the
    /// personality and are not linked (`EPERM`). `expect`: the object an
    /// `AT_EMPTY_PATH` description names, which `from` must still name.
    pub(crate) fn link_path(&mut self, pid: Id, from: &str, to: &str, expect: Option<u64>) -> Result<(), Errno> {
        // A name in `/proc`, `/sys` or `/dev`, existing or not, is on
        // another file system.
        if vfs::route(from)? != Route::Volume || vfs::route(to).map_or(true, |r| r != Route::Volume) {
            return Err(EXDEV);
        }
        if self.unix.names.contains_key(to.as_bytes()) {
            return Err(EEXIST);
        }
        if self.unix.names.contains_key(from.as_bytes()) {
            return Err(EPERM);
        }
        if self.on_data(from) != self.on_data(to) {
            return Err(EXDEV);
        }
        let (agent, vol) = self.vol_cap(pid, Rights::WRITE, to, true)?;
        if self.vol_cap(pid, Rights::WRITE, from, false)?.1 != vol {
            return Err(EXDEV);
        }
        let commit = (self.cfg.agent, self.own_vol(to).ok_or(EROFS)?);
        self.fs(FsJob::Link { agent, vol, from: from.into(), to: to.into(), expect, commit })?;
        Ok(())
    }

    /// `linkat(fd, "", ..., AT_EMPTY_PATH)`: the path and object of the
    /// volume file `fd` is open on (`AT_FDCWD`: the working directory). A
    /// directory is `EPERM`, anything not on the volume `EXDEV`.
    pub(crate) fn link_source_fd(&mut self, pid: Id, fd: i32) -> Result<(String, u64), Errno> {
        if fd == AT_FDCWD {
            return Err(EPERM);
        }
        match &self.file(pid, fd)?.obj {
            Obj::Vol { dir: true, .. } => Err(EPERM),
            Obj::Vol { path, obj, .. } => Ok((path.clone(), *obj)),
            _ => Err(EXDEV),
        }
    }

    /// `chmod` / `fchmodat` of a normalised path. Volume files and
    /// directories keep their permission bits in AetherionFS (WRITE on the
    /// process's volume capability; committed at once). The bits are
    /// reported by `stat` but not enforced: Aetherion is single-user (uid 0),
    /// and capabilities, not modes, decide who may read or write. `/proc`
    /// and `/sys` refuse (`EPERM`); device nodes and bound socket names
    /// have fixed modes, and changing them succeeds without effect.
    pub(crate) fn chmod_path<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        path: &str,
        mode: u32,
    ) -> Result<(), Errno> {
        self.set_attr_path(host, pid, path, crate::jobs::Attr::Mode(mode))
    }

    /// [`chmod_path`](Self::chmod_path) for any [`Attr`](crate::jobs::Attr):
    /// `utimensat` sets the modification time the same way (the volume
    /// keeps it; `/proc` and `/sys` `EPERM`; other nodes without effect).
    pub(crate) fn set_attr_path<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        path: &str,
        attr: crate::jobs::Attr,
    ) -> Result<(), Errno> {
        match vfs::route(path)? {
            Route::Volume if self.unix.names.contains_key(path.as_bytes()) => {
                self.authorize(host, pid, Rights::WRITE, Some((path, false))).map(|_| ())
            }
            Route::Volume => {
                let (agent, vol) = self.vol_cap(pid, Rights::WRITE, path, false)?;
                let commit = (self.cfg.agent, self.own_vol(path).ok_or(EROFS)?);
                let target = crate::jobs::ChmodTarget::Path(path.into());
                self.fs(FsJob::Chmod { agent, vol, target, attr, commit }).map(|_| ())
            }
            Route::Proc(_) | Route::Sys(_) => {
                self.stat_path(host, pid, path)?;
                Err(EPERM)
            }
            _ => self.stat_path(host, pid, path).map(|_| ()),
        }
    }

    /// `fchmod`: a volume file or directory as [`chmod_path`](Self::chmod_path)
    /// (WRITE on the process's volume capability, even through a read-only
    /// descriptor, as on Linux); `/proc` and `/sys` descriptors `EPERM`;
    /// pipes, sockets, terminals, memfds and devices succeed without effect.
    pub(crate) fn chmod_fd<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        fd: i32,
        mode: u32,
    ) -> Result<(), Errno> {
        self.set_attr_fd(host, pid, fd, crate::jobs::Attr::Mode(mode))
    }

    /// [`chmod_fd`](Self::chmod_fd) for any [`Attr`](crate::jobs::Attr)
    /// (`futimens`).
    pub(crate) fn set_attr_fd<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        fd: i32,
        attr: crate::jobs::Attr,
    ) -> Result<(), Errno> {
        match &self.file(pid, fd)?.obj {
            // A restricted process: by the description's path, in scope.
            Obj::Vol { path, .. } if self.procs.get(&pid).is_some_and(|p| !p.scopes.is_empty()) => {
                let path = path.clone();
                self.set_attr_path(host, pid, &path, attr)
            }
            Obj::Vol { cap, path, .. } => {
                let (cap, path) = (*cap, path.clone());
                // WRITE on the file's volume (the whole of it).
                let data = self.on_data(&path);
                self.authorize(host, pid, Rights::WRITE, data.then_some(("/data", false)))?;
                let (agent, vol) = (self.cfg.agent, self.own_vol(&path).ok_or(EROFS)?);
                let target = crate::jobs::ChmodTarget::File(cap);
                self.fs(FsJob::Chmod { agent, vol, target, attr, commit: (agent, vol) }).map(|_| ())
            }
            Obj::Synth { .. } | Obj::SynthDir { .. } => Err(EPERM),
            _ => Ok(()),
        }
    }

    /// `ftruncate`.
    pub(crate) fn truncate_fd<H: Host<Space = S>>(
        &mut self,
        _host: &mut H,
        pid: Id,
        fd: i32,
        size: u64,
    ) -> Result<(), Errno> {
        let f = self.file(pid, fd)?;
        if f.flags & o::ACCMODE == o::RDONLY {
            return Err(EINVAL);
        }
        if matches!(f.obj, Obj::LogFile { .. }) {
            // Record files have a fixed size.
            return Err(EPERM);
        }
        let shared = match f.obj {
            Obj::Memfd(m) => Some(m),
            Obj::Vol { obj, dir: false, .. } => self.file_cache(obj),
            _ => None,
        };
        if let Some(m) = shared {
            self.shm_truncate(_host, m, size)?;
            if let Ok(f) = self.file_mut(pid, fd)
                && let Obj::Vol { written, .. } = &mut f.obj
            {
                *written = true;
            }
            return Ok(());
        }
        let Obj::Vol { cap, dir: false, .. } = f.obj else { return Err(EINVAL) };
        let agent = self.cfg.agent;
        self.fs(FsJob::Truncate { agent, cap, size })?;
        if let Ok(f) = self.file_mut(pid, fd)
            && let Obj::Vol { written, .. } = &mut f.obj
        {
            *written = true;
        }
        Ok(())
    }

    /// `truncate` of a path (the process needs WRITE on the volume).
    pub(crate) fn truncate_path<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        path: &str,
        size: u64,
    ) -> Result<(), Errno> {
        match vfs::route(path)? {
            Route::Volume => {}
            Route::Proc(_) | Route::Sys(_) => return Err(EACCES),
            Route::DevDir | Route::DriDir | Route::InputDir | Route::PtsDir | Route::LogsDir => return Err(EISDIR),
            Route::Log(_) => return Err(EPERM),
            Route::Dev(..) | Route::Dri(..) | Route::Pts(_) => return Err(EINVAL),
        }
        self.authorize(host, pid, Rights::WRITE, Some((path, false)))?;
        let scope = self.scope_auth(pid, Rights::WRITE, path)?;
        let (agent, vol) = (self.cfg.agent, self.own_vol(path).ok_or(ENOENT)?);
        let busy = self.mapped_objects(true);
        self.fs(FsJob::TruncatePath { agent, vol, path: path.into(), size, busy, scope }).map(|_| ())
    }
}

/// Directory-changing operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirOp {
    Mkdir,
    Unlink,
    Rmdir,
}

/// Permission bits of a `/sys` node: read-only files and directories.
fn sys_perm(kind: Kind) -> Option<u16> {
    match kind {
        Kind::File => Some(0o444),
        Kind::Dir => Some(0o555),
        _ => None,
    }
}
