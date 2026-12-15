//! `/dev/aetherion-logs`: the boot disk's log record files.
//!
//! The kernel hands the personality the record files of the boot disk's
//! log partition ([`Linux::set_log_files`]: names and fixed sizes; see
//! `seraph_hal::logpart`). Each is a regular file
//! `/dev/aetherion-logs/<name>` (mode 0644, its size fixed):
//!
//! * `open` needs READ on the process's `Object::Logs` capability, and READ
//!   | WRITE to open for writing. `O_CREAT` of a name that is not a record
//!   file is `EROFS` (files are never created), `O_TRUNC` is `EPERM` (a
//!   record file never changes size). The directory lists the files.
//! * `read` / `pread` read up to the file's size (0 at its end); `write` /
//!   `pwrite` write in place, short at the end and `ENOSPC` past it
//!   (`O_APPEND` writes at the end: `ENOSPC`). Every access is a job that
//!   re-checks the capability; a write reaches the medium (SYNCHRONIZE
//!   CACHE) before it returns, so `fsync` has nothing left to do.
//! * `ftruncate` / `truncate` are `EPERM`; `unlink`, `rename`, `mkdir` there
//!   are refused as anywhere in `/dev`. Not checkpointable.
//!
//! Which blocks a write may reach is decided below the personality: the
//! kernel writes only inside the record files' extents on the uniquely
//! identified boot disk. The ABI is `docs/abi/aetherion-logs.md`.

use alloc::string::String;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use ophanim_agent::{AgentId, Object};

use crate::errno::*;
use crate::jobs::{HostJob, HostVal};
use crate::linux::{Host, Id, Linux, Obj};
use crate::mm::UserSpace;
use crate::vfs::{Dirent, Kind};

/// The directory.
pub const DIR: &str = "/dev/aetherion-logs";
/// Bytes one read or write job moves at most.
pub const MAX_IO: usize = 1 << 20;
/// Inode numbers of record files start here (file `i` is `INO_BASE + i`).
pub(crate) const INO_BASE: u64 = 0x10_0000;

impl<S: UserSpace> Linux<S> {
    /// The record files the kernel serves: (name, bytes), index order.
    /// Names that are not usable path components are dropped.
    pub fn set_log_files(&mut self, files: Vec<(String, u64)>) {
        self.log_files =
            files.into_iter().filter(|(n, _)| !n.is_empty() && !n.contains('/') && n != "." && n != "..").collect();
    }

    /// Whether `/dev/aetherion-logs` exists.
    pub(crate) fn logs_served(&self) -> bool {
        self.cfg.logs.is_some() && !self.log_files.is_empty()
    }

    /// Record file `name`: its index and size.
    pub(crate) fn log_file(&self, name: &str) -> Option<(u32, u64)> {
        if !self.logs_served() {
            return None;
        }
        self.log_files.iter().position(|(n, _)| n == name).map(|i| (i as u32, self.log_files[i].1))
    }

    /// Size of record file `file`.
    pub(crate) fn log_size(&self, file: u32) -> u64 {
        self.log_files.get(file as usize).map_or(0, |f| f.1)
    }

    /// The directory's entries.
    pub(crate) fn log_dirents(&self) -> Vec<Dirent> {
        self.log_files
            .iter()
            .enumerate()
            .map(|(i, (n, _))| Dirent { ino: INO_BASE + i as u64, kind: Kind::File, name: n.clone() })
            .collect()
    }

    /// Check process `pid`'s log capability for `needed`.
    fn authorize_logs<H: Host<Space = S>>(
        &self,
        host: &mut H,
        pid: Id,
        needed: Rights,
    ) -> Result<(AgentId, CapId), Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, cap) = (p.agent, p.logs.ok_or(EACCES)?);
        match host.registry(|r| r.lookup(agent, cap, needed)) {
            Ok(Object::Logs(_)) => Ok((agent, cap)),
            _ => Err(EACCES),
        }
    }

    /// Open record file `name` (`flags`: the `open` flags).
    pub(crate) fn open_log<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        name: &str,
        flags: u32,
    ) -> Result<Obj, Errno> {
        use crate::files::o;
        let Some((file, _)) = self.log_file(name) else {
            return Err(if flags & o::CREAT != 0 { EROFS } else { ENOENT });
        };
        if flags & o::DIRECTORY != 0 {
            return Err(ENOTDIR);
        }
        if flags & o::CREAT != 0 && flags & o::EXCL != 0 {
            return Err(EEXIST);
        }
        let write = flags & o::ACCMODE != o::RDONLY;
        if flags & o::TRUNC != 0 && write {
            return Err(EPERM);
        }
        let needed = if write { Rights::READ | Rights::WRITE } else { Rights::READ };
        self.authorize_logs(host, pid, needed)?;
        Ok(Obj::LogFile { file })
    }

    /// `read` of record file `file` at `off`, at most `len` bytes (a job).
    pub(crate) fn log_read<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        file: u32,
        off: u64,
        len: usize,
    ) -> Result<Vec<u8>, Errno> {
        let size = self.log_size(file);
        let len = (size.saturating_sub(off)).min(len.min(MAX_IO) as u64) as usize;
        if len == 0 {
            return Ok(Vec::new());
        }
        let (agent, cap) = self.authorize_logs(host, pid, Rights::READ)?;
        match self.host_job(HostJob::LogRead { agent, cap, file, off, len })? {
            HostVal::Data(d) if d.len() == len => Ok(d),
            _ => Err(EIO),
        }
    }

    /// `write` of `data` into record file `file` at `off` (a job): short at
    /// the end, `ENOSPC` past it.
    pub(crate) fn log_write<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        file: u32,
        off: u64,
        data: &[u8],
    ) -> Result<usize, Errno> {
        if data.is_empty() {
            return Ok(0);
        }
        let size = self.log_size(file);
        if off >= size {
            return Err(ENOSPC);
        }
        let n = (size - off).min(data.len().min(MAX_IO) as u64) as usize;
        let (agent, cap) = self.authorize_logs(host, pid, Rights::READ | Rights::WRITE)?;
        match self.host_job(HostJob::LogWrite { agent, cap, file, off, data: data[..n].to_vec() })? {
            HostVal::Unit => Ok(n),
            _ => Err(EIO),
        }
    }
}
