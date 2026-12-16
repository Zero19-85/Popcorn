//! Directory snapshots from Ring 3: `ioctl`s of type `'P'` on a directory
//! descriptor of the AetherionFS volume.
//!
//! | ioctl                     | argument                                  | rights on the volume |
//! |---------------------------|-------------------------------------------|----------------------|
//! | `SNAP_CREATE`  `0x80285010` | out `{u64 id; u8 digest[32]}`           | EXECUTE |
//! | `SNAP_ROLLBACK` `0x40085011` | in `u64 id`                            | WRITE + EXECUTE |
//! | `SNAP_LIST`    `0xC0105012` | `{u64 buf; u32 capacity; u32 count}`    | READ |
//! | `SNAP_DROP`    `0x40085013` | in `u64 id`                             | WRITE + EXECUTE |
//!
//! A snapshot is an O(1) AetherionFS snapshot of the committed volume (pending
//! writes are committed first) named `u-<directory object>-<n>`: it belongs
//! to that directory, the *scope*. Rollback rewinds only the scope
//! (`restore_subtree`, one commit) and then checks that the scope's content
//! digest equals the snapshot's (`EBADMSG` otherwise); everything outside it
//! is untouched. On an NVMe volume snapshots persist across boots; on the
//! RAM root they are as volatile as the volume. At most [`MAX_USER`] Ring-3
//! snapshots exist per volume. Every create and rollback is audited
//! (`SnapshotCreated`, `SnapshotRolledBack`) in the process's chain by the
//! volume service. `docs/abi/aetherion-bus.md` is the ABI.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cherub_cap::CapId;
use cherub_fs::service::Volume;
use ophanim_agent::{AgentId, Registry};

use crate::errno::*;
use crate::jobs::{FsJob, FsVal};
use crate::linux::from_service;
use crate::linux::{Id, Linux, Ret, SysResult};
use crate::mm::UserSpace;

const fn io(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | ((b'P' as u32) << 8) | nr
}

/// `_IOR('P', 0x10, struct ophanim_snap { u64 id; u8 digest[32]; })`.
pub const SNAP_CREATE: u32 = io(2, 0x10, 40);
/// `_IOW('P', 0x11, u64)`.
pub const SNAP_ROLLBACK: u32 = io(1, 0x11, 8);
/// `_IOWR('P', 0x12, struct aetherion_snap_list { u64 buf; u32 capacity; u32 count; })`.
pub const SNAP_LIST: u32 = io(3, 0x12, 16);
/// `_IOW('P', 0x13, u64)`.
pub const SNAP_DROP: u32 = io(1, 0x13, 8);
/// Bytes of a `SNAP_LIST` entry: `u64 id; u64 generation; u8 digest[32]`.
pub const LIST_ENTRY: usize = 48;
/// Ring-3 snapshots per volume.
pub const MAX_USER: usize = 64;
/// Entries `SNAP_LIST` copies out at most.
pub const MAX_LIST: u32 = 64;
/// Name prefix of every Ring-3 snapshot.
pub const PREFIX: &str = "u-";

/// What to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SnapOp {
    Create,
    Rollback(u64),
    List,
    Drop(u64),
}

/// What it did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SnapOut {
    Created { id: u64, digest: [u8; 32] },
    RolledBack,
    Listed(Vec<(u64, u64, [u8; 32])>),
    Dropped,
}

/// Is `req` one of these ioctls?
pub(crate) fn is_snap_ioctl(req: u32) -> bool {
    matches!(req, SNAP_CREATE | SNAP_ROLLBACK | SNAP_LIST | SNAP_DROP)
}

fn scope_prefix(obj: u64) -> String {
    format!("{PREFIX}{obj}-")
}

/// Run one snapshot request (the volume job): `agent`/`vol` are the
/// process's authority, `commit` the personality's.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run<D: cherub_fs::BlockDevice>(
    v: &mut Volume<D>,
    r: &mut Registry,
    agent: AgentId,
    vol: CapId,
    op: SnapOp,
    path: &str,
    obj: u64,
    commit: (AgentId, CapId),
) -> Result<FsVal, Errno> {
    let e = from_service;
    // The descriptor's directory must still be at its path.
    if v.stat(r, agent, vol, path).map_err(e)?.obj != obj {
        return Err(ENOENT);
    }
    let prefix = scope_prefix(obj);
    let mine = |v: &mut Volume<D>, r: &mut Registry| -> Result<Vec<cherub_fs::SnapshotInfo>, Errno> {
        Ok(v.snapshots(r, agent, vol).map_err(e)?.into_iter().filter(|s| s.name.starts_with(&prefix)).collect())
    };
    let out = match op {
        SnapOp::Create => {
            let all = v.snapshots(r, agent, vol).map_err(e)?;
            if all.iter().filter(|s| s.name.starts_with(PREFIX)).count() >= MAX_USER {
                return Err(ENOSPC);
            }
            let n = all
                .iter()
                .filter_map(|s| s.name.strip_prefix(prefix.as_str()).and_then(|t| t.parse::<u64>().ok()))
                .max()
                .map_or(1, |m| m + 1);
            let name = format!("{prefix}{n}");
            // Snapshots capture the committed volume: commit what is pending.
            v.sync(r, commit.0, commit.1).map_err(e)?;
            let id = v.snapshot(r, agent, vol, &name).map_err(e)?;
            let digest = v.tree_digest(r, agent, vol, Some(&name), path).map_err(e)?.0;
            SnapOut::Created { id, digest }
        }
        SnapOp::Rollback(id) => {
            let s = mine(v, r)?.into_iter().find(|s| s.id == id).ok_or(ENOENT)?;
            let want = v.tree_digest(r, agent, vol, Some(&s.name), path).map_err(e)?;
            v.restore_subtree(r, agent, vol, &s.name, path).map_err(e)?;
            if v.tree_digest(r, agent, vol, None, path).map_err(e)? != want {
                return Err(EBADMSG);
            }
            SnapOut::RolledBack
        }
        SnapOp::List => {
            let mut out = Vec::new();
            for s in mine(v, r)? {
                let d = v.tree_digest(r, agent, vol, Some(&s.name), path).map_err(e)?;
                out.push((s.id, s.generation, d.0));
            }
            SnapOut::Listed(out)
        }
        SnapOp::Drop(id) => {
            let s = mine(v, r)?.into_iter().find(|s| s.id == id).ok_or(ENOENT)?;
            v.delete_snapshot(r, agent, vol, &s.name).map_err(e)?;
            SnapOut::Dropped
        }
    };
    Ok(FsVal::Snap(out))
}

impl<S: UserSpace> Linux<S> {
    /// A `'P'` ioctl on directory description `file` (object `obj` at `path`).
    pub(crate) fn dirsnap_ioctl(&mut self, tid: Id, pid: Id, obj: u64, path: String, req: u32, arg: u64) -> SysResult {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let data = self.on_data(&path);
        let (agent, vol) = (p.agent, if data { p.data } else { p.vol }.ok_or(EACCES)?);
        let commit = (self.cfg.agent, self.own_vol(&path).ok_or(EROFS)?);
        let op = match req {
            SNAP_CREATE => SnapOp::Create,
            SNAP_ROLLBACK | SNAP_DROP => {
                let id = self.mm(tid)?.read_u64(arg)?;
                if req == SNAP_DROP {
                    SnapOp::Drop(id)
                } else {
                    // A shared file cache would keep serving the old bytes.
                    if self.shm_file_caches() > 0 {
                        return Err(EBUSY);
                    }
                    SnapOp::Rollback(id)
                }
            }
            SNAP_LIST => SnapOp::List,
            _ => return Err(ENOTTY),
        };
        let mut list = [0u8; 16];
        if req == SNAP_LIST {
            self.mm(tid)?.copy_in(arg, &mut list)?;
            if u32::from_le_bytes(list[8..12].try_into().expect("4")) > MAX_LIST {
                return Err(EINVAL);
            }
        }
        let FsVal::Snap(out) = self.fs(FsJob::Snap { agent, vol, op, path, obj, commit })? else {
            return Err(EIO);
        };
        match out {
            SnapOut::Created { id, digest } => {
                let mut b = [0u8; 40];
                b[..8].copy_from_slice(&id.to_le_bytes());
                b[8..].copy_from_slice(&digest);
                self.mm(tid)?.copy_out(arg, &b)?;
            }
            SnapOut::Listed(entries) => {
                let buf = u64::from_le_bytes(list[0..8].try_into().expect("8"));
                let capacity = u32::from_le_bytes(list[8..12].try_into().expect("4")) as usize;
                let mut out = Vec::with_capacity(entries.len().min(capacity) * LIST_ENTRY);
                for (id, generation, digest) in entries.iter().take(capacity) {
                    out.extend_from_slice(&id.to_le_bytes());
                    out.extend_from_slice(&generation.to_le_bytes());
                    out.extend_from_slice(digest);
                }
                let mm = self.mm(tid)?;
                if !out.is_empty() {
                    mm.copy_out(buf, &out)?;
                }
                list[12..16].copy_from_slice(&(entries.len() as u32).to_le_bytes());
                mm.copy_out(arg, &list)?;
            }
            SnapOut::RolledBack | SnapOut::Dropped => {}
        }
        Ok(Ret::Val(0))
    }
}
