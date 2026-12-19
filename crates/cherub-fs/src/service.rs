//! AetherionFS behind capabilities, served on the intent bus.
//!
//! A [`Volume`] is a mounted filesystem with an id. Authority over it is an
//! `Object::Volume(id)` capability:
//!
//! | right   | allows                                                    |
//! |---------|-----------------------------------------------------------|
//! | READ    | open for reading, stat, list, read attributes, snapshots  |
//! | WRITE   | create, write, truncate, remove, set attributes, sync     |
//! | EXECUTE | take a snapshot                                           |
//! | WRITE + EXECUTE | roll back to a snapshot                           |
//!
//! An `Object::VolumeDir { volume, dir }` capability (directory-scoped,
//! derived from a whole-volume one) has the same rights, but only beneath
//! object `dir`: a path it opens, lists, reads attributes of or changes
//! must pass through `dir` (or name it); a path whose directory entry
//! changes (create, mkdir, symlink, unlink, rename) needs its *parent*
//! there, so the scope's directory itself is never removed or moved
//! through it. Paths are canonical (no `.`, `..` or links: the caller
//! resolves them with [`Volume::walk`] first), so the check is by object
//! after every link was followed. Metadata (`stat`, `walk`, `readlink`)
//! is answered anywhere on the volume, whatever the scoped capability's
//! rights (Linux's Landlock lets path lookups and `stat` through too);
//! whole-volume operations (`sync`, snapshots, rollback) are refused.
//!
//! [`Volume::open`] mints an `Object::File` capability *derived from* the
//! volume capability it was opened through (rights never exceed it), so
//! revoking or deleting the volume capability closes every file opened
//! through it. Every refusal is appended to the caller's audit chain, and so
//! are opens, modifications, snapshots and rollbacks.
//!
//! On the bus, capabilities travel as handles (`CapId::handle`): the volume
//! handle in a message is resolved in the *sender's* table only, and the
//! reply to `file.open` is the handle of the new file capability in the
//! sender's table.

use alloc::string::String;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use dominion_bus::{Blob, Delivery, FieldType, Schema};
use ophanim_agent::{AgentError, AgentId, AuditKind, Object, Registry};

use crate::{AetherionFs, BlockDevice, DirEntry, FsError, FsInfo, ObjectKind, SnapshotInfo, Stat, Xattr};

/// `file.open` flags.
pub mod open {
    /// Read access.
    pub const READ: u64 = 1;
    /// Write access.
    pub const WRITE: u64 = 2;
    /// Create the file if missing (needs WRITE on the volume).
    pub const CREATE: u64 = 4;
    /// Truncate to zero (needs WRITE).
    pub const TRUNCATE: u64 = 8;
    /// Every defined flag.
    pub const ALL: u64 = READ | WRITE | CREATE | TRUNCATE;
}

/// Intent names served.
pub const FILE_OPEN: &str = "file.open";
/// Take a snapshot.
pub const SNAPSHOT_CREATE: &str = "file.snapshot.create";
/// Roll back to a snapshot.
pub const SNAPSHOT_ROLLBACK: &str = "file.snapshot.rollback";

/// The schemas a filesystem service registers in the `file` namespace.
pub fn schemas() -> [Schema; 3] {
    let s = |name, fields: &[(&str, FieldType, bool)]| Schema::new(name, 1, fields).expect("static schema");
    [
        s(
            FILE_OPEN,
            &[
                ("volume", FieldType::U64, true),
                ("path", FieldType::Str { max: 1024 }, true),
                ("flags", FieldType::U64, false),
            ],
        ),
        s(SNAPSHOT_CREATE, &[("volume", FieldType::U64, true), ("name", FieldType::Str { max: 64 }, true)]),
        s(SNAPSHOT_ROLLBACK, &[("volume", FieldType::U64, true), ("name", FieldType::Str { max: 64 }, true)]),
    ]
}

/// Service failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceError {
    /// The capability check failed.
    Denied(AgentError),
    /// The capability names another volume (or no volume).
    WrongVolume,
    /// The capability does not name a file of this volume.
    NotAFile,
    /// Unknown open flags, or neither READ nor WRITE.
    BadFlags,
    /// A malformed intent (bad UTF-8, missing field).
    BadMessage,
    /// A directory-scoped capability used outside its directory (or for a
    /// whole-volume operation).
    OutOfScope,
    /// The filesystem refused.
    Fs(FsError),
}

impl ServiceError {
    /// Stable code for audit records.
    pub fn code(self) -> u64 {
        match self {
            Self::Denied(_) => 1,
            Self::WrongVolume => 2,
            Self::NotAFile => 3,
            Self::BadFlags => 4,
            Self::BadMessage => 5,
            Self::OutOfScope => 6,
            Self::Fs(e) => 0x100 | e.errno().unsigned_abs(),
        }
    }

    /// Negative errno for intent replies.
    pub fn errno(self) -> i64 {
        match self {
            Self::Denied(_) | Self::OutOfScope => -13,
            Self::WrongVolume | Self::NotAFile => -9,
            Self::BadFlags | Self::BadMessage => -22,
            Self::Fs(e) => e.errno(),
        }
    }
}

impl From<FsError> for ServiceError {
    fn from(e: FsError) -> Self {
        Self::Fs(e)
    }
}

/// Operation codes in `FsModified` audit records.
pub mod op {
    /// File created by open.
    pub const CREATE: u64 = 1;
    /// Data written.
    pub const WRITE: u64 = 2;
    /// Truncated.
    pub const TRUNCATE: u64 = 3;
    /// Directory created.
    pub const MKDIR: u64 = 4;
    /// Object removed.
    pub const UNLINK: u64 = 5;
    /// Attribute set.
    pub const XATTR: u64 = 6;
    /// Committed.
    pub const SYNC: u64 = 7;
    /// Object moved (`rename`).
    pub const RENAME: u64 = 8;
    /// Permission bits set (`chmod`).
    pub const CHMOD: u64 = 9;
    /// Modification time set (`utimensat`).
    pub const TIMES: u64 = 10;
    /// Symbolic link created.
    pub const SYMLINK: u64 = 11;
    /// Hard link created (`link`).
    pub const LINK: u64 = 12;
}

/// A mounted volume served under capabilities.
pub struct Volume<D: BlockDevice> {
    id: u64,
    fs: AetherionFs<D>,
}

impl<D: BlockDevice> core::fmt::Debug for Volume<D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Volume(#{} {:?})", self.id, self.fs)
    }
}

fn blob_str(b: Option<Blob<'_>>) -> Result<String, ServiceError> {
    let b = b.ok_or(ServiceError::BadMessage)?;
    let mut bytes = alloc::vec![0u8; b.len()];
    // Copy first, then validate: the sender may still be writing the arena.
    b.copy_to(&mut bytes);
    String::from_utf8(bytes).map_err(|_| ServiceError::BadMessage)
}

impl<D: BlockDevice> Volume<D> {
    /// Serve `fs` as volume `id`.
    pub fn new(id: u64, fs: AetherionFs<D>) -> Self {
        Self { id, fs }
    }

    /// Volume id.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The filesystem (kernel use: diagnostics, tests).
    pub fn fs(&mut self) -> &mut AetherionFs<D> {
        &mut self.fs
    }

    /// Stop serving; hand back the filesystem.
    pub fn into_fs(self) -> AetherionFs<D> {
        self.fs
    }

    /// Kernel use, when the volume is mounted: give `owner` the original
    /// capability with `rights`.
    pub fn grant(&self, reg: &mut Registry, owner: AgentId, rights: Rights) -> Result<CapId, AgentError> {
        reg.grant_original(owner, Object::Volume(self.id), rights)
    }

    fn refused(&self, reg: &mut Registry, agent: AgentId, e: ServiceError) -> ServiceError {
        let _ = reg.record(agent, AuditKind::FsDenied, self.id, e.code());
        e
    }

    /// A whole-volume operation: an unscoped capability with `needed`.
    fn authorize(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        cap: CapId,
        needed: Rights,
    ) -> Result<(), ServiceError> {
        self.authorize_at(reg, agent, cap, needed, None)
    }

    /// `needed` on `at`: `(path, entry)`, the object `path` names, or with
    /// `entry` its directory entry (its parent must be in scope). `None`: the
    /// whole volume (refused to a scoped capability).
    fn authorize_at(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        cap: CapId,
        needed: Rights,
        at: Option<(&str, bool)>,
    ) -> Result<(), ServiceError> {
        let r = match reg.lookup(agent, cap, needed) {
            Ok(Object::Volume(v)) if v == self.id => Ok(()),
            Ok(Object::VolumeDir { volume, dir }) if volume == self.id => match at {
                Some((path, entry)) => {
                    let target = if entry { parent_of(path) } else { path };
                    match self.fs.beneath(target, dir) {
                        Ok(true) => Ok(()),
                        Ok(false) => Err(ServiceError::OutOfScope),
                        Err(e) => Err(e.into()),
                    }
                }
                None => Err(ServiceError::OutOfScope),
            },
            Ok(_) => Err(ServiceError::WrongVolume),
            Err(e) => Err(ServiceError::Denied(e)),
        };
        r.map_err(|e| self.refused(reg, agent, e))
    }

    /// Metadata anywhere on the volume: READ on an unscoped capability, any
    /// scoped one of this volume.
    fn authorize_meta(&mut self, reg: &mut Registry, agent: AgentId, cap: CapId) -> Result<(), ServiceError> {
        let r = match reg.lookup(agent, cap, Rights::NONE) {
            Ok(Object::Volume(v)) if v == self.id => match reg.lookup(agent, cap, Rights::READ) {
                Ok(_) => Ok(()),
                Err(e) => Err(ServiceError::Denied(e)),
            },
            Ok(Object::VolumeDir { volume, .. }) if volume == self.id => Ok(()),
            Ok(_) => Err(ServiceError::WrongVolume),
            Err(e) => Err(ServiceError::Denied(e)),
        };
        r.map_err(|e| self.refused(reg, agent, e))
    }

    /// Kernel use (a broker opening files on a client's behalf with its own
    /// capability, as the Linux personality does): whether `agent`'s volume
    /// capability `cap` allows `needed` on `path` (with `entry`, on its
    /// directory entry). Refusals are audited in `agent`'s chain.
    pub fn check(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        cap: CapId,
        needed: Rights,
        path: &str,
        entry: bool,
    ) -> Result<(), ServiceError> {
        self.authorize_at(reg, agent, cap, needed, Some((path, entry)))
    }

    fn file(&self, reg: &mut Registry, agent: AgentId, cap: CapId, needed: Rights) -> Result<u64, ServiceError> {
        let r = match reg.lookup(agent, cap, needed) {
            Ok(Object::File { volume, node }) if volume == self.id => Ok(node),
            Ok(_) => Err(ServiceError::NotAFile),
            Err(e) => Err(ServiceError::Denied(e)),
        };
        r.map_err(|e| self.refused(reg, agent, e))
    }

    fn modified(&self, reg: &mut Registry, agent: AgentId, op: u64) {
        let _ = reg.record(agent, AuditKind::FsModified, self.id, op);
    }

    /// Open `path` through volume capability `vol` with `flags`
    /// ([`open`]); returns a file capability (READ and/or WRITE) in the
    /// caller's table, derived from `vol`.
    pub fn open(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        path: &str,
        flags: u64,
    ) -> Result<CapId, ServiceError> {
        if flags & !open::ALL != 0 || flags & (open::READ | open::WRITE) == 0 {
            return Err(self.refused(reg, agent, ServiceError::BadFlags));
        }
        let mut rights = Rights::NONE;
        if flags & open::READ != 0 {
            rights = rights | Rights::READ;
        }
        if flags & (open::WRITE | open::CREATE | open::TRUNCATE) != 0 {
            rights = rights | Rights::WRITE;
        }
        self.authorize_at(reg, agent, vol, rights, Some((path, false)))?;
        let node = match self.fs.lookup(path) {
            Ok(n) => n,
            Err(FsError::NotFound) if flags & open::CREATE != 0 => {
                let n = self.fs.create(path)?;
                self.modified(reg, agent, op::CREATE);
                n
            }
            Err(e) => return Err(e.into()),
        };
        let st = self.fs.stat_obj(node)?;
        if st.kind == ObjectKind::Dir && rights.contains(Rights::WRITE) {
            return Err(FsError::IsDir.into());
        }
        if st.kind == ObjectKind::Symlink {
            return Err(FsError::Loop.into());
        }
        if flags & open::TRUNCATE != 0 && st.size != 0 {
            self.fs.truncate(node, 0)?;
            self.modified(reg, agent, op::TRUNCATE);
        }
        let file_rights = rights & (Rights::READ | Rights::WRITE);
        let cap = reg
            .mint_derived(agent, vol, Object::File { volume: self.id, node }, file_rights)
            .map_err(|e| self.refused(reg, agent, ServiceError::Denied(e)))?;
        let _ = reg.record(agent, AuditKind::FileOpened, self.id, node);
        Ok(cap)
    }

    /// Read through a file capability (READ).
    pub fn read(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        file: CapId,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, ServiceError> {
        let node = self.file(reg, agent, file, Rights::READ)?;
        Ok(self.fs.read(node, offset, buf)?)
    }

    /// Write through a file capability (WRITE).
    pub fn write(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        file: CapId,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, ServiceError> {
        let node = self.file(reg, agent, file, Rights::WRITE)?;
        let n = self.fs.write(node, offset, data)?;
        self.modified(reg, agent, op::WRITE);
        Ok(n)
    }

    /// Truncate through a file capability (WRITE).
    pub fn truncate(&mut self, reg: &mut Registry, agent: AgentId, file: CapId, size: u64) -> Result<(), ServiceError> {
        let node = self.file(reg, agent, file, Rights::WRITE)?;
        self.fs.truncate(node, size)?;
        self.modified(reg, agent, op::TRUNCATE);
        Ok(())
    }

    /// Metadata of the file a capability names (READ).
    pub fn fstat(&mut self, reg: &mut Registry, agent: AgentId, file: CapId) -> Result<Stat, ServiceError> {
        let node = self.file(reg, agent, file, Rights::READ)?;
        Ok(self.fs.stat_obj(node)?)
    }

    /// The volume's size and use (`statfs`: READ on the volume; any scoped
    /// capability of it).
    pub fn statfs(&mut self, reg: &mut Registry, agent: AgentId, vol: CapId) -> Result<FsInfo, ServiceError> {
        self.authorize_meta(reg, agent, vol)?;
        Ok(self.fs.info())
    }

    /// Metadata of `path` (READ on the volume; any scoped capability).
    pub fn stat(&mut self, reg: &mut Registry, agent: AgentId, vol: CapId, path: &str) -> Result<Stat, ServiceError> {
        self.authorize_meta(reg, agent, vol)?;
        Ok(self.fs.stat(path)?)
    }

    /// List directory `path` (READ).
    pub fn readdir(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        path: &str,
    ) -> Result<Vec<DirEntry>, ServiceError> {
        self.authorize_at(reg, agent, vol, Rights::READ, Some((path, false)))?;
        Ok(self.fs.readdir(path)?)
    }

    /// Resolve `path` through its symbolic links (READ), see
    /// [`AetherionFs::walk`].
    #[allow(clippy::too_many_arguments)]
    pub fn walk(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        path: &str,
        follow: bool,
        is_mount: &dyn Fn(&str) -> bool,
        hops: &mut u32,
    ) -> Result<crate::Walked, ServiceError> {
        self.authorize_meta(reg, agent, vol)?;
        Ok(self.fs.walk(path, follow, is_mount, hops)?)
    }

    /// [`walk`](Self::walk) on a volume mounted below the global root (READ),
    /// see [`AetherionFs::walk_nested`].
    pub fn walk_nested(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        path: &str,
        follow: bool,
        hops: &mut u32,
    ) -> Result<crate::Walked, ServiceError> {
        self.authorize_meta(reg, agent, vol)?;
        Ok(self.fs.walk_nested(path, follow, hops)?)
    }

    /// Create a symbolic link at `path` to `target` (WRITE).
    pub fn symlink(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        path: &str,
        target: &str,
    ) -> Result<u64, ServiceError> {
        self.authorize_at(reg, agent, vol, Rights::WRITE, Some((path, true)))?;
        let n = self.fs.symlink(path, target)?;
        self.modified(reg, agent, op::SYMLINK);
        Ok(n)
    }

    /// Give the file or symbolic link at `from` a second name `to`
    /// (WRITE on both, through the one capability: a directory scope holds
    /// both or neither), see [`AetherionFs::link`].
    pub fn link(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        from: &str,
        to: &str,
    ) -> Result<u64, ServiceError> {
        self.authorize_at(reg, agent, vol, Rights::WRITE, Some((from, false)))?;
        self.authorize_at(reg, agent, vol, Rights::WRITE, Some((to, true)))?;
        let n = self.fs.link(from, to)?;
        self.modified(reg, agent, op::LINK);
        Ok(n)
    }

    /// Target of the link at `path` (READ).
    pub fn readlink(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        path: &str,
    ) -> Result<String, ServiceError> {
        self.authorize_meta(reg, agent, vol)?;
        Ok(self.fs.readlink(path)?)
    }

    /// Create directory `path` (WRITE).
    pub fn mkdir(&mut self, reg: &mut Registry, agent: AgentId, vol: CapId, path: &str) -> Result<u64, ServiceError> {
        self.authorize_at(reg, agent, vol, Rights::WRITE, Some((path, true)))?;
        let n = self.fs.mkdir(path)?;
        self.modified(reg, agent, op::MKDIR);
        Ok(n)
    }

    /// Set the permission bits of `path` (WRITE on the volume).
    pub fn chmod(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        path: &str,
        mode: u32,
    ) -> Result<(), ServiceError> {
        self.authorize_at(reg, agent, vol, Rights::WRITE, Some((path, false)))?;
        let obj = self.fs.lookup(path)?;
        self.fs.set_mode(obj, mode)?;
        self.modified(reg, agent, op::CHMOD);
        Ok(())
    }

    /// Set the permission bits of the object an open file capability names:
    /// READ on the file (it names the object) and WRITE on the volume (it
    /// changes metadata), so a read-only descriptor can still be `fchmod`ed
    /// by a holder of a writable volume capability, as on Linux.
    pub fn chmod_file(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        file: CapId,
        mode: u32,
    ) -> Result<(), ServiceError> {
        self.authorize(reg, agent, vol, Rights::WRITE)?;
        let node = self.file(reg, agent, file, Rights::READ)?;
        self.fs.set_mode(node, mode)?;
        self.modified(reg, agent, op::CHMOD);
        Ok(())
    }

    /// Set the modification time of `path` (WRITE on the volume; `mtime`
    /// in Unix nanoseconds, `None`: the volume clock's now).
    pub fn set_mtime(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        path: &str,
        mtime: Option<u64>,
    ) -> Result<(), ServiceError> {
        self.authorize_at(reg, agent, vol, Rights::WRITE, Some((path, false)))?;
        let obj = self.fs.lookup(path)?;
        self.times(reg, agent, obj, mtime)
    }

    /// Set the modification time of the object an open file capability
    /// names (READ on the file, WRITE on the volume, as
    /// [`chmod_file`](Self::chmod_file)).
    pub fn set_mtime_file(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        file: CapId,
        mtime: Option<u64>,
    ) -> Result<(), ServiceError> {
        self.authorize(reg, agent, vol, Rights::WRITE)?;
        let node = self.file(reg, agent, file, Rights::READ)?;
        self.times(reg, agent, node, mtime)
    }

    fn times(&mut self, reg: &mut Registry, agent: AgentId, obj: u64, mtime: Option<u64>) -> Result<(), ServiceError> {
        let t = match mtime {
            Some(t) => t,
            None => self.fs.clock_now(),
        };
        self.fs.set_mtime(obj, t)?;
        self.modified(reg, agent, op::TIMES);
        Ok(())
    }

    /// Remove `path` (WRITE).
    pub fn unlink(&mut self, reg: &mut Registry, agent: AgentId, vol: CapId, path: &str) -> Result<(), ServiceError> {
        self.authorize_at(reg, agent, vol, Rights::WRITE, Some((path, true)))?;
        let id = self.id;
        self.fs.unlink_with(path, &|node| reg.holds(&Object::File { volume: id, node }))?;
        self.modified(reg, agent, op::UNLINK);
        Ok(())
    }

    /// Move `from` to `to` (WRITE), see [`AetherionFs::rename`].
    #[allow(clippy::too_many_arguments)]
    pub fn rename(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        from: &str,
        to: &str,
        noreplace: bool,
        exchange: bool,
    ) -> Result<(), ServiceError> {
        self.authorize_at(reg, agent, vol, Rights::WRITE, Some((from, true)))?;
        self.authorize_at(reg, agent, vol, Rights::WRITE, Some((to, true)))?;
        let id = self.id;
        self.fs.rename_with(from, to, noreplace, exchange, &|node| reg.holds(&Object::File { volume: id, node }))?;
        self.modified(reg, agent, op::RENAME);
        Ok(())
    }

    /// Set a content-bound attribute on `path` (WRITE).
    pub fn set_xattr(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        path: &str,
        name: &str,
        value: &[u8],
    ) -> Result<(), ServiceError> {
        self.authorize_at(reg, agent, vol, Rights::WRITE, Some((path, false)))?;
        let obj = self.fs.lookup(path)?;
        self.fs.set_xattr(obj, name, value)?;
        self.modified(reg, agent, op::XATTR);
        Ok(())
    }

    /// Read a verified attribute of `path` (READ).
    pub fn get_xattr(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        path: &str,
        name: &str,
    ) -> Result<Xattr, ServiceError> {
        self.authorize_at(reg, agent, vol, Rights::READ, Some((path, false)))?;
        let obj = self.fs.lookup(path)?;
        Ok(self.fs.get_xattr(obj, name)?)
    }

    /// Commit (WRITE). Returns the generation.
    pub fn sync(&mut self, reg: &mut Registry, agent: AgentId, vol: CapId) -> Result<u64, ServiceError> {
        self.authorize(reg, agent, vol, Rights::WRITE)?;
        // Orphans whose last capability went without `close` (deleted or
        // revoked directly) are not committed.
        self.reap(reg)?;
        let g = self.fs.commit()?;
        self.modified(reg, agent, op::SYNC);
        Ok(g)
    }

    /// A second file capability for the object `agent`'s file capability
    /// `file` names (any rights), derived from volume capability `vol`
    /// (unscoped, with `rights`): no path is looked up, so it works for a
    /// file whose names are gone (open, unlinked) and never reaches a file
    /// created at its old path since. Kernel use (a broker keeping its own
    /// handle to a client's file: shared mappings).
    pub fn reopen(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        file: CapId,
        vol: CapId,
        rights: Rights,
    ) -> Result<CapId, ServiceError> {
        let rights = rights & (Rights::READ | Rights::WRITE);
        if rights == Rights::NONE {
            return Err(self.refused(reg, agent, ServiceError::BadFlags));
        }
        let node = self.file(reg, agent, file, Rights::NONE)?;
        self.authorize(reg, agent, vol, rights)?;
        if self.fs.stat_obj(node)?.kind != ObjectKind::File {
            return Err(FsError::IsDir.into());
        }
        let cap = reg
            .mint_derived(agent, vol, Object::File { volume: self.id, node }, rights)
            .map_err(|e| self.refused(reg, agent, ServiceError::Denied(e)))?;
        let _ = reg.record(agent, AuditKind::FileOpened, self.id, node);
        Ok(cap)
    }

    /// `agent` closes file capability `file`: it is deleted, and an
    /// orphan (unlinked while open) that nothing holds any more is removed.
    pub fn close(&mut self, reg: &mut Registry, agent: AgentId, file: CapId) -> Result<(), ServiceError> {
        let node = match reg.lookup(agent, file, Rights::NONE) {
            Ok(Object::File { volume, node }) if volume == self.id => Some(node),
            _ => None,
        };
        reg.delete(agent, file).map_err(ServiceError::Denied)?;
        if let Some(node) = node
            && self.fs.orphans().contains(&node)
            && !reg.holds(&Object::File { volume: self.id, node })
        {
            self.fs.release(node)?;
        }
        Ok(())
    }

    /// Remove every orphan no capability holds any more.
    pub fn reap(&mut self, reg: &Registry) -> Result<usize, ServiceError> {
        let id = self.id;
        let gone: Vec<u64> =
            self.fs.orphans().iter().copied().filter(|&node| !reg.holds(&Object::File { volume: id, node })).collect();
        for &node in &gone {
            self.fs.release(node)?;
        }
        Ok(gone.len())
    }

    /// Snapshot the committed state as `name` (EXECUTE). Returns its id.
    pub fn snapshot(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        name: &str,
    ) -> Result<u64, ServiceError> {
        self.authorize(reg, agent, vol, Rights::EXECUTE)?;
        let id = self.fs.snapshot(name)?;
        let _ = reg.record(agent, AuditKind::SnapshotCreated, self.id, id);
        Ok(id)
    }

    /// Snapshots (READ).
    pub fn snapshots(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
    ) -> Result<Vec<SnapshotInfo>, ServiceError> {
        self.authorize(reg, agent, vol, Rights::READ)?;
        Ok(self.fs.snapshots()?)
    }

    /// Roll back to snapshot `name` (WRITE + EXECUTE). Returns the new generation.
    pub fn rollback(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        name: &str,
    ) -> Result<u64, ServiceError> {
        self.authorize(reg, agent, vol, Rights::WRITE | Rights::EXECUTE)?;
        let id = self.fs.snapshots()?.into_iter().find(|s| s.name == name).map_or(0, |s| s.id);
        let g = self.fs.rollback(name)?;
        let _ = reg.record(agent, AuditKind::SnapshotRolledBack, self.id, id);
        Ok(g)
    }

    /// Make directory `path` what snapshot `name` holds, leaving the rest of
    /// the volume alone (WRITE + EXECUTE, like a rollback): see
    /// [`AetherionFs::restore_subtree`]. Audited `SnapshotRolledBack`
    /// (b = snapshot id). Returns the new generation.
    pub fn restore_subtree(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        name: &str,
        path: &str,
    ) -> Result<u64, ServiceError> {
        self.authorize_at(reg, agent, vol, Rights::WRITE | Rights::EXECUTE, Some((path, false)))?;
        let id = self.fs.snapshots()?.into_iter().find(|s| s.name == name).map_or(0, |s| s.id);
        let g = self.fs.restore_subtree(name, path)?;
        let _ = reg.record(agent, AuditKind::SnapshotRolledBack, self.id, id);
        Ok(g)
    }

    /// Delete snapshot `name` (WRITE + EXECUTE: it un-pins old data).
    pub fn delete_snapshot(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        name: &str,
    ) -> Result<(), ServiceError> {
        self.authorize(reg, agent, vol, Rights::WRITE | Rights::EXECUTE)?;
        self.fs.delete_snapshot(name)?;
        Ok(())
    }

    /// Content digest of the subtree at `path`, live or in snapshot `name`
    /// (READ); see [`AetherionFs::tree_digest`].
    pub fn tree_digest(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        vol: CapId,
        snapshot: Option<&str>,
        path: &str,
    ) -> Result<crate::Digest, ServiceError> {
        self.authorize_at(reg, agent, vol, Rights::READ, Some((path, false)))?;
        Ok(self.fs.tree_digest(snapshot, path)?)
    }

    fn dispatch(&mut self, reg: &mut Registry, d: &Delivery<'_>) -> Result<i64, ServiceError> {
        let m = &d.message;
        let handle = m.u64("volume").ok_or(ServiceError::BadMessage)?;
        let vol =
            reg.resolve_handle(d.client, handle).map_err(|e| self.refused(reg, d.client, ServiceError::Denied(e)))?;
        match m.schema().name() {
            FILE_OPEN => {
                let path = blob_str(m.str("path"))?;
                let flags = m.u64("flags").unwrap_or(open::READ);
                let cap = self.open(reg, d.client, vol, &path, flags)?;
                Ok(cap.handle() as i64)
            }
            SNAPSHOT_CREATE => {
                let name = blob_str(m.str("name"))?;
                Ok(self.snapshot(reg, d.client, vol, &name)? as i64)
            }
            SNAPSHOT_ROLLBACK => {
                let name = blob_str(m.str("name"))?;
                Ok(self.rollback(reg, d.client, vol, &name)? as i64)
            }
            _ => Err(ServiceError::BadMessage),
        }
    }

    /// Handle one delivered intent ([`schemas`]); the result is the reply:
    /// a capability handle (`file.open`), snapshot id, or new generation,
    /// else a negative errno.
    pub fn handle(&mut self, reg: &mut Registry, d: &Delivery<'_>) -> i64 {
        match self.dispatch(reg, d) {
            Ok(v) => v,
            Err(e) => e.errno(),
        }
    }
}

/// The directory part of a path (`/a/b` -> `/a`, `/a` -> `/`).
fn parent_of(path: &str) -> &str {
    let t = path.trim_end_matches('/');
    match t.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &t[..i],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use cherub_cap::CapError;
    use dominion_bus::Bus;
    use dominion_ring::Cqe;
    use dominion_ring::{Backing, zeroed};
    use ophanim_agent::Budget;

    use crate::MemDisk;

    struct World {
        reg: Registry,
        init: AgentId,
        app: AgentId,
        to_app: CapId,
        vol: Volume<MemDisk>,
        root: CapId,
    }

    fn world() -> World {
        let mut disk = MemDisk::new(512);
        AetherionFs::format(&mut disk, [1; 16]).unwrap();
        let fs = AetherionFs::mount(disk, [7; 32]).unwrap();
        let vol = Volume::new(1, fs);
        let mut reg = Registry::new();
        let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
        let auth = reg.agent(init).unwrap().self_cap();
        let (app, to_app) = reg.spawn(init, auth, "app", Budget::ZERO, Rights::READ).unwrap();
        let root = vol.grant(&mut reg, init, Rights::ALL).unwrap();
        World { reg, init, app, to_app, vol, root }
    }

    #[test]
    fn rights_gate_every_operation_and_refusals_are_audited() {
        let mut w = world();
        let (reg, vol) = (&mut w.reg, &mut w.vol);
        let f = vol.open(reg, w.init, w.root, "/notes", open::READ | open::WRITE | open::CREATE).unwrap();
        vol.write(reg, w.init, f, 0, b"agent plan v1").unwrap();
        // The app gets a read-only volume capability.
        let ro = reg.delegate(w.init, w.root, w.to_app, Rights::READ).unwrap();
        let rf = vol.open(reg, w.app, ro, "/notes", open::READ).unwrap();
        assert_eq!(rf.rights(), Rights::READ);
        let mut buf = [0u8; 32];
        let n = vol.read(reg, w.app, rf, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"agent plan v1");
        assert!(matches!(vol.write(reg, w.app, rf, 0, b"x"), Err(ServiceError::Denied(_))), "read-only file handle");
        assert!(matches!(vol.open(reg, w.app, ro, "/notes", open::WRITE), Err(ServiceError::Denied(_))));
        assert!(matches!(vol.open(reg, w.app, ro, "/new", open::READ | open::CREATE), Err(ServiceError::Denied(_))));
        assert!(matches!(vol.snapshot(reg, w.app, ro, "s"), Err(ServiceError::Denied(_))), "no EXECUTE");
        assert!(matches!(vol.unlink(reg, w.app, ro, "/notes"), Err(ServiceError::Denied(_))));
        // A handle from init's table means nothing in the app's.
        assert_eq!(
            vol.read(reg, w.app, f, 0, &mut buf),
            Err(ServiceError::Denied(AgentError::Cap(CapError::WrongTable)))
        );
        // A volume capability is not a file capability, and vice versa.
        assert_eq!(vol.read(reg, w.app, ro, 0, &mut buf), Err(ServiceError::NotAFile));
        assert_eq!(vol.stat(reg, w.app, rf, "/"), Err(ServiceError::WrongVolume));
        assert_eq!(vol.open(reg, w.init, w.root, "/notes", 0), Err(ServiceError::BadFlags));
        let a = reg.agent(w.app).unwrap().audit();
        assert_eq!(a.count(AuditKind::FsDenied), 8);
        assert_eq!(a.count(AuditKind::FileOpened), 1);
        assert!(a.verify());
    }

    #[test]
    fn directory_scoped_capabilities_stay_beneath_their_directory() {
        let mut w = world();
        let (reg, vol) = (&mut w.reg, &mut w.vol);
        vol.mkdir(reg, w.init, w.root, "/home").unwrap();
        vol.mkdir(reg, w.init, w.root, "/home/app").unwrap();
        vol.mkdir(reg, w.init, w.root, "/etc").unwrap();
        let f = vol.open(reg, w.init, w.root, "/etc/passwd", open::WRITE | open::CREATE).unwrap();
        vol.write(reg, w.init, f, 0, b"root").unwrap();
        let dir = vol.fs.lookup("/home/app").unwrap();
        // A scope is derived from a whole-volume capability with GRANT only.
        let plain = reg.delegate(w.init, w.root, w.to_app, Rights::READ | Rights::WRITE).unwrap();
        assert!(reg.derive_scope(w.app, plain, w.app, dir, Rights::READ).is_err(), "no GRANT");
        let s = reg.derive_scope(w.init, w.root, w.app, dir, Rights::READ | Rights::WRITE).unwrap();
        assert!(reg.derive_scope(w.app, s, w.app, dir, Rights::READ).is_err(), "a scope of a scope");
        // Inside: create, write, list, mkdir, rename, unlink.
        let g = vol.open(reg, w.app, s, "/home/app/a", open::WRITE | open::CREATE).unwrap();
        vol.write(reg, w.app, g, 0, b"mine").unwrap();
        vol.mkdir(reg, w.app, s, "/home/app/d").unwrap();
        vol.rename(reg, w.app, s, "/home/app/a", "/home/app/d/b", false, false).unwrap();
        assert_eq!(vol.readdir(reg, w.app, s, "/home/app").unwrap().len(), 1);
        assert_eq!(vol.readdir(reg, w.app, s, "/home/app/d").unwrap().len(), 1);
        // Metadata anywhere; contents and changes only beneath the scope.
        assert_eq!(vol.stat(reg, w.app, s, "/etc/passwd").unwrap().size, 4);
        let out = Err(ServiceError::OutOfScope);
        assert_eq!(vol.open(reg, w.app, s, "/etc/passwd", open::READ).map(|_| ()), out);
        assert_eq!(vol.readdir(reg, w.app, s, "/etc").map(|_| ()), out);
        assert_eq!(vol.open(reg, w.app, s, "/home/x", open::WRITE | open::CREATE).map(|_| ()), out);
        assert_eq!(vol.mkdir(reg, w.app, s, "/home/y").map(|_| ()), out);
        assert_eq!(vol.unlink(reg, w.app, s, "/etc/passwd"), out);
        assert_eq!(vol.chmod(reg, w.app, s, "/etc/passwd", 0o600), out);
        // Neither the scope's directory itself nor a move out of it.
        assert_eq!(vol.rename(reg, w.app, s, "/home/app", "/home/app2", false, false), out);
        assert_eq!(vol.rename(reg, w.app, s, "/home/app/d/b", "/etc/b", false, false), out);
        assert_eq!(vol.unlink(reg, w.app, s, "/home/app"), out);
        // Whole-volume operations are refused.
        assert_eq!(vol.sync(reg, w.app, s).map(|_| ()), out);
        // The scope follows its directory when the volume's owner moves it.
        vol.rename(reg, w.init, w.root, "/home/app", "/srv", false, false).unwrap();
        assert!(vol.open(reg, w.app, s, "/srv/d/b", open::READ).is_ok());
        assert_eq!(vol.open(reg, w.app, s, "/home/app2", open::WRITE | open::CREATE).map(|_| ()), out);
        // Attenuation: a read-only copy cannot write beneath it either.
        let ro = reg.derive_scope(w.init, w.root, w.app, dir, Rights::READ).unwrap();
        assert!(matches!(vol.mkdir(reg, w.app, ro, "/srv/z"), Err(ServiceError::Denied(_))));
        assert!(vol.readdir(reg, w.app, ro, "/srv").is_ok());
        let a = reg.agent(w.app).unwrap().audit();
        assert!(a.count(AuditKind::FsDenied) >= 11);
        assert!(a.verify());
        // Revoking the parent kills the scope.
        reg.revoke(w.init, w.root).unwrap();
        assert!(matches!(vol.stat(reg, w.app, s, "/srv"), Err(ServiceError::Denied(_))));
    }

    #[test]
    fn revoking_the_volume_capability_closes_derived_files() {
        let mut w = world();
        let (reg, vol) = (&mut w.reg, &mut w.vol);
        vol.mkdir(reg, w.init, w.root, "/sandbox").unwrap();
        let rw = reg.delegate(w.init, w.root, w.to_app, Rights::READ | Rights::WRITE).unwrap();
        let f = vol.open(reg, w.app, rw, "/sandbox/out", open::WRITE | open::CREATE).unwrap();
        vol.write(reg, w.app, f, 0, b"draft").unwrap();
        assert!(reg.revoke(w.init, w.root).unwrap() >= 2, "volume copy and the file derived from it");
        assert_eq!(vol.write(reg, w.app, f, 0, b"more"), Err(ServiceError::Denied(AgentError::Cap(CapError::Stale))));
        // init's own capability is untouched.
        assert_eq!(vol.stat(reg, w.init, w.root, "/sandbox/out").unwrap().size, 5);
    }

    #[test]
    fn snapshot_and_rollback_need_execute_and_are_audited() {
        let mut w = world();
        let (reg, vol) = (&mut w.reg, &mut w.vol);
        let f = vol.open(reg, w.init, w.root, "/cfg", open::WRITE | open::CREATE).unwrap();
        vol.write(reg, w.init, f, 0, b"safe").unwrap();
        let snap = reg.delegate(w.init, w.root, w.to_app, Rights::READ | Rights::EXECUTE).unwrap();
        let id = vol.snapshot(reg, w.app, snap, "before-agent").unwrap();
        vol.write(reg, w.init, f, 0, b"OOPS").unwrap();
        assert!(
            matches!(vol.rollback(reg, w.app, snap, "before-agent"), Err(ServiceError::Denied(_))),
            "needs WRITE too"
        );
        vol.rollback(reg, w.init, w.root, "before-agent").unwrap();
        assert_eq!(vol.fs().read_file("/cfg").unwrap(), b"safe");
        assert_eq!(vol.snapshots(reg, w.app, snap).unwrap()[0].id, id);
        let a = reg.agent(w.app).unwrap().audit();
        assert_eq!(a.iter().find(|e| e.kind() == AuditKind::SnapshotCreated).map(|e| e.args()), Some((1, id)));
        assert_eq!(reg.agent(w.init).unwrap().audit().count(AuditKind::SnapshotRolledBack), 1);
    }

    #[test]
    fn intents_over_the_bus() {
        let mut w = world();
        let mut bus = Bus::new();
        let reg = &mut w.reg;
        let root_ns = bus.create_root(reg, w.init).unwrap();
        let file_ns = bus.create_namespace(reg, w.init, root_ns, "file").unwrap();
        let [open_s, snap_s, roll_s] = schemas();
        let (_, open_i) = bus.register(reg, w.init, file_ns, open_s).unwrap();
        let (_, snap_i) = bus.register(reg, w.init, file_ns, snap_s).unwrap();
        let (_, roll_i) = bus.register(reg, w.init, file_ns, roll_s).unwrap();
        let app_vol = reg.delegate(w.init, w.root, w.to_app, Rights::READ | Rights::WRITE | Rights::EXECUTE).unwrap();
        let mut conns = Vec::new();
        let mut inbounds = Vec::new();
        for intent in [open_i, snap_i, roll_i] {
            let c = reg.delegate(w.init, intent, w.to_app, Rights::EXECUTE).unwrap();
            let mem: Arc<dyn Backing> = Arc::new(zeroed(2048));
            conns.push(bus.connect(reg, w.app, c, mem, 4).unwrap());
            inbounds.push(bus.listen(reg, w.init, intent).unwrap().accept().unwrap());
        }
        let vol = &mut w.vol;
        let mut call =
            |reg: &mut Registry,
             k: usize,
             build: &dyn Fn(dominion_bus::MessageWriter<'_>) -> dominion_bus::MessageWriter<'_>| {
                let n = build(conns[k].writer(0)).finish().unwrap();
                bus.invoke(reg, &mut conns[k], 0, n, 9).unwrap();
                inbounds[k].serve(1, |d| vol.handle(reg, d)).unwrap();
                let Cqe { user_data, result } = conns[k].reap().unwrap().unwrap();
                assert_eq!(user_data, 9);
                result
            };
        let h = app_vol.handle();
        let r = call(reg, 0, &|m| {
            m.u64("volume", h).str("path", "/mem.log").u64("flags", open::READ | open::WRITE | open::CREATE)
        });
        assert!(r >= 0, "file.open failed: {r}");
        let file = reg.resolve_handle(w.app, r as u64).unwrap();
        assert_eq!(file.rights(), Rights::READ | Rights::WRITE);
        w.vol.write(reg, w.app, file, 0, b"step 1").unwrap();
        let mut call = |reg: &mut Registry, vol: &mut Volume<MemDisk>, k: usize, name: &str| {
            let n = conns[k].writer(0).u64("volume", h).str("name", name).finish().unwrap();
            bus.invoke(reg, &mut conns[k], 0, n, 1).unwrap();
            inbounds[k].serve(1, |d| vol.handle(reg, d)).unwrap();
            conns[k].reap().unwrap().unwrap().result
        };
        assert_eq!(call(reg, &mut w.vol, 1, "checkpoint"), 1, "snapshot id");
        assert_eq!(call(reg, &mut w.vol, 1, "checkpoint"), FsError::SnapshotExists.errno());
        w.vol.write(reg, w.app, file, 0, b"step 2").unwrap();
        assert!(call(reg, &mut w.vol, 2, "checkpoint") > 0, "rollback returns the new generation");
        assert_eq!(w.vol.fs().read_file("/mem.log").unwrap(), b"step 1");
        assert_eq!(call(reg, &mut w.vol, 2, "nope"), -2);
        // A forged handle (another agent's slot numbering) resolves to nothing useful.
        let bogus = 99u64 << 32;
        let n = conns[1].writer(0).u64("volume", bogus).str("name", "x").finish().unwrap();
        bus.invoke(reg, &mut conns[1], 0, n, 2).unwrap();
        let vol = &mut w.vol;
        inbounds[1].serve(1, |d| vol.handle(reg, d)).unwrap();
        assert_eq!(conns[1].reap().unwrap().unwrap().result, -13);
    }

    #[test]
    fn open_unlinked_files_live_until_their_last_capability_closes() {
        let mut w = world();
        let (reg, vol) = (&mut w.reg, &mut w.vol);
        let all = open::READ | open::WRITE | open::CREATE;
        let f = vol.open(reg, w.init, w.root, "/sec", all).unwrap();
        vol.write(reg, w.init, f, 0, b"section").unwrap();
        let node = vol.fstat(reg, w.init, f).unwrap().obj;
        // A capability in any table holds it (the app's read-only one here).
        let ro = reg.delegate(w.init, w.root, w.to_app, Rights::READ).unwrap();
        let rf = vol.open(reg, w.app, ro, "/sec", open::READ).unwrap();
        let held = vol.open(reg, w.init, w.root, "/sec", open::READ).unwrap();
        vol.close(reg, w.init, f).unwrap();
        vol.unlink(reg, w.init, w.root, "/sec").unwrap();
        assert_eq!(vol.stat(reg, w.init, w.root, "/sec"), Err(ServiceError::Fs(FsError::NotFound)));
        let mut buf = [0u8; 16];
        assert_eq!(vol.read(reg, w.app, rf, 0, &mut buf).unwrap(), 7);
        assert_eq!(&buf[..7], b"section");
        assert_eq!(vol.fstat(reg, w.app, rf).unwrap().nlink, 0);
        // A file at the old path is another object; a reopen of the held
        // capability reaches the unlinked one, read-write from the volume
        // capability (the held one is read-only).
        let g = vol.open(reg, w.init, w.root, "/sec", all).unwrap();
        assert_ne!(vol.fstat(reg, w.init, g).unwrap().obj, node);
        let own = vol.reopen(reg, w.init, held, w.root, Rights::READ | Rights::WRITE).unwrap();
        assert_eq!(own.rights(), Rights::READ | Rights::WRITE);
        assert_eq!(vol.fstat(reg, w.init, own).unwrap().obj, node);
        vol.write(reg, w.init, own, 0, b"S").unwrap();
        assert_eq!(vol.read(reg, w.app, rf, 0, &mut buf).unwrap(), 7);
        assert_eq!(&buf[..7], b"Section");
        // Refusals: no rights asked, more than the volume capability has, a
        // directory, a volume capability where a file one is due.
        assert_eq!(vol.reopen(reg, w.init, own, w.root, Rights::NONE), Err(ServiceError::BadFlags));
        assert!(matches!(vol.reopen(reg, w.app, rf, ro, Rights::WRITE), Err(ServiceError::Denied(_))));
        assert_eq!(vol.reopen(reg, w.init, w.root, w.root, Rights::READ), Err(ServiceError::NotAFile));
        let d = vol.open(reg, w.init, w.root, "/", open::READ).unwrap();
        assert_eq!(vol.reopen(reg, w.init, d, w.root, Rights::READ), Err(ServiceError::Fs(FsError::IsDir)));
        // Closing capabilities one by one: the last one removes it.
        for (a, c) in [(w.init, own), (w.init, held)] {
            vol.close(reg, a, c).unwrap();
            assert_eq!(vol.fs().orphans().len(), 1);
        }
        vol.close(reg, w.app, rf).unwrap();
        assert!(vol.fs().orphans().is_empty());
        assert_eq!(vol.fs().stat_obj(node).err(), Some(FsError::NotFound));
        // A capability deleted without `close`: the next sync reaps it.
        vol.write(reg, w.init, g, 0, b"x").unwrap();
        vol.unlink(reg, w.init, w.root, "/sec").unwrap();
        assert_eq!(vol.fs().orphans().len(), 1);
        reg.delete(w.init, g).unwrap();
        vol.sync(reg, w.init, w.root).unwrap();
        assert!(vol.fs().orphans().is_empty());
    }
}
