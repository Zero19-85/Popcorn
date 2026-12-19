//! The filesystem: mount, commit, paths, files, attributes, snapshots,
//! garbage collection and scrubbing.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::FsError;
use crate::blake3::{self, Digest, Hasher};
use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::crypt::{self, Keys};
use crate::format::{
    self, DirEntry, EXTENT_SIZE, Inode, Key, MAX_NAME, MAX_XATTR_VALUE, Node, ObjectKind, Ptr, ROOT_OBJECT,
    SnapshotRecord, Superblock, XattrRecord, kind,
};
use crate::tree::{Allocator, Arena, Child, Loaded, NodeCache, TreeId};

const FILE_DIGEST: &str = "aetherion-fs 2026-12 file content digest";
const DIR_DIGEST: &str = "aetherion-fs 2026-12 directory digest";
const XATTR_MAC: &str = "aetherion-fs 2026-12 xattr binding";
const TREE_DIGEST: &str = "aetherion-fs 2026-12 subtree digest";
const LINK_DIGEST: &str = "aetherion-fs 2026-12 symlink digest";

/// Most symbolic links one path resolution follows (Linux's `MAXSYMLINKS`).
pub const MAX_HOPS: u32 = 40;

/// Where [`AetherionFs::walk`] ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Walked {
    /// On this volume: the canonical path (absolute, no `.`, `..` or empty
    /// component, no link but possibly the last one when it was not
    /// followed), the object there and its kind (`None`: the last
    /// component does not exist, its parent directory does).
    Here {
        /// Canonical path.
        path: String,
        /// Object and kind, if it exists.
        found: Option<(u64, ObjectKind)>,
    },
    /// The walk reached a top-level name the caller called a mount point:
    /// `/<name>` and the rest of the path, components joined as they came
    /// (`..` and `.` included), for the caller to resolve.
    Mount {
        /// Path from the mount point on.
        path: String,
    },
    /// A volume mounted below the global root
    /// ([`AetherionFs::walk_nested`]) was left: an absolute link target, or
    /// `..` at its root. The rest of the walk is this global path (the
    /// target or `/`, then the components still to resolve, a trailing `/`
    /// kept), for the caller to resolve from the global root.
    Escape {
        /// Global path still to resolve.
        path: String,
    },
}

/// `out` then `todo`'s components in walk order (a trailing `/` if `slash`).
fn rest_path(mut out: String, todo: &mut Vec<String>, slash: bool) -> String {
    while let Some(r) = todo.pop() {
        if !out.ends_with('/') {
            out.push('/');
        }
        out.push_str(&r);
    }
    if slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}

fn link_digest(target: &[u8]) -> Digest {
    Hasher::new_derive_key(LINK_DIGEST).update(target).finalize()
}

fn join_path(at: &[(String, u64)], last: Option<&str>) -> String {
    let mut out = String::new();
    for (name, _) in at {
        out.push('/');
        out.push_str(name);
    }
    if let Some(l) = last {
        out.push('/');
        out.push_str(l);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Deepest directory nesting [`AetherionFs::tree_digest`] descends.
pub const MAX_TREE_DEPTH: usize = 64;
/// Longest snapshot name.
pub const MAX_SNAPSHOT_NAME: usize = 64;

/// Counters since mount.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsStats {
    /// Commits written.
    pub commits: u64,
    /// Tree nodes written.
    pub nodes_written: u64,
    /// Extents written (after deduplication).
    pub extents_written: u64,
    /// Extent writes avoided because identical content was already stored.
    pub dedup_hits: u64,
    /// Nodes and extents whose digest was verified on read.
    pub verified_reads: u64,
    /// Digest mismatches detected.
    pub corrupt_detected: u64,
    /// Garbage collections.
    pub gc_runs: u64,
    /// Unnamed objects a mount removed (open and unlinked at a crash).
    pub orphans_swept: u64,
}

/// Volume summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsInfo {
    /// Last committed generation.
    pub generation: u64,
    /// Device blocks.
    pub total_blocks: u64,
    /// Blocks in use (live, plus garbage not yet collected).
    pub used_blocks: u64,
    /// Merkle root: digest of the committed filesystem tree's root node.
    pub root_digest: Digest,
    /// Volume UUID.
    pub uuid: [u8; 16],
    /// Uncommitted changes pending.
    pub dirty: bool,
}

/// `stat` result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    /// Object number.
    pub obj: u64,
    /// Type.
    pub kind: ObjectKind,
    /// Size in bytes.
    pub size: u64,
    /// Generation that created it.
    pub created: u64,
    /// Generation of its last change.
    pub modified: u64,
    /// Content digest (as of the last commit or digest refresh).
    pub digest: Digest,
    /// Permission bits (`0o7777` at most), `None` if never set.
    pub mode: Option<u16>,
    /// Wall-clock modification time, nanoseconds since the Unix epoch (0:
    /// never known: written without a clock, or before `FEATURE_MTIME`).
    pub mtime: u64,
    /// Names of a file or symbolic link ([`link`](AetherionFs::link));
    /// 1 for a directory.
    pub nlink: u32,
}

/// A verified extended attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xattr {
    /// Name.
    pub name: String,
    /// Value.
    pub value: Vec<u8>,
    /// Content digest the attribute was set for.
    pub bound: Digest,
    /// The object still has exactly that content.
    pub current: bool,
}

/// A snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// Id.
    pub id: u64,
    /// Name.
    pub name: String,
    /// Generation it captured.
    pub generation: u64,
    /// Merkle root it captured.
    pub root: Digest,
}

/// Result of [`AetherionFs::gc`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    /// Blocks reachable from a live root.
    pub live: u64,
    /// Blocks freed.
    pub freed: u64,
    /// Nodes that could not be read (their subtrees count as unreachable).
    pub unreadable: u64,
}

/// Result of [`AetherionFs::scrub`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrubReport {
    /// Nodes verified.
    pub nodes: u64,
    /// Extents verified.
    pub extents: u64,
    /// Bytes of extent data verified.
    pub bytes: u64,
    /// First blocks of nodes/extents that failed verification.
    pub corrupt: Vec<u64>,
}

/// Shape of the filesystem tree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeShape {
    /// Levels (1 = a single leaf).
    pub depth: u32,
    /// Internal nodes.
    pub inner: u64,
    /// Leaves.
    pub leaves: u64,
    /// Records.
    pub entries: u64,
}

/// A mounted volume on `D`.
pub struct AetherionFs<D: BlockDevice> {
    pub(crate) dev: D,
    sb: Superblock,
    prev: Option<Superblock>,
    pub(crate) fs_root: Option<Child>,
    pub(crate) snap_root: Option<Child>,
    next_object: u64,
    next_snapshot: u64,
    pub(crate) arena: Arena,
    pub(crate) cache: NodeCache,
    pub(crate) alloc: Allocator,
    dedup: BTreeMap<Digest, Ptr>,
    stale_digests: BTreeSet<u64>,
    mac_key: [u8; 32],
    /// Encrypted volumes: every key of the volume (`crate::crypt`).
    pub(crate) crypt: Option<Keys>,
    pub(crate) dirty: bool,
    poisoned: bool,
    pub(crate) stats: FsStats,
    /// Format features in use (the next commit's superblock carries them).
    features: u64,
    /// Wall clock for modification times (Unix nanoseconds), if any.
    clock: Option<fn() -> u64>,
    /// Objects whose last name went while a holder still had them open
    /// ([`unlink_with`](Self::unlink_with)): their records stay, no entry
    /// names them, and [`release`](Self::release) removes them. In memory
    /// only; a mount removes any a crash left behind.
    orphans: BTreeSet<u64>,
}

impl<D: BlockDevice> core::fmt::Debug for AetherionFs<D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "AetherionFs(gen {}, root {:?}, {} dirty nodes)",
            self.sb.generation,
            self.sb.fs_root.hash,
            self.arena.live()
        )
    }
}

fn validate_name(name: &str, max: usize) -> Result<(), FsError> {
    if name.is_empty() || name == "." || name == ".." || name.bytes().any(|b| b == b'/' || b == 0) {
        return Err(FsError::BadName);
    }
    if name.len() > max {
        return Err(FsError::NameTooLong);
    }
    Ok(())
}

/// Path components (`/a/b` -> ["a", "b"]); empty for `/`.
fn components(path: &str) -> Result<Vec<&str>, FsError> {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    for p in &parts {
        validate_name(p, MAX_NAME)?;
    }
    Ok(parts)
}

fn split_parent(path: &str) -> Result<(Vec<&str>, &str), FsError> {
    let mut parts = components(path)?;
    let name = parts.pop().ok_or(FsError::BadName)?;
    Ok((parts, name))
}

fn inode_key(obj: u64) -> Key {
    Key::new(obj, kind::INODE, 0)
}

fn snapshot_range() -> (Key, Key) {
    (Key::new(0, kind::SNAPSHOT, 0), Key::new(0, kind::SNAPSHOT + 1, 0))
}

impl<D: BlockDevice> AetherionFs<D> {
    // ------------------------------------------------------------------
    // Volume lifecycle
    // ------------------------------------------------------------------

    /// Write an empty filesystem (root directory only) to `dev`. Any
    /// previous AetherionFS on it is invalidated.
    pub fn format(dev: &mut D, uuid: [u8; 16]) -> Result<Superblock, FsError> {
        Self::format_with(dev, uuid, None, None)
    }

    fn format_with(
        dev: &mut D,
        uuid: [u8; 16],
        keys: Option<&Keys>,
        lock: Option<format::LockHeader>,
    ) -> Result<Superblock, FsError> {
        let total = dev.block_count();
        if total < 16 {
            return Err(FsError::TooSmall);
        }
        let empty_dir = Hasher::new_derive_key(DIR_DIGEST).finalize();
        let root =
            Inode { kind: ObjectKind::Dir, mode: 0, size: 0, created: 1, modified: 1, digest: empty_dir, mtime: 0 };
        let leaf: Node<Ptr> = Node::Leaf(alloc::vec![(inode_key(ROOT_OBJECT), root.encode())]);
        let mut bytes = format::encode_node(&leaf, keys.is_some());
        let block = format::RESERVED_BLOCKS;
        let fs_root = seal_with(keys, block, 0, &mut bytes);
        dev.write_blocks(block, &bytes).map_err(FsError::Io)?;
        let sb = Superblock {
            generation: 1,
            total_blocks: total,
            next_object: ROOT_OBJECT + 1,
            next_snapshot: 1,
            fs_root,
            snap_root: Ptr::default(),
            uuid,
            features: if lock.is_some() { format::FEATURE_ENCRYPTED } else { 0 },
            lock,
        };
        dev.write_blocks(0, &[0; BLOCK_SIZE]).map_err(FsError::Io)?;
        dev.flush().map_err(FsError::Io)?;
        dev.write_blocks(sb.slot(), &sb.encode(keys.map(Keys::sb))).map_err(FsError::Io)?;
        dev.flush().map_err(FsError::Io)?;
        Ok(sb)
    }

    /// Write an empty *encrypted* filesystem (format version 3) to `dev`:
    /// its key is `vk` (random, chosen by the caller), wrapped for
    /// `passphrase` under Argon2id with `params` and `salt` (random too).
    /// `between` runs between Argon2id segments (a kernel lets other work
    /// run there). Any previous AetherionFS on `dev` is invalidated.
    pub fn format_encrypted(
        dev: &mut D,
        uuid: [u8; 16],
        vk: &[u8; 32],
        passphrase: &[u8],
        params: crate::crypt::Params,
        salt: [u8; 16],
        between: &mut dyn FnMut(),
    ) -> Result<Superblock, FsError> {
        let lock = crypt::wrap(vk, passphrase, params, salt, &uuid, between)?;
        let keys = Keys::new(vk);
        Self::format_with(dev, uuid, Some(&keys), Some(lock))
    }

    /// The lock headers of an encrypted volume on `dev`, newest slot first
    /// (unverified: only the key one of them unwraps can check the
    /// superblock), duplicates left out. Empty: no encrypted volume.
    pub fn lock_headers(dev: &mut D) -> Result<Vec<([u8; 16], format::LockHeader)>, FsError> {
        let mut found = Vec::new();
        for slot in 0..format::RESERVED_BLOCKS {
            let mut b = alloc::vec![0u8; BLOCK_SIZE];
            dev.read_blocks(slot, &mut b).map_err(FsError::Io)?;
            if let Some((generation, uuid, lock)) = Superblock::peek_lock(&b).filter(|s| s.0 % 2 == slot) {
                found.push((generation, uuid, lock));
            }
        }
        found.sort_by_key(|s| core::cmp::Reverse(s.0));
        let mut out: Vec<([u8; 16], format::LockHeader)> = Vec::new();
        for (_, uuid, lock) in found {
            if !out.contains(&(uuid, lock)) {
                out.push((uuid, lock));
            }
        }
        Ok(out)
    }

    /// Unwrap the key of the encrypted volume on `dev` with `passphrase`
    /// (Argon2id under the volume's lock header; `between` runs between
    /// its segments). [`FsError::WrongKey`]: not this volume's passphrase;
    /// [`FsError::NotFormatted`]: no encrypted volume. Mount with
    /// [`Self::mount_unlocked`].
    pub fn unlock(dev: &mut D, passphrase: &[u8], between: &mut dyn FnMut()) -> Result<crate::crypt::Key32, FsError> {
        let locks = Self::lock_headers(dev)?;
        if locks.is_empty() {
            return Err(FsError::NotFormatted);
        }
        let mut err = FsError::WrongKey;
        // Both slots normally hold the same header: one Argon2id run.
        for (uuid, lock) in &locks {
            match crypt::unwrap(lock, passphrase, uuid, between) {
                Ok(vk) => return Ok(vk),
                Err(FsError::WrongKey) => {}
                Err(e) => err = e,
            }
        }
        Err(err)
    }

    /// The valid superblocks on `dev`, newest first.
    fn superblocks(dev: &mut D, keys: Option<&Keys>) -> Result<Vec<Superblock>, FsError> {
        let mut found = Vec::new();
        for slot in 0..format::RESERVED_BLOCKS {
            let mut b = alloc::vec![0u8; BLOCK_SIZE];
            dev.read_blocks(slot, &mut b).map_err(FsError::Io)?;
            // An encrypted volume mounts only encrypted superblocks (a plain
            // one written over a slot is a downgrade, never mounted).
            let key = keys.map(Keys::sb);
            if let Some(sb) = Superblock::decode(&b, key).filter(|s| s.slot() == slot && s.encrypted() == key.is_some())
            {
                found.push(sb);
            }
        }
        found.sort_by_key(|s| core::cmp::Reverse(s.generation));
        Ok(found)
    }

    /// Mount: pick the newest valid superblock, mark every live block
    /// (both superblocks' trees and all snapshots) and index extents for
    /// deduplication. `mac_key` authenticates extended attributes.
    /// An encrypted volume is [`FsError::Locked`]: see [`Self::unlock`].
    pub fn mount(mut dev: D, mac_key: [u8; 32]) -> Result<Self, FsError> {
        if !Self::lock_headers(&mut dev)?.is_empty() {
            return Err(FsError::Locked);
        }
        let mac_key = blake3::derive_key("aetherion-fs 2026-12 volume mac key", &mac_key);
        Self::mount_with(dev, mac_key, None)
    }

    /// Mount the encrypted volume on `dev` whose key is `vk` (from
    /// [`Self::unlock`]). Extended attributes are authenticated with a key
    /// of the volume's own, so they verify on any machine that unlocks it.
    pub fn mount_unlocked(dev: D, vk: &crate::crypt::Key32) -> Result<Self, FsError> {
        let keys = Keys::new(vk);
        let mac_key = *keys.xattr();
        Self::mount_with(dev, mac_key, Some(keys))
    }

    /// Whether this volume is encrypted.
    pub fn encrypted(&self) -> bool {
        self.crypt.is_some()
    }

    /// Wide pointers (an encrypted volume's carry their tags).
    pub(crate) fn wide(&self) -> bool {
        self.crypt.is_some()
    }

    /// The pointer to `data` (a node or extent about to be written at
    /// `block`), encrypted in place on an encrypted volume.
    pub(crate) fn seal(&self, block: u64, level: u8, data: &mut [u8]) -> Ptr {
        seal_with(self.crypt.as_ref(), block, level, data)
    }

    /// What identifies a block's content for deduplication and file
    /// digests: its BLAKE3, or on an encrypted volume its synthetic tag (a
    /// keyed digest of the plaintext; the MAC depends on where it lives).
    fn content_id(&self, p: &Ptr) -> Digest {
        content_id(p, self.wide())
    }

    fn mount_with(mut dev: D, mac_key: [u8; 32], keys: Option<Keys>) -> Result<Self, FsError> {
        let sbs = Self::superblocks(&mut dev, keys.as_ref())?;
        let sb = *sbs.first().ok_or(FsError::NotFormatted)?;
        if sb.total_blocks > dev.block_count() || sb.total_blocks < 16 {
            return Err(FsError::TooSmall);
        }
        let mut fs = Self {
            dev,
            sb,
            prev: sbs.get(1).copied(),
            fs_root: Child::from_ptr(sb.fs_root),
            snap_root: Child::from_ptr(sb.snap_root),
            next_object: sb.next_object,
            next_snapshot: sb.next_snapshot,
            arena: Arena::default(),
            cache: NodeCache::new(),
            alloc: Allocator::new(sb.total_blocks),
            dedup: BTreeMap::new(),
            stale_digests: BTreeSet::new(),
            mac_key,
            crypt: keys,
            dirty: false,
            poisoned: false,
            stats: FsStats::default(),
            features: sb.features,
            clock: None,
            orphans: BTreeSet::new(),
        };
        // Objects no entry names (open and unlinked when the volume was
        // last committed, then never released: a crash) go first, so the
        // collection below already frees their blocks. Nothing is written
        // until the next commit. A tree that does not read whole is left
        // alone (what a damaged node names is unknown).
        let lost = fs.unreachable().unwrap_or_default();
        if !lost.is_empty() {
            fs.change(|fs| lost.iter().try_for_each(|&o| fs.remove_object(o)))?;
            fs.stats.orphans_swept += lost.len() as u64;
        }
        // Everything is in use until a collection proves otherwise (if
        // metadata is unreadable, nothing is freed: see `gc`).
        fs.alloc.mark(0, sb.total_blocks);
        fs.gc()?;
        Ok(fs)
    }

    /// Commit pending changes and hand the device back.
    pub fn unmount(mut self) -> Result<D, FsError> {
        self.commit()?;
        self.dev.flush().map_err(FsError::Io)?;
        Ok(self.dev)
    }

    /// The device (for tests and diagnostics).
    pub fn device(&self) -> &D {
        &self.dev
    }

    /// Mutable device access (raw I/O bypassing the filesystem, e.g. to
    /// inject corruption in tests). Uncommitted state is unaffected.
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    /// Volume summary.
    pub fn info(&self) -> FsInfo {
        FsInfo {
            generation: self.sb.generation,
            total_blocks: self.sb.total_blocks,
            used_blocks: self.alloc.used(),
            root_digest: self.sb.fs_root.hash,
            uuid: self.sb.uuid,
            dirty: self.dirty,
        }
    }

    /// Counters.
    pub fn stats(&self) -> FsStats {
        self.stats
    }

    /// Run a change; errors that can strike mid-change discard the open
    /// transaction so memory never holds a half-applied operation.
    fn change<R>(&mut self, f: impl FnOnce(&mut Self) -> Result<R, FsError>) -> Result<R, FsError> {
        if self.poisoned {
            return Err(FsError::Poisoned);
        }
        let r = f(self);
        if let Err(e) = r
            && e.aborts()
        {
            self.abort();
        }
        r
    }

    fn generation(&self) -> u64 {
        self.sb.generation + 1
    }

    /// Discard every uncommitted change.
    pub fn abort(&mut self) {
        self.arena.clear();
        self.fs_root = Child::from_ptr(self.sb.fs_root);
        self.snap_root = Child::from_ptr(self.sb.snap_root);
        self.next_object = self.sb.next_object;
        self.next_snapshot = self.sb.next_snapshot;
        self.stale_digests.clear();
        self.dirty = false;
    }

    /// Make every change so far durable, atomically: new nodes are
    /// written and flushed, then the superblock for the next generation goes
    /// to the other slot and is flushed. Returns the committed generation.
    pub fn commit(&mut self) -> Result<u64, FsError> {
        if self.poisoned {
            return Err(FsError::Poisoned);
        }
        if !self.dirty {
            return Ok(self.sb.generation);
        }
        let r = self.commit_inner();
        if r.is_err() {
            // Arena nodes may be half flushed: refuse further use; the disk
            // still holds the previous commit.
            self.poisoned = true;
        }
        r
    }

    fn commit_inner(&mut self) -> Result<u64, FsError> {
        for obj in core::mem::take(&mut self.stale_digests) {
            self.refresh_digest(obj)?;
        }
        let fs_root = self.flush_tree(TreeId::Fs)?;
        let snap_root = self.flush_tree(TreeId::Snap)?;
        // Barrier: everything the new superblock references is durable first.
        self.dev.flush().map_err(FsError::Io)?;
        let sb = Superblock {
            generation: self.sb.generation + 1,
            next_object: self.next_object,
            next_snapshot: self.next_snapshot,
            fs_root,
            snap_root,
            features: self.features,
            ..self.sb
        };
        self.dev.write_blocks(sb.slot(), &sb.encode(self.crypt.as_ref().map(Keys::sb))).map_err(FsError::Io)?;
        self.dev.flush().map_err(FsError::Io)?;
        self.prev = Some(self.sb);
        self.sb = sb;
        self.fs_root = Child::from_ptr(fs_root);
        self.snap_root = Child::from_ptr(snap_root);
        self.arena.clear();
        self.dirty = false;
        self.stats.commits += 1;
        Ok(sb.generation)
    }

    // ------------------------------------------------------------------
    // Objects and paths
    // ------------------------------------------------------------------

    fn inode_in(&mut self, root: Option<Child>, obj: u64) -> Result<Inode, FsError> {
        let v = self.tree_get(root, inode_key(obj))?.ok_or(FsError::NotFound)?;
        Inode::decode(&v)
    }

    fn put_inode(&mut self, obj: u64, inode: &Inode) -> Result<(), FsError> {
        if inode.mtime != 0 {
            self.features |= format::FEATURE_MTIME;
        }
        if inode.kind == ObjectKind::Symlink {
            self.features |= format::FEATURE_SYMLINK;
        }
        self.tree_insert(TreeId::Fs, inode_key(obj), inode.encode()).map(|_| ())
    }

    fn dirents(&mut self, root: Option<Child>, dir: u64, name: &str) -> Result<Vec<DirEntry>, FsError> {
        match self.tree_get(root, Key::new(dir, kind::DIRENT, format::name_hash(name.as_bytes())))? {
            Some(v) => format::decode_dirents(&v),
            None => Ok(Vec::new()),
        }
    }

    fn lookup_in(&mut self, root: Option<Child>, dir: u64, name: &str) -> Result<Option<DirEntry>, FsError> {
        Ok(self.dirents(root, dir, name)?.into_iter().find(|e| e.name == name))
    }

    fn walk_dirs(&mut self, root: Option<Child>, parts: &[&str]) -> Result<u64, FsError> {
        let mut obj = ROOT_OBJECT;
        for p in parts {
            let e = self.lookup_in(root, obj, p)?.ok_or(FsError::NotFound)?;
            if e.kind != ObjectKind::Dir {
                return Err(FsError::NotDir);
            }
            obj = e.obj;
        }
        Ok(obj)
    }

    fn resolve_in(&mut self, root: Option<Child>, path: &str) -> Result<(u64, Inode), FsError> {
        let parts = components(path)?;
        let obj = match parts.split_last() {
            None => ROOT_OBJECT,
            Some((last, dirs)) => {
                let dir = self.walk_dirs(root, dirs)?;
                self.lookup_in(root, dir, last)?.ok_or(FsError::NotFound)?.obj
            }
        };
        Ok((obj, self.inode_in(root, obj)?))
    }

    /// Whether `path` (canonical: no `.`, `..` or symbolic links on the
    /// way) names object `obj` or lies beneath it: `obj` is the root or one
    /// of the directories the path passes through, or the object it names.
    /// The path need not exist past the directory that matched (a file
    /// about to be created). Lexical, but by object: a scope follows its
    /// directory when that is renamed.
    pub fn beneath(&mut self, path: &str, obj: u64) -> Result<bool, FsError> {
        let mut cur = ROOT_OBJECT;
        if cur == obj {
            return Ok(true);
        }
        for p in components(path)? {
            let Some(e) = self.lookup_in(self.fs_root, cur, p)? else { return Ok(false) };
            if e.obj == obj {
                return Ok(true);
            }
            if e.kind != ObjectKind::Dir {
                return Ok(false);
            }
            cur = e.obj;
        }
        Ok(false)
    }

    /// Object number of `path`.
    pub fn lookup(&mut self, path: &str) -> Result<u64, FsError> {
        self.resolve_in(self.fs_root, path).map(|(o, _)| o)
    }

    fn stat_of(obj: u64, i: &Inode, nlink: u32) -> Stat {
        let mode = (i.mode & format::MODE_SET != 0).then_some(i.mode & format::MODE_BITS);
        Stat {
            obj,
            kind: i.kind,
            size: i.size,
            created: i.created,
            modified: i.modified,
            digest: i.digest,
            mode,
            mtime: i.mtime,
            nlink,
        }
    }

    /// Metadata of `path`.
    pub fn stat(&mut self, path: &str) -> Result<Stat, FsError> {
        let (obj, _) = self.resolve_in(self.fs_root, path)?;
        self.stat_obj(obj)
    }

    /// Metadata of object `obj` (digest refreshed if stale).
    pub fn stat_obj(&mut self, obj: u64) -> Result<Stat, FsError> {
        self.inode_in(self.fs_root, obj)?;
        if self.stale_digests.contains(&obj) {
            self.change(|fs| fs.refresh_digest(obj))?;
        }
        let i = self.inode_in(self.fs_root, obj)?;
        let n = if self.orphans.contains(&obj) { 0 } else { self.nlink_in(self.fs_root, obj)? };
        Ok(Self::stat_of(obj, &i, n))
    }

    fn list_in(&mut self, root: Option<Child>, dir: u64) -> Result<Vec<DirEntry>, FsError> {
        let mut out = Vec::new();
        for (_, v) in self.tree_range(root, Key::new(dir, kind::DIRENT, 0), Key::new(dir, kind::DIRENT + 1, 0))? {
            out.extend(format::decode_dirents(&v)?);
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Entries of directory `path`, sorted by name.
    pub fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, FsError> {
        let (obj, i) = self.resolve_in(self.fs_root, path)?;
        if i.kind != ObjectKind::Dir {
            return Err(FsError::NotDir);
        }
        self.list_in(self.fs_root, obj)
    }

    fn create_object(&mut self, path: &str, kind: ObjectKind, target: &[u8]) -> Result<u64, FsError> {
        let (dirs, name) = split_parent(path)?;
        let root = self.fs_root;
        let parent = self.walk_dirs(root, &dirs)?;
        if self.lookup_in(root, parent, name)?.is_some() {
            return Err(FsError::Exists);
        }
        self.change(|fs| {
            let obj = fs.next_object;
            fs.next_object += 1;
            let g = fs.generation();
            // Digests of the empty object, as `refresh_digest` computes them.
            let digest = match kind {
                ObjectKind::Dir => Hasher::new_derive_key(DIR_DIGEST).finalize(),
                ObjectKind::File => Hasher::new_derive_key(FILE_DIGEST).update(&0u64.to_le_bytes()).finalize(),
                ObjectKind::Symlink => link_digest(target),
            };
            let mtime = fs.now().unwrap_or(0);
            let size = target.len() as u64;
            fs.put_inode(obj, &Inode { kind, mode: 0, size, created: g, modified: g, digest, mtime })?;
            for (i, chunk) in target.chunks(format::LINK_CHUNK).enumerate() {
                fs.tree_insert(TreeId::Fs, Key::new(obj, kind::LINK, i as u64), chunk.to_vec())?;
            }
            let mut list = fs.dirents(fs.fs_root, parent, name)?;
            list.push(DirEntry { name: name.into(), obj, kind });
            fs.tree_insert(
                TreeId::Fs,
                Key::new(parent, kind::DIRENT, format::name_hash(name.as_bytes())),
                format::encode_dirents(&list),
            )?;
            fs.touch(parent)?;
            Ok(obj)
        })
    }

    /// Create directory `path` (its parent must exist).
    pub fn mkdir(&mut self, path: &str) -> Result<u64, FsError> {
        self.create_object(path, ObjectKind::Dir, &[])
    }

    /// Create an empty file at `path`.
    pub fn create(&mut self, path: &str) -> Result<u64, FsError> {
        self.create_object(path, ObjectKind::File, &[])
    }

    /// Create a symbolic link at `path` pointing to `target` (stored as
    /// given, never resolved here: it may dangle). An empty target is
    /// `NotFound` (Linux's `ENOENT`), one longer than
    /// [`format::MAX_LINK`] `NameTooLong`, a NUL `BadName`. The first link
    /// sets [`format::FEATURE_SYMLINK`].
    pub fn symlink(&mut self, path: &str, target: &str) -> Result<u64, FsError> {
        if target.is_empty() {
            return Err(FsError::NotFound);
        }
        if target.len() > format::MAX_LINK {
            return Err(FsError::NameTooLong);
        }
        if target.bytes().any(|b| b == 0) {
            return Err(FsError::BadName);
        }
        self.create_object(path, ObjectKind::Symlink, target.as_bytes())
    }

    /// Target of the link at `path` (the link itself, never followed;
    /// `BadName` when it is not a link: Linux's `EINVAL`).
    pub fn readlink(&mut self, path: &str) -> Result<String, FsError> {
        let (obj, ino) = self.resolve_in(self.fs_root, path)?;
        if ino.kind != ObjectKind::Symlink {
            return Err(FsError::BadName);
        }
        let t = self.link_target_in(self.fs_root, obj)?;
        String::from_utf8(t).map_err(|_| FsError::Corrupt { block: 0 })
    }

    fn link_target_in(&mut self, root: Option<Child>, obj: u64) -> Result<Vec<u8>, FsError> {
        let mut out = Vec::new();
        for (_, v) in self.tree_range(root, Key::new(obj, kind::LINK, 0), Key::new(obj, kind::LINK + 1, 0))? {
            out.extend_from_slice(&v);
        }
        if out.is_empty() || out.len() > format::MAX_LINK {
            return Err(FsError::Corrupt { block: 0 });
        }
        Ok(out)
    }

    /// Resolve `path` (absolute; a relative one starts at the root) one
    /// component at a time, as Linux's path walk does: `..` is the parent
    /// of the directory reached so far (so `a/link/..` is the parent of
    /// the link's target, not `a`), every symbolic link met on the way is
    /// followed (absolute targets from the root), the last one only with
    /// `follow` (or a trailing `/`). More than [`MAX_HOPS`] links in all
    /// (`hops` carries the count across calls) is `Loop`; a missing
    /// component before the last is `NotFound`, a file there `NotDir`.
    /// A top-level name for which `is_mount` holds ends the walk at that
    /// mount point ([`Walked::Mount`]). Reads only; never changes anything.
    pub fn walk(
        &mut self,
        path: &str,
        follow: bool,
        is_mount: &dyn Fn(&str) -> bool,
        hops: &mut u32,
    ) -> Result<Walked, FsError> {
        self.walk_in(path, follow, is_mount, hops, false)
    }

    /// [`walk`](Self::walk) on a volume mounted below the global root (at
    /// `/data`): `path` is relative to this volume's root, no name is a
    /// mount point, and an absolute link target or a `..` at the root ends
    /// the walk as [`Walked::Escape`] (the caller resolves the rest
    /// globally, with the same `hops`).
    pub fn walk_nested(&mut self, path: &str, follow: bool, hops: &mut u32) -> Result<Walked, FsError> {
        self.walk_in(path, follow, &|_| false, hops, true)
    }

    fn walk_in(
        &mut self,
        path: &str,
        follow: bool,
        is_mount: &dyn Fn(&str) -> bool,
        hops: &mut u32,
        nested: bool,
    ) -> Result<Walked, FsError> {
        let root = self.fs_root;
        let slash = path.ends_with('/');
        let follow = follow || slash;
        let mut todo: Vec<String> = path.split('/').filter(|c| !c.is_empty()).rev().map(String::from).collect();
        let mut at: Vec<(String, u64)> = Vec::new();
        while let Some(c) = todo.pop() {
            if c == "." {
                continue;
            }
            if c == ".." {
                if nested && at.is_empty() {
                    return Ok(Walked::Escape { path: rest_path(String::from("/"), &mut todo, slash) });
                }
                at.pop();
                continue;
            }
            if at.is_empty() && is_mount(&c) {
                let mut out = String::from("/");
                out.push_str(&c);
                while let Some(r) = todo.pop() {
                    out.push('/');
                    out.push_str(&r);
                }
                return Ok(Walked::Mount { path: out });
            }
            validate_name(&c, MAX_NAME)?;
            let dir = at.last().map_or(ROOT_OBJECT, |d| d.1);
            let last = todo.is_empty();
            let Some(e) = self.lookup_in(root, dir, &c)? else {
                if last {
                    return Ok(Walked::Here { path: join_path(&at, Some(&c)), found: None });
                }
                return Err(FsError::NotFound);
            };
            match e.kind {
                ObjectKind::Dir => at.push((c, e.obj)),
                ObjectKind::Symlink if last && !follow => {
                    return Ok(Walked::Here { path: join_path(&at, Some(&c)), found: Some((e.obj, e.kind)) });
                }
                ObjectKind::Symlink => {
                    *hops += 1;
                    if *hops > MAX_HOPS {
                        return Err(FsError::Loop);
                    }
                    let target = self.link_target_in(root, e.obj)?;
                    let t = core::str::from_utf8(&target).map_err(|_| FsError::Corrupt { block: 0 })?;
                    if t.starts_with('/') {
                        if nested {
                            return Ok(Walked::Escape { path: rest_path(String::from(t), &mut todo, slash) });
                        }
                        at.clear();
                    }
                    todo.extend(t.split('/').filter(|p| !p.is_empty()).rev().map(String::from));
                }
                ObjectKind::File if last => {
                    return Ok(Walked::Here { path: join_path(&at, Some(&c)), found: Some((e.obj, e.kind)) });
                }
                ObjectKind::File => return Err(FsError::NotDir),
            }
        }
        let obj = at.last().map_or(ROOT_OBJECT, |d| d.1);
        Ok(Walked::Here { path: join_path(&at, None), found: Some((obj, ObjectKind::Dir)) })
    }

    /// Set the permission bits of object `obj` (`mode & 0o7777`; higher
    /// bits are ignored, as `chmod(2)` does). The mode is metadata: it is in
    /// the inode (and so in the Merkle tree and in snapshots) but not in the
    /// content digests, so `tree_digest` does not change.
    pub fn set_mode(&mut self, obj: u64, mode: u32) -> Result<(), FsError> {
        let mut i = self.inode_in(self.fs_root, obj)?;
        i.mode = format::MODE_SET | (mode as u16 & format::MODE_BITS);
        i.modified = self.generation();
        self.change(|fs| fs.put_inode(obj, &i))
    }

    /// Set the wall-clock modification time of `obj` (`utimensat`): Unix
    /// nanoseconds; 0 makes it unknown again. Metadata: no content digest
    /// changes.
    pub fn set_mtime(&mut self, obj: u64, mtime: u64) -> Result<(), FsError> {
        let mut i = self.inode_in(self.fs_root, obj)?;
        i.mtime = mtime;
        i.modified = self.generation();
        self.change(|fs| fs.put_inode(obj, &i))
    }

    /// Give the volume a wall clock (Unix nanoseconds): from now on content
    /// changes stamp their object's (and a directory change its directory's)
    /// modification time. Without one, times only change by
    /// [`set_mtime`](Self::set_mtime). A clock reading 0 stamps nothing.
    pub fn set_clock(&mut self, clock: fn() -> u64) {
        self.clock = Some(clock);
    }

    /// The clock's time (0 without a clock).
    pub fn clock_now(&self) -> u64 {
        self.now().unwrap_or(0)
    }

    /// The clock's time, if there is a clock and it is set.
    fn now(&self) -> Option<u64> {
        self.clock.map(|c| c()).filter(|&t| t != 0)
    }

    /// Format features in use (`format::FEATURE_*`), including those the
    /// next commit records.
    pub fn features(&self) -> u64 {
        self.features
    }

    /// Mark `obj` changed in this generation; its digest is recomputed lazily.
    fn touch(&mut self, obj: u64) -> Result<(), FsError> {
        let mut i = self.inode_in(self.fs_root, obj)?;
        i.modified = self.generation();
        if let Some(t) = self.now() {
            i.mtime = t;
        }
        self.put_inode(obj, &i)?;
        self.stale_digests.insert(obj);
        Ok(())
    }

    /// Remove the file or empty directory at `path`, with its data and attributes.
    pub fn unlink(&mut self, path: &str) -> Result<(), FsError> {
        self.unlink_with(path, &|_| false)
    }

    /// [`unlink`](Self::unlink), keeping a file or symbolic link whose last
    /// name this is while `held(obj)` says it is open (POSIX: an unlinked
    /// file lives until its last close). Such an *orphan* keeps its
    /// contents, reports `nlink` 0 and is removed by
    /// [`release`](Self::release).
    pub fn unlink_with(&mut self, path: &str, held: &dyn Fn(u64) -> bool) -> Result<(), FsError> {
        let (dirs, name) = split_parent(path)?;
        let root = self.fs_root;
        let parent = self.walk_dirs(root, &dirs)?;
        let e = self.lookup_in(root, parent, name)?.ok_or(FsError::NotFound)?;
        if e.kind == ObjectKind::Dir && !self.list_in(root, e.obj)?.is_empty() {
            return Err(FsError::NotEmpty);
        }
        self.change(|fs| {
            fs.remove_dirent(parent, name)?;
            fs.drop_name(e.obj, e.kind, held)?;
            fs.touch(parent)
        })
    }

    /// Give the file or symbolic link at `from` a second name `to` (POSIX
    /// `link`: `from` is not followed). Both share one object: contents,
    /// attributes, mode and times. A directory is `IsDir`, an existing `to`
    /// `Exists`, more than [`format::MAX_LINKS`] names `TooManyLinks`. The
    /// first one sets [`format::FEATURE_HARDLINK`]. Returns the object.
    pub fn link(&mut self, from: &str, to: &str) -> Result<u64, FsError> {
        let (obj, ino) = self.resolve_in(self.fs_root, from)?;
        if ino.kind == ObjectKind::Dir {
            return Err(FsError::IsDir);
        }
        let (dirs, name) = split_parent(to)?;
        let root = self.fs_root;
        let parent = self.walk_dirs(root, &dirs)?;
        if self.lookup_in(root, parent, name)?.is_some() {
            return Err(FsError::Exists);
        }
        let n = self.nlink_in(root, obj)?;
        if n >= format::MAX_LINKS {
            return Err(FsError::TooManyLinks);
        }
        self.change(|fs| {
            fs.put_dirent(parent, name, obj, ino.kind)?;
            fs.set_nlink(obj, n + 1)?;
            fs.touch(parent)?;
            Ok(obj)
        })
    }

    /// Names of object `obj` in `root`: its [`kind::NLINK`] record, else 1.
    fn nlink_in(&mut self, root: Option<Child>, obj: u64) -> Result<u32, FsError> {
        match self.tree_get(root, Key::new(obj, kind::NLINK, 0))? {
            Some(v) => format::decode_nlink(&v),
            None => Ok(1),
        }
    }

    /// Record that `obj` has `n` names (inside a change): a record for 2
    /// or more, none for 1.
    fn set_nlink(&mut self, obj: u64, n: u32) -> Result<(), FsError> {
        let key = Key::new(obj, kind::NLINK, 0);
        if n >= 2 {
            self.features |= format::FEATURE_HARDLINK;
            self.tree_insert(TreeId::Fs, key, format::encode_nlink(n)).map(|_| ())
        } else {
            self.tree_remove(TreeId::Fs, key).map(|_| ())
        }
    }

    /// One name of `obj` is gone (inside a change, its entry removed
    /// already): the object goes with its last name.
    fn drop_name(&mut self, obj: u64, kind_: ObjectKind, held: &dyn Fn(u64) -> bool) -> Result<(), FsError> {
        let n = if kind_ == ObjectKind::Dir { 1 } else { self.nlink_in(self.fs_root, obj)? };
        if n > 1 {
            self.set_nlink(obj, n - 1)
        } else if kind_ != ObjectKind::Dir && held(obj) {
            self.orphans.insert(obj);
            Ok(())
        } else {
            self.remove_object(obj)
        }
    }

    /// Objects that lost their last name while held (see
    /// [`unlink_with`](Self::unlink_with)).
    pub fn orphans(&self) -> &BTreeSet<u64> {
        &self.orphans
    }

    /// The last holder of `obj` let go: an orphan is removed (its blocks
    /// are freed by the next collection). Anything else is left alone.
    /// Returns whether it was an orphan.
    pub fn release(&mut self, obj: u64) -> Result<bool, FsError> {
        if !self.orphans.contains(&obj) {
            return Ok(false);
        }
        self.change(|fs| fs.remove_object(obj))?;
        self.orphans.remove(&obj);
        Ok(true)
    }

    /// After the live tree was replaced (rollback, subtree restore): keep
    /// as orphans only the objects it still holds and no entry names, so a
    /// name brought back is never removed by a later release.
    fn reconcile_orphans(&mut self) -> Result<(), FsError> {
        if self.orphans.is_empty() {
            return Ok(());
        }
        let lost = self.unreachable()?;
        self.orphans.retain(|o| lost.contains(o));
        Ok(())
    }

    /// Objects of the live tree that have an inode but no directory entry
    /// (the root aside).
    fn unreachable(&mut self) -> Result<BTreeSet<u64>, FsError> {
        let mut inodes = BTreeSet::new();
        let mut named = BTreeSet::new();
        let mut stack: Vec<Child> = self.fs_root.into_iter().collect();
        while let Some(c) = stack.pop() {
            let (entries, children): (Vec<(Key, Vec<u8>)>, Vec<Child>) = match self.open(c)? {
                Loaded::Mem(i) => match self.arena.get(i) {
                    Node::Leaf(e) => (e.clone(), Vec::new()),
                    Node::Inner { children, .. } => (Vec::new(), children.iter().map(|x| x.1).collect()),
                },
                Loaded::Disk(n) => match &*n {
                    Node::Leaf(e) => (e.clone(), Vec::new()),
                    Node::Inner { children, .. } => (Vec::new(), children.iter().map(|x| Child::Disk(x.1)).collect()),
                },
            };
            stack.extend(children);
            for (k, v) in &entries {
                match k.kind {
                    kind::INODE => {
                        inodes.insert(k.obj);
                    }
                    kind::DIRENT => named.extend(format::decode_dirents(v)?.into_iter().map(|d| d.obj)),
                    _ => {}
                }
            }
        }
        inodes.remove(&ROOT_OBJECT);
        Ok(inodes.difference(&named).copied().collect())
    }

    /// Drop the entry `name` of directory `parent` (inside a change).
    fn remove_dirent(&mut self, parent: u64, name: &str) -> Result<(), FsError> {
        let key = Key::new(parent, kind::DIRENT, format::name_hash(name.as_bytes()));
        let mut list = self.dirents(self.fs_root, parent, name)?;
        list.retain(|x| x.name != name);
        if list.is_empty() {
            self.tree_remove(TreeId::Fs, key)?;
        } else {
            self.tree_insert(TreeId::Fs, key, format::encode_dirents(&list))?;
        }
        Ok(())
    }

    /// Add (or replace) the entry `name` of directory `parent` (inside a change).
    fn put_dirent(&mut self, parent: u64, name: &str, obj: u64, kind_: ObjectKind) -> Result<(), FsError> {
        let mut list = self.dirents(self.fs_root, parent, name)?;
        list.retain(|x| x.name != name);
        list.push(DirEntry { name: name.into(), obj, kind: kind_ });
        self.tree_insert(
            TreeId::Fs,
            Key::new(parent, kind::DIRENT, format::name_hash(name.as_bytes())),
            format::encode_dirents(&list),
        )
        .map(|_| ())
    }

    /// Delete every record of object `obj`: inode, extents, attributes
    /// (inside a change; its directory entry must be gone already).
    fn remove_object(&mut self, obj: u64) -> Result<(), FsError> {
        let keys: Vec<Key> = self
            .tree_range(self.fs_root, Key::new(obj, 0, 0), Key::new(obj + 1, 0, 0))?
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        for k in keys {
            self.tree_remove(TreeId::Fs, k)?;
        }
        self.stale_digests.remove(&obj);
        Ok(())
    }

    /// Move `from` to `to` in one transaction (POSIX `rename`): a file or
    /// directory keeps its object (open handles stay valid). An existing
    /// `to` is replaced atomically, unless `noreplace` (then `Exists`): a
    /// file only by a file, a directory only by a directory, and only an
    /// empty one (`NotEmpty`). With `exchange` both must exist and swap
    /// places. A directory cannot move below itself (`InvalidMove`).
    /// Renaming an entry onto itself changes nothing.
    pub fn rename(&mut self, from: &str, to: &str, noreplace: bool, exchange: bool) -> Result<(), FsError> {
        self.rename_with(from, to, noreplace, exchange, &|_| false)
    }

    /// [`rename`](Self::rename); a replaced file that `held` says is open
    /// stays as an orphan (see [`unlink_with`](Self::unlink_with)).
    pub fn rename_with(
        &mut self,
        from: &str,
        to: &str,
        noreplace: bool,
        exchange: bool,
        held: &dyn Fn(u64) -> bool,
    ) -> Result<(), FsError> {
        if noreplace && exchange {
            return Err(FsError::InvalidMove);
        }
        let (src_dirs, src_name) = split_parent(from)?;
        let (dst_dirs, dst_name) = split_parent(to)?;
        let root = self.fs_root;
        let src_parent = self.walk_dirs(root, &src_dirs)?;
        let src = self.lookup_in(root, src_parent, src_name)?.ok_or(FsError::NotFound)?;
        // The destination's parent chain, to refuse moving a directory
        // below itself.
        let mut chain = alloc::vec![ROOT_OBJECT];
        let mut dst_parent = ROOT_OBJECT;
        for p in &dst_dirs {
            let e = self.lookup_in(root, dst_parent, p)?.ok_or(FsError::NotFound)?;
            if e.kind != ObjectKind::Dir {
                return Err(FsError::NotDir);
            }
            dst_parent = e.obj;
            chain.push(dst_parent);
        }
        let dst = self.lookup_in(root, dst_parent, dst_name)?;
        if dst.as_ref().is_some_and(|d| d.obj == src.obj) {
            return Ok(());
        }
        if src.kind == ObjectKind::Dir && chain.contains(&src.obj) {
            return Err(FsError::InvalidMove);
        }
        if exchange {
            let d = dst.ok_or(FsError::NotFound)?;
            if d.kind == ObjectKind::Dir && self.chain_of(&src_dirs)?.contains(&d.obj) {
                return Err(FsError::InvalidMove);
            }
            return self.change(|fs| {
                fs.put_dirent(src_parent, src_name, d.obj, d.kind)?;
                fs.put_dirent(dst_parent, dst_name, src.obj, src.kind)?;
                fs.touch(src_parent)?;
                if dst_parent != src_parent {
                    fs.touch(dst_parent)?;
                }
                Ok(())
            });
        }
        if let Some(d) = &dst {
            if noreplace {
                return Err(FsError::Exists);
            }
            match (src.kind, d.kind) {
                (ObjectKind::Dir, ObjectKind::File | ObjectKind::Symlink) => return Err(FsError::NotDir),
                (ObjectKind::File | ObjectKind::Symlink, ObjectKind::Dir) => return Err(FsError::IsDir),
                (ObjectKind::Dir, ObjectKind::Dir) if !self.list_in(root, d.obj)?.is_empty() => {
                    return Err(FsError::NotEmpty);
                }
                _ => {}
            }
        }
        self.change(|fs| {
            fs.remove_dirent(src_parent, src_name)?;
            if let Some(d) = &dst {
                fs.drop_name(d.obj, d.kind, held)?;
            }
            fs.put_dirent(dst_parent, dst_name, src.obj, src.kind)?;
            fs.touch(src_parent)?;
            if dst_parent != src_parent {
                fs.touch(dst_parent)?;
            }
            Ok(())
        })
    }

    /// Objects of the directories along `dirs` (root first).
    fn chain_of(&mut self, dirs: &[&str]) -> Result<Vec<u64>, FsError> {
        let root = self.fs_root;
        let mut chain = alloc::vec![ROOT_OBJECT];
        let mut obj = ROOT_OBJECT;
        for p in dirs {
            obj = self.lookup_in(root, obj, p)?.ok_or(FsError::NotFound)?.obj;
            chain.push(obj);
        }
        Ok(chain)
    }

    // ------------------------------------------------------------------
    // File data
    // ------------------------------------------------------------------

    fn extent_in(&mut self, root: Option<Child>, obj: u64, index: u64) -> Result<Option<Ptr>, FsError> {
        match self.tree_get(root, Key::new(obj, kind::EXTENT, index))? {
            Some(v) => Ok(Some(Ptr::decode(&mut format::Reader::new(&v, 0), self.wide())?)),
            None => Ok(None),
        }
    }

    /// Store `content` as an extent: reuse an identical one if it exists.
    fn store_extent(&mut self, content: &[u8]) -> Result<Ptr, FsError> {
        let id = match &self.crypt {
            Some(k) => tag_id(&k.tag(content)),
            None => blake3::hash(content),
        };
        if let Some(p) = self.dedup.get(&id) {
            self.stats.dedup_hits += 1;
            return Ok(*p);
        }
        let blocks = (content.len() as u64).div_ceil(BLOCK_SIZE as u64).max(1);
        let start = self.alloc_blocks(blocks)?;
        let mut buf = alloc::vec![0u8; blocks as usize * BLOCK_SIZE];
        buf[..content.len()].copy_from_slice(content);
        let p = self.seal(start, 0, &mut buf[..content.len()]);
        self.dev.write_blocks(start, &buf).map_err(FsError::Io)?;
        self.dedup.insert(id, p);
        self.stats.extents_written += 1;
        Ok(p)
    }

    fn put_extent(&mut self, obj: u64, index: u64, p: &Ptr) -> Result<(), FsError> {
        let mut v = Vec::with_capacity(format::ptr_len(true));
        p.encode(&mut v, self.wide());
        self.tree_insert(TreeId::Fs, Key::new(obj, kind::EXTENT, index), v).map(|_| ())
    }

    fn file(&mut self, root: Option<Child>, obj: u64) -> Result<Inode, FsError> {
        let i = self.inode_in(root, obj)?;
        match i.kind {
            ObjectKind::File => Ok(i),
            ObjectKind::Dir => Err(FsError::IsDir),
            ObjectKind::Symlink => Err(FsError::Loop),
        }
    }

    /// Write `data` at `offset` of file `obj` (extending it). Each touched
    /// extent is rewritten copy-on-write and verified before reuse.
    pub fn write(&mut self, obj: u64, offset: u64, data: &[u8]) -> Result<usize, FsError> {
        let ino = self.file(self.fs_root, obj)?;
        let end = offset.checked_add(data.len() as u64).ok_or(FsError::TooLarge)?;
        if data.is_empty() {
            return Ok(0);
        }
        self.change(|fs| {
            let mut pos = 0;
            while pos < data.len() {
                let at = offset + pos as u64;
                let index = at / EXTENT_SIZE;
                let within = (at % EXTENT_SIZE) as usize;
                let n = (EXTENT_SIZE as usize - within).min(data.len() - pos);
                let mut content = match fs.extent_in(fs.fs_root, obj, index)? {
                    Some(p) => fs.read_verified(&p)?,
                    None => Vec::new(),
                };
                if content.len() < within + n {
                    content.resize(within + n, 0);
                }
                content[within..within + n].copy_from_slice(&data[pos..pos + n]);
                let p = fs.store_extent(&content)?;
                fs.put_extent(obj, index, &p)?;
                pos += n;
            }
            let mut ino = ino;
            ino.size = ino.size.max(end);
            ino.modified = fs.generation();
            if let Some(t) = fs.now() {
                ino.mtime = t;
            }
            fs.put_inode(obj, &ino)?;
            fs.stale_digests.insert(obj);
            Ok(data.len())
        })
    }

    fn read_in(&mut self, root: Option<Child>, obj: u64, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        let ino = self.file(root, obj)?;
        if offset >= ino.size {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(ino.size - offset) as usize;
        buf[..n].fill(0);
        let mut pos = 0;
        while pos < n {
            let at = offset + pos as u64;
            let index = at / EXTENT_SIZE;
            let within = (at % EXTENT_SIZE) as usize;
            let len = (EXTENT_SIZE as usize - within).min(n - pos);
            if let Some(p) = self.extent_in(root, obj, index)? {
                let content = self.read_verified(&p)?;
                if within < content.len() {
                    let m = (content.len() - within).min(len);
                    buf[pos..pos + m].copy_from_slice(&content[within..within + m]);
                }
            }
            pos += len;
        }
        Ok(n)
    }

    /// Read from `offset` of file `obj` into `buf`; holes read as zeros.
    /// Every extent is verified against its digest.
    pub fn read(&mut self, obj: u64, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        self.read_in(self.fs_root, obj, offset, buf)
    }

    /// Set the size of file `obj`. Shrinking drops (and trims) extents so
    /// old bytes never reappear; growing leaves a hole.
    pub fn truncate(&mut self, obj: u64, size: u64) -> Result<(), FsError> {
        let mut ino = self.file(self.fs_root, obj)?;
        self.change(|fs| {
            if size < ino.size {
                let first_dropped = size.div_ceil(EXTENT_SIZE);
                let keys: Vec<Key> = fs
                    .tree_range(
                        fs.fs_root,
                        Key::new(obj, kind::EXTENT, first_dropped),
                        Key::new(obj, kind::EXTENT + 1, 0),
                    )?
                    .into_iter()
                    .map(|(k, _)| k)
                    .collect();
                for k in keys {
                    fs.tree_remove(TreeId::Fs, k)?;
                }
                let index = size / EXTENT_SIZE;
                let keep = (size % EXTENT_SIZE) as usize;
                if keep > 0
                    && let Some(p) = fs.extent_in(fs.fs_root, obj, index)?
                    && p.len as usize > keep
                {
                    let mut content = fs.read_verified(&p)?;
                    content.truncate(keep);
                    let p = fs.store_extent(&content)?;
                    fs.put_extent(obj, index, &p)?;
                }
            }
            ino.size = size;
            ino.modified = fs.generation();
            if let Some(t) = fs.now() {
                ino.mtime = t;
            }
            fs.put_inode(obj, &ino)?;
            fs.stale_digests.insert(obj);
            Ok(())
        })
    }

    /// Create or replace the file at `path` with `data`.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<u64, FsError> {
        let obj = match self.lookup(path) {
            Ok(o) => o,
            Err(FsError::NotFound) => self.create(path)?,
            Err(e) => return Err(e),
        };
        self.truncate(obj, 0)?;
        self.write(obj, 0, data)?;
        Ok(obj)
    }

    fn read_all_in(&mut self, root: Option<Child>, path: &str) -> Result<Vec<u8>, FsError> {
        let (obj, ino) = self.resolve_in(root, path)?;
        if ino.kind != ObjectKind::File {
            return Err(FsError::IsDir);
        }
        let mut buf = alloc::vec![0u8; ino.size as usize];
        let n = self.read_in(root, obj, 0, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// The whole file at `path`.
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>, FsError> {
        self.read_all_in(self.fs_root, path)
    }

    /// Where extent `offset / 64 KiB` of `obj` lives: `(first block, blocks)`.
    pub fn locate(&mut self, obj: u64, offset: u64) -> Result<Option<(u64, u64)>, FsError> {
        Ok(self.extent_in(self.fs_root, obj, offset / EXTENT_SIZE)?.map(|p| (p.block, p.blocks())))
    }

    /// Recompute `obj`'s content digest: files over (size, each extent's
    /// index, length and digest), directories over their sorted entries.
    fn refresh_digest(&mut self, obj: u64) -> Result<(), FsError> {
        let mut ino = match self.inode_in(self.fs_root, obj) {
            Ok(i) => i,
            Err(FsError::NotFound) => return Ok(()), // removed since
            Err(e) => return Err(e),
        };
        let digest = match ino.kind {
            ObjectKind::File => self.file_digest_in(self.fs_root, obj, ino.size)?,
            ObjectKind::Symlink => link_digest(&self.link_target_in(self.fs_root, obj)?),
            ObjectKind::Dir => {
                let mut h = Hasher::new_derive_key(DIR_DIGEST);
                for e in self.list_in(self.fs_root, obj)? {
                    h.update(&[e.name.len() as u8]).update(e.name.as_bytes()).update(&e.obj.to_le_bytes());
                    h.update(&[e.kind.code()]);
                }
                h.finalize()
            }
        };
        if digest != ino.digest {
            ino.digest = digest;
            self.put_inode(obj, &ino)?;
        }
        self.stale_digests.remove(&obj);
        Ok(())
    }

    /// A file's content digest in `root`: over its size and each extent's
    /// index, length and digest (what `refresh_digest` stores).
    fn file_digest_in(&mut self, root: Option<Child>, obj: u64, size: u64) -> Result<Digest, FsError> {
        let mut h = Hasher::new_derive_key(FILE_DIGEST);
        h.update(&size.to_le_bytes());
        for (k, v) in self.tree_range(root, Key::new(obj, kind::EXTENT, 0), Key::new(obj, kind::EXTENT + 1, 0))? {
            let p = Ptr::decode(&mut format::Reader::new(&v, 0), self.wide())?;
            h.update(&k.off.to_le_bytes()).update(&p.len.to_le_bytes()).update(&self.content_id(&p).0);
        }
        Ok(h.finalize())
    }

    // ------------------------------------------------------------------
    // Extended attributes bound to content
    // ------------------------------------------------------------------

    fn xattr_mac(&self, obj: u64, bound: &Digest, name: &str, value: &[u8]) -> Digest {
        let mut h = Hasher::new_keyed(&self.mac_key);
        h.update(XATTR_MAC.as_bytes()).update(&obj.to_le_bytes()).update(&bound.0);
        h.update(&[name.len() as u8]).update(name.as_bytes());
        h.update(&(value.len() as u16).to_le_bytes()).update(value);
        h.finalize()
    }

    /// Attach `name = value` to `obj`, bound to its current content digest
    /// and authenticated with the volume key.
    pub fn set_xattr(&mut self, obj: u64, name: &str, value: &[u8]) -> Result<Digest, FsError> {
        validate_name(name, MAX_NAME)?;
        if value.len() > MAX_XATTR_VALUE {
            return Err(FsError::ValueTooLarge);
        }
        let bound = self.stat_obj(obj)?.digest;
        let key = Key::new(obj, kind::XATTR, format::name_hash(name.as_bytes()));
        if let Some(v) = self.tree_get(self.fs_root, key)?
            && XattrRecord::decode(&v)?.name != name
        {
            return Err(FsError::Exists); // 64-bit name hash collision
        }
        let mac = self.xattr_mac(obj, &bound, name, value);
        let rec = XattrRecord { name: name.into(), value: value.to_vec(), bound, mac };
        self.change(|fs| fs.tree_insert(TreeId::Fs, key, rec.encode()).map(|_| bound))
    }

    fn check_xattr(&self, obj: u64, rec: XattrRecord, current: Digest) -> Result<Xattr, FsError> {
        if self.xattr_mac(obj, &rec.bound, &rec.name, &rec.value) != rec.mac {
            return Err(FsError::Tampered);
        }
        Ok(Xattr { current: rec.bound == current, name: rec.name, value: rec.value, bound: rec.bound })
    }

    /// Attribute `name` of `obj`, MAC-verified, with whether `obj` still has
    /// the content it was bound to.
    pub fn get_xattr(&mut self, obj: u64, name: &str) -> Result<Xattr, FsError> {
        let current = self.stat_obj(obj)?.digest;
        let v = self
            .tree_get(self.fs_root, Key::new(obj, kind::XATTR, format::name_hash(name.as_bytes())))?
            .ok_or(FsError::NotFound)?;
        let rec = XattrRecord::decode(&v)?;
        if rec.name != name {
            return Err(FsError::NotFound);
        }
        self.check_xattr(obj, rec, current)
    }

    /// All attributes of `obj` in a deterministic (name-hash) order.
    pub fn list_xattrs(&mut self, obj: u64) -> Result<Vec<Xattr>, FsError> {
        let current = self.stat_obj(obj)?.digest;
        let recs = self.tree_range(self.fs_root, Key::new(obj, kind::XATTR, 0), Key::new(obj, kind::XATTR + 1, 0))?;
        recs.into_iter().map(|(_, v)| self.check_xattr(obj, XattrRecord::decode(&v)?, current)).collect()
    }

    /// Remove attribute `name` of `obj`.
    pub fn remove_xattr(&mut self, obj: u64, name: &str) -> Result<(), FsError> {
        // A tampered record can still be removed: only its name must match.
        let key = Key::new(obj, kind::XATTR, format::name_hash(name.as_bytes()));
        let v = self.tree_get(self.fs_root, key)?.ok_or(FsError::NotFound)?;
        if XattrRecord::decode(&v)?.name != name {
            return Err(FsError::NotFound);
        }
        self.change(|fs| fs.tree_remove(TreeId::Fs, key).map(|_| ()))
    }

    /// Test hook: overwrite an attribute's stored value without re-MACing it.
    #[cfg(test)]
    pub(crate) fn forge_xattr(&mut self, obj: u64, name: &str, value: &[u8]) {
        let key = Key::new(obj, kind::XATTR, format::name_hash(name.as_bytes()));
        let mut rec = XattrRecord::decode(&self.tree_get(self.fs_root, key).unwrap().unwrap()).unwrap();
        rec.value = value.to_vec();
        self.tree_insert(TreeId::Fs, key, rec.encode()).unwrap();
    }

    // ------------------------------------------------------------------
    // Snapshots
    // ------------------------------------------------------------------

    fn snapshot_records(&mut self) -> Result<Vec<SnapshotRecord>, FsError> {
        let (lo, hi) = snapshot_range();
        self.tree_range(self.snap_root, lo, hi)?
            .into_iter()
            .map(|(_, v)| SnapshotRecord::decode(&v, self.wide()))
            .collect()
    }

    fn find_snapshot(&mut self, name: &str) -> Result<SnapshotRecord, FsError> {
        self.snapshot_records()?.into_iter().find(|s| s.name == name).ok_or(FsError::NoSuchSnapshot)
    }

    /// Commit, then record the committed root under `name`. Constant work:
    /// one snapshot record, whatever the size of the filesystem. Returns its id.
    pub fn snapshot(&mut self, name: &str) -> Result<u64, FsError> {
        validate_name(name, MAX_SNAPSHOT_NAME)?;
        if self.find_snapshot(name).is_ok() {
            return Err(FsError::SnapshotExists);
        }
        self.commit()?;
        let rec = SnapshotRecord {
            id: self.next_snapshot,
            name: name.into(),
            generation: self.sb.generation,
            root: self.sb.fs_root,
        };
        self.change(|fs| {
            fs.next_snapshot += 1;
            fs.tree_insert(TreeId::Snap, Key::new(0, kind::SNAPSHOT, rec.id), rec.encode(fs.wide()))?;
            Ok(())
        })?;
        self.commit()?;
        Ok(rec.id)
    }

    /// Snapshots, oldest first.
    pub fn snapshots(&mut self) -> Result<Vec<SnapshotInfo>, FsError> {
        Ok(self
            .snapshot_records()?
            .into_iter()
            .map(|s| SnapshotInfo { id: s.id, name: s.name, generation: s.generation, root: s.root.hash })
            .collect())
    }

    /// Discard uncommitted changes and make snapshot `name` the live state
    /// again, durably (one commit). Constant work. Returns the new generation.
    pub fn rollback(&mut self, name: &str) -> Result<u64, FsError> {
        let rec = self.find_snapshot(name)?;
        self.abort();
        self.fs_root = Child::from_ptr(rec.root);
        self.dirty = true;
        let g = self.commit()?;
        self.reconcile_orphans()?;
        Ok(g)
    }

    /// Delete snapshot `name` (its blocks are reclaimed by the next GC).
    pub fn delete_snapshot(&mut self, name: &str) -> Result<(), FsError> {
        let rec = self.find_snapshot(name)?;
        self.change(|fs| fs.tree_remove(TreeId::Snap, Key::new(0, kind::SNAPSHOT, rec.id)).map(|_| ()))?;
        self.commit().map(|_| ())
    }

    /// The file at `path` as snapshot `snapshot` holds it.
    pub fn read_snapshot_file(&mut self, snapshot: &str, path: &str) -> Result<Vec<u8>, FsError> {
        let root = Child::from_ptr(self.find_snapshot(snapshot)?.root);
        self.read_all_in(root, path)
    }

    /// Directory `path` as snapshot `snapshot` holds it.
    pub fn readdir_snapshot(&mut self, snapshot: &str, path: &str) -> Result<Vec<DirEntry>, FsError> {
        let root = Child::from_ptr(self.find_snapshot(snapshot)?.root);
        let (obj, i) = self.resolve_in(root, path)?;
        if i.kind != ObjectKind::Dir {
            return Err(FsError::NotDir);
        }
        self.list_in(root, obj)
    }

    /// Objects of the subtree under directory `dir` in `root`, `dir` first,
    /// each once, with how many of the subtree's entries name each file or
    /// link (hard links: several). A directory named twice is `Corrupt`.
    fn subtree_in(&mut self, root: Option<Child>, dir: u64) -> Result<(Vec<u64>, BTreeMap<u64, u32>), FsError> {
        let mut out = alloc::vec![dir];
        let mut names = BTreeMap::new();
        let mut seen = BTreeSet::from([dir]);
        let mut stack = alloc::vec![dir];
        while let Some(d) = stack.pop() {
            for e in self.list_in(root, d)? {
                let first = seen.insert(e.obj);
                if e.kind == ObjectKind::Dir {
                    if !first {
                        return Err(FsError::Corrupt { block: 0 });
                    }
                    stack.push(e.obj);
                } else {
                    *names.entry(e.obj).or_insert(0) += 1;
                }
                if first {
                    out.push(e.obj);
                }
            }
        }
        Ok((out, names))
    }

    /// Every record of `obj` in `root` but its [`kind::NLINK`].
    fn records_in(&mut self, root: Option<Child>, obj: u64) -> Result<Vec<(Key, Vec<u8>)>, FsError> {
        let mut r = self.tree_range(root, Key::new(obj, 0, 0), Key::new(obj + 1, 0, 0))?;
        r.retain(|(k, _)| k.kind != kind::NLINK);
        Ok(r)
    }

    /// Make directory `path` and everything under it what snapshot
    /// `snapshot` holds, leaving the rest of the volume (and uncommitted
    /// changes outside it) alone; durably, in one commit. The directory must
    /// be the same object in both (object numbers are never reused, so it
    /// was not removed and recreated since): objects created under it since
    /// are removed with their data and attributes, objects it held then come
    /// back as they were (same numbers, contents, attributes and digests).
    /// Hard links: a file the subtree shares with names outside it keeps
    /// those names (its link count is recomputed), and it may come back
    /// only unchanged: if restoring it would change what an outside name
    /// shows, nothing is restored (`CrossLinked`). Returns the new
    /// generation.
    pub fn restore_subtree(&mut self, snapshot: &str, path: &str) -> Result<u64, FsError> {
        let snap = Child::from_ptr(self.find_snapshot(snapshot)?.root);
        let (dir, then) = self.resolve_in(snap, path)?;
        let (live, now) = self.resolve_in(self.fs_root, path)?;
        if then.kind != ObjectKind::Dir || now.kind != ObjectKind::Dir {
            return Err(FsError::NotDir);
        }
        if live != dir {
            return Err(FsError::NotFound);
        }
        let root = self.fs_root;
        let (old, old_names) = self.subtree_in(root, dir)?;
        let (new, new_names) = self.subtree_in(snap, dir)?;
        // Names each file or link keeps outside the subtree, live.
        let mut outside = BTreeMap::new();
        for &o in old_names.keys().chain(new_names.keys()) {
            if outside.contains_key(&o) || self.tree_get(root, inode_key(o))?.is_none() {
                continue;
            }
            let inside = old_names.get(&o).copied().unwrap_or(0);
            // An orphan (open, unlinked) has no name anywhere.
            let live = if self.orphans.contains(&o) { 0 } else { self.nlink_in(root, o)? };
            let n = live.checked_sub(inside).ok_or(FsError::Corrupt { block: 0 })?;
            outside.insert(o, n);
        }
        let mut records = Vec::new();
        for &o in &new {
            let r = self.records_in(snap, o)?;
            if outside.get(&o).is_some_and(|&n| n > 0) && self.records_in(root, o)? != r {
                return Err(FsError::CrossLinked);
            }
            records.extend(r);
        }
        // Orphans the snapshot names again: their live records give way.
        let revived: Vec<u64> = new.iter().copied().filter(|o| self.orphans.contains(o)).collect();
        self.change(|fs| {
            for &o in old.iter().chain(&revived) {
                if outside.get(&o).is_some_and(|&n| n > 0) {
                    continue;
                }
                let keys: Vec<Key> = fs
                    .tree_range(fs.fs_root, Key::new(o, 0, 0), Key::new(o + 1, 0, 0))?
                    .into_iter()
                    .map(|(k, _)| k)
                    .collect();
                for k in keys {
                    fs.tree_remove(TreeId::Fs, k)?;
                }
                fs.stale_digests.remove(&o);
            }
            for (k, v) in records {
                fs.tree_insert(TreeId::Fs, k, v)?;
            }
            // Link counts: names outside (live) plus names inside (restored).
            for (&o, &out) in &outside {
                let n = out + new_names.get(&o).copied().unwrap_or(0);
                if n > 0 {
                    fs.set_nlink(o, n)?;
                }
            }
            for (&o, &inside) in &new_names {
                if !outside.contains_key(&o) {
                    fs.set_nlink(o, inside)?;
                }
            }
            fs.dirty = true;
            Ok(())
        })?;
        let g = self.commit()?;
        self.reconcile_orphans()?;
        Ok(g)
    }

    /// Content digest of the subtree at `path`, live (`None`) or in a
    /// snapshot: over every entry's name and kind, each file's content
    /// digest and each directory's subtree digest. Object numbers and
    /// timestamps are left out, so equal trees have equal digests wherever
    /// they live. Nesting deeper than [`MAX_TREE_DEPTH`] -> `TooLarge`.
    pub fn tree_digest(&mut self, snapshot: Option<&str>, path: &str) -> Result<Digest, FsError> {
        let root = match snapshot {
            Some(s) => Child::from_ptr(self.find_snapshot(s)?.root),
            None => self.fs_root,
        };
        let (obj, ino) = self.resolve_in(root, path)?;
        self.digest_in(root, obj, &ino, 0)
    }

    fn digest_in(&mut self, root: Option<Child>, obj: u64, ino: &Inode, depth: usize) -> Result<Digest, FsError> {
        match ino.kind {
            ObjectKind::File => return self.file_digest_in(root, obj, ino.size),
            ObjectKind::Symlink => return Ok(link_digest(&self.link_target_in(root, obj)?)),
            ObjectKind::Dir => {}
        }
        if depth >= MAX_TREE_DEPTH {
            return Err(FsError::TooLarge);
        }
        let mut h = Hasher::new_derive_key(TREE_DIGEST);
        for e in self.list_in(root, obj)? {
            let child = self.inode_in(root, e.obj)?;
            if child.kind != e.kind {
                return Err(FsError::Corrupt { block: 0 });
            }
            let d = self.digest_in(root, e.obj, &child, depth + 1)?;
            h.update(&[e.name.len() as u8]).update(e.name.as_bytes());
            h.update(&[e.kind.code()]).update(&d.0);
        }
        Ok(h.finalize())
    }

    // ------------------------------------------------------------------
    // Reachability: garbage collection, scrubbing, shape
    // ------------------------------------------------------------------

    /// Every root that must survive a crash: the open transaction, the last
    /// commit, the one before it (its superblock slot is only overwritten by
    /// the next commit), as `(root, is snapshot tree)`.
    fn live_roots(&self) -> Vec<(Child, bool)> {
        let mut roots = Vec::new();
        for (r, snap) in [(self.fs_root, false), (self.snap_root, true)] {
            roots.extend(r.map(|c| (c, snap)));
        }
        for sb in core::iter::once(self.sb).chain(self.prev) {
            roots.extend(Child::from_ptr(sb.fs_root).map(|c| (c, false)));
            roots.extend(Child::from_ptr(sb.snap_root).map(|c| (c, true)));
        }
        roots
    }

    /// Visit every node reachable from the live roots once (shared subtrees
    /// are skipped by block). `leaf` sees each leaf entry and its tree.
    fn reach(
        &mut self,
        mut on_node: impl FnMut(&Ptr),
        mut on_leaf: impl FnMut(&mut Self, &Key, &[u8], bool) -> Result<(), FsError>,
        mut on_unreadable: impl FnMut(u64),
    ) -> Result<(), FsError> {
        let mut seen = BTreeSet::new();
        let mut stack = self.live_roots();
        while let Some((c, snap)) = stack.pop() {
            let loaded = match c {
                Child::Disk(p) => {
                    if !seen.insert(p.block) {
                        continue;
                    }
                    on_node(&p);
                    match self.load(&p) {
                        Ok(n) => Loaded::Disk(n),
                        Err(FsError::Corrupt { block }) => {
                            on_unreadable(block);
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Child::Mem(i) => Loaded::Mem(i),
            };
            let (entries, children): (Vec<(Key, Vec<u8>)>, Vec<Child>) = match &loaded {
                Loaded::Mem(i) => match self.arena.get(*i) {
                    Node::Leaf(e) => (e.clone(), Vec::new()),
                    Node::Inner { children, .. } => (Vec::new(), children.iter().map(|x| x.1).collect()),
                },
                Loaded::Disk(n) => match &**n {
                    Node::Leaf(e) => (e.clone(), Vec::new()),
                    Node::Inner { children, .. } => (Vec::new(), children.iter().map(|x| Child::Disk(x.1)).collect()),
                },
            };
            stack.extend(children.into_iter().map(|c| (c, snap)));
            for (k, v) in &entries {
                if snap && k.kind == kind::SNAPSHOT {
                    let rec = SnapshotRecord::decode(v, self.wide())?;
                    stack.extend(Child::from_ptr(rec.root).map(|c| (c, false)));
                }
                on_leaf(self, k, v, snap)?;
            }
        }
        Ok(())
    }

    /// Mark every block reachable from a live root (all snapshots included),
    /// free everything else, and rebuild the deduplication index. If a node
    /// fails verification, blocks in use stay in use: only a collection
    /// that reads every live node frees anything.
    pub fn gc(&mut self) -> Result<GcReport, FsError> {
        let before = self.alloc.used();
        let mut marks = Allocator::new(self.sb.total_blocks);
        marks.mark(0, format::RESERVED_BLOCKS);
        let mut nodes = Vec::new();
        let mut extents = Vec::new();
        let mut unreadable = 0;
        let wide = self.wide();
        self.reach(
            |p| nodes.push(*p),
            |_, k, v, snap| {
                if !snap && k.kind == kind::EXTENT {
                    extents.push(Ptr::decode(&mut format::Reader::new(v, 0), wide)?);
                }
                Ok(())
            },
            |_| unreadable += 1,
        )?;
        for p in nodes.iter().chain(&extents) {
            marks.mark(p.block, p.blocks());
        }
        if unreadable > 0 {
            // What a damaged node references is unknown: free nothing that
            // was in use, so a repair (or a snapshot) can still find it.
            marks.union(&self.alloc);
        }
        let live = marks.used();
        self.alloc.replace(marks);
        // Bulk-built from sorted input (`collect`), the index's shape depends
        // only on its length, not on the digests' order in the tree walk: a
        // file whose content changes leaves the heap footprint unchanged.
        self.dedup = extents.into_iter().map(|p| (content_id(&p, wide), p)).collect();
        self.stats.gc_runs += 1;
        Ok(GcReport { live, freed: before.saturating_sub(live), unreadable })
    }

    /// Forget every cached tree node (they are re-read and re-verified on
    /// demand). For memory pressure and exact memory accounting.
    pub fn drop_caches(&mut self) {
        self.cache.clear();
    }

    /// Read and verify every node and extent reachable from any live root.
    pub fn scrub(&mut self) -> Result<ScrubReport, FsError> {
        let mut report = ScrubReport::default();
        let mut nodes = 0;
        let mut corrupt = Vec::new();
        let mut extents = Vec::new();
        let wide = self.wide();
        self.reach(
            |_| nodes += 1,
            |_, k, v, snap| {
                if !snap && k.kind == kind::EXTENT {
                    extents.push(Ptr::decode(&mut format::Reader::new(v, 0), wide)?);
                }
                Ok(())
            },
            |b| corrupt.push(b),
        )?;
        extents.sort_by_key(|p| p.block);
        extents.dedup_by_key(|p| p.block);
        for p in extents {
            match self.read_verified(&p) {
                Ok(d) => {
                    report.extents += 1;
                    report.bytes += d.len() as u64;
                }
                Err(FsError::Corrupt { block }) => corrupt.push(block),
                Err(e) => return Err(e),
            }
        }
        report.nodes = nodes;
        corrupt.sort_unstable();
        report.corrupt = corrupt;
        Ok(report)
    }

    /// Depth and node counts of the live filesystem tree.
    pub fn tree_shape(&mut self) -> Result<TreeShape, FsError> {
        let mut shape = TreeShape::default();
        let mut stack: Vec<(Child, u32)> = self.fs_root.map(|c| (c, 1)).into_iter().collect();
        while let Some((c, depth)) = stack.pop() {
            shape.depth = shape.depth.max(depth);
            let children: Vec<Child> = match self.open(c)? {
                Loaded::Mem(i) => match self.arena.get(i) {
                    Node::Leaf(e) => {
                        shape.leaves += 1;
                        shape.entries += e.len() as u64;
                        Vec::new()
                    }
                    Node::Inner { children, .. } => children.iter().map(|x| x.1).collect(),
                },
                Loaded::Disk(n) => match &*n {
                    Node::Leaf(e) => {
                        shape.leaves += 1;
                        shape.entries += e.len() as u64;
                        Vec::new()
                    }
                    Node::Inner { children, .. } => children.iter().map(|x| Child::Disk(x.1)).collect(),
                },
            };
            if !children.is_empty() {
                shape.inner += 1;
            }
            stack.extend(children.into_iter().map(|c| (c, depth + 1)));
        }
        Ok(shape)
    }

    /// Test/benchmark hook: insert a raw record into the filesystem tree.
    #[cfg(test)]
    pub(crate) fn raw_insert(&mut self, key: Key, value: Vec<u8>) -> Result<Option<Vec<u8>>, FsError> {
        self.tree_insert(TreeId::Fs, key, value)
    }

    /// Test hook: remove a raw record.
    #[cfg(test)]
    pub(crate) fn raw_remove(&mut self, key: Key) -> Result<Option<Vec<u8>>, FsError> {
        self.tree_remove(TreeId::Fs, key)
    }

    /// Test hook: read a raw record.
    #[cfg(test)]
    pub(crate) fn raw_get(&mut self, key: Key) -> Result<Option<Vec<u8>>, FsError> {
        self.tree_get(self.fs_root, key)
    }

    /// Test hook: raw range.
    #[cfg(test)]
    pub(crate) fn raw_range(&mut self, lo: Key, hi: Key) -> Result<Vec<(Key, Vec<u8>)>, FsError> {
        self.tree_range(self.fs_root, lo, hi)
    }

    /// The committed superblock.
    pub fn superblock(&self) -> Superblock {
        self.sb
    }
}

/// The pointer to `data` at `block` (see [`AetherionFs::seal`]).
fn seal_with(keys: Option<&Keys>, block: u64, level: u8, data: &mut [u8]) -> Ptr {
    let len = data.len() as u32;
    match keys {
        Some(k) => {
            let tag = k.tag(data);
            let hash = k.seal(block, level, &tag, data);
            Ptr { block, len, level, hash, tag }
        }
        None => Ptr { block, len, level, hash: blake3::hash(data), tag: [0; 16] },
    }
}

/// A synthetic tag as a content id.
fn tag_id(tag: &[u8; 16]) -> Digest {
    let mut d = [0; 32];
    d[..16].copy_from_slice(tag);
    Digest(d)
}

/// See [`AetherionFs::content_id`].
fn content_id(p: &Ptr, wide: bool) -> Digest {
    if wide { tag_id(&p.tag) } else { p.hash }
}
