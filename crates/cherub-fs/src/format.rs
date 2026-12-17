//! On-disk formats: block pointers, keys, the superblock, B-tree nodes and
//! the records stored in them. Everything is little-endian and fixed by
//! this module alone.
//!
//! ```text
//! block 0, 1   superblock slots A/B (generation g lives in slot g % 2)
//! block 2..    tree nodes and data extents, allocated copy-on-write
//! ```
//!
//! An encrypted volume ([`FEATURE_ENCRYPTED`], format version 3) has the
//! same layout: every node and extent is ChaCha20 ciphertext, pointers are
//! *wide* (they carry the block's synthetic tag, [`Ptr::tag`]), and each
//! superblock carries the [`LockHeader`] and a keyed MAC instead of the
//! checksum (`crate::crypt`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::FsError;
use crate::blake3::{self, Digest};
use crate::block::BLOCK_SIZE;

/// Superblock magic.
pub const MAGIC: [u8; 8] = *b"AETHERFS";
/// Format version of a volume without features.
pub const VERSION: u32 = 1;
/// Format version of a volume with [`Superblock::features`] set: readers that
/// predate the features refuse it (no valid superblock) instead of meeting
/// records they cannot parse.
pub const VERSION_FEATURES: u32 = 2;
/// Feature: inodes may carry a wall-clock modification time
/// ([`Inode::mtime`]). Set by the first inode written with one; never cleared.
pub const FEATURE_MTIME: u64 = 1;
/// Feature: symbolic links ([`ObjectKind::Symlink`], [`kind::LINK`]
/// records). Set by the first link created; never cleared.
pub const FEATURE_SYMLINK: u64 = 2;
/// Feature: the volume is encrypted (`crate::crypt`): format version 3,
/// wide pointers, a [`LockHeader`] in every superblock. Set at format time
/// only; never set or cleared later.
pub const FEATURE_ENCRYPTED: u64 = 4;
/// Format version of an encrypted volume: readers without encryption
/// refuse it.
pub const VERSION_ENCRYPTED: u32 = 3;
/// Feature: hard links: a file or symbolic link may have several names,
/// counted by a [`kind::NLINK`] record. Set by the first object given a
/// second name; never cleared.
pub const FEATURE_HARDLINK: u64 = 8;
/// Every feature this reader understands.
pub const KNOWN_FEATURES: u64 = FEATURE_MTIME | FEATURE_SYMLINK | FEATURE_ENCRYPTED | FEATURE_HARDLINK;
/// Most names one object may have (Linux's ext4 `EXT4_LINK_MAX`).
pub const MAX_LINKS: u32 = 65_000;
/// Longest symbolic-link target (Linux's `PATH_MAX - 1`).
pub const MAX_LINK: usize = 4095;
/// Bytes of a link target per [`kind::LINK`] record (offsets 0, 1, ...).
pub const LINK_CHUNK: usize = 1024;
/// Blocks reserved at the start of the device (two superblock slots).
pub const RESERVED_BLOCKS: u64 = 2;
/// Logical size covered by one extent key; an extent stores 1..=16 blocks.
pub const EXTENT_SIZE: u64 = 64 * 1024;
/// Object number of the root directory.
pub const ROOT_OBJECT: u64 = 1;
/// Longest name.
pub const MAX_NAME: usize = 255;
/// Longest extended attribute value.
pub const MAX_XATTR_VALUE: usize = 1024;
/// Largest leaf value (so a leaf always holds at least two entries).
pub const MAX_VALUE: usize = 1800;

const NODE_MAGIC: [u8; 4] = *b"PBT1";
const NODE_HEADER: usize = 8;
const KEY_LEN: usize = 17;
const PTR_LEN: usize = 48;
/// A wide pointer (encrypted volumes): the plain one and its 16-byte tag.
const PTR_WIDE_LEN: usize = PTR_LEN + 16;
/// Most children of an internal node.
pub const MAX_CHILDREN: usize = (BLOCK_SIZE - NODE_HEADER) / (KEY_LEN + PTR_LEN);
/// Most children of an internal node of an encrypted volume.
pub const MAX_CHILDREN_WIDE: usize = (BLOCK_SIZE - NODE_HEADER) / (KEY_LEN + PTR_WIDE_LEN);

/// Most children of an internal node, for plain or wide pointers.
pub const fn max_children(wide: bool) -> usize {
    if wide { MAX_CHILDREN_WIDE } else { MAX_CHILDREN }
}

/// Encoded length of a pointer.
pub const fn ptr_len(wide: bool) -> usize {
    if wide { PTR_WIDE_LEN } else { PTR_LEN }
}

/// A pointer to a node or extent: where it lives, how long it is, and the
/// BLAKE3 digest of its contents (verified on every read).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Ptr {
    /// First block.
    pub block: u64,
    /// Content length in bytes (4096 for nodes).
    pub len: u32,
    /// Node level (0 = leaf) or 0 for extents.
    pub level: u8,
    /// BLAKE3 of the content; on an encrypted volume the keyed BLAKE3
    /// MAC of (block, length, level, tag, ciphertext).
    pub hash: Digest,
    /// Encrypted volumes: the synthetic tag (keyed BLAKE3 of the plaintext,
    /// 128 bits), whose first 96 bits are the ChaCha20 nonce. Zero (and not
    /// stored) on plain volumes.
    pub tag: [u8; 16],
}

impl Ptr {
    /// Blocks occupied on disk.
    pub fn blocks(&self) -> u64 {
        (self.len as u64).div_ceil(BLOCK_SIZE as u64).max(1)
    }

    /// Whether this is the null pointer (empty tree).
    pub fn is_null(&self) -> bool {
        self.block == 0
    }

    /// Serialize; a `wide` pointer (encrypted volume) adds its tag.
    pub(crate) fn encode(&self, out: &mut Vec<u8>, wide: bool) {
        out.extend_from_slice(&self.block.to_le_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
        out.push(self.level);
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&self.hash.0);
        if wide {
            out.extend_from_slice(&self.tag);
        }
    }

    pub(crate) fn decode(r: &mut Reader<'_>, wide: bool) -> Result<Self, FsError> {
        let block = r.u64()?;
        let len = r.u32()?;
        let level = r.u8()?;
        r.skip(3)?;
        let hash = Digest(r.array()?);
        let tag = if wide { r.array()? } else { [0; 16] };
        Ok(Self { block, len, level, hash, tag })
    }
}

/// Bounds-checked little-endian reader; any overrun is `Corrupt`.
pub(crate) struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
    block: u64,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8], block: u64) -> Self {
        Self { b, pos: 0, block }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], FsError> {
        let s = self.b.get(self.pos..self.pos + n).ok_or(FsError::Corrupt { block: self.block })?;
        self.pos += n;
        Ok(s)
    }
    pub fn skip(&mut self, n: usize) -> Result<(), FsError> {
        self.take(n).map(|_| ())
    }
    pub fn u8(&mut self) -> Result<u8, FsError> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, FsError> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    pub fn u32(&mut self) -> Result<u32, FsError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64, FsError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], FsError> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], FsError> {
        self.take(n)
    }
    pub fn done(&self) -> bool {
        self.pos == self.b.len()
    }
    pub fn corrupt(&self) -> FsError {
        FsError::Corrupt { block: self.block }
    }
}

/// Record kinds, the middle component of a key.
pub mod kind {
    /// Inode of an object.
    pub const INODE: u8 = 1;
    /// Directory entries with one name hash.
    pub const DIRENT: u8 = 2;
    /// One extended attribute.
    pub const XATTR: u8 = 3;
    /// One data extent.
    pub const EXTENT: u8 = 4;
    /// Part of a symbolic link's target (offset = chunk index).
    pub const LINK: u8 = 5;
    /// Number of names of a file or symbolic link that has more than one
    /// ([`super::FEATURE_HARDLINK`]; offset 0, value `u32` >= 2). Absent:
    /// one name. Directories never have one.
    pub const NLINK: u8 = 6;
    /// A snapshot (snapshot tree only).
    pub const SNAPSHOT: u8 = 10;
}

/// B-tree key: (object, kind, offset), ordered lexicographically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    /// Object number.
    pub obj: u64,
    /// Record kind.
    pub kind: u8,
    /// Kind-specific offset (extent index, name hash, snapshot id).
    pub off: u64,
}

impl Key {
    /// Construct.
    pub const fn new(obj: u64, kind: u8, off: u64) -> Self {
        Self { obj, kind, off }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.obj.to_le_bytes());
        out.push(self.kind);
        out.extend_from_slice(&self.off.to_le_bytes());
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FsError> {
        Ok(Self { obj: r.u64()?, kind: r.u8()?, off: r.u64()? })
    }
}

/// Hash of a name (directory entry / attribute key offset).
pub fn name_hash(name: &[u8]) -> u64 {
    blake3::hash(name).prefix64()
}

/// A B-tree node: leaves hold values, internal nodes hold child pointers
/// keyed by a lower bound of the child's keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node<C> {
    /// Level 0.
    Leaf(Vec<(Key, Vec<u8>)>),
    /// Level >= 1.
    Inner {
        /// Level.
        level: u8,
        /// (lower bound, child) in key order.
        children: Vec<(Key, C)>,
    },
}

impl<C> Node<C> {
    /// Level (0 = leaf).
    pub fn level(&self) -> u8 {
        match self {
            Self::Leaf(_) => 0,
            Self::Inner { level, .. } => *level,
        }
    }

    /// Entries or children.
    pub fn len(&self) -> usize {
        match self {
            Self::Leaf(e) => e.len(),
            Self::Inner { children, .. } => children.len(),
        }
    }

    /// No entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Smallest key bound.
    pub fn first_key(&self) -> Option<Key> {
        match self {
            Self::Leaf(e) => e.first().map(|x| x.0),
            Self::Inner { children, .. } => children.first().map(|x| x.0),
        }
    }
}

/// Serialized size of a leaf with these entries.
pub fn leaf_size(entries: &[(Key, Vec<u8>)]) -> usize {
    NODE_HEADER + entries.iter().map(|(_, v)| KEY_LEN + 2 + v.len()).sum::<usize>()
}

/// Serialize a node whose children are all on disk.
pub fn encode_node(node: &Node<Ptr>, wide: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(BLOCK_SIZE);
    out.extend_from_slice(&NODE_MAGIC);
    out.push(node.level());
    out.push(0);
    out.extend_from_slice(&(node.len() as u16).to_le_bytes());
    match node {
        Node::Leaf(entries) => {
            for (k, v) in entries {
                k.encode(&mut out);
                out.extend_from_slice(&(v.len() as u16).to_le_bytes());
                out.extend_from_slice(v);
            }
        }
        Node::Inner { children, .. } => {
            for (k, p) in children {
                k.encode(&mut out);
                p.encode(&mut out, wide);
            }
        }
    }
    assert!(out.len() <= BLOCK_SIZE, "node overflow: {} bytes", out.len());
    out.resize(BLOCK_SIZE, 0);
    out
}

/// Parse a node block (already hash-verified). Also checks structure:
/// keys strictly increasing, sizes in bounds, expected level.
pub fn decode_node(b: &[u8], block: u64, level: u8, wide: bool) -> Result<Node<Ptr>, FsError> {
    let mut r = Reader::new(b, block);
    if r.array::<4>()? != NODE_MAGIC || r.u8()? != level {
        return Err(r.corrupt());
    }
    r.skip(1)?;
    let count = usize::from(r.u16()?);
    let node = if level == 0 {
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let k = Key::decode(&mut r)?;
            let n = usize::from(r.u16()?);
            entries.push((k, r.bytes(n)?.to_vec()));
        }
        Node::Leaf(entries)
    } else {
        let mut children = Vec::with_capacity(count);
        for _ in 0..count {
            let k = Key::decode(&mut r)?;
            let p = Ptr::decode(&mut r, wide)?;
            if p.level + 1 != level || p.len as usize != BLOCK_SIZE {
                return Err(r.corrupt());
            }
            children.push((k, p));
        }
        if children.is_empty() {
            return Err(r.corrupt());
        }
        Node::Inner { level, children }
    };
    let sorted = match &node {
        Node::Leaf(e) => e.windows(2).all(|w| w[0].0 < w[1].0),
        Node::Inner { children, .. } => children.windows(2).all(|w| w[0].0 < w[1].0),
    };
    if !sorted {
        return Err(r.corrupt());
    }
    Ok(node)
}

/// The superblock: the root of everything. Written last in every commit,
/// alternating between two slots, and checksummed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Superblock {
    /// Commit generation (strictly increasing).
    pub generation: u64,
    /// Device size in blocks.
    pub total_blocks: u64,
    /// Next object number.
    pub next_object: u64,
    /// Next snapshot id.
    pub next_snapshot: u64,
    /// Root of the filesystem tree.
    pub fs_root: Ptr,
    /// Root of the snapshot tree.
    pub snap_root: Ptr,
    /// Volume identity.
    pub uuid: [u8; 16],
    /// Format features in use (`FEATURE_*`; 0 for a version-1 volume). It
    /// sits in what was zero padding, so a version-1 superblock reads 0.
    pub features: u64,
    /// Encrypted volumes: how the passphrase unwraps the volume key.
    pub lock: Option<LockHeader>,
}

/// How a passphrase unwraps an encrypted volume's key (`crate::crypt`):
/// the Argon2id cost and salt, the wrapped key and the MAC that binds them
/// (and the volume's UUID) to the key the passphrase derives. Stored in
/// clear in every superblock of an encrypted volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockHeader {
    /// Argon2id memory in KiB.
    pub m_kib: u32,
    /// Argon2id passes.
    pub t: u32,
    /// Argon2id lanes.
    pub p: u32,
    /// Argon2id salt.
    pub salt: [u8; 16],
    /// The volume key, ChaCha20-encrypted under the passphrase's wrap key.
    pub wrapped: [u8; 32],
    /// Keyed BLAKE3 (wrap MAC key) of the cost, salt, UUID and `wrapped`.
    pub mac: [u8; 32],
}

const LOCK_MAGIC: [u8; 4] = *b"PLK1";

impl LockHeader {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&LOCK_MAGIC);
        for w in [self.m_kib, self.t, self.p] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.wrapped);
        out.extend_from_slice(&self.mac);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FsError> {
        if r.array::<4>()? != LOCK_MAGIC {
            return Err(r.corrupt());
        }
        Ok(Self { m_kib: r.u32()?, t: r.u32()?, p: r.u32()?, salt: r.array()?, wrapped: r.array()?, mac: r.array()? })
    }
}

const SB_CHECKSUM_AT: usize = BLOCK_SIZE - 32;
const SB_CONTEXT: &str = "aetherion-fs 2026-12 superblock checksum";

impl Superblock {
    /// Slot of this generation.
    pub fn slot(&self) -> u64 {
        self.generation % 2
    }

    /// Whether this is an encrypted volume's superblock.
    pub fn encrypted(&self) -> bool {
        self.features & FEATURE_ENCRYPTED != 0
    }

    /// Serialize with its checksum, or, on an encrypted volume, with the
    /// keyed MAC under `key` (the superblock key).
    ///
    /// # Panics
    /// If an encrypted volume's superblock has no key or no lock header.
    pub fn encode(&self, key: Option<&[u8; 32]>) -> Vec<u8> {
        let mut out = Vec::with_capacity(BLOCK_SIZE);
        out.extend_from_slice(&MAGIC);
        let wide = self.encrypted();
        let version = if wide {
            VERSION_ENCRYPTED
        } else if self.features == 0 {
            VERSION
        } else {
            VERSION_FEATURES
        };
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.total_blocks.to_le_bytes());
        out.extend_from_slice(&self.next_object.to_le_bytes());
        out.extend_from_slice(&self.next_snapshot.to_le_bytes());
        self.fs_root.encode(&mut out, wide);
        self.snap_root.encode(&mut out, wide);
        out.extend_from_slice(&self.uuid);
        out.extend_from_slice(&self.features.to_le_bytes());
        if wide {
            self.lock.expect("an encrypted volume's lock header").encode(&mut out);
        }
        out.resize(SB_CHECKSUM_AT, 0);
        let sum = if wide {
            *blake3::keyed_hash(key.expect("the superblock key"), &out).as_bytes()
        } else {
            blake3::derive_key(SB_CONTEXT, &out)
        };
        out.extend_from_slice(&sum);
        out
    }

    /// The generation, UUID and lock header of an encrypted volume's
    /// superblock slot, *unverified* (the MAC needs the key the header
    /// unwraps).
    pub fn peek_lock(b: &[u8]) -> Option<(u64, [u8; 16], LockHeader)> {
        if b.len() != BLOCK_SIZE {
            return None;
        }
        let mut r = Reader::new(b, 0);
        if r.array::<8>().ok()? != MAGIC || r.u32().ok()? != VERSION_ENCRYPTED || r.u32().ok()? as usize != BLOCK_SIZE {
            return None;
        }
        let generation = r.u64().ok()?;
        r.skip(24 + 2 * PTR_WIDE_LEN).ok()?;
        let uuid = r.array().ok()?;
        r.skip(8).ok()?;
        Some((generation, uuid, LockHeader::decode(&mut r).ok()?))
    }

    /// Parse and verify; `None` if the slot holds no valid superblock. An
    /// encrypted volume's verifies only under its superblock `key`.
    pub fn decode(b: &[u8], key: Option<&[u8; 32]>) -> Option<Self> {
        if b.len() != BLOCK_SIZE {
            return None;
        }
        let version = u32::from_le_bytes(b[8..12].try_into().ok()?);
        let ok = if version == VERSION_ENCRYPTED {
            let k = key?;
            cherub_crypto::ct_eq(blake3::keyed_hash(k, &b[..SB_CHECKSUM_AT]).as_bytes(), &b[SB_CHECKSUM_AT..])
        } else {
            blake3::derive_key(SB_CONTEXT, &b[..SB_CHECKSUM_AT]) == b[SB_CHECKSUM_AT..]
        };
        if !ok {
            return None;
        }
        let mut r = Reader::new(b, 0);
        if r.array::<8>().ok()? != MAGIC {
            return None;
        }
        let version = r.u32().ok()?;
        if r.u32().ok()? as usize != BLOCK_SIZE {
            return None;
        }
        let wide = version == VERSION_ENCRYPTED;
        let mut sb = Self {
            generation: r.u64().ok()?,
            total_blocks: r.u64().ok()?,
            next_object: r.u64().ok()?,
            next_snapshot: r.u64().ok()?,
            fs_root: Ptr::decode(&mut r, wide).ok()?,
            snap_root: Ptr::decode(&mut r, wide).ok()?,
            uuid: r.array().ok()?,
            features: r.u64().ok()?,
            lock: None,
        };
        if wide {
            sb.lock = Some(LockHeader::decode(&mut r).ok()?);
        }
        // Version 1 has no features; version 2 has some, all of them known
        // (an unknown one means records this reader cannot parse) but not
        // encryption, which is version 3 and only that.
        let ok = match version {
            VERSION => sb.features == 0,
            VERSION_FEATURES => {
                sb.features != 0 && sb.features & !KNOWN_FEATURES == 0 && sb.features & FEATURE_ENCRYPTED == 0
            }
            VERSION_ENCRYPTED => sb.features & FEATURE_ENCRYPTED != 0 && sb.features & !KNOWN_FEATURES == 0,
            _ => false,
        };
        ok.then_some(sb)
    }
}

/// Object type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link ([`FEATURE_SYMLINK`]): its target is held inline in
    /// [`kind::LINK`] records, its size is the target's length.
    Symlink,
}

impl ObjectKind {
    /// On-disk code (inodes and directory entries).
    pub fn code(self) -> u8 {
        match self {
            ObjectKind::File => 1,
            ObjectKind::Dir => 2,
            ObjectKind::Symlink => 3,
        }
    }

    /// Parse an on-disk code.
    pub fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(ObjectKind::File),
            2 => Some(ObjectKind::Dir),
            3 => Some(ObjectKind::Symlink),
            _ => None,
        }
    }
}

/// Bit of [`Inode::mode`] marking the permission bits as set (an inode
/// written before modes existed has 0 there: "unset").
pub const MODE_SET: u16 = 0x8000;
/// Permission bits a mode can hold (`0o7777`: rwx for user, group, other,
/// plus setuid, setgid and sticky).
pub const MODE_BITS: u16 = 0o7777;

/// Inode record.
///
/// Encoding (little-endian): `u8 kind` (1 file, 2 dir, 3 symlink), `u16 mode`
/// ([`MODE_SET`] | permission bits, or 0 when unset), `u8 0`, `u64 size`,
/// `u64 created`, `u64 modified`, `[u8; 32] digest`, then, only when it is
/// not 0, `u64 mtime` ([`FEATURE_MTIME`]). The mode sits in what were zero
/// padding bytes before v3.2.0, so older images read as "unset" and older
/// readers skip it; an inode without `mtime` is the version-1 record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inode {
    /// Type.
    pub kind: ObjectKind,
    /// Permission bits with [`MODE_SET`], or 0 when never set.
    pub mode: u16,
    /// Size in bytes (files).
    pub size: u64,
    /// Generation that created it.
    pub created: u64,
    /// Generation of the last change.
    pub modified: u64,
    /// Content digest (files: over size and extent digests; dirs: over entries).
    pub digest: Digest,
    /// Wall-clock time of the last content change (or the one `set_mtime`
    /// gave), nanoseconds since the Unix epoch; 0 when never known.
    /// Metadata like the mode: not in any content digest.
    pub mtime: u64,
}

impl Inode {
    /// Serialize.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.push(self.kind.code());
        out.extend_from_slice(&self.mode.to_le_bytes());
        out.push(0);
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.created.to_le_bytes());
        out.extend_from_slice(&self.modified.to_le_bytes());
        out.extend_from_slice(&self.digest.0);
        if self.mtime != 0 {
            out.extend_from_slice(&self.mtime.to_le_bytes());
        }
        out
    }

    /// Parse.
    pub fn decode(b: &[u8]) -> Result<Self, FsError> {
        let mut r = Reader::new(b, 0);
        let kind = ObjectKind::from_code(r.u8()?).ok_or_else(|| r.corrupt())?;
        let mode = r.u16()?;
        if mode != 0 && (mode & MODE_SET == 0 || mode & !(MODE_SET | MODE_BITS) != 0) {
            return Err(r.corrupt());
        }
        r.skip(1)?;
        let mut inode = Self {
            kind,
            mode,
            size: r.u64()?,
            created: r.u64()?,
            modified: r.u64()?,
            digest: Digest(r.array()?),
            mtime: 0,
        };
        if !r.done() {
            // Canonical: a present mtime is never 0.
            inode.mtime = r.u64()?;
            if inode.mtime == 0 || !r.done() {
                return Err(r.corrupt());
            }
        }
        Ok(inode)
    }
}

/// Encode a [`kind::NLINK`] record (`n` >= 2).
pub fn encode_nlink(n: u32) -> Vec<u8> {
    n.to_le_bytes().to_vec()
}

/// Parse a [`kind::NLINK`] record: exactly a `u32` in `2..=MAX_LINKS`.
pub fn decode_nlink(b: &[u8]) -> Result<u32, FsError> {
    let n = u32::from_le_bytes(b.try_into().map_err(|_| FsError::Corrupt { block: 0 })?);
    if !(2..=MAX_LINKS).contains(&n) {
        return Err(FsError::Corrupt { block: 0 });
    }
    Ok(n)
}

/// One directory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// Name.
    pub name: String,
    /// Object number.
    pub obj: u64,
    /// Type.
    pub kind: ObjectKind,
}

/// Serialize the entries sharing one name hash.
pub fn encode_dirents(entries: &[DirEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for e in entries {
        out.extend_from_slice(&e.obj.to_le_bytes());
        out.push(e.kind.code());
        out.push(e.name.len() as u8);
        out.extend_from_slice(e.name.as_bytes());
    }
    out
}

/// Parse directory entries.
pub fn decode_dirents(b: &[u8]) -> Result<Vec<DirEntry>, FsError> {
    let mut r = Reader::new(b, 0);
    let n = r.u16()?;
    let mut out = Vec::with_capacity(usize::from(n));
    for _ in 0..n {
        let obj = r.u64()?;
        let kind = ObjectKind::from_code(r.u8()?).ok_or_else(|| r.corrupt())?;
        let len = usize::from(r.u8()?);
        let name = core::str::from_utf8(r.bytes(len)?).map_err(|_| r.corrupt())?;
        out.push(DirEntry { name: name.into(), obj, kind });
    }
    Ok(out)
}

/// A stored extended attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XattrRecord {
    /// Name.
    pub name: String,
    /// Value.
    pub value: Vec<u8>,
    /// Digest of the object's content the attribute was bound to.
    pub bound: Digest,
    /// Keyed BLAKE3 MAC over (object, bound digest, name, value).
    pub mac: Digest,
}

impl XattrRecord {
    /// Serialize.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(self.name.len() as u8);
        out.extend_from_slice(self.name.as_bytes());
        out.extend_from_slice(&(self.value.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.value);
        out.extend_from_slice(&self.bound.0);
        out.extend_from_slice(&self.mac.0);
        out
    }

    /// Parse.
    pub fn decode(b: &[u8]) -> Result<Self, FsError> {
        let mut r = Reader::new(b, 0);
        let n = usize::from(r.u8()?);
        let name = core::str::from_utf8(r.bytes(n)?).map_err(|_| r.corrupt())?.into();
        let v = usize::from(r.u16()?);
        let value = r.bytes(v)?.to_vec();
        Ok(Self { name, value, bound: Digest(r.array()?), mac: Digest(r.array()?) })
    }
}

/// A snapshot record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRecord {
    /// Id.
    pub id: u64,
    /// Name.
    pub name: String,
    /// Generation it captured.
    pub generation: u64,
    /// The filesystem tree root it captured.
    pub root: Ptr,
}

impl SnapshotRecord {
    /// Serialize.
    pub fn encode(&self, wide: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.id.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        self.root.encode(&mut out, wide);
        out.push(self.name.len() as u8);
        out.extend_from_slice(self.name.as_bytes());
        out
    }

    /// Parse.
    pub fn decode(b: &[u8], wide: bool) -> Result<Self, FsError> {
        let mut r = Reader::new(b, 0);
        let id = r.u64()?;
        let generation = r.u64()?;
        let root = Ptr::decode(&mut r, wide)?;
        let n = usize::from(r.u8()?);
        let name = core::str::from_utf8(r.bytes(n)?).map_err(|_| r.corrupt())?.into();
        Ok(Self { id, name, generation, root })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ptr(block: u64, level: u8) -> Ptr {
        Ptr { block, len: BLOCK_SIZE as u32, level, hash: blake3::hash(&block.to_le_bytes()), tag: [0; 16] }
    }

    #[test]
    fn nodes_round_trip_and_reject_damage() {
        let leaf: Node<Ptr> =
            Node::Leaf(alloc::vec![(Key::new(1, 1, 0), alloc::vec![1, 2, 3]), (Key::new(1, 4, 9), alloc::vec![])]);
        let b = encode_node(&leaf, false);
        assert_eq!(b.len(), BLOCK_SIZE);
        assert_eq!(decode_node(&b, 7, 0, false), Ok(leaf));
        assert_eq!(decode_node(&b, 7, 1, false), Err(FsError::Corrupt { block: 7 }), "wrong level");
        let inner: Node<Ptr> = Node::Inner {
            level: 1,
            children: alloc::vec![(Key::new(0, 0, 0), ptr(5, 0)), (Key::new(9, 1, 0), ptr(6, 0))],
        };
        assert_eq!(decode_node(&encode_node(&inner, false), 3, 1, false), Ok(inner));
        let unsorted: Node<Ptr> =
            Node::Leaf(alloc::vec![(Key::new(2, 1, 0), alloc::vec![]), (Key::new(1, 1, 0), alloc::vec![])]);
        assert!(decode_node(&encode_node(&unsorted, false), 1, 0, false).is_err());
        let mut truncated =
            encode_node(&Node::<Ptr>::Leaf(alloc::vec![(Key::new(1, 1, 0), alloc::vec![7; 10])]), false);
        truncated[6] = 200; // claims 200 entries
        assert!(decode_node(&truncated, 1, 0, false).is_err());
        assert_eq!(MAX_CHILDREN, 62);
        // Wide pointers (encrypted volumes) carry their tag.
        let mut tagged = ptr(5, 0);
        tagged.tag = [0xA5; 16];
        let inner = Node::Inner { level: 1, children: alloc::vec![(Key::new(1, 1, 0), tagged)] };
        let wide = encode_node(&inner, true);
        assert_eq!(decode_node(&wide, 3, 1, true), Ok(inner.clone()));
        assert_ne!(decode_node(&wide, 3, 1, false), Ok(inner), "read narrow, the tag is lost or garbage");
        assert_eq!(MAX_CHILDREN_WIDE, 50);
        let full = Node::Inner {
            level: 1,
            children: (0..MAX_CHILDREN_WIDE as u64).map(|i| (Key::new(i, 1, 0), tagged)).collect(),
        };
        assert_eq!(encode_node(&full, true).len(), BLOCK_SIZE, "a full wide node fits");
    }

    #[test]
    fn encrypted_superblocks_are_macd_and_carry_the_lock() {
        let lock = LockHeader { m_kib: 65536, t: 3, p: 1, salt: [1; 16], wrapped: [2; 32], mac: [3; 32] };
        let mut root = ptr(10, 2);
        root.tag = [7; 16];
        let sb = Superblock {
            generation: 8,
            total_blocks: 1000,
            next_object: 42,
            next_snapshot: 3,
            fs_root: root,
            snap_root: Ptr::default(),
            uuid: [9; 16],
            features: FEATURE_ENCRYPTED | FEATURE_MTIME,
            lock: Some(lock),
        };
        let key = [0x42; 32];
        let b = sb.encode(Some(&key));
        assert_eq!(&b[8..12], &VERSION_ENCRYPTED.to_le_bytes());
        assert_eq!(Superblock::decode(&b, Some(&key)), Some(sb));
        assert_eq!(Superblock::decode(&b, None), None, "no key, no superblock");
        assert_eq!(Superblock::decode(&b, Some(&[0x43; 32])), None, "another key");
        assert_eq!(Superblock::peek_lock(&b), Some((8, [9; 16], lock)), "the lock header reads without the key");
        let mut t = b.clone();
        t[60] ^= 1;
        assert_eq!(Superblock::decode(&t, Some(&key)), None, "the MAC catches a flipped bit");
        // A plain checksum over version 3 is no superblock; version 2 with
        // the encryption feature neither.
        let mut forged = b.clone();
        reseal(&mut forged);
        assert_eq!(Superblock::decode(&forged, Some(&key)), None);
        assert_eq!(Superblock::decode(&forged, None), None);
        let mut v2 = b;
        v2[8..12].copy_from_slice(&VERSION_FEATURES.to_le_bytes());
        reseal(&mut v2);
        assert_eq!(Superblock::decode(&v2, None), None);
        assert_eq!(Superblock::peek_lock(&sb.encode(Some(&key))[..100]), None);
    }

    #[test]
    fn superblock_checksum_and_slots() {
        let sb = Superblock {
            generation: 7,
            total_blocks: 1000,
            next_object: 42,
            next_snapshot: 3,
            fs_root: ptr(10, 2),
            snap_root: Ptr::default(),
            uuid: [9; 16],
            features: 0,
            lock: None,
        };
        let mut b = sb.encode(None);
        assert_eq!(Superblock::decode(&b, None), Some(sb));
        assert_eq!(sb.slot(), 1);
        b[100] ^= 1;
        assert_eq!(Superblock::decode(&b, None), None, "checksum catches a flipped bit");
        assert_eq!(Superblock::decode(&[0; BLOCK_SIZE], None), None);
    }

    /// Re-seal a superblock image after editing it.
    fn reseal(b: &mut [u8]) {
        let sum = blake3::derive_key(SB_CONTEXT, &b[..SB_CHECKSUM_AT]);
        b[SB_CHECKSUM_AT..].copy_from_slice(&sum);
    }

    #[test]
    fn superblock_features_raise_the_version() {
        let base = Superblock {
            generation: 3,
            total_blocks: 1000,
            next_object: 42,
            next_snapshot: 3,
            fs_root: ptr(10, 2),
            snap_root: Ptr::default(),
            uuid: [9; 16],
            features: 0,
            lock: None,
        };
        // No features: the version-1 bytes, the feature word still zero.
        let v1 = base.encode(None);
        assert_eq!(&v1[8..12], &VERSION.to_le_bytes());
        let mtime = Superblock { features: FEATURE_MTIME, ..base };
        let v2 = mtime.encode(None);
        assert_eq!(&v2[8..12], &VERSION_FEATURES.to_le_bytes(), "a v4.1 reader refuses it");
        assert_eq!(Superblock::decode(&v2, None), Some(mtime));
        // Exactly the version and the feature word differ.
        let diff: Vec<usize> = (0..SB_CHECKSUM_AT).filter(|&i| v1[i] != v2[i]).collect();
        assert_eq!(diff.len(), 2, "{diff:?}");
        // Inconsistent or unknown: no valid superblock.
        let mut b = v2.clone();
        b[8..12].copy_from_slice(&VERSION.to_le_bytes());
        reseal(&mut b);
        assert_eq!(Superblock::decode(&b, None), None, "version 1 with features");
        let mut b = v1.clone();
        b[8..12].copy_from_slice(&VERSION_FEATURES.to_le_bytes());
        reseal(&mut b);
        assert_eq!(Superblock::decode(&b, None), None, "version 2 without features");
        let unknown = Superblock { features: FEATURE_MTIME | 1 << 40, ..base };
        assert_eq!(Superblock::decode(&unknown.encode(None), None), None, "an unknown feature");
        let mut b = v1;
        b[8..12].copy_from_slice(&4u32.to_le_bytes());
        reseal(&mut b);
        assert_eq!(Superblock::decode(&b, None), None, "a future version");
    }

    #[test]
    fn records_round_trip() {
        let i = Inode {
            kind: ObjectKind::File,
            mode: 0,
            size: 5,
            created: 1,
            modified: 2,
            digest: blake3::hash(b"x"),
            mtime: 0,
        };
        assert_eq!(Inode::decode(&i.encode()), Ok(i));
        // An mtime adds 8 bytes; none is the version-1 record (60 bytes).
        assert_eq!(i.encode().len(), 60);
        let stamped = Inode { mtime: 1_800_000_000_123_456_789, ..i };
        let b = stamped.encode();
        assert_eq!(b.len(), 68);
        assert_eq!(Inode::decode(&b), Ok(stamped));
        let mut zero = i.encode();
        zero.extend_from_slice(&0u64.to_le_bytes());
        assert!(Inode::decode(&zero).is_err(), "a present mtime is never 0");
        assert!(Inode::decode(&b[..64]).is_err(), "truncated mtime");
        let mut long = b;
        long.push(0);
        assert!(Inode::decode(&long).is_err());
        // Pre-v3.2.0 encoding: three zero padding bytes after the kind.
        let old = i.encode();
        assert_eq!(&old[1..4], &[0, 0, 0]);
        let set = Inode { mode: MODE_SET | 0o640, ..i };
        let b = set.encode();
        assert_eq!(&b[1..4], &[0xa0, 0x81, 0]);
        assert_eq!(Inode::decode(&b), Ok(set));
        let mut bad = b.clone();
        bad[2] = 0x01; // permission bits without MODE_SET
        assert!(Inode::decode(&bad).is_err());
        let mut bad = b;
        bad[2] |= 0x70; // bits above 0o7777
        assert!(Inode::decode(&bad).is_err());
        let d = alloc::vec![
            DirEntry { name: "a".into(), obj: 4, kind: ObjectKind::Dir },
            DirEntry { name: "é".into(), obj: 5, kind: ObjectKind::File }
        ];
        assert_eq!(decode_dirents(&encode_dirents(&d)), Ok(d));
        let x = XattrRecord {
            name: "agent.trust".into(),
            value: b"high".to_vec(),
            bound: blake3::hash(b"c"),
            mac: blake3::hash(b"m"),
        };
        assert_eq!(XattrRecord::decode(&x.encode()), Ok(x));
        let s = SnapshotRecord { id: 2, name: "pristine".into(), generation: 9, root: ptr(44, 1) };
        assert_eq!(SnapshotRecord::decode(&s.encode(false), false), Ok(s));
        assert!(Inode::decode(&[3, 0, 0]).is_err());
    }
}
