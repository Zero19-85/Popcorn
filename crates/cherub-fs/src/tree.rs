//! Copy-on-write B+trees over hash-verified blocks, and the block allocator.
//!
//! A tree is named by its root [`Child`]: either a node on disk (a [`Ptr`],
//! whose BLAKE3 digest is checked when the node is loaded) or a node in the
//! transaction's in-memory arena. Modifying a key *copies* every on-disk
//! node on the path into the arena (once per transaction; later changes
//! edit the copy) and never writes a block that a committed root can
//! reach. At commit, [`AetherionFs::flush_tree`] writes the arena nodes
//! bottom-up into freshly allocated blocks, so each parent records its
//! children's digests: the root pointer is a Merkle root of the whole tree.
//!
//! Inserts split full leaves (by bytes) and full internal nodes (by
//! children) upward, growing the tree at the root. Deletes remove empty
//! nodes and collapse single-child roots but do not merge underfull
//! siblings: searches stay correct, nodes may just be sparser.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::format::{self, Key, Node, Ptr};
use crate::{AetherionFs, FsError, blake3};

/// A child reference: on disk (verified by digest) or in the arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Child {
    Disk(Ptr),
    Mem(usize),
}

impl Child {
    /// The root reference for a stored pointer (`None` for the empty tree).
    pub fn from_ptr(p: Ptr) -> Option<Self> {
        (!p.is_null()).then_some(Self::Disk(p))
    }
}

/// Which root a mutation applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TreeId {
    Fs,
    Snap,
}

/// Nodes modified in the open transaction.
#[derive(Default)]
pub(crate) struct Arena {
    nodes: Vec<Option<Node<Child>>>,
    free: Vec<usize>,
}

impl Arena {
    pub fn put(&mut self, n: Node<Child>) -> usize {
        match self.free.pop() {
            Some(i) => {
                self.nodes[i] = Some(n);
                i
            }
            None => {
                self.nodes.push(Some(n));
                self.nodes.len() - 1
            }
        }
    }
    pub fn get(&self, i: usize) -> &Node<Child> {
        self.nodes[i].as_ref().expect("live arena node")
    }
    pub fn get_mut(&mut self, i: usize) -> &mut Node<Child> {
        self.nodes[i].as_mut().expect("live arena node")
    }
    pub fn take(&mut self, i: usize) -> Node<Child> {
        self.free.push(i);
        self.nodes[i].take().expect("live arena node")
    }
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.free.clear();
    }
    pub fn live(&self) -> usize {
        self.nodes.len() - self.free.len()
    }
}

/// Verified clean nodes, by block (and digest, so a reused block never
/// serves stale content).
pub(crate) struct NodeCache {
    map: BTreeMap<u64, (blake3::Digest, Arc<Node<Ptr>>)>,
}

const CACHE_NODES: usize = 1024;

impl NodeCache {
    pub const fn new() -> Self {
        Self { map: BTreeMap::new() }
    }
    fn get(&self, p: &Ptr) -> Option<Arc<Node<Ptr>>> {
        self.map.get(&p.block).filter(|(h, _)| *h == p.hash).map(|(_, n)| n.clone())
    }
    pub(crate) fn clear(&mut self) {
        self.map.clear();
    }
    fn put(&mut self, p: &Ptr, n: Arc<Node<Ptr>>) {
        if self.map.len() >= CACHE_NODES {
            self.map.clear();
        }
        self.map.insert(p.block, (p.hash, n));
    }
}

/// A node as read: in the arena, or a shared verified copy from disk.
pub(crate) enum Loaded {
    Mem(usize),
    Disk(Arc<Node<Ptr>>),
}

/// Index of the child whose range holds `key`.
pub(crate) fn child_index<C>(children: &[(Key, C)], key: Key) -> usize {
    children.partition_point(|(k, _)| *k <= key).saturating_sub(1)
}

fn to_mem(n: &Node<Ptr>) -> Node<Child> {
    match n {
        Node::Leaf(e) => Node::Leaf(e.clone()),
        Node::Inner { level, children } => {
            Node::Inner { level: *level, children: children.iter().map(|(k, p)| (*k, Child::Disk(*p))).collect() }
        }
    }
}

/// Free-block bitmap. Bits are cleared only by a full mark from every
/// root that must survive a crash (see `AetherionFs::gc`), so the allocator
/// can never hand out a block a committed root still references.
pub(crate) struct Allocator {
    bits: Vec<u64>,
    total: u64,
    cursor: u64,
    used: u64,
}

impl Allocator {
    pub fn new(total: u64) -> Self {
        Self { bits: alloc::vec![0; total.div_ceil(64) as usize], total, cursor: 0, used: 0 }
    }
    pub fn is_used(&self, b: u64) -> bool {
        b < self.total && self.bits[(b / 64) as usize] & (1 << (b % 64)) != 0
    }
    /// Mark `[b, b + n)`; returns how many were newly marked.
    pub fn mark(&mut self, b: u64, n: u64) -> u64 {
        let mut fresh = 0;
        for x in b..(b + n).min(self.total) {
            let w = &mut self.bits[(x / 64) as usize];
            if *w & (1 << (x % 64)) == 0 {
                *w |= 1 << (x % 64);
                fresh += 1;
            }
        }
        self.used += fresh;
        fresh
    }
    pub fn used(&self) -> u64 {
        self.used
    }
    pub fn total(&self) -> u64 {
        self.total
    }
    /// Next fit: the first run of `n` free blocks at or after the cursor,
    /// else from the start of the device.
    pub fn alloc(&mut self, n: u64) -> Option<u64> {
        if n == 0 || n > self.total {
            return None;
        }
        for from in [self.cursor.min(self.total), 0] {
            let (mut start, mut run, mut b) = (from, 0, from);
            while b < self.total {
                if b.is_multiple_of(64) && self.bits[(b / 64) as usize] == u64::MAX {
                    (run, start, b) = (0, b + 64, b + 64);
                    continue;
                }
                if self.is_used(b) {
                    (run, start) = (0, b + 1);
                } else {
                    run += 1;
                    if run == n {
                        self.mark(start, n);
                        self.cursor = start + n;
                        return Some(start);
                    }
                }
                b += 1;
            }
        }
        None
    }
    /// Also mark every block `other` marks.
    pub fn union(&mut self, other: &Allocator) {
        for (w, o) in self.bits.iter_mut().zip(&other.bits) {
            *w |= o;
        }
        self.used = self.bits.iter().map(|w| u64::from(w.count_ones())).sum();
    }
    pub fn replace(&mut self, other: Allocator) {
        let cursor = self.cursor;
        *self = other;
        self.cursor = cursor.min(self.total);
    }
}

impl<D: BlockDevice> AetherionFs<D> {
    pub(crate) fn root(&self, t: TreeId) -> Option<Child> {
        match t {
            TreeId::Fs => self.fs_root,
            TreeId::Snap => self.snap_root,
        }
    }

    fn set_root(&mut self, t: TreeId, r: Option<Child>) {
        match t {
            TreeId::Fs => self.fs_root = r,
            TreeId::Snap => self.snap_root = r,
        }
    }

    /// Read `p.blocks()` blocks and check their digest (on an encrypted
    /// volume: check the MAC, decrypt, check the tag).
    pub(crate) fn read_verified(&mut self, p: &Ptr) -> Result<Vec<u8>, FsError> {
        let mut buf = alloc::vec![0u8; p.blocks() as usize * BLOCK_SIZE];
        if p.block < format::RESERVED_BLOCKS || p.block.saturating_add(p.blocks()) > self.alloc.total() {
            return Err(FsError::Corrupt { block: p.block });
        }
        self.dev.read_blocks(p.block, &mut buf).map_err(FsError::Io)?;
        buf.truncate(p.len as usize);
        let ok = match &self.crypt {
            Some(k) => k.open(p, &mut buf),
            None => blake3::hash(&buf) == p.hash,
        };
        if !ok {
            self.stats.corrupt_detected += 1;
            return Err(FsError::Corrupt { block: p.block });
        }
        self.stats.verified_reads += 1;
        Ok(buf)
    }

    /// A node from disk, verified against `p` (cached).
    pub(crate) fn load(&mut self, p: &Ptr) -> Result<Arc<Node<Ptr>>, FsError> {
        if let Some(n) = self.cache.get(p) {
            return Ok(n);
        }
        if p.len as usize != BLOCK_SIZE {
            return Err(FsError::Corrupt { block: p.block });
        }
        let b = self.read_verified(p)?;
        let n = Arc::new(format::decode_node(&b, p.block, p.level, self.wide())?);
        self.cache.put(p, n.clone());
        Ok(n)
    }

    pub(crate) fn open(&mut self, c: Child) -> Result<Loaded, FsError> {
        Ok(match c {
            Child::Mem(i) => Loaded::Mem(i),
            Child::Disk(p) => Loaded::Disk(self.load(&p)?),
        })
    }

    /// Value of `key` in the tree rooted at `root`.
    pub(crate) fn tree_get(&mut self, root: Option<Child>, key: Key) -> Result<Option<Vec<u8>>, FsError> {
        let Some(mut cur) = root else { return Ok(None) };
        loop {
            let next = match self.open(cur)? {
                Loaded::Mem(i) => match self.arena.get(i) {
                    Node::Leaf(e) => return Ok(e.binary_search_by(|x| x.0.cmp(&key)).ok().map(|j| e[j].1.clone())),
                    Node::Inner { children, .. } => children[child_index(children, key)].1,
                },
                Loaded::Disk(n) => match &*n {
                    Node::Leaf(e) => return Ok(e.binary_search_by(|x| x.0.cmp(&key)).ok().map(|j| e[j].1.clone())),
                    Node::Inner { children, .. } => Child::Disk(children[child_index(children, key)].1),
                },
            };
            cur = next;
        }
    }

    /// Every `(key, value)` with `lo <= key < hi`, in order.
    pub(crate) fn tree_range(&mut self, root: Option<Child>, lo: Key, hi: Key) -> Result<Vec<(Key, Vec<u8>)>, FsError> {
        let mut out = Vec::new();
        if let Some(r) = root {
            self.range_rec(r, lo, hi, &mut out)?;
        }
        Ok(out)
    }

    fn range_rec(&mut self, c: Child, lo: Key, hi: Key, out: &mut Vec<(Key, Vec<u8>)>) -> Result<(), FsError> {
        let children: Vec<(Key, Child)> = match self.open(c)? {
            Loaded::Mem(i) => match self.arena.get(i) {
                Node::Leaf(e) => {
                    out.extend(e.iter().filter(|(k, _)| *k >= lo && *k < hi).cloned());
                    return Ok(());
                }
                Node::Inner { children, .. } => children.clone(),
            },
            Loaded::Disk(n) => match &*n {
                Node::Leaf(e) => {
                    out.extend(e.iter().filter(|(k, _)| *k >= lo && *k < hi).cloned());
                    return Ok(());
                }
                Node::Inner { children, .. } => children.iter().map(|(k, p)| (*k, Child::Disk(*p))).collect(),
            },
        };
        for (i, (k, child)) in children.iter().enumerate() {
            let upper_ok = children.get(i + 1).is_none_or(|(next, _)| *next > lo);
            if upper_ok && *k < hi {
                self.range_rec(*child, lo, hi, out)?;
            }
        }
        Ok(())
    }

    /// An arena copy of `c` (copy-on-write happens here, once per transaction).
    fn make_dirty(&mut self, c: Child) -> Result<usize, FsError> {
        match c {
            Child::Mem(i) => Ok(i),
            Child::Disk(p) => {
                let n = self.load(&p)?;
                Ok(self.arena.put(to_mem(&n)))
            }
        }
    }

    fn first_key(&self, i: usize) -> Key {
        self.arena.get(i).first_key().unwrap_or(Key::new(0, 0, 0))
    }

    /// Insert or replace; returns the previous value.
    pub(crate) fn tree_insert(&mut self, t: TreeId, key: Key, value: Vec<u8>) -> Result<Option<Vec<u8>>, FsError> {
        if value.len() > format::MAX_VALUE {
            return Err(FsError::ValueTooLarge);
        }
        self.dirty = true;
        let Some(root) = self.root(t) else {
            let i = self.arena.put(Node::Leaf(alloc::vec![(key, value)]));
            self.set_root(t, Some(Child::Mem(i)));
            return Ok(None);
        };
        let (i, old, split) = self.insert_rec(root, key, value)?;
        let new_root = match split {
            Some((sk, si)) => {
                let level = self.arena.get(i).level() + 1;
                let first = self.first_key(i);
                self.arena
                    .put(Node::Inner { level, children: alloc::vec![(first, Child::Mem(i)), (sk, Child::Mem(si))] })
            }
            None => i,
        };
        self.set_root(t, Some(Child::Mem(new_root)));
        Ok(old)
    }

    #[allow(clippy::type_complexity)]
    fn insert_rec(
        &mut self,
        c: Child,
        key: Key,
        value: Vec<u8>,
    ) -> Result<(usize, Option<Vec<u8>>, Option<(Key, usize)>), FsError> {
        let i = self.make_dirty(c)?;
        let descend = match self.arena.get_mut(i) {
            Node::Leaf(entries) => {
                let old = match entries.binary_search_by(|x| x.0.cmp(&key)) {
                    Ok(j) => Some(core::mem::replace(&mut entries[j].1, value)),
                    Err(j) => {
                        entries.insert(j, (key, value));
                        None
                    }
                };
                if format::leaf_size(entries) <= BLOCK_SIZE {
                    return Ok((i, old, None));
                }
                // Split by bytes, at the point that minimises the larger
                // half: before the insert the leaf fit and every entry is at
                // most MAX_VALUE + 19 bytes, so both halves always fit.
                let total = format::leaf_size(entries);
                let header = format::leaf_size(&[]);
                let (mut at, mut best, mut left) = (1, usize::MAX, header);
                for (j, e) in entries.iter().enumerate().take(entries.len() - 1) {
                    left += format::leaf_size(core::slice::from_ref(e)) - header;
                    let right = total - left + header;
                    if left.max(right) < best {
                        (at, best) = (j + 1, left.max(right));
                    }
                }
                let right = entries.split_off(at);
                let rk = right[0].0;
                let ri = self.arena.put(Node::Leaf(right));
                return Ok((i, old, Some((rk, ri))));
            }
            Node::Inner { children, .. } => {
                let j = child_index(children, key);
                (j, children[j].1)
            }
        };
        let (j, child) = descend;
        let (ci, old, split) = self.insert_rec(child, key, value)?;
        let max = format::max_children(self.wide());
        let Node::Inner { level, children } = self.arena.get_mut(i) else { unreachable!("inner node") };
        let level = *level;
        children[j].1 = Child::Mem(ci);
        if key < children[j].0 {
            children[j].0 = key;
        }
        if let Some((sk, si)) = split {
            children.insert(j + 1, (sk, Child::Mem(si)));
        }
        if children.len() <= max {
            return Ok((i, old, None));
        }
        let right = children.split_off(children.len() / 2);
        let rk = right[0].0;
        let ri = self.arena.put(Node::Inner { level, children: right });
        Ok((i, old, Some((rk, ri))))
    }

    /// Remove `key`; returns its value. Untouched paths stay shared.
    pub(crate) fn tree_remove(&mut self, t: TreeId, key: Key) -> Result<Option<Vec<u8>>, FsError> {
        if self.tree_get(self.root(t), key)?.is_none() {
            return Ok(None);
        }
        self.dirty = true;
        let root = self.root(t).expect("key present");
        let (rest, old) = self.remove_rec(root, key)?;
        let mut root = rest.map(Child::Mem);
        // Collapse single-child roots.
        while let Some(Child::Mem(i)) = root {
            match self.arena.get(i) {
                Node::Inner { children, .. } if children.len() == 1 => {
                    let only = children[0].1;
                    self.arena.take(i);
                    root = Some(only);
                }
                _ => break,
            }
        }
        self.set_root(t, root);
        Ok(old)
    }

    fn remove_rec(&mut self, c: Child, key: Key) -> Result<(Option<usize>, Option<Vec<u8>>), FsError> {
        let i = self.make_dirty(c)?;
        let (j, child) = match self.arena.get_mut(i) {
            Node::Leaf(entries) => {
                let old = entries.binary_search_by(|x| x.0.cmp(&key)).ok().map(|j| entries.remove(j).1);
                if entries.is_empty() {
                    self.arena.take(i);
                    return Ok((None, old));
                }
                return Ok((Some(i), old));
            }
            Node::Inner { children, .. } => {
                let j = child_index(children, key);
                (j, children[j].1)
            }
        };
        let (rest, old) = self.remove_rec(child, key)?;
        let Node::Inner { children, .. } = self.arena.get_mut(i) else { unreachable!("inner node") };
        match rest {
            Some(ci) => children[j].1 = Child::Mem(ci),
            None => {
                children.remove(j);
            }
        }
        if children.is_empty() {
            self.arena.take(i);
            return Ok((None, old));
        }
        Ok((Some(i), old))
    }

    /// Write the arena part of a tree bottom-up; returns the root pointer
    /// (null for an empty tree).
    pub(crate) fn flush_tree(&mut self, t: TreeId) -> Result<Ptr, FsError> {
        let p = match self.root(t) {
            None => Ptr::default(),
            Some(c) => self.flush_rec(c)?,
        };
        // Publish at once: the arena root is gone, and a collection during
        // the other tree's flush must still reach these blocks.
        self.set_root(t, Child::from_ptr(p));
        Ok(p)
    }

    fn flush_rec(&mut self, c: Child) -> Result<Ptr, FsError> {
        let i = match c {
            Child::Disk(p) => return Ok(p),
            Child::Mem(i) => i,
        };
        // Children first. Each flushed child is recorded in this (still
        // live) arena node at once, so a garbage collection triggered by a
        // later allocation reaches the blocks already written.
        let pending: Vec<(usize, Child)> = match self.arena.get(i) {
            Node::Leaf(_) => Vec::new(),
            Node::Inner { children, .. } => children
                .iter()
                .enumerate()
                .filter(|(_, (_, ch))| matches!(ch, Child::Mem(_)))
                .map(|(j, (_, ch))| (j, *ch))
                .collect(),
        };
        for (j, ch) in pending {
            let p = self.flush_rec(ch)?;
            if let Node::Inner { children, .. } = self.arena.get_mut(i) {
                children[j].1 = Child::Disk(p);
            }
        }
        let node: Node<Ptr> = match self.arena.get(i) {
            Node::Leaf(e) => Node::Leaf(e.clone()),
            Node::Inner { level, children } => Node::Inner {
                level: *level,
                children: children
                    .iter()
                    .map(|(k, ch)| match ch {
                        Child::Disk(p) => (*k, *p),
                        Child::Mem(_) => unreachable!("children flushed above"),
                    })
                    .collect(),
            },
        };
        let mut bytes = format::encode_node(&node, self.wide());
        let block = self.alloc_blocks(1)?;
        let p = self.seal(block, node.level(), &mut bytes);
        self.dev.write_blocks(block, &bytes).map_err(FsError::Io)?;
        self.arena.take(i);
        self.cache.put(&p, Arc::new(node));
        self.stats.nodes_written += 1;
        Ok(p)
    }

    /// Allocate `n` contiguous blocks, collecting garbage once if full.
    pub(crate) fn alloc_blocks(&mut self, n: u64) -> Result<u64, FsError> {
        if let Some(b) = self.alloc.alloc(n) {
            return Ok(b);
        }
        self.gc()?;
        self.alloc.alloc(n).ok_or(FsError::NoSpace)
    }
}
