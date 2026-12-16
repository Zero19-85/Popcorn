//! Aetherion object capabilities.
//!
//! A [`CapSpace`] holds every capability in the system, grouped into
//! per-owner [`CapTable`]s (one per agent/process). Code names a capability
//! with a [`CapId`]: table + slot index + generation + rights. Handles are
//! unforgeable in the Rust sense (private fields, minted only here) and are
//! re-validated on every use:
//!
//! * the table must be the caller's own (`&CapTable` is the owner token, and
//!   a handle from another table or another space is rejected);
//! * the slot's generation must match: deleting or revoking a capability
//!   bumps it, so stale handles fail (no use-after-revoke);
//! * the rights held must cover the operation.
//!
//! **Derivation** ([`CapSpace::derive`]) copies a capability into another
//! table with a subset of its rights (attenuation; amplification is an
//! error) and needs [`Rights::GRANT`]. Each derived capability records its
//! parent, forming a derivation tree across tables.
//!
//! **Revocation** ([`CapSpace::revoke`]) deletes every capability derived,
//! directly or transitively, from one you hold with [`Rights::REVOKE`],
//! whatever table it ended up in. There is no ambient root authority: only
//! [`CapSpace::insert_original`] creates a capability from nothing, and it is
//! meant for the kernel at the moment it creates the object, to hand the
//! original to the creator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::{self, Write as _};
use core::ops::{BitAnd, BitOr};
use core::sync::atomic::{AtomicU32, Ordering};

/// Capability rights (a bit set).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Rights(u8);

impl Rights {
    /// No rights.
    pub const NONE: Self = Self(0);
    /// Read / observe the object.
    pub const READ: Self = Self(1 << 0);
    /// Modify the object.
    pub const WRITE: Self = Self(1 << 1);
    /// Execute / run it.
    pub const EXECUTE: Self = Self(1 << 2);
    /// Derive copies of this capability into other tables.
    pub const GRANT: Self = Self(1 << 3);
    /// Revoke everything derived from this capability.
    pub const REVOKE: Self = Self(1 << 4);
    /// Create child agents/processes/threads under this object.
    pub const SPAWN: Self = Self(1 << 5);
    /// Move resource budget to or from this object.
    pub const BUDGET: Self = Self(1 << 6);
    /// Every right.
    pub const ALL: Self = Self(0x7f);

    const NAMES: [(Self, char); 7] = [
        (Self::READ, 'r'),
        (Self::WRITE, 'w'),
        (Self::EXECUTE, 'x'),
        (Self::GRANT, 'g'),
        (Self::REVOKE, 'v'),
        (Self::SPAWN, 's'),
        (Self::BUDGET, 'b'),
    ];

    /// Raw bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// From raw bits (unknown bits dropped).
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// All of `other` is present.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Without the rights in `other`.
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl BitOr for Rights {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for Rights {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl fmt::Display for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (r, c) in Self::NAMES {
            f.write_char(if self.contains(r) { c } else { '-' })?;
        }
        Ok(())
    }
}

impl fmt::Debug for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Rights({self})")
    }
}

/// Identity of a capability table (space + index + generation).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TableId {
    space: u32,
    index: u32,
    generation: u32,
}

/// A capability handle, valid only with the table it was minted for.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapId {
    table: TableId,
    slot: u32,
    generation: u32,
    rights: Rights,
}

impl CapId {
    /// Rights this handle carries (fixed for the life of the capability).
    pub fn rights(&self) -> Rights {
        self.rights
    }

    /// Slot index in its table.
    pub fn slot(&self) -> u32 {
        self.slot
    }

    /// Generation of that slot when the capability was created.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// The table it belongs to.
    pub fn table(&self) -> TableId {
        self.table
    }

    /// A compact name for this capability inside its own table:
    /// `slot << 32 | generation`. Handles can travel in messages (e.g. an
    /// intent naming the caller's volume capability); they confer nothing by
    /// themselves and are re-resolved against the *sender's* table with
    /// [`CapSpace::from_handle`], so a handle copied from another table or
    /// kept after revocation is useless.
    pub fn handle(&self) -> u64 {
        (u64::from(self.slot) << 32) | u64::from(self.generation)
    }
}

impl fmt::Debug for CapId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cap#{}.{}@t{} {}", self.slot, self.generation, self.table.index, self.rights)
    }
}

/// Owner token for one table. Not `Clone`: whoever holds it acts as that
/// table's owner. Give it back with [`CapSpace::destroy_table`].
#[must_use = "dropping a CapTable leaks its capabilities; use CapSpace::destroy_table"]
#[derive(Debug, PartialEq, Eq)]
pub struct CapTable {
    id: TableId,
}

impl CapTable {
    /// The table's identity.
    pub fn id(&self) -> TableId {
        self.id
    }
}

/// Capability operation failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapError {
    /// The handle belongs to another table (or another space).
    WrongTable,
    /// The table was destroyed.
    StaleTable,
    /// No such slot.
    InvalidSlot,
    /// The capability was deleted or revoked (generation mismatch).
    Stale,
    /// The capability lacks a required right.
    MissingRights {
        /// Rights the operation needed.
        needed: Rights,
        /// Rights the capability has.
        held: Rights,
    },
    /// Derivation asked for rights the source does not have.
    Amplification {
        /// Rights requested but not held.
        excess: Rights,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NodeRef {
    table: u32,
    table_generation: u32,
    slot: u32,
    generation: u32,
}

struct Cap<T> {
    object: T,
    rights: Rights,
    parent: Option<NodeRef>,
    children: Vec<NodeRef>,
}

struct Slot<T> {
    generation: u32,
    cap: Option<Cap<T>>,
}

struct Table<T> {
    generation: u32,
    live: bool,
    slots: Vec<Slot<T>>,
    free: Vec<u32>,
}

static NEXT_SPACE: AtomicU32 = AtomicU32::new(1);

/// All capability tables of one kernel, with the derivation tree between them.
pub struct CapSpace<T> {
    id: u32,
    tables: Vec<Table<T>>,
    free_tables: Vec<u32>,
}

impl<T> fmt::Debug for CapSpace<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let live = self.tables.iter().filter(|t| t.live).count();
        f.debug_struct("CapSpace").field("id", &self.id).field("tables", &live).finish()
    }
}

impl<T: Clone> Default for CapSpace<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone> CapSpace<T> {
    /// An empty space with a unique identity.
    pub fn new() -> Self {
        Self { id: NEXT_SPACE.fetch_add(1, Ordering::Relaxed), tables: Vec::new(), free_tables: Vec::new() }
    }

    /// Create an empty table and return its owner token.
    pub fn create_table(&mut self) -> CapTable {
        let index = match self.free_tables.pop() {
            Some(i) => {
                self.tables[i as usize].live = true;
                i
            }
            None => {
                self.tables.push(Table { generation: 0, live: true, slots: Vec::new(), free: Vec::new() });
                (self.tables.len() - 1) as u32
            }
        };
        let generation = self.tables[index as usize].generation;
        CapTable { id: TableId { space: self.id, index, generation } }
    }

    /// Delete every capability in `table` (and everything derived from them,
    /// in any table), then retire the table. Returns capabilities removed.
    pub fn destroy_table(&mut self, table: CapTable) -> usize {
        let Ok(t) = self.table(&table) else { return 0 };
        let roots: Vec<NodeRef> = t
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.cap.is_some())
            .map(|(i, s)| NodeRef {
                table: table.id.index,
                table_generation: table.id.generation,
                slot: i as u32,
                generation: s.generation,
            })
            .collect();
        let removed = roots.into_iter().map(|r| self.remove_subtree(r, true)).sum();
        let t = &mut self.tables[table.id.index as usize];
        t.live = false;
        t.slots.clear();
        t.free.clear();
        if let Some(g) = t.generation.checked_add(1) {
            t.generation = g;
            self.free_tables.push(table.id.index);
        } // else: retired for good, so its ids can never come back
        removed
    }

    fn table(&self, table: &CapTable) -> Result<&Table<T>, CapError> {
        if table.id.space != self.id {
            return Err(CapError::WrongTable);
        }
        let t = self.tables.get(table.id.index as usize).ok_or(CapError::StaleTable)?;
        if !t.live || t.generation != table.id.generation {
            return Err(CapError::StaleTable);
        }
        Ok(t)
    }

    fn node(&self, r: NodeRef) -> Option<&Cap<T>> {
        let t = self.tables.get(r.table as usize).filter(|t| t.live && t.generation == r.table_generation)?;
        let s = t.slots.get(r.slot as usize).filter(|s| s.generation == r.generation)?;
        s.cap.as_ref()
    }

    fn node_mut(&mut self, r: NodeRef) -> Option<&mut Cap<T>> {
        let t = self.tables.get_mut(r.table as usize).filter(|t| t.live && t.generation == r.table_generation)?;
        let s = t.slots.get_mut(r.slot as usize).filter(|s| s.generation == r.generation)?;
        s.cap.as_mut()
    }

    /// Validate `cap` as a handle of `table`; returns its node.
    fn resolve(&self, table: &CapTable, cap: CapId) -> Result<NodeRef, CapError> {
        if cap.table != table.id {
            return Err(CapError::WrongTable);
        }
        let t = self.table(table)?;
        let slot = t.slots.get(cap.slot as usize).ok_or(CapError::InvalidSlot)?;
        match &slot.cap {
            Some(c) if slot.generation == cap.generation && c.rights == cap.rights => Ok(NodeRef {
                table: table.id.index,
                table_generation: table.id.generation,
                slot: cap.slot,
                generation: cap.generation,
            }),
            _ => Err(CapError::Stale),
        }
    }

    fn require(&self, node: NodeRef, needed: Rights) -> Result<&Cap<T>, CapError> {
        let c = self.node(node).ok_or(CapError::Stale)?;
        if c.rights.contains(needed) { Ok(c) } else { Err(CapError::MissingRights { needed, held: c.rights }) }
    }

    fn insert(&mut self, table: TableId, cap: Cap<T>) -> CapId {
        let rights = cap.rights;
        let t = &mut self.tables[table.index as usize];
        let slot = match t.free.pop() {
            Some(i) => i,
            None => {
                t.slots.push(Slot { generation: 0, cap: None });
                (t.slots.len() - 1) as u32
            }
        };
        let s = &mut t.slots[slot as usize];
        s.cap = Some(cap);
        CapId { table, slot, generation: s.generation, rights }
    }

    /// Take a node out of its slot; bump the generation so handles go stale.
    fn take(&mut self, r: NodeRef) -> Option<Cap<T>> {
        let t = self.tables.get_mut(r.table as usize).filter(|t| t.live && t.generation == r.table_generation)?;
        let s = t.slots.get_mut(r.slot as usize).filter(|s| s.generation == r.generation)?;
        let cap = s.cap.take()?;
        if let Some(g) = s.generation.checked_add(1) {
            s.generation = g;
            t.free.push(r.slot);
        } // else: the slot is retired (never reused), so no handle can alias
        Some(cap)
    }

    /// Remove all descendants of `root` (and `root` itself if asked).
    fn remove_subtree(&mut self, root: NodeRef, include_root: bool) -> usize {
        let mut removed = 0;
        let mut pending = match self.node_mut(root) {
            Some(c) => core::mem::take(&mut c.children),
            None => return 0,
        };
        while let Some(r) = pending.pop() {
            if let Some(c) = self.take(r) {
                pending.extend(c.children);
                removed += 1;
            }
        }
        if include_root && let Some(c) = self.take(root) {
            if let Some(parent) = c.parent.and_then(|p| self.node_mut(p)) {
                parent.children.retain(|&x| x != root);
            }
            removed += 1;
        }
        removed
    }

    /// Kernel use only, when it creates `object`: give the creator the
    /// original capability (no parent). This is not ambient authority: it
    /// cannot name an existing object's capabilities or revoke anything.
    pub fn insert_original(&mut self, table: &CapTable, object: T, rights: Rights) -> Result<CapId, CapError> {
        self.table(table)?;
        Ok(self.insert(table.id, Cap { object, rights, parent: None, children: Vec::new() }))
    }

    /// The object behind `cap`, if it holds at least `needed`.
    pub fn lookup(&self, table: &CapTable, cap: CapId, needed: Rights) -> Result<&T, CapError> {
        let node = self.resolve(table, cap)?;
        Ok(&self.require(node, needed)?.object)
    }

    /// Copy `cap` from `from` into `to` with `rights` (a subset of what it
    /// holds). Needs GRANT. The copy is revocable through `cap`.
    pub fn derive(&mut self, from: &CapTable, cap: CapId, to: &CapTable, rights: Rights) -> Result<CapId, CapError> {
        self.derive_into(from, cap, to, None, rights)
    }

    /// Copy `cap` from `from` into `to` as a capability to a *different*
    /// object `object` (a part of what `cap` names, e.g. one directory of a
    /// volume) with `rights` (a subset of what it holds). Needs GRANT, like
    /// [`derive`](Self::derive); the copy is `cap`'s child, so revoking
    /// `cap` removes it. Kernel use: the service owning both objects decides
    /// that `object` really lies under `cap`'s object.
    pub fn derive_object_to(
        &mut self,
        from: &CapTable,
        cap: CapId,
        to: &CapTable,
        object: T,
        rights: Rights,
    ) -> Result<CapId, CapError> {
        self.derive_into(from, cap, to, Some(object), rights)
    }

    fn derive_into(
        &mut self,
        from: &CapTable,
        cap: CapId,
        to: &CapTable,
        object: Option<T>,
        rights: Rights,
    ) -> Result<CapId, CapError> {
        let node = self.resolve(from, cap)?;
        self.table(to)?;
        let src = self.require(node, Rights::GRANT)?;
        let excess = rights.without(src.rights);
        if excess != Rights::NONE {
            return Err(CapError::Amplification { excess });
        }
        let object = object.unwrap_or_else(|| src.object.clone());
        let id = self.insert(to.id, Cap { object, rights, parent: Some(node), children: Vec::new() });
        let child = NodeRef {
            table: to.id.index,
            table_generation: to.id.generation,
            slot: id.slot,
            generation: id.generation,
        };
        self.node_mut(node).expect("resolved above").children.push(child);
        Ok(id)
    }

    /// Mint a capability to a *different* object `object` (a sub-object of
    /// what `cap` names, e.g. an open file of a volume) into the same table,
    /// as a child of `cap`, with `rights` (a subset of `cap`'s). Needs no
    /// GRANT: nothing leaves the table. Deleting or revoking `cap`'s
    /// ancestors deletes the child too, so access derived from a capability
    /// never outlives it. Kernel use: the service owning both objects decides
    /// that `object` really lies under `cap`'s object.
    pub fn derive_object(
        &mut self,
        table: &CapTable,
        cap: CapId,
        object: T,
        rights: Rights,
    ) -> Result<CapId, CapError> {
        let node = self.resolve(table, cap)?;
        let src = self.require(node, Rights::NONE)?;
        let excess = rights.without(src.rights);
        if excess != Rights::NONE {
            return Err(CapError::Amplification { excess });
        }
        let id = self.insert(table.id, Cap { object, rights, parent: Some(node), children: Vec::new() });
        let child = NodeRef {
            table: table.id.index,
            table_generation: table.id.generation,
            slot: id.slot,
            generation: id.generation,
        };
        self.node_mut(node).expect("resolved above").children.push(child);
        Ok(id)
    }

    /// Re-resolve a [`CapId::handle`] in `table`: the live capability in
    /// that slot, if its generation still matches.
    pub fn from_handle(&self, table: &CapTable, handle: u64) -> Result<CapId, CapError> {
        let (slot, generation) = ((handle >> 32) as u32, handle as u32);
        let t = self.table(table)?;
        let s = t.slots.get(slot as usize).ok_or(CapError::InvalidSlot)?;
        match &s.cap {
            Some(c) if s.generation == generation => Ok(CapId { table: table.id, slot, generation, rights: c.rights }),
            _ => Err(CapError::Stale),
        }
    }

    /// Delete everything derived from `cap` (any table, transitively); `cap`
    /// itself stays. Needs REVOKE. Returns capabilities removed.
    pub fn revoke(&mut self, table: &CapTable, cap: CapId) -> Result<usize, CapError> {
        let node = self.resolve(table, cap)?;
        self.require(node, Rights::REVOKE)?;
        Ok(self.remove_subtree(node, false))
    }

    /// Give up `cap`: delete it and everything derived from it. Needs no
    /// rights (you can always drop what you hold).
    pub fn delete(&mut self, table: &CapTable, cap: CapId) -> Result<usize, CapError> {
        let node = self.resolve(table, cap)?;
        Ok(self.remove_subtree(node, true))
    }

    /// Live capabilities in `table`.
    pub fn len(&self, table: &CapTable) -> usize {
        self.table(table).map_or(0, |t| t.slots.iter().filter(|s| s.cap.is_some()).count())
    }

    /// Whether `table` holds no capabilities.
    pub fn is_empty(&self, table: &CapTable) -> bool {
        self.len(table) == 0
    }

    /// Handles and objects of every capability in `table`.
    pub fn caps<'a>(&'a self, table: &'a CapTable) -> impl Iterator<Item = (CapId, &'a T)> + 'a {
        self.table(table).into_iter().flat_map(move |t| {
            t.slots.iter().enumerate().filter_map(move |(i, s)| {
                let c = s.cap.as_ref()?;
                Some((CapId { table: table.id, slot: i as u32, generation: s.generation, rights: c.rights }, &c.object))
            })
        })
    }

    /// Number of capabilities derived (transitively) from `cap`.
    pub fn descendants(&self, table: &CapTable, cap: CapId) -> Result<usize, CapError> {
        let node = self.resolve(table, cap)?;
        let mut pending = self.node(node).map(|c| c.children.clone()).unwrap_or_default();
        let mut n = 0;
        while let Some(r) = pending.pop() {
            if let Some(c) = self.node(r) {
                n += 1;
                pending.extend(c.children.iter().copied());
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RW: Rights = Rights::from_bits(Rights::READ.bits() | Rights::WRITE.bits());

    fn space() -> (CapSpace<&'static str>, CapTable, CapTable, CapTable) {
        let mut s = CapSpace::new();
        let (a, b, c) = (s.create_table(), s.create_table(), s.create_table());
        (s, a, b, c)
    }

    #[test]
    fn rights_display_and_algebra() {
        assert_eq!(std::format!("{}", Rights::ALL), "rwxgvsb");
        assert_eq!(std::format!("{}", Rights::READ | Rights::GRANT), "r--g---");
        assert!(Rights::ALL.contains(RW));
        assert_eq!((RW | Rights::GRANT).without(Rights::GRANT), RW);
        assert_eq!(Rights::from_bits(0xff), Rights::ALL);
    }

    #[test]
    fn derivation_attenuates_and_never_amplifies() {
        let (mut s, a, b, c) = space();
        let root = s.insert_original(&a, "file", RW | Rights::GRANT | Rights::REVOKE).unwrap();
        let ro = s.derive(&a, root, &b, Rights::READ | Rights::GRANT).unwrap();
        assert_eq!(ro.rights(), Rights::READ | Rights::GRANT);
        assert_eq!(s.lookup(&b, ro, Rights::READ), Ok(&"file"));
        assert_eq!(
            s.lookup(&b, ro, Rights::WRITE),
            Err(CapError::MissingRights { needed: Rights::WRITE, held: Rights::READ | Rights::GRANT })
        );
        // B cannot hand on more than it has...
        assert_eq!(s.derive(&b, ro, &c, RW), Err(CapError::Amplification { excess: Rights::WRITE }));
        // ...and C, without GRANT, cannot hand on anything.
        let leaf = s.derive(&b, ro, &c, Rights::READ).unwrap();
        assert!(matches!(s.derive(&c, leaf, &a, Rights::READ), Err(CapError::MissingRights { .. })));
        assert_eq!(s.descendants(&a, root), Ok(2));
    }

    #[test]
    fn handles_only_work_with_their_own_table() {
        let (mut s, a, b, _) = space();
        let cap = s.insert_original(&a, "x", Rights::ALL).unwrap();
        assert_eq!(s.lookup(&b, cap, Rights::NONE), Err(CapError::WrongTable), "no ambient use of A's handle");
        let mut other = CapSpace::<&str>::new();
        let t = other.create_table();
        assert_eq!(other.lookup(&t, cap, Rights::NONE), Err(CapError::WrongTable));
        assert_eq!(s.lookup(&t, cap, Rights::NONE), Err(CapError::WrongTable), "token from another space");
    }

    #[test]
    fn stale_generation_is_rejected_after_revoke_and_reuse() {
        let (mut s, a, b, _) = space();
        let root = s.insert_original(&a, "dev", Rights::ALL).unwrap();
        let child = s.derive(&a, root, &b, Rights::READ).unwrap();
        assert_eq!(s.revoke(&a, root), Ok(1));
        assert_eq!(s.lookup(&b, child, Rights::READ), Err(CapError::Stale), "use after revoke");
        // The slot is reused, but the old handle still fails.
        let fresh = s.insert_original(&b, "other", Rights::ALL).unwrap();
        assert_eq!(fresh.slot(), child.slot());
        assert_ne!(fresh.generation(), child.generation());
        assert_eq!(s.lookup(&b, child, Rights::NONE), Err(CapError::Stale));
        assert_eq!(s.lookup(&b, fresh, Rights::NONE), Ok(&"other"));
        // Deleting your own capability makes it stale too.
        assert_eq!(s.delete(&a, root), Ok(1));
        assert_eq!(s.lookup(&a, root, Rights::NONE), Err(CapError::Stale));
        assert_eq!(s.delete(&a, root), Err(CapError::Stale));
    }

    #[test]
    fn revocation_cascades_across_tables() {
        let (mut s, a, b, c) = space();
        let g = Rights::READ | Rights::GRANT;
        let root = s.insert_original(&a, "obj", Rights::ALL).unwrap();
        let in_b = s.derive(&a, root, &b, g).unwrap();
        let in_c = s.derive(&b, in_b, &c, g).unwrap();
        let back_in_a = s.derive(&c, in_c, &a, Rights::READ).unwrap();
        let sibling = s.derive(&a, root, &c, Rights::READ).unwrap();
        assert_eq!(s.descendants(&a, root), Ok(4));
        assert_eq!(s.revoke(&a, root), Ok(4));
        for (t, cap) in [(&b, in_b), (&c, in_c), (&a, back_in_a), (&c, sibling)] {
            assert_eq!(s.lookup(t, cap, Rights::NONE), Err(CapError::Stale));
        }
        assert_eq!(s.lookup(&a, root, Rights::READ), Ok(&"obj"), "revoke keeps the revoker's own capability");
        assert_eq!((s.len(&a), s.len(&b), s.len(&c)), (1, 0, 0));
    }

    #[test]
    fn revoke_needs_the_right_and_works_on_subtrees() {
        let (mut s, a, b, c) = space();
        let root = s.insert_original(&a, "obj", Rights::ALL).unwrap();
        let mid = s.derive(&a, root, &b, Rights::READ | Rights::GRANT).unwrap();
        let leaf = s.derive(&b, mid, &c, Rights::READ).unwrap();
        assert!(matches!(s.revoke(&b, mid), Err(CapError::MissingRights { .. })), "B has no REVOKE");
        // B can still give up its own capability; that takes C's with it.
        assert_eq!(s.delete(&b, mid), Ok(2));
        assert_eq!(s.lookup(&c, leaf, Rights::NONE), Err(CapError::Stale));
        assert_eq!(s.descendants(&a, root), Ok(0), "parent's child list cleaned up");
        assert_eq!(s.revoke(&a, root), Ok(0));
    }

    #[test]
    fn destroying_a_table_cascades_and_stales_its_id() {
        let (mut s, a, b, c) = space();
        let root = s.insert_original(&a, "obj", Rights::ALL).unwrap();
        let in_b = s.derive(&a, root, &b, Rights::READ | Rights::GRANT).unwrap();
        let in_c = s.derive(&b, in_b, &c, Rights::READ).unwrap();
        let b_id = b.id();
        assert_eq!(s.destroy_table(b), 2);
        assert_eq!(s.lookup(&c, in_c, Rights::NONE), Err(CapError::Stale));
        assert_eq!(s.descendants(&a, root), Ok(0));
        let reused = s.create_table();
        assert_eq!(reused.id().index, b_id.index);
        assert_ne!(reused.id(), b_id, "table generation bumped");
        assert_eq!(s.lookup(&reused, in_b, Rights::NONE), Err(CapError::WrongTable));
    }

    #[test]
    fn derived_sub_objects_attenuate_and_die_with_their_parent() {
        let (mut s, a, b, _) = space();
        let vol = s.insert_original(&a, "volume", Rights::ALL).unwrap();
        let ro_vol = s.derive(&a, vol, &b, Rights::READ | Rights::GRANT).unwrap();
        // b opens a file under its read-only volume capability.
        let file = s.derive_object(&b, ro_vol, "file", Rights::READ).unwrap();
        assert_eq!(s.lookup(&b, file, Rights::READ), Ok(&"file"));
        assert_eq!(
            s.derive_object(&b, ro_vol, "file", RW),
            Err(CapError::Amplification { excess: Rights::WRITE }),
            "a read-only volume cannot yield a writable file"
        );
        assert_eq!(s.derive_object(&a, ro_vol, "file", Rights::READ), Err(CapError::WrongTable));
        // Revoking the volume capability a derived from also kills b's file.
        assert_eq!(s.revoke(&a, vol), Ok(2));
        assert_eq!(s.lookup(&b, file, Rights::NONE), Err(CapError::Stale));
    }

    #[test]
    fn sub_objects_derived_across_tables_need_grant_attenuate_and_die_with_their_parent() {
        let (mut s, a, b, _) = space();
        let vol = s.insert_original(&a, "volume", Rights::ALL).unwrap();
        // a scopes b to one directory, read-only.
        let dir = s.derive_object_to(&a, vol, &b, "volume:/home/b", Rights::READ).unwrap();
        assert_eq!(s.lookup(&b, dir, Rights::READ), Ok(&"volume:/home/b"));
        assert!(matches!(s.lookup(&b, dir, Rights::WRITE), Err(CapError::MissingRights { .. })));
        // b cannot pass it on (no GRANT), nor widen it.
        assert!(s.derive_object_to(&b, dir, &a, "volume:/home", Rights::READ).is_err());
        let ro = s.derive(&a, vol, &b, Rights::READ).unwrap();
        assert!(s.derive_object_to(&b, ro, &a, "x", Rights::READ).is_err(), "GRANT needed");
        let g = s.derive(&a, vol, &b, Rights::READ | Rights::GRANT).unwrap();
        assert_eq!(
            s.derive_object_to(&b, g, &a, "x", RW),
            Err(CapError::Amplification { excess: Rights::WRITE }),
            "never more than the parent"
        );
        // Revoking the volume capability takes the scoped one with it.
        assert!(s.revoke(&a, vol).unwrap() >= 3);
        assert_eq!(s.lookup(&b, dir, Rights::NONE), Err(CapError::Stale));
    }

    #[test]
    fn handles_resolve_only_in_their_table_and_generation() {
        let (mut s, a, b, _) = space();
        let cap = s.insert_original(&a, "x", RW).unwrap();
        let h = cap.handle();
        assert_eq!(s.from_handle(&a, h), Ok(cap));
        assert_eq!(s.from_handle(&b, h), Err(CapError::InvalidSlot), "b has no such slot");
        let other = s.insert_original(&b, "y", Rights::READ).unwrap();
        assert_eq!(s.from_handle(&b, h).map(|c| c.rights()), Ok(Rights::READ), "same slot, b's own cap");
        assert_eq!(s.from_handle(&b, h), Ok(other));
        s.delete(&a, cap).unwrap();
        assert_eq!(s.from_handle(&a, h), Err(CapError::Stale), "stale after delete");
        let reused = s.insert_original(&a, "z", RW).unwrap();
        assert_eq!(reused.slot(), cap.slot());
        assert_eq!(s.from_handle(&a, h), Err(CapError::Stale), "old generation never resolves to the new cap");
    }

    #[test]
    fn exhausted_generations_retire_slots() {
        let (mut s, a, _, _) = space();
        let cap = s.insert_original(&a, "x", Rights::ALL).unwrap();
        s.tables[a.id.index as usize].slots[cap.slot as usize].generation = u32::MAX;
        let cap = CapId { generation: u32::MAX, ..cap };
        assert_eq!(s.delete(&a, cap), Ok(1));
        let next = s.insert_original(&a, "y", Rights::ALL).unwrap();
        assert_ne!(next.slot(), cap.slot(), "wrapped slot is never reused");
    }
}
