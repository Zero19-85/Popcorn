//! The Win32 handle table, mapped onto popcorn-cap.
//!
//! Every handle names a capability in the **process agent's** own table:
//! `Object::Win32(kind << 56 | object)`, minted as a child of the process's
//! capability for the backing service ([`Service`]: NT-sync for events,
//! semaphores and mutants, the volume for files, the GPU for lanes) with
//! rights derived from the NT access mask:
//!
//! | handle kind | READ | WRITE | EXECUTE |
//! |---|---|---|---|
//! | event / semaphore / mutant | `SYNCHRONIZE`, `QUERY_STATE` (wait, release a mutant) | `MODIFY_STATE` (set, reset, release) | - |
//! | file | `FILE_READ_DATA` | `FILE_WRITE_DATA`, `FILE_APPEND_DATA` | - |
//! | GPU lane | - | present | submit |
//!
//! `GENERIC_*` map to the obvious rights, `MAXIMUM_ALLOWED` to everything
//! the parent capability carries. A handle can never carry more than the
//! service capability it derives from (the mint is refused:
//! `STATUS_ACCESS_DENIED`), every operation re-checks its capability
//! (revoking the service capability, or anything above it, disables every
//! handle at once), and a duplicate is a sibling derived from the same
//! service capability with at most the source's rights, so closing one
//! handle never closes another.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use popcorn_agent::Object;
use popcorn_cap::{CapId, Rights};

use crate::env::{Env, Service};
use crate::nt::{access, status};

/// Most handles one process may hold.
pub const MAX_HANDLES: usize = 16_384;

/// What a handle names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Event (NT-sync).
    Event,
    /// Semaphore (NT-sync).
    Semaphore,
    /// Mutant (NT-sync).
    Mutant,
    /// Open PopcornFS file.
    File,
    /// GPU bypass lane.
    Lane,
}

impl Kind {
    /// Stable code (capability objects, checkpoint images).
    pub fn code(self) -> u8 {
        match self {
            Kind::Event => 1,
            Kind::Semaphore => 2,
            Kind::Mutant => 3,
            Kind::File => 4,
            Kind::Lane => 5,
        }
    }

    /// Inverse of [`code`](Self::code).
    pub fn from_code(c: u8) -> Option<Kind> {
        Some(match c {
            1 => Kind::Event,
            2 => Kind::Semaphore,
            3 => Kind::Mutant,
            4 => Kind::File,
            5 => Kind::Lane,
            _ => return None,
        })
    }

    /// The service whose capability backs it.
    pub fn service(self) -> Service {
        match self {
            Kind::Event | Kind::Semaphore | Kind::Mutant => Service::Sync,
            Kind::File => Service::Files,
            Kind::Lane => Service::Gpu,
        }
    }

    /// Whether it is an NT-sync object (waitable).
    pub fn is_sync(self) -> bool {
        matches!(self, Kind::Event | Kind::Semaphore | Kind::Mutant)
    }

    /// Rights an NT access mask asks for on this kind (`parent`: what the
    /// service capability carries, for `MAXIMUM_ALLOWED`).
    pub fn rights_for(self, mask: u32, parent: Rights) -> Rights {
        let all = mask & (access::GENERIC_ALL | access::MAXIMUM_ALLOWED) != 0;
        let mut r = Rights::NONE;
        match self {
            Kind::Event | Kind::Semaphore | Kind::Mutant => {
                if all || mask & (access::SYNCHRONIZE | access::QUERY_STATE | access::GENERIC_READ) != 0 {
                    r = r | Rights::READ;
                }
                if all || mask & (access::MODIFY_STATE | access::GENERIC_WRITE) != 0 {
                    r = r | Rights::WRITE;
                }
            }
            Kind::File => {
                if all || mask & (access::FILE_READ_DATA | access::GENERIC_READ) != 0 {
                    r = r | Rights::READ;
                }
                if all || mask & (access::FILE_WRITE_DATA | access::FILE_APPEND_DATA | access::GENERIC_WRITE) != 0 {
                    r = r | Rights::WRITE;
                }
            }
            Kind::Lane => r = Rights::WRITE | Rights::EXECUTE,
        }
        if mask & access::MAXIMUM_ALLOWED != 0 { r & parent } else { r }
    }

    fn object(self, obj: u64) -> Object {
        Object::Win32(u64::from(self.code()) << 56 | (obj & ((1 << 56) - 1)))
    }
}

/// One handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Its capability (in the process agent's table).
    pub cap: CapId,
    /// What it names.
    pub kind: Kind,
    /// The host object (NT-sync object id, open file id, lane id).
    pub obj: u64,
    /// Rights it carries.
    pub rights: Rights,
}

/// A process's handles.
#[derive(Debug, Default)]
pub struct HandleTable {
    entries: BTreeMap<u32, Entry>,
    next: u32,
}

impl HandleTable {
    /// Handles held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// No handles.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every handle (value order).
    pub fn iter(&self) -> impl Iterator<Item = (u32, &Entry)> {
        self.entries.iter().map(|(&h, e)| (h, e))
    }

    fn free_value(&mut self) -> Option<u32> {
        if self.entries.len() >= MAX_HANDLES {
            return None;
        }
        // Handle values are multiples of 4, never 0; reuse the lowest
        // free one after wrap-around.
        for _ in 0..=MAX_HANDLES {
            self.next = if self.next >= (MAX_HANDLES as u32) * 4 { 4 } else { self.next + 4 };
            if !self.entries.contains_key(&self.next) {
                return Some(self.next);
            }
        }
        None
    }

    /// Mint a capability for `obj` (a child of the process's `kind` service
    /// capability, with `rights`) and give it a handle value.
    pub fn insert<E: Env>(&mut self, env: &mut E, kind: Kind, obj: u64, rights: Rights) -> Result<u32, u32> {
        self.insert_at(env, None, kind, obj, rights)
    }

    /// [`insert`](Self::insert) at a chosen value (a restored checkpoint).
    pub fn insert_at<E: Env>(
        &mut self,
        env: &mut E,
        value: Option<u32>,
        kind: Kind,
        obj: u64,
        rights: Rights,
    ) -> Result<u32, u32> {
        let parent = env.service_cap(kind.service()).ok_or(status::ACCESS_DENIED)?;
        let h = match value {
            Some(v) if v != 0 && v % 4 == 0 && v <= (MAX_HANDLES as u32) * 4 && !self.entries.contains_key(&v) => v,
            Some(_) => return Err(status::INVALID_HANDLE),
            None => self.free_value().ok_or(status::INSUFFICIENT_RESOURCES)?,
        };
        let agent = env.agent();
        let cap = env
            .registry(|r| r.mint_derived(agent, parent, kind.object(obj), rights))
            .map_err(|_| status::ACCESS_DENIED)?;
        self.entries.insert(h, Entry { cap, kind, obj, rights });
        Ok(h)
    }

    /// The handle `h`, of one of `kinds`, whose capability still allows
    /// `needed`. A refusal by the capability is reported to the host
    /// ([`Env::denied`]).
    pub fn get<E: Env>(&self, env: &mut E, h: u64, kinds: &[Kind], needed: Rights) -> Result<Entry, u32> {
        let e = u32::try_from(h).ok().and_then(|v| self.entries.get(&v)).copied().ok_or(status::INVALID_HANDLE)?;
        if !kinds.contains(&e.kind) {
            return Err(status::OBJECT_TYPE_MISMATCH);
        }
        let agent = env.agent();
        let ok = env.registry(|r| r.lookup(agent, e.cap, needed)) == Ok(e.kind.object(e.obj));
        if !ok {
            env.denied(h, status::ACCESS_DENIED);
            return Err(status::ACCESS_DENIED);
        }
        Ok(e)
    }

    /// The entry behind `h` without any check (close, introspection).
    pub fn peek(&self, h: u64) -> Option<Entry> {
        u32::try_from(h).ok().and_then(|v| self.entries.get(&v)).copied()
    }

    /// Remove `h`: its capability is deleted; the caller releases the
    /// object.
    pub fn remove<E: Env>(&mut self, env: &mut E, h: u64) -> Option<Entry> {
        let e = self.entries.remove(&u32::try_from(h).ok()?)?;
        let agent = env.agent();
        let _ = env.registry(|r| r.delete(agent, e.cap));
        Some(e)
    }

    /// Take every entry out (process teardown or a restore): the caller
    /// deletes the capabilities (or lets them die with the agent) and
    /// releases the objects.
    pub fn drain(&mut self) -> Vec<(u32, Entry)> {
        core::mem::take(&mut self.entries).into_iter().collect()
    }
}
