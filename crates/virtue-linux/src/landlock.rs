//! Landlock (ABI 1-3, filesystem rules) over directory-scoped volume
//! capabilities (issue #32).
//!
//! A process normally holds one capability on the whole AetherionFS volume.
//! Restricting itself (`landlock_restrict_self`, or `PR_AETHERION_CAPS`
//! `RESTRICT_DIRS`) replaces it with **directory scopes**: one
//! `Object::VolumeDir { volume, dir }` capability per directory (or file)
//! of the result, each derived from the personality's volume capability
//! with READ and/or WRITE. AetherionFS checks every use *by object* along
//! the canonical path (after every symbolic link was followed), so a scope
//! follows its directory when it is renamed and no link leads out of it;
//! the personality only picks which scope to present (the deepest one whose
//! path contains the target, [`pick`]).
//!
//! Landlock's access bits fold into the two volume rights:
//!
//! * READ = `EXECUTE | READ_FILE | READ_DIR`. A rule grants READ when it
//!   grants every *handled* one of `READ_FILE` and (on a directory)
//!   `READ_DIR`; only when neither is handled does `EXECUTE` decide.
//!   Executing follows reading.
//! * WRITE = every other bit (`WRITE_FILE`, `REMOVE_*`, `MAKE_*`, `REFER`,
//!   `TRUNCATE`). A rule grants WRITE when it grants every handled one that
//!   applies to its kind (a file: `WRITE_FILE`, `TRUNCATE`).
//!
//! So a partial grant inside one class is no grant: narrower than Linux,
//! never wider. A class no bit of which the ruleset handles is allowed
//! everywhere. Layers only narrow: a path's rights are the intersection,
//! over every layer, of the union of the rights of the layer's rules on the
//! path and its ancestors (Landlock's semantics). Renames and links between
//! two different scopes fail with `EXDEV` (as Landlock without `REFER`).
//!
//! What it does not do (documented deviations):
//! * the restriction is process-wide (Linux: the calling thread and its
//!   future children; a process's threads share one capability table);
//! * `/proc`, `/sys` and `/dev` keep their own capabilities (not scoped);
//! * descriptors opened before keep their access, and so do open files
//!   when a scope is revoked later (Landlock checks at open too);
//! * path lookups and `stat` are allowed anywhere (Landlock does not
//!   restrict them either);
//! * an `O_PATH` open needs READ in scope like any open;
//! * no network rules (ABI 4) and no `IOCTL_DEV` (ABI 5): a ruleset handling
//!   either is `EINVAL`.
//!
//! `landlock_restrict_self` does not require `no_new_privs` (issue #39):
//! every process is uid 0 with the capabilities Linux gives root, and
//! Linux lets a `CAP_SYS_ADMIN` holder restrict itself without the flag.
//! Programs set it first anyway (`prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`,
//! the `landlock` crate's default), and that call answers as on Linux.
//!
//! A restricted process cannot be checkpointed (`narrowed`).

use alloc::string::String;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};

use crate::errno::*;
use crate::files::o;
use crate::linux::{Host, Id, Linux, Obj, Ret, SysResult};
use crate::mm::UserSpace;

/// System call numbers.
pub mod call {
    pub const CREATE_RULESET: u64 = 444;
    pub const ADD_RULE: u64 = 445;
    pub const RESTRICT_SELF: u64 = 446;
}

/// The Landlock ABI version reported.
pub const ABI: i64 = 3;
/// `LANDLOCK_CREATE_RULESET_VERSION`.
const CREATE_RULESET_VERSION: u64 = 1;
/// `LANDLOCK_RULE_PATH_BENEATH`.
const RULE_PATH_BENEATH: u64 = 1;
/// Landlock's limit on stacked rulesets.
pub const MAX_LAYERS: u8 = 16;
/// Scopes one process may hold (rules of all layers together).
pub const MAX_SCOPES: usize = 64;

/// `LANDLOCK_ACCESS_FS_*`.
pub mod access {
    pub const EXECUTE: u64 = 1 << 0;
    pub const WRITE_FILE: u64 = 1 << 1;
    pub const READ_FILE: u64 = 1 << 2;
    pub const READ_DIR: u64 = 1 << 3;
    pub const REMOVE_DIR: u64 = 1 << 4;
    pub const REMOVE_FILE: u64 = 1 << 5;
    pub const MAKE_CHAR: u64 = 1 << 6;
    pub const MAKE_DIR: u64 = 1 << 7;
    pub const MAKE_REG: u64 = 1 << 8;
    pub const MAKE_SOCK: u64 = 1 << 9;
    pub const MAKE_FIFO: u64 = 1 << 10;
    pub const MAKE_BLOCK: u64 = 1 << 11;
    pub const MAKE_SYM: u64 = 1 << 12;
    pub const REFER: u64 = 1 << 13;
    pub const TRUNCATE: u64 = 1 << 14;
    /// Every bit of ABI 3.
    pub const ALL: u64 = (1 << 15) - 1;
    /// What a rule on a file (not a directory) may grant.
    pub const FILE: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE;
    /// The bits that fold into READ.
    pub const READ_CLASS: u64 = EXECUTE | READ_FILE | READ_DIR;
    /// The bits that fold into WRITE.
    pub const WRITE_CLASS: u64 = ALL & !READ_CLASS;
}

/// A ruleset being built (a `landlock_create_ruleset` descriptor).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ruleset {
    /// `handled_access_fs`.
    pub handled: u64,
    /// Rules added so far, already folded into volume rights.
    pub rules: Vec<Entry>,
}

/// A path with volume rights: a rule, a layer's entry or a process scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Canonical volume path.
    pub path: String,
    /// Its AetherionFS object.
    pub obj: u64,
    pub rights: Rights,
}

/// One of a restricted process's directory scopes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirScope {
    pub path: String,
    pub obj: u64,
    /// Its `Object::VolumeDir` capability (in the process's table).
    pub cap: CapId,
    pub rights: Rights,
}

/// Whether `anc` is `p` or one of its ancestors (canonical paths).
pub fn contains(anc: &str, p: &str) -> bool {
    anc == "/" || p == anc || (p.starts_with(anc) && p.as_bytes().get(anc.len()) == Some(&b'/'))
}

/// The directory part of a canonical path.
pub fn parent(p: &str) -> &str {
    match p.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &p[..i],
    }
}

/// The classes no bit of `handled` names: allowed everywhere.
fn unhandled(handled: u64) -> Rights {
    let mut r = Rights::NONE;
    if handled & access::READ_CLASS == 0 {
        r = r | Rights::READ;
    }
    if handled & access::WRITE_CLASS == 0 {
        r = r | Rights::WRITE;
    }
    r
}

/// The volume rights a rule granting `allowed` gives under `handled`
/// (handled classes only).
pub fn fold(handled: u64, allowed: u64, dir: bool) -> Rights {
    let mut r = Rights::NONE;
    let read_bits = if dir { access::READ_FILE | access::READ_DIR } else { access::READ_FILE };
    let mut need = handled & read_bits;
    if need == 0 {
        need = handled & access::EXECUTE;
    }
    if need != 0 && allowed & need == need {
        r = r | Rights::READ;
    }
    let scope = if dir { access::ALL } else { access::FILE };
    let need = handled & access::WRITE_CLASS & scope;
    if need != 0 && allowed & need == need {
        r = r | Rights::WRITE;
    }
    r
}

/// The rights `set` gives `path`: the union over its entries on the path
/// and its ancestors.
fn effective(set: &[Entry], path: &str) -> Rights {
    set.iter().filter(|e| contains(&e.path, path)).fold(Rights::NONE, |a, e| a | e.rights)
}

/// Merge entries of one path, then drop what an ancestor already gives
/// (and what gives nothing); never empty: the root with no rights stays.
pub(crate) fn normalize(mut set: Vec<Entry>) -> Vec<Entry> {
    set.sort_by(|a, b| a.path.cmp(&b.path));
    let mut merged: Vec<Entry> = Vec::new();
    for e in set {
        match merged.last_mut() {
            Some(last) if last.path == e.path => last.rights = last.rights | e.rights,
            _ => merged.push(e),
        }
    }
    let closed: Vec<Entry> =
        merged.iter().map(|e| Entry { rights: effective(&merged, &e.path), ..e.clone() }).collect();
    let mut out: Vec<Entry> = Vec::new();
    for e in &closed {
        let above = closed
            .iter()
            .filter(|a| a.path != e.path && contains(&a.path, &e.path))
            .fold(Rights::NONE, |acc, a| acc | a.rights);
        if e.rights != above {
            out.push(e.clone());
        }
    }
    if out.is_empty() {
        out.push(Entry { path: String::from("/"), obj: cherub_fs::ROOT_OBJECT, rights: Rights::NONE });
    }
    out
}

/// The layer a ruleset makes: its rules plus, everywhere, the classes it
/// does not handle.
pub fn layer(rs: &Ruleset) -> Vec<Entry> {
    let free = unhandled(rs.handled);
    let mut set: Vec<Entry> = rs.rules.iter().map(|e| Entry { rights: e.rights | free, ..e.clone() }).collect();
    set.push(Entry { path: String::from("/"), obj: cherub_fs::ROOT_OBJECT, rights: free });
    normalize(set)
}

/// What a process with scopes `cur` holds once layer `new` is added: every
/// path gets the intersection of what each gives it.
pub fn intersect(cur: &[Entry], new: &[Entry]) -> Vec<Entry> {
    let mut set = Vec::new();
    for e in cur.iter().chain(new) {
        let rights = effective(cur, &e.path) & effective(new, &e.path);
        set.push(Entry { rights, ..e.clone() });
    }
    normalize(set)
}

/// The scope to present for `target` needing `needed`: the deepest one
/// whose path contains it (it holds the most rights there).
pub fn pick(scopes: &[DirScope], target: &str, needed: Rights) -> Option<CapId> {
    scopes
        .iter()
        .filter(|s| contains(&s.path, target))
        .max_by_key(|s| s.path.len())
        .filter(|s| s.rights.contains(needed))
        .map(|s| s.cap)
}

/// The scopes of a process as entries (an unscoped one: the root with
/// `rights` and, when `/data` is served, `/data` with `data`, the rights of
/// its `/data` capability).
pub fn entries_of(scopes: &[DirScope], rights: Rights, data: Option<Rights>) -> Vec<Entry> {
    if scopes.is_empty() {
        let rw = Rights::READ | Rights::WRITE;
        let mut v = alloc::vec![Entry { path: String::from("/"), obj: cherub_fs::ROOT_OBJECT, rights: rights & rw }];
        if let Some(d) = data {
            let obj = crate::jobs::DATA_OBJ | cherub_fs::ROOT_OBJECT;
            v.push(Entry { path: String::from(crate::jobs::DATA), obj, rights: d & rw });
        }
        return v;
    }
    scopes.iter().map(|s| Entry { path: s.path.clone(), obj: s.obj, rights: s.rights }).collect()
}

impl<S: UserSpace> Linux<S> {
    /// Process `p`'s scopes as entries ([`entries_of`]).
    pub(crate) fn scope_entries(&self, p: &crate::linux::Proc) -> Vec<Entry> {
        let data = self.cfg.data.map(|_| p.data.map_or(Rights::NONE, |c| c.rights()));
        entries_of(&p.scopes, p.rights, data)
    }

    /// `landlock_create_ruleset(attr, size, flags)`.
    pub(crate) fn landlock_create_ruleset<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        attr: u64,
        size: u64,
        flags: u64,
    ) -> SysResult {
        if flags == CREATE_RULESET_VERSION {
            return if attr == 0 && size == 0 { Ok(Ret::Val(ABI)) } else { Err(EINVAL) };
        }
        if flags != 0 {
            return Err(EINVAL);
        }
        if attr == 0 {
            return Err(EFAULT);
        }
        if size < 8 {
            return Err(EINVAL);
        }
        if size > 4096 {
            return Err(E2BIG);
        }
        let mut b = alloc::vec![0u8; size as usize];
        self.mm(tid)?.copy_in(attr, &mut b)?;
        // Fields after `handled_access_fs` (network, scopes: ABI 4+) must be
        // zero, as a kernel of ABI 3 checks an attribute larger than its own.
        if b[8..].iter().any(|&x| x != 0) {
            return Err(E2BIG);
        }
        let handled = u64::from_le_bytes(b[..8].try_into().expect("8 bytes"));
        if handled & !access::ALL != 0 {
            return Err(EINVAL);
        }
        if handled == 0 {
            return Err(ENOMSG);
        }
        let file = self.new_file(Obj::Ruleset(Ruleset { handled, rules: Vec::new() }), o::RDWR);
        let fd = self.install_new(host, pid, file, true)?;
        Ok(Ret::Val(i64::from(fd)))
    }

    fn ruleset_of(&self, pid: Id, fd: i32) -> Result<u64, Errno> {
        let id = self.fd(pid, fd)?;
        match self.files.get(&id).map(|f| &f.obj) {
            Some(Obj::Ruleset(_)) => Ok(id),
            _ => Err(EBADFD),
        }
    }

    /// `landlock_add_rule(ruleset_fd, rule_type, rule_attr, flags)`.
    pub(crate) fn landlock_add_rule(&mut self, tid: Id, pid: Id, a: [u64; 6]) -> SysResult {
        if a[3] != 0 {
            return Err(EINVAL);
        }
        let id = self.ruleset_of(pid, a[0] as i32)?;
        if a[1] != RULE_PATH_BENEATH {
            return Err(EINVAL);
        }
        // struct landlock_path_beneath_attr { u64 allowed_access; s32 parent_fd } (packed).
        let mut b = [0u8; 12];
        self.mm(tid)?.copy_in(a[2], &mut b)?;
        let allowed = u64::from_le_bytes(b[..8].try_into().expect("8 bytes"));
        let parent_fd = i32::from_le_bytes(b[8..].try_into().expect("4 bytes"));
        let Some(Obj::Ruleset(rs)) = self.files.get(&id).map(|f| &f.obj) else { return Err(EBADFD) };
        let handled = rs.handled;
        if allowed == 0 {
            return Err(ENOMSG);
        }
        if allowed & !handled != 0 {
            return Err(EINVAL);
        }
        let entry = match &self.file(pid, parent_fd)?.obj {
            Obj::Vol { dir, obj, path, .. } => {
                if !dir && allowed & !access::FILE != 0 {
                    return Err(EINVAL);
                }
                Some(Entry { path: path.clone(), obj: *obj, rights: fold(handled, allowed, *dir) })
            }
            // `/proc`, `/sys`, `/dev` and anonymous objects are not scoped:
            // their rule is accepted and changes nothing.
            _ => None,
        };
        if let (Some(e), Some(Obj::Ruleset(rs))) = (entry, self.files.get_mut(&id).map(|f| &mut f.obj)) {
            if rs.rules.len() >= MAX_SCOPES {
                return Err(E2BIG);
            }
            rs.rules.push(e);
        }
        Ok(Ret::Val(0))
    }

    /// `landlock_restrict_self(ruleset_fd, flags)`.
    pub(crate) fn landlock_restrict_self<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        a: [u64; 6],
    ) -> SysResult {
        if a[1] != 0 {
            return Err(EINVAL);
        }
        let id = self.ruleset_of(pid, a[0] as i32)?;
        let Some(Obj::Ruleset(rs)) = self.files.get(&id).map(|f| &f.obj) else { return Err(EBADFD) };
        let new = layer(rs);
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        if p.layers >= MAX_LAYERS {
            return Err(E2BIG);
        }
        let next = intersect(&self.scope_entries(p), &new);
        self.set_scopes(host, pid, &next)?;
        let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
        p.layers += 1;
        Ok(Ret::Val(0))
    }

    /// Replace process `pid`'s volume capability (or scopes) with one
    /// `Object::VolumeDir` scope per entry, derived from the personality's.
    /// A failure leaves it with no volume capability.
    pub(crate) fn set_scopes<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, set: &[Entry]) -> Result<(), Errno> {
        if set.len() > MAX_SCOPES {
            return Err(E2BIG);
        }
        let cfg = self.cfg;
        let vol = cfg.vol.ok_or(EACCES)?;
        // `/data` is a volume of its own: it always gets a scope of its own
        // (what the layers give it), so the deepest scope containing a path
        // is one of the path's volume.
        let mut set = set.to_vec();
        if cfg.data.is_some() && !set.iter().any(|e| e.path == crate::jobs::DATA) {
            let rights = effective(&set, crate::jobs::DATA);
            let obj = crate::jobs::DATA_OBJ | cherub_fs::ROOT_OBJECT;
            set.push(Entry { path: String::from(crate::jobs::DATA), obj, rights });
        }
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, old_vol, old_data, old) = (p.agent, p.vol, p.data, p.scopes.clone());
        let scopes = host.registry(|r| {
            let mut out: Vec<DirScope> = Vec::new();
            let mut failed = false;
            for e in &set {
                // A scope of `/data` derives from the personality's `/data`
                // capability, with the object in that volume's numbering.
                let data = cfg.data.is_some() && crate::jobs::data_rel(&e.path).is_some();
                let (from, obj) = if data { (cfg.data, e.obj & !crate::jobs::DATA_OBJ) } else { (Some(vol), e.obj) };
                match from.map(|from| r.derive_scope(cfg.agent, from, agent, obj, e.rights)) {
                    Some(Ok(cap)) => out.push(DirScope { path: e.path.clone(), obj: e.obj, cap, rights: e.rights }),
                    _ => failed = true,
                }
            }
            if failed {
                for s in core::mem::take(&mut out) {
                    let _ = r.delete(agent, s.cap);
                }
            }
            match (old.is_empty(), old_vol) {
                (true, old_vol) => {
                    for c in [old_vol, old_data].into_iter().flatten() {
                        let _ = r.delete(agent, c);
                    }
                }
                _ => {
                    for s in &old {
                        let _ = r.delete(agent, s.cap);
                    }
                }
            }
            (!failed).then_some(out)
        });
        // Fails closed: without its scopes the process keeps no volume
        // capability at all.
        let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
        p.narrowed = true;
        p.data = None;
        let Some(scopes) = scopes else {
            p.vol = None;
            p.scopes = Vec::new();
            return Err(EACCES);
        };
        p.vol = scopes.iter().find(|s| crate::jobs::data_rel(&s.path).is_none()).map(|s| s.cap);
        p.scopes = scopes;
        Ok(())
    }
}
