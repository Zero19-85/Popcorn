//! The `snap.*` intents and the table of live checkpoints.
//!
//! * `snap.create { snap, pid, vol?, scope? }`: WRITE on the sender's
//!   `Object::Snap` capability. With a `scope` (an AetherionFS directory), `vol`
//!   must name an `Object::Volume` capability with EXECUTE (the snapshot
//!   right). The process is frozen, captured, sealed and thawed; the reply is
//!   the handle of a new `Object::Checkpoint(id)` capability minted into the
//!   sender's table as a child of `snap` (carrying its READ / WRITE /
//!   EXECUTE / GRANT), so revoking the service capability revokes every
//!   checkpoint taken through it.
//! * `snap.restore { ckpt, vol? }`: EXECUTE on the checkpoint. The image is
//!   verified first (`-EBADMSG` and `SnapTampered` if any byte changed);
//!   then the process is frozen and rewound: memory, threads, descriptors
//!   and, for a scoped checkpoint, the scope directory (which needs `vol`
//!   with WRITE | EXECUTE on the same volume, the rollback right). Reply 0.
//! * `snap.fork { ckpt }`: EXECUTE. A new process starts from the verified
//!   image (the volume is not touched). Reply: its pid.
//! * `snap.drop { ckpt }`: WRITE. The checkpoint, its pages and its volume
//!   snapshot are released and the capability deleted. Reply 0.
//!
//! Every outcome is audited in the sender's chain (`SnapCreated`,
//! `SnapRestored`, `SnapForked`, `SnapDropped`, `SnapDenied`,
//! `SnapTampered`). The freezing and copying is the kernel's; this module
//! decodes, authorizes and audits, and keeps the [`Table`].

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use dominion_bus::{Delivery, FieldType, Schema};
use ophanim_agent::{AgentId, AuditKind, Object, Registry};

use crate::image::{Checkpoint, Section};

/// Intent names.
pub const SNAP_CREATE: &str = "snap.create";
/// See [`SNAP_CREATE`].
pub const SNAP_RESTORE: &str = "snap.restore";
/// See [`SNAP_CREATE`].
pub const SNAP_FORK: &str = "snap.fork";
/// See [`SNAP_CREATE`].
pub const SNAP_DROP: &str = "snap.drop";

/// The schemas a snapshot service registers (in a `snap` namespace).
pub fn schemas() -> [Schema; 4] {
    let create = Schema::new(
        SNAP_CREATE,
        1,
        &[
            ("snap", FieldType::U64, true),
            ("pid", FieldType::U64, true),
            ("vol", FieldType::U64, false),
            ("scope", FieldType::Str { max: 255 }, false),
        ],
    )
    .expect("static schema");
    let restore = Schema::new(SNAP_RESTORE, 1, &[("ckpt", FieldType::U64, true), ("vol", FieldType::U64, false)])
        .expect("static schema");
    let fork = Schema::new(SNAP_FORK, 1, &[("ckpt", FieldType::U64, true)]).expect("static schema");
    let drop = Schema::new(SNAP_DROP, 1, &[("ckpt", FieldType::U64, true)]).expect("static schema");
    [create, restore, fork, drop]
}

/// The operation asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// `snap.create`.
    Create,
    /// `snap.restore`.
    Restore,
    /// `snap.fork`.
    Fork,
    /// `snap.drop`.
    Drop,
}

/// A decoded request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The operation.
    pub op: Op,
    /// Sender.
    pub client: AgentId,
    /// `snap` (create) or `ckpt` handle.
    pub handle: u64,
    /// Target process (create).
    pub pid: i32,
    /// Volume capability handle (0: none).
    pub vol: u64,
    /// Scope directory (create).
    pub scope: Option<String>,
}

const EINVAL: i64 = 22;
const EACCES: i64 = 13;

/// Read a delivered `snap.*` message.
pub fn decode(d: &Delivery<'_>) -> Result<Request, i64> {
    let m = &d.message;
    let op = match m.schema().name() {
        SNAP_CREATE => Op::Create,
        SNAP_RESTORE => Op::Restore,
        SNAP_FORK => Op::Fork,
        SNAP_DROP => Op::Drop,
        _ => return Err(-EINVAL),
    };
    let handle = if op == Op::Create { m.u64("snap") } else { m.u64("ckpt") }.ok_or(-EINVAL)?;
    let pid = match op {
        Op::Create => i32::try_from(m.u64("pid").ok_or(-EINVAL)?).map_err(|_| -EINVAL)?,
        _ => 0,
    };
    let scope = match m.str("scope") {
        Some(s) => {
            let mut b = alloc::vec![0u8; s.len()];
            s.copy_to(&mut b);
            let s = String::from_utf8(b).map_err(|_| -EINVAL)?;
            if !s.starts_with('/') {
                return Err(-EINVAL);
            }
            Some(s)
        }
        None => None,
    };
    Ok(Request { op, client: d.client, handle, pid, vol: m.u64("vol").unwrap_or(0), scope })
}

/// What [`authorize`] established.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    /// Create under service capability `parent`; `volume` (id) if a scope
    /// was asked and the volume capability allows snapshots.
    Create {
        /// The sender's `Object::Snap` capability.
        parent: CapId,
        /// Volume id.
        volume: Option<u64>,
    },
    /// Act on checkpoint `id` through `cap`; `volume` (id) if a volume
    /// capability with WRITE | EXECUTE came along.
    Checkpoint {
        /// Checkpoint id.
        id: u64,
        /// The sender's capability.
        cap: CapId,
        /// Volume id.
        volume: Option<u64>,
    },
}

fn denied(reg: &mut Registry, client: AgentId, id: u64, errno: i64) -> i64 {
    let _ = reg.record(client, AuditKind::SnapDenied, id, errno as u64);
    -errno
}

/// Check the sender's capabilities, or a negative errno (audited).
pub fn authorize(reg: &mut Registry, req: &Request) -> Result<Auth, i64> {
    let client = req.client;
    let cap = |reg: &Registry, handle: u64, needed: Rights| {
        let c = reg.resolve_handle(client, handle).ok()?;
        reg.lookup(client, c, needed).ok().map(|o| (c, o))
    };
    let volume = |reg: &Registry, needed: Rights| match req.vol {
        0 => Ok(None),
        h => match cap(reg, h, needed) {
            Some((_, Object::Volume(v))) => Ok(Some(v)),
            _ => Err(()),
        },
    };
    match req.op {
        Op::Create => {
            let Some((parent, Object::Snap(_))) = cap(reg, req.handle, Rights::WRITE) else {
                return Err(denied(reg, client, 0, EACCES));
            };
            let Ok(volume) = volume(reg, Rights::EXECUTE) else {
                return Err(denied(reg, client, 0, EACCES));
            };
            if req.scope.is_some() && volume.is_none() {
                return Err(denied(reg, client, 0, EACCES));
            }
            Ok(Auth::Create { parent, volume })
        }
        Op::Restore | Op::Fork | Op::Drop => {
            let needed = if req.op == Op::Drop { Rights::WRITE } else { Rights::EXECUTE };
            let Some((c, Object::Checkpoint(id))) = cap(reg, req.handle, needed) else {
                return Err(denied(reg, client, 0, EACCES));
            };
            let Ok(volume) = volume(reg, Rights::WRITE | Rights::EXECUTE) else {
                return Err(denied(reg, client, id, EACCES));
            };
            Ok(Auth::Checkpoint { id, cap: c, volume })
        }
    }
}

/// Mint the sender's capability for new checkpoint `id` and audit the
/// creation. `Err` if it cannot be minted (the caller drops the checkpoint).
pub fn finish_create(reg: &mut Registry, client: AgentId, parent: CapId, id: u64, pid: i32) -> Result<i64, i64> {
    let rights = parent.rights() & (Rights::READ | Rights::WRITE | Rights::EXECUTE | Rights::GRANT);
    match reg.mint_derived(client, parent, Object::Checkpoint(id), rights) {
        Ok(cap) => {
            let _ = reg.record(client, AuditKind::SnapCreated, id, pid as u64);
            Ok(cap.handle() as i64)
        }
        Err(_) => Err(denied(reg, client, id, EACCES)),
    }
}

/// Why an operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    /// Positive errno.
    pub errno: i64,
    /// The image failed verification in this section.
    pub tampered: Option<Section>,
}

impl Failure {
    /// A plain refusal.
    pub fn errno(errno: i64) -> Self {
        Self { errno, tampered: None }
    }
}

/// Record the outcome of a restore / fork / drop of checkpoint `id`
/// (`value`: the pid restored or forked). Returns the reply.
pub fn audit(reg: &mut Registry, req: &Request, id: u64, r: Result<i32, Failure>) -> i64 {
    let c = req.client;
    match (req.op, r) {
        (Op::Restore, Ok(pid)) => {
            let _ = reg.record(c, AuditKind::SnapRestored, id, pid as u64);
            0
        }
        (Op::Fork, Ok(pid)) => {
            let _ = reg.record(c, AuditKind::SnapForked, id, pid as u64);
            i64::from(pid)
        }
        (Op::Drop, Ok(_)) => {
            let _ = reg.record(c, AuditKind::SnapDropped, id, 0);
            0
        }
        (Op::Create, Ok(pid)) => {
            let _ = reg.record(c, AuditKind::SnapCreated, id, pid as u64);
            0
        }
        (_, Err(Failure { errno, tampered: Some(s) })) => {
            let _ = reg.record(c, AuditKind::SnapTampered, id, s.code());
            -errno
        }
        (_, Err(f)) => denied(reg, c, id, f.errno),
    }
}

/// A live checkpoint with its owner.
#[derive(Debug)]
pub struct Entry<P> {
    /// The image.
    pub cp: Checkpoint<P>,
    /// The agent that created it.
    pub owner: AgentId,
    /// Its original capability (in the owner's table).
    pub cap: CapId,
    /// Bytes charged to the owner's `MemoryBytes` budget.
    pub charged: u64,
}

/// Every live checkpoint.
#[derive(Debug)]
pub struct Table<P> {
    entries: BTreeMap<u64, Entry<P>>,
    next: u64,
}

impl<P> Default for Table<P> {
    fn default() -> Self {
        Self { entries: BTreeMap::new(), next: 1 }
    }
}

impl<P> Table<P> {
    /// A fresh checkpoint id.
    pub fn next_id(&mut self) -> u64 {
        self.next += 1;
        self.next - 1
    }

    /// Add a checkpoint.
    pub fn insert(&mut self, e: Entry<P>) {
        self.entries.insert(e.cp.meta.id, e);
    }

    /// Checkpoint `id`.
    pub fn get(&self, id: u64) -> Option<&Entry<P>> {
        self.entries.get(&id)
    }

    /// Checkpoint `id`, mutably.
    pub fn get_mut(&mut self, id: u64) -> Option<&mut Entry<P>> {
        self.entries.get_mut(&id)
    }

    /// Take checkpoint `id` out.
    pub fn remove(&mut self, id: u64) -> Option<Entry<P>> {
        self.entries.remove(&id)
    }

    /// Live checkpoints.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// None live.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Page bytes held by all of them.
    pub fn page_bytes(&self) -> u64 {
        self.entries.values().map(|e| e.cp.page_bytes()).sum()
    }

    /// Take out checkpoints whose capability is gone (revoked, deleted or
    /// the owner exited); the caller releases them.
    pub fn sweep(&mut self, reg: &Registry) -> Vec<Entry<P>> {
        let dead: Vec<u64> = self
            .entries
            .iter()
            .filter(|(id, e)| reg.lookup(e.owner, e.cap, Rights::NONE) != Ok(Object::Checkpoint(**id)))
            .map(|(&id, _)| id)
            .collect();
        dead.into_iter().filter_map(|id| self.entries.remove(&id)).collect()
    }
}
