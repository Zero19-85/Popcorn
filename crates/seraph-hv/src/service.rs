//! The `hv.*` intents and the table of live VMs.
//!
//! * `hv.create { hv, code, data_pages, data?, backend?, dev? }`: WRITE on
//!   the sender's `Object::Hypervisor` capability. Guest code (r-x) is
//!   loaded at [`crate::CODE_GPA`], `data_pages` of rw- data at
//!   [`crate::DATA_GPA`] (the first bytes from `data`); the guest RAM is
//!   charged to the sender's `MemoryBytes` budget. `backend` 1 forces the
//!   emulated vCPU (0: hardware when available). `dev` names an
//!   `Object::PciDevice` capability with WRITE: that function is handed to
//!   the guest behind its own IOMMU domain (refused without an enforcing
//!   IOMMU, or if it is already assigned). The reply is the handle of a new
//!   `Object::Vm(id)` capability minted as a child of `hv` (carrying its
//!   READ / WRITE / EXECUTE / GRANT): revoking the hypervisor capability
//!   destroys every VM created through it.
//! * `hv.run { vm, exits? }`: EXECUTE on the VM. Runs the vCPU for at most
//!   `exits` exits (default [`DEFAULT_EXITS`]). Reply: the guest's `EXIT`
//!   code (0 for `HLT`), `-EAGAIN` if the budget ran out first, `-EFAULT` if
//!   the guest faulted or tried a forbidden access (audited `HvFault` with
//!   the exit code; the VM stays stopped).
//! * `hv.destroy { vm }`: WRITE on the VM. The device is taken back (bus
//!   mastering off, detached, IOTLB invalidated), the memory freed and the
//!   budget refunded; the capability is deleted. Reply 0.
//!
//! Every outcome is audited in the sender's chain (`HvCreated`, `HvFault`,
//! `HvDestroyed`, `HvAssigned`, `HvDmaBlocked`, `HvDenied`). The guest
//! memory, backends and devices are the kernel's; this module decodes,
//! authorizes and audits, and keeps the [`Table`].

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use dominion_bus::{Delivery, FieldType, Schema};
use ophanim_agent::{AgentId, AuditKind, Object, Registry};

use crate::vm::Outcome;
use crate::{MAX_CODE_BYTES, MAX_DATA_PAGES};

/// Intent names.
pub const HV_CREATE: &str = "hv.create";
/// See [`HV_CREATE`].
pub const HV_RUN: &str = "hv.run";
/// See [`HV_CREATE`].
pub const HV_DESTROY: &str = "hv.destroy";
/// Exits one `hv.run` allows by default.
pub const DEFAULT_EXITS: u64 = 100_000;
/// Most exits one `hv.run` may ask for.
pub const MAX_EXITS: u64 = 10_000_000;

/// The schemas a hypervisor service registers (in an `hv` namespace).
pub fn schemas() -> [Schema; 3] {
    let create = Schema::new(
        HV_CREATE,
        1,
        &[
            ("hv", FieldType::U64, true),
            ("code", FieldType::Bytes { max: MAX_CODE_BYTES as u16 }, true),
            ("data_pages", FieldType::U64, true),
            ("data", FieldType::Bytes { max: 4096 }, false),
            ("backend", FieldType::U64, false),
            ("dev", FieldType::U64, false),
        ],
    )
    .expect("static schema");
    let run = Schema::new(HV_RUN, 1, &[("vm", FieldType::U64, true), ("exits", FieldType::U64, false)])
        .expect("static schema");
    let destroy = Schema::new(HV_DESTROY, 1, &[("vm", FieldType::U64, true)]).expect("static schema");
    [create, run, destroy]
}

/// Which vCPU backend a VM asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Hardware virtualization when the CPU offers it, else emulated.
    Auto,
    /// The deterministic interpreter.
    Emulated,
}

/// A decoded request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// `hv.create`.
    Create {
        /// Sender.
        client: AgentId,
        /// Hypervisor capability handle.
        hv: u64,
        /// Guest code.
        code: Vec<u8>,
        /// Data pages.
        data_pages: u64,
        /// Initial data.
        data: Vec<u8>,
        /// Backend.
        backend: Choice,
        /// PCI device capability handle (0: none).
        dev: u64,
    },
    /// `hv.run`.
    Run {
        /// Sender.
        client: AgentId,
        /// VM capability handle.
        vm: u64,
        /// Exit budget.
        exits: u64,
    },
    /// `hv.destroy`.
    Destroy {
        /// Sender.
        client: AgentId,
        /// VM capability handle.
        vm: u64,
    },
}

impl Request {
    /// Sender.
    pub fn client(&self) -> AgentId {
        match self {
            Request::Create { client, .. } | Request::Run { client, .. } | Request::Destroy { client, .. } => *client,
        }
    }
}

const EINVAL: i64 = 22;
const EACCES: i64 = 13;
/// `hv.run`: budget exhausted.
pub const EAGAIN: i64 = 11;
/// `hv.run`: the guest faulted.
pub const EFAULT: i64 = 14;

fn blob(b: dominion_bus::Blob<'_>) -> Vec<u8> {
    let mut v = alloc::vec![0u8; b.len()];
    b.copy_to(&mut v);
    v
}

/// Read a delivered `hv.*` message.
pub fn decode(d: &Delivery<'_>) -> Result<Request, i64> {
    let m = &d.message;
    let client = d.client;
    match m.schema().name() {
        HV_CREATE => {
            let code = blob(m.bytes("code").ok_or(-EINVAL)?);
            let data_pages = m.u64("data_pages").ok_or(-EINVAL)?;
            let data = m.bytes("data").map(blob).unwrap_or_default();
            if code.is_empty() || !(1..=MAX_DATA_PAGES).contains(&data_pages) || data.len() as u64 > data_pages * 4096 {
                return Err(-EINVAL);
            }
            let backend = match m.u64("backend").unwrap_or(0) {
                0 => Choice::Auto,
                1 => Choice::Emulated,
                _ => return Err(-EINVAL),
            };
            Ok(Request::Create {
                client,
                hv: m.u64("hv").ok_or(-EINVAL)?,
                code,
                data_pages,
                data,
                backend,
                dev: m.u64("dev").unwrap_or(0),
            })
        }
        HV_RUN => {
            let exits = m.u64("exits").unwrap_or(DEFAULT_EXITS);
            if !(1..=MAX_EXITS).contains(&exits) {
                return Err(-EINVAL);
            }
            Ok(Request::Run { client, vm: m.u64("vm").ok_or(-EINVAL)?, exits })
        }
        HV_DESTROY => Ok(Request::Destroy { client, vm: m.u64("vm").ok_or(-EINVAL)? }),
        _ => Err(-EINVAL),
    }
}

/// What [`authorize`] established.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    /// Create under hypervisor capability `parent`, with PCI function
    /// `device` (requester ID) if one was named.
    Create {
        /// The sender's `Object::Hypervisor` capability.
        parent: CapId,
        /// Device to pass through.
        device: Option<u16>,
    },
    /// Act on VM `id` through `cap`.
    Vm {
        /// VM id.
        id: u64,
        /// The sender's capability.
        cap: CapId,
    },
}

/// Audit a refusal; the negative errno.
pub fn denied(reg: &mut Registry, client: AgentId, vm: u64, errno: i64) -> i64 {
    let _ = reg.record(client, AuditKind::HvDenied, vm, errno as u64);
    -errno
}

/// Check the sender's capabilities, or a negative errno (audited).
pub fn authorize(reg: &mut Registry, req: &Request) -> Result<Auth, i64> {
    let client = req.client();
    let cap = |reg: &Registry, handle: u64, needed: Rights| {
        let c = reg.resolve_handle(client, handle).ok()?;
        reg.lookup(client, c, needed).ok().map(|o| (c, o))
    };
    match req {
        Request::Create { hv, dev, .. } => {
            let Some((parent, Object::Hypervisor(_))) = cap(reg, *hv, Rights::WRITE) else {
                return Err(denied(reg, client, 0, EACCES));
            };
            let device = match *dev {
                0 => None,
                h => match cap(reg, h, Rights::WRITE) {
                    Some((_, Object::PciDevice(bdf))) => Some(bdf as u16),
                    _ => return Err(denied(reg, client, 0, EACCES)),
                },
            };
            Ok(Auth::Create { parent, device })
        }
        Request::Run { vm, .. } | Request::Destroy { vm, .. } => {
            let needed = if matches!(req, Request::Run { .. }) { Rights::EXECUTE } else { Rights::WRITE };
            match cap(reg, *vm, needed) {
                Some((c, Object::Vm(id))) => Ok(Auth::Vm { id, cap: c }),
                _ => Err(denied(reg, client, 0, EACCES)),
            }
        }
    }
}

/// Charge `bytes` of guest RAM to the sender (`-ENOMEM`, audited, if the
/// budget refuses).
pub fn charge(reg: &mut Registry, client: AgentId, bytes: u64) -> Result<(), i64> {
    reg.charge(client, ophanim_agent::Resource::MemoryBytes, bytes).map_err(|_| denied(reg, client, 0, 12))
}

/// Mint the sender's capability for new VM `id`, audit the creation (and
/// the assignment). `Err` if it cannot be minted (the caller destroys it).
pub fn finish_create(
    reg: &mut Registry,
    client: AgentId,
    parent: CapId,
    id: u64,
    pages: u64,
    device: Option<u16>,
) -> Result<CapId, i64> {
    let rights = parent.rights() & (Rights::READ | Rights::WRITE | Rights::EXECUTE | Rights::GRANT);
    match reg.mint_derived(client, parent, Object::Vm(id), rights) {
        Ok(cap) => {
            let _ = reg.record(client, AuditKind::HvCreated, id, pages);
            if let Some(bdf) = device {
                let _ = reg.record(client, AuditKind::HvAssigned, id, u64::from(bdf));
            }
            Ok(cap)
        }
        Err(_) => Err(denied(reg, client, id, EACCES)),
    }
}

/// The reply for a run's outcome, audited (`HvFault` with the exit code).
pub fn audit_run(reg: &mut Registry, client: AgentId, id: u64, o: Outcome) -> i64 {
    match o {
        Outcome::Exited(code) => i64::from(code),
        Outcome::Halted => 0,
        Outcome::Budget | Outcome::Yield | Outcome::Continue => -EAGAIN,
        Outcome::Fault(e) => {
            let _ = reg.record(client, AuditKind::HvFault, id, e.code());
            -EFAULT
        }
    }
}

/// Audit DMA blocked by a passthrough device's domain (one entry per fault).
pub fn audit_dma_blocked(reg: &mut Registry, client: AgentId, id: u64, bdf: u16, faults: usize) {
    for _ in 0..faults {
        let _ = reg.record(client, AuditKind::HvDmaBlocked, id, u64::from(bdf));
    }
}

/// Audit a destruction (`exits`: exits the VM took).
pub fn audit_destroy(reg: &mut Registry, client: AgentId, id: u64, exits: u64) -> i64 {
    let _ = reg.record(client, AuditKind::HvDestroyed, id, exits);
    0
}

/// A live VM with its owner.
#[derive(Debug)]
pub struct Entry<V> {
    /// The VM.
    pub vm: V,
    /// The agent that created it.
    pub owner: AgentId,
    /// Its original capability (in the owner's table).
    pub cap: CapId,
    /// Bytes charged to the owner's `MemoryBytes` budget.
    pub charged: u64,
    /// The passed-through function, if any.
    pub device: Option<u16>,
}

/// Every live VM.
#[derive(Debug)]
pub struct Table<V> {
    entries: BTreeMap<u64, Entry<V>>,
    next: u64,
}

impl<V> Default for Table<V> {
    fn default() -> Self {
        Self { entries: BTreeMap::new(), next: 1 }
    }
}

impl<V> Table<V> {
    /// A fresh VM id.
    pub fn next_id(&mut self) -> u64 {
        self.next += 1;
        self.next - 1
    }

    /// Add VM `id`.
    pub fn insert(&mut self, id: u64, e: Entry<V>) {
        self.entries.insert(id, e);
    }

    /// VM `id`.
    pub fn get(&self, id: u64) -> Option<&Entry<V>> {
        self.entries.get(&id)
    }

    /// VM `id`, mutably.
    pub fn get_mut(&mut self, id: u64) -> Option<&mut Entry<V>> {
        self.entries.get_mut(&id)
    }

    /// Take VM `id` out.
    pub fn remove(&mut self, id: u64) -> Option<Entry<V>> {
        self.entries.remove(&id)
    }

    /// Live VMs.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// None live.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every live VM.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &Entry<V>)> {
        self.entries.iter().map(|(&id, e)| (id, e))
    }

    /// Whether PCI function `bdf` is passed through to a live VM.
    pub fn device_in_use(&self, bdf: u16) -> bool {
        self.entries.values().any(|e| e.device == Some(bdf))
    }

    /// Take out VMs whose capability is gone (revoked, deleted or the
    /// owner exited); the caller destroys them and refunds the budget.
    pub fn sweep(&mut self, reg: &Registry) -> Vec<(u64, Entry<V>)> {
        let dead: Vec<u64> = self
            .entries
            .iter()
            .filter(|(id, e)| reg.lookup(e.owner, e.cap, Rights::NONE) != Ok(Object::Vm(**id)))
            .map(|(&id, _)| id)
            .collect();
        dead.into_iter().filter_map(|id| self.entries.remove(&id).map(|e| (id, e))).collect()
    }
}
