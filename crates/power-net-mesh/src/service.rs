//! The `net.*` intents.
//!
//! * `net.status { net, lane? }`: READ on the capability `net` names.
//!   - An `Object::Net`: `nics << 48 | streams << 32 | packets blackholed`
//!     (low 32 bits).
//!   - An `Object::NetPolicy`: the number of rules.
//!   - An `Object::Stream`: `established | keyed << 1 | frames received << 8`,
//!     or with `lane` the handle of the stream's lane capability (an
//!     `Object::Ring`, READ | WRITE, minted as the stream's child).
//! * `net.policy { net, op, ... }`: WRITE on an `Object::NetPolicy` (the
//!   policy table is its own object, so holding streams never lets a client
//!   edit the blackhole). `op` 0 adds a
//!   rule (`dir`, `remote` IPv4 as a big-endian u32, `prefix`, `port_lo`,
//!   `port_hi`, `proto`, `pattern`, `action` 0 allow / 1 block, `first` to
//!   put it in front) and answers its id; `op` 1 removes rule `rule`
//!   (built-in rules cannot be removed, only overridden). Audited
//!   `NetPolicy`.
//! * `net.stream { net, op, ... }`: `op` 0 opens a stream (READ | WRITE |
//!   EXECUTE on an `Object::Net`: the lane's ring needs READ | WRITE): `nic`, `local_port`, `remote_ip`, `remote_port`, `auth`
//!   (0 none, 1 initiate, 2 respond), `psk` (32 bytes, optional), `receive`.
//!   Its lane memory (ring + transmit area) is charged to the sender's
//!   `MemoryBytes` budget. The reply is the handle of a new `Object::Stream`
//!   capability, a child of `net` (revoking `net` closes every stream opened
//!   through it). `op` 1 closes stream `stream` (WRITE on it).
//!
//! Every refusal is audited `NetDenied` in the sender's chain; opening and
//! closing are audited `StreamOpened` / `StreamClosed`; the data plane adds
//! `NetBlocked` and `StreamRejected` ([`audit_event`]).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use dominion_bus::{Delivery, FieldType, Schema};
use ophanim_agent::{AgentId, AuditKind, Object, Registry};

use crate::mesh::{Event, StreamSpec};
use crate::policy::{Action, Direction, MAX_PATTERN, RuleSpec};
use crate::proto::Endpoint;
use crate::stream::Auth;

/// Intent names.
pub const NET_STATUS: &str = "net.status";
/// See [`NET_STATUS`].
pub const NET_POLICY: &str = "net.policy";
/// See [`NET_STATUS`].
pub const NET_STREAM: &str = "net.stream";

/// `ENOENT`.
pub const ENOENT: i64 = 2;
/// `EACCES`.
pub const EACCES: i64 = 13;
/// `ENOMEM`.
pub const ENOMEM: i64 = 12;
/// `EINVAL`.
pub const EINVAL: i64 = 22;

/// The schemas the mesh service registers (in a `net` namespace).
pub fn schemas() -> [Schema; 3] {
    let status = Schema::new(NET_STATUS, 1, &[("net", FieldType::U64, true), ("lane", FieldType::Bool, false)])
        .expect("static schema");
    let policy = Schema::new(
        NET_POLICY,
        1,
        &[
            ("net", FieldType::U64, true),
            ("op", FieldType::U64, true),
            ("first", FieldType::Bool, false),
            ("dir", FieldType::U64, false),
            ("remote", FieldType::U64, false),
            ("prefix", FieldType::U64, false),
            ("port_lo", FieldType::U64, false),
            ("port_hi", FieldType::U64, false),
            ("proto", FieldType::U64, false),
            ("pattern", FieldType::Bytes { max: MAX_PATTERN as u16 }, false),
            ("action", FieldType::U64, false),
            ("rule", FieldType::U64, false),
        ],
    )
    .expect("static schema");
    let stream = Schema::new(
        NET_STREAM,
        1,
        &[
            ("net", FieldType::U64, true),
            ("op", FieldType::U64, true),
            ("nic", FieldType::U64, false),
            ("local_port", FieldType::U64, false),
            ("remote_ip", FieldType::U64, false),
            ("remote_port", FieldType::U64, false),
            ("auth", FieldType::U64, false),
            ("psk", FieldType::Bytes { max: 32 }, false),
            ("receive", FieldType::Bool, false),
            ("stream", FieldType::U64, false),
        ],
    )
    .expect("static schema");
    [status, policy, stream]
}

/// A decoded request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// `net.status`.
    Status {
        /// Sender.
        client: AgentId,
        /// Capability handle (Net or Stream).
        cap: u64,
        /// Ask for the lane capability.
        lane: bool,
    },
    /// `net.policy` add.
    AddRule {
        /// Sender.
        client: AgentId,
        /// Net capability handle.
        net: u64,
        /// The rule.
        spec: RuleSpec,
        /// In front of the table.
        first: bool,
    },
    /// `net.policy` remove.
    RemoveRule {
        /// Sender.
        client: AgentId,
        /// Net capability handle.
        net: u64,
        /// Rule id.
        rule: u32,
    },
    /// `net.stream` open.
    Open {
        /// Sender.
        client: AgentId,
        /// Net capability handle.
        net: u64,
        /// The stream.
        spec: StreamSpec,
    },
    /// `net.stream` close.
    Close {
        /// Sender.
        client: AgentId,
        /// Stream capability handle.
        stream: u64,
    },
}

impl Request {
    /// Sender.
    pub fn client(&self) -> AgentId {
        match self {
            Request::Status { client, .. }
            | Request::AddRule { client, .. }
            | Request::RemoveRule { client, .. }
            | Request::Open { client, .. }
            | Request::Close { client, .. } => *client,
        }
    }
}

fn port(v: u64) -> Result<u16, i64> {
    u16::try_from(v).map_err(|_| -EINVAL)
}

fn ipv4(v: u64) -> Result<[u8; 4], i64> {
    u32::try_from(v).map(u32::to_be_bytes).map_err(|_| -EINVAL)
}

/// Read a delivered `net.*` message.
pub fn decode(d: &Delivery<'_>) -> Result<Request, i64> {
    let m = &d.message;
    let client = d.client;
    let field = |n: &str| m.u64(n).unwrap_or(0);
    match m.schema().name() {
        NET_STATUS => Ok(Request::Status { client, cap: field("net"), lane: m.bool("lane").unwrap_or(false) }),
        NET_POLICY => {
            let net = field("net");
            match field("op") {
                0 => {
                    let dir = Direction::from_code(field("dir")).ok_or(-EINVAL)?;
                    let action = match field("action") {
                        0 => Action::Allow,
                        1 => Action::Block,
                        _ => return Err(-EINVAL),
                    };
                    let pattern = m
                        .bytes("pattern")
                        .map(|b| {
                            let mut v = alloc::vec![0u8; b.len()];
                            b.copy_to(&mut v);
                            v
                        })
                        .unwrap_or_default();
                    let prefix = u8::try_from(field("prefix")).map_err(|_| -EINVAL)?;
                    let hi = m.u64("port_hi").map_or(Ok(u16::MAX), port)?;
                    let spec = RuleSpec {
                        dir,
                        remote: ipv4(field("remote"))?,
                        prefix,
                        ports: (port(field("port_lo"))?, hi),
                        proto: u8::try_from(field("proto")).map_err(|_| -EINVAL)?,
                        pattern,
                        action,
                    };
                    Ok(Request::AddRule { client, net, spec, first: m.bool("first").unwrap_or(false) })
                }
                1 => Ok(Request::RemoveRule { client, net, rule: u32::try_from(field("rule")).map_err(|_| -EINVAL)? }),
                _ => Err(-EINVAL),
            }
        }
        NET_STREAM => match field("op") {
            0 => {
                let psk = match m.bytes("psk") {
                    Some(b) if b.len() == 32 => {
                        let mut k = [0u8; 32];
                        b.copy_to(&mut k);
                        Some(k)
                    }
                    Some(_) => return Err(-EINVAL),
                    None => None,
                };
                let auth = match field("auth") {
                    0 if psk.is_none() => Auth::None,
                    1 => Auth::Initiate(psk),
                    2 => Auth::Respond(psk),
                    _ => return Err(-EINVAL),
                };
                let spec = StreamSpec {
                    nic: usize::try_from(field("nic")).map_err(|_| -EINVAL)?,
                    local_port: port(field("local_port"))?,
                    remote: Endpoint::new(ipv4(field("remote_ip"))?, port(field("remote_port"))?),
                    auth,
                    receive: m.bool("receive").unwrap_or(false),
                };
                Ok(Request::Open { client, net: field("net"), spec })
            }
            1 => Ok(Request::Close { client, stream: field("stream") }),
            _ => Err(-EINVAL),
        },
        _ => Err(-EINVAL),
    }
}

/// What [`authorize`] established.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// The sender's Net capability.
    Net(CapId),
    /// The sender's NetPolicy capability.
    Policy(CapId),
    /// The sender's capability to stream `id`.
    Stream {
        /// Stream id.
        id: u64,
        /// The capability.
        cap: CapId,
    },
}

/// Audit a refusal; the negative errno.
pub fn denied(reg: &mut Registry, client: AgentId, stream: u64, errno: i64) -> i64 {
    let _ = reg.record(client, AuditKind::NetDenied, stream, errno as u64);
    -errno
}

/// Check the sender's capability, or a negative errno (audited).
pub fn authorize(reg: &mut Registry, req: &Request) -> Result<Grant, i64> {
    let client = req.client();
    let cap = |reg: &Registry, handle: u64, needed: Rights| {
        let c = reg.resolve_handle(client, handle).ok()?;
        reg.lookup(client, c, needed).ok().map(|o| (c, o))
    };
    let net = |reg: &Registry, handle: u64, needed: Rights| match cap(reg, handle, needed) {
        Some((c, Object::Net(_))) => Some(Grant::Net(c)),
        _ => None,
    };
    let g = match req {
        Request::Status { cap: h, .. } => match cap(reg, *h, Rights::READ) {
            Some((c, Object::Net(_))) => Some(Grant::Net(c)),
            Some((c, Object::NetPolicy(_))) => Some(Grant::Policy(c)),
            Some((c, Object::Stream(id))) => Some(Grant::Stream { id, cap: c }),
            _ => None,
        },
        Request::AddRule { net: h, .. } | Request::RemoveRule { net: h, .. } => match cap(reg, *h, Rights::WRITE) {
            Some((c, Object::NetPolicy(_))) => Some(Grant::Policy(c)),
            _ => None,
        },
        Request::Open { net: h, .. } => net(reg, *h, Rights::READ | Rights::WRITE | Rights::EXECUTE),
        Request::Close { stream, .. } => match cap(reg, *stream, Rights::WRITE) {
            Some((c, Object::Stream(id))) => Some(Grant::Stream { id, cap: c }),
            _ => None,
        },
    };
    g.ok_or_else(|| denied(reg, client, 0, EACCES))
}

/// Charge `bytes` of lane memory to `payer` (the sender, or for a Ring-3
/// lane the personality that spawned it); `-ENOMEM` audited in the
/// sender's chain.
pub fn charge(reg: &mut Registry, client: AgentId, payer: AgentId, bytes: u64) -> Result<(), i64> {
    reg.charge(payer, ophanim_agent::Resource::MemoryBytes, bytes).map_err(|_| denied(reg, client, 0, ENOMEM))
}

/// Mint the sender's capabilities for new stream `id` (the stream, a child
/// of `parent`, and its lane ring, a child of the stream) and audit the
/// opening. `Err` if they cannot be minted (the caller closes the stream).
pub fn finish_open(
    reg: &mut Registry,
    client: AgentId,
    parent: CapId,
    id: u64,
    ring: u64,
    authenticated: bool,
) -> Result<(CapId, CapId), i64> {
    let rights = parent.rights() & (Rights::READ | Rights::WRITE | Rights::EXECUTE | Rights::GRANT);
    let Ok(stream) = reg.mint_derived(client, parent, Object::Stream(id), rights) else {
        return Err(denied(reg, client, id, EACCES));
    };
    match reg.mint_derived(client, stream, Object::Ring(ring), Rights::READ | Rights::WRITE) {
        Ok(lane) => {
            let _ = reg.record(client, AuditKind::StreamOpened, id, u64::from(authenticated));
            Ok((stream, lane))
        }
        Err(_) => {
            let _ = reg.delete(client, stream);
            Err(denied(reg, client, id, EACCES))
        }
    }
}

/// Audit a policy change.
pub fn audit_policy(reg: &mut Registry, client: AgentId, rule: u32, op: u64) {
    let _ = reg.record(client, AuditKind::NetPolicy, u64::from(rule), op);
}

/// Audit a closing (`sent`: frames the stream sent).
pub fn audit_close(reg: &mut Registry, client: AgentId, id: u64, sent: u64) {
    let _ = reg.record(client, AuditKind::StreamClosed, id, sent);
}

/// Audit a data-plane event in the right chain (`service`: the mesh
/// service's own agent, for packets that belong to no stream).
pub fn audit_event(reg: &mut Registry, service: AgentId, e: &Event) {
    match *e {
        Event::Blocked { owner, rule, remote, .. } => {
            let rule = rule.map_or(u64::MAX, u64::from);
            let _ = reg.record(owner.unwrap_or(service), AuditKind::NetBlocked, rule, remote.packed());
        }
        Event::Rejected { owner, stream, error } => {
            let _ = reg.record(owner, AuditKind::StreamRejected, stream, error.code());
        }
        Event::LaneLost { .. } => {}
    }
}

/// A live stream's bookkeeping (the data-plane state is in the mesh).
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    /// Its owner.
    pub owner: AgentId,
    /// The owner's stream capability.
    pub cap: CapId,
    /// The owner's lane capability.
    pub lane: CapId,
    /// The ring (in the kernel's ring table) and the service's original
    /// capability to it.
    pub ring: (u64, CapId),
    /// Whose `MemoryBytes` budget pays for the lane: the owner, or for a
    /// Ring-3 lane the personality's agent (process agents have no memory
    /// budget of their own).
    pub payer: AgentId,
    /// Bytes charged to the payer's `MemoryBytes` budget.
    pub charged: u64,
}

/// Every live stream.
#[derive(Debug)]
pub struct Table {
    entries: BTreeMap<u64, Entry>,
    next: u64,
}

impl Default for Table {
    fn default() -> Self {
        Self { entries: BTreeMap::new(), next: 1 }
    }
}

impl Table {
    /// A fresh stream id.
    pub fn next_id(&mut self) -> u64 {
        self.next += 1;
        self.next - 1
    }

    /// Add stream `id`.
    pub fn insert(&mut self, id: u64, e: Entry) {
        self.entries.insert(id, e);
    }

    /// Stream `id`.
    pub fn get(&self, id: u64) -> Option<&Entry> {
        self.entries.get(&id)
    }

    /// Take stream `id` out.
    pub fn remove(&mut self, id: u64) -> Option<Entry> {
        self.entries.remove(&id)
    }

    /// Live streams.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// None live.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Take out streams whose capability is gone (revoked, deleted, owner
    /// exited); the caller closes them and refunds the budget.
    pub fn sweep(&mut self, reg: &Registry) -> Vec<(u64, Entry)> {
        let dead: Vec<u64> = self
            .entries
            .iter()
            .filter(|(id, e)| reg.lookup(e.owner, e.cap, Rights::NONE) != Ok(Object::Stream(**id)))
            .map(|(&id, _)| id)
            .collect();
        dead.into_iter().filter_map(|id| self.entries.remove(&id).map(|e| (id, e))).collect()
    }
}

/// The `net.status` reply for the service.
pub fn net_status(nics: usize, streams: usize, blocked: u64) -> i64 {
    ((nics as i64) << 48) | ((streams as i64 & 0xffff) << 32) | (blocked & 0xffff_ffff) as i64
}

/// The `net.status` reply for a stream.
pub fn stream_status(established: bool, keyed: bool, received: u64) -> i64 {
    i64::from(established) | (i64::from(keyed) << 1) | ((received.min(1 << 40) as i64) << 8)
}
