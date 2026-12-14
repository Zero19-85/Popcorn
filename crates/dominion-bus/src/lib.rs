//! Aetherion semantic intent bus (safe Rust only).
//!
//! Kernel services, applications and agents talk in **typed intents**
//! (`file.open`, `window.focus`, `agent.query`, `sys.status`, ...):
//!
//! * A [`Schema`] names an intent and its typed fields. Registering one
//!   needs WRITE on an `Object::Namespace` capability whose prefix covers
//!   the name (the root namespace covers everything; `file` covers
//!   `file.*`). Namespaces are created under namespaces and handed out with
//!   ordinary capability delegation, so authority to define intents is
//!   scoped and attenuable. The registering agent becomes the handler and
//!   receives the original `Object::Intent` capability.
//! * Invoking needs EXECUTE on that `Object::Intent` (granted by delegation).
//!   A client [`connect`](Bus::connect)s with shared memory that holds a
//!   dominion-ring SQ/CQ pair plus a message arena; it writes messages into
//!   the arena in place ([`MessageWriter`]) and [`invoke`](Bus::invoke)s.
//!   The bus re-checks the capability, validates the message where it lies,
//!   and queues a descriptor (offset, length, hash) for the handler: the
//!   message itself is never copied. Every invocation, refusal and
//!   rejection is appended to the **caller's** audit chain.
//! * The handler [`listen`](Bus::listen)s, [`accept`](Listener::accept)s
//!   connections and [`serve`](Inbound::serve)s them lock-free: each
//!   delivery re-validates the message in place and checks its hash, so a
//!   client that rewrites a message after sending it is detected, and then
//!   gets a [`MessageView`] that reads the fields straight from shared memory.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod message;
pub mod schema;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt;
use core::sync::atomic::AtomicU64;

use cherub_cap::{CapId, Rights};
use dominion_ring::{Backing, Cqe, Reaper, RingConfig, RingError, Rings, Server, Sqe, Submitter};
use ophanim_agent::{AgentError, AgentId, AuditKind, Object, Registry};
use seraph_frame::sync::SpinLock;

pub use message::{Blob, Checked, MessageError, MessageView, MessageWriter, Value, validate};
pub use schema::{Field, FieldType, Schema, SchemaError};

/// FNV-1a over 64-bit words and bytes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fnv(u64);

impl Fnv {
    pub(crate) fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
    pub(crate) fn bytes(&mut self, b: &[u8]) {
        for &x in b {
            self.0 = (self.0 ^ u64::from(x)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    pub(crate) fn word(&mut self, w: u64) {
        self.bytes(&w.to_le_bytes());
    }
    pub(crate) fn finish(self) -> u64 {
        self.0
    }
}

/// Namespace identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespaceId(u64);

/// Registered schema identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaId(u64);

impl SchemaId {
    /// Numeric value.
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Bus failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BusError {
    /// The capability check failed.
    Denied(AgentError),
    /// The capability does not name a namespace.
    NotANamespace,
    /// The capability does not name an intent.
    NotAnIntent,
    /// The capability names another intent than this connection's.
    WrongIntent,
    /// No such schema (or it was removed).
    NoSuchSchema,
    /// The schema name is outside the namespace the capability names.
    OutsideNamespace,
    /// A schema with that name is already registered.
    DuplicateName,
    /// The root namespace already exists.
    RootExists,
    /// A namespace segment is not `[a-z][a-z0-9_]*`.
    BadSegment,
    /// The message range lies outside the connection's arena.
    BadRange,
    /// The shared memory is too small for the ring and an arena.
    TooSmall,
    /// The handler agent no longer exists.
    NoHandler,
    /// Invalid schema definition.
    Schema(SchemaError),
    /// The message does not match its schema.
    Message(MessageError),
    /// Ring failure (`Full` = backpressure).
    Ring(RingError),
}

impl BusError {
    /// Stable code for audit records.
    pub fn code(self) -> u64 {
        match self {
            Self::Denied(_) => 1,
            Self::NotANamespace => 2,
            Self::NotAnIntent => 3,
            Self::WrongIntent => 4,
            Self::NoSuchSchema => 5,
            Self::OutsideNamespace => 6,
            Self::DuplicateName => 7,
            Self::RootExists => 8,
            Self::BadSegment => 9,
            Self::BadRange => 10,
            Self::TooSmall => 11,
            Self::NoHandler => 12,
            Self::Schema(_) => 13,
            Self::Message(e) => 0x1000 | e.code(),
            Self::Ring(e) => 0x2000 | e.code(),
        }
    }
}

impl From<RingError> for BusError {
    fn from(e: RingError) -> Self {
        Self::Ring(e)
    }
}

/// SQE opcode of an intent descriptor.
pub const OP_INTENT: u16 = 0x1e;
/// Completion results the bus itself produces.
pub mod status {
    /// Unknown opcode in the descriptor.
    pub const EINVAL: i64 = -22;
    /// The descriptor points outside the arena.
    pub const EFAULT: i64 = -14;
    /// The message changed after validation, or no longer validates.
    pub const EBADMSG: i64 = -74;
}

/// A registered schema with its handler and pending connections.
pub struct SchemaEntry {
    id: SchemaId,
    schema: Schema,
    handler: AgentId,
    pending: SpinLock<VecDeque<Inbound>>,
}

impl SchemaEntry {
    /// Identity.
    pub fn id(&self) -> SchemaId {
        self.id
    }
    /// Definition.
    pub fn schema(&self) -> &Schema {
        &self.schema
    }
    /// The agent that registered it.
    pub fn handler(&self) -> AgentId {
        self.handler
    }
}

impl fmt::Debug for SchemaEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SchemaEntry(#{} {} handler {})", self.id.0, self.schema, self.handler)
    }
}

/// The intent broker.
#[derive(Debug, Default)]
pub struct Bus {
    namespaces: BTreeMap<u64, String>,
    schemas: BTreeMap<u64, Arc<SchemaEntry>>,
    by_name: BTreeMap<String, u64>,
    rings: Rings,
    next: u64,
    next_conn: u64,
    root: bool,
}

impl Bus {
    /// An empty bus.
    pub const fn new() -> Self {
        Self {
            namespaces: BTreeMap::new(),
            schemas: BTreeMap::new(),
            by_name: BTreeMap::new(),
            rings: Rings::new(),
            next: 1,
            next_conn: 1,
            root: false,
        }
    }

    fn id(&mut self) -> u64 {
        let id = self.next;
        self.next += 1;
        id
    }

    fn denied(reg: &mut Registry, agent: AgentId, a: u64, e: BusError) -> BusError {
        let _ = reg.record(agent, AuditKind::IntentDenied, a, e.code());
        e
    }

    /// Create the root namespace (once) and give `agent` its original
    /// capability (all rights).
    pub fn create_root(&mut self, reg: &mut Registry, agent: AgentId) -> Result<CapId, BusError> {
        if self.root {
            return Err(BusError::RootExists);
        }
        let id = self.id();
        let cap = reg.grant_original(agent, Object::Namespace(id), Rights::ALL).map_err(BusError::Denied)?;
        self.root = true;
        self.namespaces.insert(id, String::new());
        Ok(cap)
    }

    fn namespace(&self, reg: &mut Registry, agent: AgentId, cap: CapId) -> Result<(u64, String), BusError> {
        let r = match reg.lookup(agent, cap, Rights::WRITE) {
            Ok(Object::Namespace(id)) => {
                self.namespaces.get(&id).map(|p| (id, p.clone())).ok_or(BusError::NotANamespace)
            }
            Ok(_) => Err(BusError::NotANamespace),
            Err(e) => Err(BusError::Denied(e)),
        };
        r.map_err(|e| Self::denied(reg, agent, 0, e))
    }

    /// Create `parent.segment` (needs WRITE on `parent`); `agent` receives
    /// its original capability.
    pub fn create_namespace(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        parent: CapId,
        segment: &str,
    ) -> Result<CapId, BusError> {
        let (_, prefix) = self.namespace(reg, agent, parent)?;
        if !schema::valid_ident(segment) {
            return Err(BusError::BadSegment);
        }
        let full = if prefix.is_empty() { String::from(segment) } else { alloc::format!("{prefix}.{segment}") };
        if full.len() > schema::MAX_NAME {
            return Err(BusError::BadSegment);
        }
        let id = self.id();
        let cap = reg.grant_original(agent, Object::Namespace(id), Rights::ALL).map_err(BusError::Denied)?;
        self.namespaces.insert(id, full);
        Ok(cap)
    }

    /// Register `schema` in the namespace named by `ns` (needs WRITE). The
    /// caller becomes its handler and receives the original intent capability.
    pub fn register(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        ns: CapId,
        schema: Schema,
    ) -> Result<(SchemaId, CapId), BusError> {
        let (ns_id, prefix) = self.namespace(reg, agent, ns)?;
        if !schema.in_namespace(&prefix) {
            return Err(Self::denied(reg, agent, ns_id, BusError::OutsideNamespace));
        }
        if self.by_name.contains_key(schema.name()) {
            return Err(BusError::DuplicateName);
        }
        let id = SchemaId(self.id());
        let cap = reg.grant_original(agent, Object::Intent(id.0), Rights::ALL).map_err(BusError::Denied)?;
        let _ = reg.record(agent, AuditKind::SchemaRegistered, id.0, schema.fingerprint());
        self.by_name.insert(String::from(schema.name()), id.0);
        self.schemas.insert(
            id.0,
            Arc::new(SchemaEntry { id, schema, handler: agent, pending: SpinLock::new(VecDeque::new()) }),
        );
        Ok((id, cap))
    }

    /// Find a schema by name (discovery conveys no authority).
    pub fn find(&self, name: &str) -> Option<SchemaId> {
        self.by_name.get(name).copied().map(SchemaId)
    }

    /// A registered schema.
    pub fn schema(&self, id: SchemaId) -> Option<&Arc<SchemaEntry>> {
        self.schemas.get(&id.0)
    }

    /// Number of registered schemas.
    pub fn schema_count(&self) -> usize {
        self.schemas.len()
    }

    fn intent(
        &self,
        reg: &mut Registry,
        agent: AgentId,
        cap: CapId,
        needed: Rights,
    ) -> Result<Arc<SchemaEntry>, BusError> {
        let r = match reg.lookup(agent, cap, needed) {
            Ok(Object::Intent(id)) => self.schemas.get(&id).cloned().ok_or(BusError::NoSuchSchema),
            Ok(_) => Err(BusError::NotAnIntent),
            Err(e) => Err(BusError::Denied(e)),
        };
        r.map_err(|e| Self::denied(reg, agent, 0, e))
    }

    /// Open a connection to the intent named by `intent` (needs EXECUTE).
    /// `memory` holds the connection's ring (`depth` submissions and
    /// completions) followed by the message arena.
    pub fn connect(
        &mut self,
        reg: &mut Registry,
        client: AgentId,
        intent: CapId,
        memory: Arc<dyn Backing>,
        depth: u32,
    ) -> Result<Connection, BusError> {
        let entry = self.intent(reg, client, intent, Rights::EXECUTE)?;
        let config = RingConfig::new(depth, Some(depth), false)?;
        let arena_offset = config.words().next_multiple_of(dominion_ring::queue::LINE_WORDS);
        if memory.words().len() < arena_offset + message::HEADER_WORDS + 2 {
            return Err(BusError::TooSmall);
        }
        reg.agent(entry.handler).ok_or(BusError::NoHandler)?;
        let (ring, client_cap) = self.rings.create(reg, client, config, memory.clone())?;
        let handler_cap =
            reg.grant_original(entry.handler, Object::Ring(ring.get()), Rights::EXECUTE).map_err(BusError::Denied)?;
        let submitter = self.rings.submitter(reg, client, client_cap)?;
        let reaper = self.rings.reaper(reg, client, client_cap)?;
        let server = self.rings.server(reg, entry.handler, handler_cap)?;
        let id = self.next_conn;
        self.next_conn += 1;
        entry.pending.lock().push_back(Inbound {
            id,
            client,
            entry: entry.clone(),
            server,
            memory: memory.clone(),
            arena_offset,
            delivered: 0,
            refused: 0,
        });
        let _ = reg.record(client, AuditKind::IntentConnected, entry.id.0, id);
        Ok(Connection { id, client, intent, entry, submitter, reaper, memory, arena_offset })
    }

    /// Send the message at `offset..offset + words` (word offsets in the
    /// arena) over `conn`. Re-checks EXECUTE on the connection's intent,
    /// validates the message in place, queues its descriptor, and audits the
    /// outcome in the caller's chain. Returns the message hash.
    /// `Err(Ring(Full))` is backpressure (not audited).
    pub fn invoke(
        &self,
        reg: &mut Registry,
        conn: &mut Connection,
        offset: usize,
        words: usize,
        user_data: u64,
    ) -> Result<u64, BusError> {
        let schema_id = conn.entry.id.0;
        let entry = self.intent(reg, conn.client, conn.intent, Rights::EXECUTE)?;
        if entry.id != conn.entry.id {
            return Err(Self::denied(reg, conn.client, schema_id, BusError::WrongIntent));
        }
        let fail = |reg: &mut Registry, e: BusError| {
            let _ = reg.record(conn.client, AuditKind::IntentRejected, schema_id, e.code());
            e
        };
        let msg = match offset.checked_add(words).and_then(|end| conn.arena().get(offset..end)) {
            Some(m) => m,
            None => return Err(fail(reg, BusError::BadRange)),
        };
        let checked = validate(&entry.schema, msg).map_err(|e| fail(reg, BusError::Message(e)))?;
        conn.submitter.submit(&Sqe {
            opcode: OP_INTENT,
            flags: 0,
            len: (words * 8) as u32,
            user_data,
            addr: offset as u64,
            arg: checked.hash,
        })?;
        let _ = reg.record(conn.client, AuditKind::IntentSent, schema_id, checked.hash);
        Ok(checked.hash)
    }

    /// Admit a message that a broker carries itself instead of a connection
    /// (the Linux personality's `/dev/aetherion-bus`: Ring-3 messages are
    /// copies the kernel holds, never shared arenas). The same checks and
    /// audit as [`invoke`](Self::invoke): EXECUTE on `intent` (refusals
    /// audited `IntentDenied`), the message validated against the schema
    /// (`IntentRejected`), then `IntentSent` in `agent`'s chain. Returns the
    /// schema and the message hash.
    pub fn admit(
        &self,
        reg: &mut Registry,
        agent: AgentId,
        intent: CapId,
        msg: &[AtomicU64],
    ) -> Result<(Arc<SchemaEntry>, u64), BusError> {
        let entry = self.intent(reg, agent, intent, Rights::EXECUTE)?;
        let checked = validate(&entry.schema, msg).map_err(|e| {
            let _ = reg.record(agent, AuditKind::IntentRejected, entry.id.0, BusError::Message(e).code());
            BusError::Message(e)
        })?;
        let _ = reg.record(agent, AuditKind::IntentSent, entry.id.0, checked.hash);
        Ok((entry, checked.hash))
    }

    /// Record that `handler` handled message `hash` of schema `id` (a broker
    /// delivered it and the handler answered): `IntentHandled` in the
    /// handler's chain, as [`Inbound::serve`]'s handlers are.
    pub fn handled(&self, reg: &mut Registry, handler: AgentId, id: SchemaId, hash: u64) {
        let _ = reg.record(handler, AuditKind::IntentHandled, id.0, hash);
    }

    /// The handler withdraws its intent: needs WRITE on `intent`, which must
    /// be the handler's own capability. Every copy of it is revoked (callers
    /// lose EXECUTE at once), the original is deleted and the name is free
    /// again. Connections not yet accepted are dropped with the schema.
    pub fn retire(&mut self, reg: &mut Registry, agent: AgentId, intent: CapId) -> Result<(), BusError> {
        let entry = self.intent(reg, agent, intent, Rights::WRITE)?;
        if entry.handler != agent {
            return Err(Self::denied(reg, agent, entry.id.0, BusError::WrongIntent));
        }
        reg.revoke(agent, intent).map_err(BusError::Denied)?;
        reg.delete(agent, intent).map_err(BusError::Denied)?;
        self.schemas.remove(&entry.id.0);
        self.by_name.remove(entry.schema.name());
        Ok(())
    }

    /// Drop schema `id` if its handler no longer exists (its capability
    /// table, and with it every capability to the intent, is gone; the
    /// broker that registered it is tidying up). Returns whether it did.
    pub fn retire_orphan(&mut self, reg: &Registry, id: u64) -> bool {
        let Some(entry) = self.schemas.get(&id) else { return false };
        if reg.agent(entry.handler).is_some() {
            return false;
        }
        let name = String::from(entry.schema.name());
        self.schemas.remove(&id);
        self.by_name.remove(&name);
        true
    }

    /// Become a listener for the intent named by `intent` (needs READ: the
    /// handler's original capability, or a copy it delegated to workers).
    pub fn listen(&self, reg: &mut Registry, agent: AgentId, intent: CapId) -> Result<Listener, BusError> {
        Ok(Listener { entry: self.intent(reg, agent, intent, Rights::READ)? })
    }
}

/// The client end of an intent connection.
pub struct Connection {
    id: u64,
    client: AgentId,
    intent: CapId,
    entry: Arc<SchemaEntry>,
    submitter: Submitter,
    reaper: Reaper,
    memory: Arc<dyn Backing>,
    arena_offset: usize,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Connection(#{} {} -> {})", self.id, self.client, self.entry.schema.name())
    }
}

impl Connection {
    /// Connection id.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The schema messages must follow.
    pub fn schema(&self) -> &Schema {
        &self.entry.schema
    }

    /// The message arena (shared with the handler).
    pub fn arena(&self) -> &[AtomicU64] {
        self.memory.words().get(self.arena_offset..).unwrap_or(&[])
    }

    /// A writer for a message at word `offset` of the arena.
    pub fn writer(&self, offset: usize) -> MessageWriter<'_> {
        MessageWriter::new(&self.entry.schema, self.arena().get(offset..).unwrap_or(&[]))
    }

    /// Take the next reply (lock-free).
    pub fn reap(&mut self) -> Result<Option<Cqe>, BusError> {
        Ok(self.reaper.reap()?)
    }
}

/// Accepts connections for one intent.
#[derive(Debug)]
pub struct Listener {
    entry: Arc<SchemaEntry>,
}

impl Listener {
    /// The next new connection, if any.
    pub fn accept(&self) -> Option<Inbound> {
        self.entry.pending.lock().pop_front()
    }

    /// The schema.
    pub fn schema(&self) -> &Schema {
        &self.entry.schema
    }
}

/// One intent as delivered to its handler.
#[derive(Debug)]
pub struct Delivery<'a> {
    /// The sender.
    pub client: AgentId,
    /// The sender's tag, echoed in the reply.
    pub user_data: u64,
    /// Hash of the message as validated.
    pub hash: u64,
    /// The message, read in place.
    pub message: MessageView<'a>,
}

/// The handler end of an intent connection.
pub struct Inbound {
    id: u64,
    client: AgentId,
    entry: Arc<SchemaEntry>,
    server: Server,
    memory: Arc<dyn Backing>,
    arena_offset: usize,
    delivered: u64,
    refused: u64,
}

impl fmt::Debug for Inbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Inbound(#{} {} -> {})", self.id, self.client, self.entry.schema.name())
    }
}

impl Inbound {
    /// Connection id.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The client agent.
    pub fn client(&self) -> AgentId {
        self.client
    }

    /// (delivered to the handler, refused by the bus) so far.
    pub fn counts(&self) -> (u64, u64) {
        (self.delivered, self.refused)
    }

    /// Handle up to `max` pending intents with `f`, whose result becomes the
    /// reply. Lock-free. Messages that fail re-validation, or whose hash no
    /// longer matches, are answered with [`status::EBADMSG`] without
    /// reaching `f`.
    pub fn serve(&mut self, max: usize, mut f: impl FnMut(&Delivery<'_>) -> i64) -> Result<usize, BusError> {
        let Self { server, memory, arena_offset, entry, client, delivered, refused, .. } = self;
        let arena = memory.words().get(*arena_offset..).unwrap_or(&[]);
        let schema = &entry.schema;
        Ok(server.serve(max, |sqe| {
            if sqe.opcode != OP_INTENT {
                *refused += 1;
                return status::EINVAL;
            }
            let start = sqe.addr as usize;
            let Some(msg) = start.checked_add(sqe.len as usize / 8).and_then(|end| arena.get(start..end)) else {
                *refused += 1;
                return status::EFAULT;
            };
            match validate(schema, msg) {
                Ok(c) if c.hash == sqe.arg => {
                    *delivered += 1;
                    f(&Delivery {
                        client: *client,
                        user_data: sqe.user_data,
                        hash: c.hash,
                        message: MessageView::new(schema, msg),
                    })
                }
                _ => {
                    *refused += 1;
                    status::EBADMSG
                }
            }
        })?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cherub_cap::CapError;
    use core::sync::atomic::Ordering;
    use dominion_ring::zeroed;
    use ophanim_agent::Budget;
    use schema::FieldType::*;

    struct World {
        reg: Registry,
        bus: Bus,
        init: AgentId,
        fs: AgentId,
        client: AgentId,
        to_client: CapId,
        to_fs: CapId,
        file_ns: CapId,
        fs_ns: CapId,
    }

    fn world() -> World {
        let mut reg = Registry::new();
        let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
        let auth = reg.agent(init).unwrap().self_cap();
        let (fs, to_fs) = reg.spawn(init, auth, "fs", Budget::ZERO, Rights::READ).unwrap();
        let (client, to_client) = reg.spawn(init, auth, "client", Budget::ZERO, Rights::READ).unwrap();
        let mut bus = Bus::new();
        let root = bus.create_root(&mut reg, init).unwrap();
        let file_ns = bus.create_namespace(&mut reg, init, root, "file").unwrap();
        bus.create_namespace(&mut reg, init, root, "window").unwrap();
        let fs_ns = reg.delegate(init, file_ns, to_fs, Rights::WRITE).unwrap();
        World { reg, bus, init, fs, client, to_client, to_fs, file_ns, fs_ns }
    }

    fn file_open() -> Schema {
        Schema::new("file.open", 1, &[("path", Str { max: 128 }, true), ("flags", U64, false)]).unwrap()
    }

    /// fs registers file.open and gives the client EXECUTE on it.
    fn serve_files(w: &mut World) -> (CapId, CapId) {
        let (_, intent) = w.bus.register(&mut w.reg, w.fs, w.fs_ns, file_open()).unwrap();
        // init lets fs hand capabilities to the client.
        let fs_to_client = w.reg.delegate(w.init, w.to_client, w.to_fs, Rights::GRANT).unwrap();
        let client_intent = w.reg.delegate(w.fs, intent, fs_to_client, Rights::EXECUTE).unwrap();
        (intent, client_intent)
    }

    fn memory() -> Arc<dyn Backing> {
        Arc::new(zeroed(1024))
    }

    #[test]
    fn registration_is_scoped_by_namespace_capabilities() {
        let mut w = world();
        let (id, _) = w.bus.register(&mut w.reg, w.fs, w.fs_ns, file_open()).unwrap();
        assert_eq!(w.bus.find("file.open"), Some(id));
        let focus = Schema::new("window.focus", 1, &[("id", U64, true)]).unwrap();
        assert_eq!(w.bus.register(&mut w.reg, w.fs, w.fs_ns, focus.clone()), Err(BusError::OutsideNamespace));
        // The client holds no namespace capability at all.
        assert!(matches!(w.bus.register(&mut w.reg, w.client, w.fs_ns, focus), Err(BusError::Denied(_))));
        assert_eq!(w.bus.register(&mut w.reg, w.init, w.file_ns, file_open()), Err(BusError::DuplicateName));
        // Sub-namespaces nest; segments are validated.
        let sub = w.bus.create_namespace(&mut w.reg, w.fs, w.fs_ns, "meta").unwrap();
        let stat = Schema::new("file.meta.stat", 1, &[("path", Str { max: 64 }, true)]).unwrap();
        assert!(w.bus.register(&mut w.reg, w.fs, sub, stat).is_ok());
        assert_eq!(w.bus.create_namespace(&mut w.reg, w.fs, w.fs_ns, "Bad"), Err(BusError::BadSegment));
        let a = w.reg.agent(w.fs).unwrap().audit();
        assert_eq!((a.count(AuditKind::SchemaRegistered), a.count(AuditKind::IntentDenied)), (2, 1));
        assert_eq!(w.reg.agent(w.client).unwrap().audit().count(AuditKind::IntentDenied), 1);
    }

    #[test]
    fn dispatch_zero_copy_end_to_end_with_audit() {
        let mut w = world();
        let (intent, client_intent) = serve_files(&mut w);
        let mem = memory();
        let mut conn = w.bus.connect(&mut w.reg, w.client, client_intent, mem.clone(), 8).unwrap();
        let listener = w.bus.listen(&mut w.reg, w.fs, intent).unwrap();
        let mut inbound = listener.accept().unwrap();
        assert!(listener.accept().is_none());
        assert_eq!(inbound.client(), w.client);

        let n = conn.writer(0).str("path", "/etc/motd").u64("flags", 2).finish().unwrap();
        let hash = w.bus.invoke(&mut w.reg, &mut conn, 0, n, 77).unwrap();
        let arena_base = conn.arena().as_ptr();
        let mut seen = std::vec::Vec::new();
        inbound
            .serve(8, |d| {
                // The handler reads the very words the client wrote.
                assert!(core::ptr::eq(d.message.raw().as_ptr(), arena_base));
                assert_eq!(d.hash, hash);
                seen.push((d.client, d.user_data, d.message.u64("flags")));
                assert!(d.message.str("path").unwrap().eq_bytes(b"/etc/motd"));
                42
            })
            .unwrap();
        assert_eq!(seen, [(w.client, 77, Some(2))]);
        assert_eq!(conn.reap().unwrap(), Some(Cqe { user_data: 77, result: 42 }));
        let log = w.reg.agent(w.client).unwrap().audit();
        assert_eq!((log.count(AuditKind::IntentConnected), log.count(AuditKind::IntentSent)), (1, 1));
        let id = w.bus.find("file.open").unwrap().get();
        assert_eq!(log.iter().last().map(|e| e.args()), Some((id, hash)), "schema id, message hash");
        assert!(log.verify());
    }

    #[test]
    fn unauthorized_intents_are_rejected_and_audited() {
        let mut w = world();
        let (intent, client_intent) = serve_files(&mut w);
        // No capability: the fs's handle means nothing in the client's table.
        let e = w.bus.connect(&mut w.reg, w.client, intent, memory(), 8).unwrap_err();
        assert_eq!(e, BusError::Denied(AgentError::Cap(CapError::WrongTable)));
        // The client cannot listen with an EXECUTE-only capability.
        assert!(matches!(w.bus.listen(&mut w.reg, w.client, client_intent), Err(BusError::Denied(_))));
        let mut conn = w.bus.connect(&mut w.reg, w.client, client_intent, memory(), 8).unwrap();
        let n = conn.writer(0).str("path", "/x").finish().unwrap();
        w.bus.invoke(&mut w.reg, &mut conn, 0, n, 1).unwrap();
        // fs revokes what it delegated: the next invocation is refused.
        w.reg.revoke(w.fs, intent).unwrap();
        assert_eq!(
            w.bus.invoke(&mut w.reg, &mut conn, 0, n, 2),
            Err(BusError::Denied(AgentError::Cap(CapError::Stale)))
        );
        let log = w.reg.agent(w.client).unwrap().audit();
        assert_eq!((log.count(AuditKind::IntentSent), log.count(AuditKind::IntentDenied)), (1, 3));
        assert!(log.verify());
    }

    #[test]
    fn invalid_and_tampered_messages_never_reach_the_handler() {
        let mut w = world();
        let (intent, client_intent) = serve_files(&mut w);
        let mut conn = w.bus.connect(&mut w.reg, w.client, client_intent, memory(), 4).unwrap();
        let mut inbound = w.bus.listen(&mut w.reg, w.fs, intent).unwrap().accept().unwrap();
        // Missing required `path`.
        let n = conn.writer(0).u64("flags", 1).finish().unwrap();
        assert_eq!(w.bus.invoke(&mut w.reg, &mut conn, 0, n, 1), Err(BusError::Message(MessageError::MissingField(0))));
        assert_eq!(w.bus.invoke(&mut w.reg, &mut conn, 1000, 4, 1), Err(BusError::BadRange));
        assert_eq!(w.reg.agent(w.client).unwrap().audit().count(AuditKind::IntentRejected), 2);
        // Valid when sent, rewritten before the handler reads it.
        let n = conn.writer(0).str("path", "/ok").finish().unwrap();
        w.bus.invoke(&mut w.reg, &mut conn, 0, n, 9).unwrap();
        conn.arena()[3].store(u64::from_le_bytes(*b"/no\0\0\0\0\0"), Ordering::Relaxed);
        let mut calls = 0;
        inbound
            .serve(4, |_| {
                calls += 1;
                0
            })
            .unwrap();
        assert_eq!(calls, 0);
        assert_eq!(conn.reap().unwrap(), Some(Cqe { user_data: 9, result: status::EBADMSG }));
        assert_eq!(inbound.counts(), (0, 1));
    }

    #[test]
    fn brokered_messages_are_checked_audited_and_retired() {
        let mut w = world();
        let (intent, client_intent) = serve_files(&mut w);
        let msg = zeroed(64);
        let n = MessageWriter::new(&file_open(), &msg[..]).str("path", "/etc/motd").finish().unwrap();
        let (entry, hash) = w.bus.admit(&mut w.reg, w.client, client_intent, &msg[..n]).unwrap();
        assert_eq!((entry.handler(), entry.schema().name()), (w.fs, "file.open"));
        w.bus.handled(&mut w.reg, w.fs, entry.id(), hash);
        // No EXECUTE (the handler's capability is not in the client's table)
        // and malformed messages are refused and audited like invoke's.
        assert!(matches!(w.bus.admit(&mut w.reg, w.client, intent, &msg[..n]), Err(BusError::Denied(_))));
        let bad = MessageWriter::new(&file_open(), &msg[..]).u64("flags", 1).finish().unwrap();
        assert!(matches!(
            w.bus.admit(&mut w.reg, w.client, client_intent, &msg[..bad]),
            Err(BusError::Message(MessageError::MissingField(0)))
        ));
        let log = w.reg.agent(w.client).unwrap().audit();
        let counts = [AuditKind::IntentSent, AuditKind::IntentDenied, AuditKind::IntentRejected].map(|k| log.count(k));
        assert_eq!(counts, [1, 1, 1]);
        assert_eq!(w.reg.agent(w.fs).unwrap().audit().count(AuditKind::IntentHandled), 1);
        // Only the handler retires, and only with its own capability.
        assert!(w.bus.retire(&mut w.reg, w.client, client_intent).is_err());
        w.bus.retire(&mut w.reg, w.fs, intent).unwrap();
        assert_eq!(w.bus.find("file.open"), None);
        assert!(matches!(w.bus.admit(&mut w.reg, w.client, client_intent, &msg[..n]), Err(BusError::Denied(_))));
        // The name can be registered again; an orphan goes only once its
        // handler does.
        let (id, _) = w.bus.register(&mut w.reg, w.fs, w.fs_ns, file_open()).unwrap();
        assert!(!w.bus.retire_orphan(&w.reg, id.get()), "the handler is alive");
        w.reg.exit(w.fs).unwrap();
        w.reg.forget(w.fs);
        assert!(w.bus.retire_orphan(&w.reg, id.get()));
        assert_eq!((w.bus.find("file.open"), w.bus.schema_count()), (None, 0));
    }

    #[test]
    fn full_rings_push_back() {
        let mut w = world();
        let (_, client_intent) = serve_files(&mut w);
        let mut conn = w.bus.connect(&mut w.reg, w.client, client_intent, memory(), 2).unwrap();
        let n = conn.writer(0).str("path", "/a").finish().unwrap();
        w.bus.invoke(&mut w.reg, &mut conn, 0, n, 1).unwrap();
        w.bus.invoke(&mut w.reg, &mut conn, 0, n, 2).unwrap();
        assert_eq!(w.bus.invoke(&mut w.reg, &mut conn, 0, n, 3), Err(BusError::Ring(RingError::Full)));
        assert_eq!(w.reg.agent(w.client).unwrap().audit().count(AuditKind::IntentSent), 2);
        let tiny: Arc<dyn Backing> = Arc::new(zeroed(8));
        assert_eq!(w.bus.connect(&mut w.reg, w.client, client_intent, tiny, 2).unwrap_err(), BusError::TooSmall);
    }
}
