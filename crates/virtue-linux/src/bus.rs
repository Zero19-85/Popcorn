//! `/dev/aetherion-bus` (misc 10:243): the intent bus for Ring 3.
//!
//! A process writes one **command record** per `write(2)` and reads one
//! **event record** per `read(2)` (`docs/abi/aetherion-bus.md` is the complete
//! ABI). It can
//!
//! * `CALL` an intent by name with typed fields and get a `REPLY`: the
//!   kernel's own intents (`sys.status`, `agent.query`, `net.status`) answer
//!   with an `i64`; intents a process serves answer with an `i64` and up to
//!   [`MAX_DATA`] bytes;
//! * `REGISTER` an intent in the `app` namespace (WRITE on the process's
//!   `app` namespace capability), receive each invocation as a `DELIVERY`
//!   and `ANSWER` it; `GRANT` another process EXECUTE on it (or register it
//!   `PUBLIC`: every caller gets EXECUTE on first use), `RETIRE` it;
//! * `DESCRIBE` an intent (its schema).
//!
//! Authority and audit are the bus's: registration goes through
//! [`Bus::register`] (namespace capability, `SchemaRegistered`), every call
//! through [`Bus::admit`] (EXECUTE on an `Object::Intent` the caller holds;
//! `IntentSent` / `IntentDenied` / `IntentRejected` in the caller's chain),
//! every answer is recorded `IntentHandled` in the handler's chain. The
//! messages themselves are copies the personality carries between the two
//! descriptors (Ring 3 shares no arena with the kernel), as AF_UNIX carries
//! its bytes. Bus work runs as jobs (`BUS` then the registry, with `LINUX`
//! dropped); a kernel intent's answer is computed with no lock held.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;

use cherub_cap::{CapId, Rights};
use dominion_bus::{Bus, BusError, FieldType, MessageView, MessageWriter, Schema, SchemaId};
use ophanim_agent::{AgentId, AuditKind, Object, Registry};

use crate::errno::*;
use crate::files::{ev, o};
use crate::jobs::{HostJob, HostVal};
use crate::linux::{Host, Id, Linux, Obj};
use crate::mm::UserSpace;
use crate::waitq::{Edge, Waitq};

/// Record opcodes.
pub mod op {
    /// Command: invoke an intent.
    pub const CALL: u32 = 1;
    /// Command: register an intent in the `app` namespace.
    pub const REGISTER: u32 = 2;
    /// Command: answer a delivery.
    pub const ANSWER: u32 = 3;
    /// Command: give a process EXECUTE on an intent one serves.
    pub const GRANT: u32 = 4;
    /// Command: withdraw an intent one serves.
    pub const RETIRE: u32 = 5;
    /// Command: ask for an intent's schema.
    pub const DESCRIBE: u32 = 6;
    /// Event: the answer to a `CALL`.
    pub const REPLY: u32 = 0x81;
    /// Event: an invocation of an intent this descriptor serves.
    pub const DELIVERY: u32 = 0x82;
    /// Event: the answer to a `DESCRIBE`.
    pub const SCHEMA: u32 = 0x83;
}

/// Field type codes (the bus's own).
pub mod ty {
    /// `u64`.
    pub const U64: u8 = 1;
    /// `i64`.
    pub const I64: u8 = 2;
    /// Boolean (0 or 1).
    pub const BOOL: u8 = 3;
    /// UTF-8 text.
    pub const STR: u8 = 4;
    /// Bytes.
    pub const BYTES: u8 = 5;
}

/// `REGISTER` flags.
pub const REGISTER_PUBLIC: u8 = 1;
/// `SCHEMA` flags.
pub mod schema_flags {
    /// Every process may call it (registered `PUBLIC`).
    pub const PUBLIC: u8 = 1;
    /// Served by a process (not the kernel).
    pub const RING3: u8 = 2;
    /// The asking process may call it.
    pub const CALLABLE: u8 = 4;
}

/// Record header bytes: `u32 op; u32 len; u64 tag`.
pub const HEADER: usize = 16;
/// Largest reply payload of a process-served intent.
pub const MAX_DATA: usize = 4096;
/// Largest record (16 fields of 4096 bytes plus names fit).
pub const MAX_RECORD: usize = 72 * 1024;
/// Calls one descriptor may have outstanding.
pub const MAX_CALLS: usize = 64;
/// Intents one descriptor may serve.
pub const MAX_INTENTS: usize = 16;
/// Events queued on one descriptor before calls to it are refused.
pub const MAX_EVENTS: usize = 256;
/// Prefix of every intent Ring 3 registers.
pub const APP_PREFIX: &str = "app.";

/// A field value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `u64`.
    U64(u64),
    /// `i64`.
    I64(i64),
    /// Boolean.
    Bool(bool),
    /// UTF-8 text (checked by the bus).
    Str(Vec<u8>),
    /// Bytes.
    Bytes(Vec<u8>),
}

/// One field of a message: its index in the schema and its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// Schema field index.
    pub index: u8,
    /// Value.
    pub value: Value,
}

/// A field definition (`REGISTER`, `SCHEMA`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    /// Name.
    pub name: String,
    /// Type.
    pub ty: FieldType,
    /// Required in every message.
    pub required: bool,
}

/// A decoded command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// `CALL`.
    Call {
        /// Echoed in the reply.
        tag: u64,
        /// Intent name.
        name: String,
        /// Fields, in increasing index order.
        fields: Vec<Field>,
    },
    /// `REGISTER`.
    Register {
        /// Intent name (`app.` ...).
        name: String,
        /// Schema version.
        version: u16,
        /// Every process may call it.
        public: bool,
        /// Fields.
        fields: Vec<Spec>,
    },
    /// `ANSWER`.
    Answer {
        /// The delivery's token.
        token: u64,
        /// Result.
        result: i64,
        /// Reply data.
        data: Vec<u8>,
    },
    /// `GRANT`.
    Grant {
        /// Target process.
        pid: u32,
        /// Rights (EXECUTE only).
        rights: u32,
        /// Intent name.
        name: String,
    },
    /// `RETIRE`.
    Retire {
        /// Intent name.
        name: String,
    },
    /// `DESCRIBE`.
    Describe {
        /// Echoed in the event.
        tag: u64,
        /// Intent name.
        name: String,
    },
}

fn pad8(n: usize) -> usize {
    n.div_ceil(8) * 8
}

struct Rd<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Errno> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.b.len()).ok_or(EINVAL)?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, Errno> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Errno> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2")))
    }
    fn u32(&mut self) -> Result<u32, Errno> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn u64(&mut self) -> Result<u64, Errno> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn zero(&mut self, n: usize) -> Result<(), Errno> {
        if self.take(n)?.iter().any(|&x| x != 0) { Err(EINVAL) } else { Ok(()) }
    }
    /// `n` bytes, then zero padding to the next multiple of 8.
    fn padded(&mut self, n: usize) -> Result<&'a [u8], Errno> {
        let s = self.take(n)?;
        self.zero(pad8(n) - n)?;
        Ok(s)
    }
    fn name(&mut self, n: usize) -> Result<String, Errno> {
        if n == 0 || n > dominion_bus::schema::MAX_NAME {
            return Err(EINVAL);
        }
        let s = core::str::from_utf8(self.padded(n)?).map_err(|_| EINVAL)?;
        Ok(String::from(s))
    }
    fn end(&self) -> Result<(), Errno> {
        if self.at == self.b.len() { Ok(()) } else { Err(EINVAL) }
    }
}

fn field_type(code: u8, max: u16) -> Result<FieldType, Errno> {
    Ok(match code {
        ty::U64 => FieldType::U64,
        ty::I64 => FieldType::I64,
        ty::BOOL => FieldType::Bool,
        ty::STR => FieldType::Str { max },
        ty::BYTES => FieldType::Bytes { max },
        _ => return Err(EINVAL),
    })
}

fn type_code(t: FieldType) -> (u8, u16) {
    match t {
        FieldType::U64 => (ty::U64, 0),
        FieldType::I64 => (ty::I64, 0),
        FieldType::Bool => (ty::BOOL, 0),
        FieldType::Str { max } => (ty::STR, max),
        FieldType::Bytes { max } => (ty::BYTES, max),
    }
}

/// `n` fields: `u8 index; u8 type; u16 len; u32 0;` then the value padded to
/// 8 (scalars are 8 bytes), in strictly increasing index order.
fn read_fields(r: &mut Rd<'_>, n: usize) -> Result<Vec<Field>, Errno> {
    if n > dominion_bus::schema::MAX_FIELDS {
        return Err(EINVAL);
    }
    let mut out: Vec<Field> = Vec::with_capacity(n);
    for _ in 0..n {
        let (index, code, len) = (r.u8()?, r.u8()?, usize::from(r.u16()?));
        r.zero(4)?;
        if out.last().is_some_and(|f| f.index >= index) {
            return Err(EINVAL);
        }
        let scalar = |r: &mut Rd<'_>| if len == 8 { r.u64() } else { Err(EINVAL) };
        let value = match code {
            ty::U64 => Value::U64(scalar(r)?),
            ty::I64 => Value::I64(scalar(r)? as i64),
            ty::BOOL => match scalar(r)? {
                0 => Value::Bool(false),
                1 => Value::Bool(true),
                _ => return Err(EINVAL),
            },
            ty::STR | ty::BYTES if len <= MAX_DATA => {
                let v = r.padded(len)?.to_vec();
                if code == ty::STR { Value::Str(v) } else { Value::Bytes(v) }
            }
            _ => return Err(EINVAL),
        };
        out.push(Field { index, value });
    }
    Ok(out)
}

fn write_fields(out: &mut Vec<u8>, fields: &[Field]) {
    for f in fields {
        let (code, bytes): (u8, Vec<u8>) = match &f.value {
            Value::U64(v) => (ty::U64, v.to_le_bytes().to_vec()),
            Value::I64(v) => (ty::I64, v.to_le_bytes().to_vec()),
            Value::Bool(v) => (ty::BOOL, u64::from(*v).to_le_bytes().to_vec()),
            Value::Str(v) => (ty::STR, v.clone()),
            Value::Bytes(v) => (ty::BYTES, v.clone()),
        };
        out.extend_from_slice(&[f.index, code]);
        out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        put_padded(out, &bytes);
    }
}

/// `n` specs: `u8 type; u8 required; u16 max; u16 name_len; u16 0;` then
/// the name padded to 8.
fn read_specs(r: &mut Rd<'_>, n: usize) -> Result<Vec<Spec>, Errno> {
    if n == 0 || n > dominion_bus::schema::MAX_FIELDS {
        return Err(EINVAL);
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let (code, required, max, len) = (r.u8()?, r.u8()?, r.u16()?, usize::from(r.u16()?));
        r.zero(2)?;
        if required > 1 {
            return Err(EINVAL);
        }
        let ty = field_type(code, max)?;
        if ty_has_limit(ty) != (max != 0) {
            return Err(EINVAL);
        }
        let name = r.name(len)?;
        out.push(Spec { name, ty, required: required == 1 });
    }
    Ok(out)
}

fn ty_has_limit(t: FieldType) -> bool {
    matches!(t, FieldType::Str { .. } | FieldType::Bytes { .. })
}

fn write_specs(out: &mut Vec<u8>, schema: &Schema) {
    for f in schema.fields() {
        let (code, max) = type_code(f.ty());
        out.extend_from_slice(&[code, u8::from(f.required())]);
        out.extend_from_slice(&max.to_le_bytes());
        out.extend_from_slice(&(f.name().len() as u16).to_le_bytes());
        out.extend_from_slice(&[0; 2]);
        put_padded(out, f.name().as_bytes());
    }
}

fn put_padded(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(b);
    out.resize(out.len() + pad8(b.len()) - b.len(), 0);
}

fn record(op: u32, tag: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + body.len());
    out.extend_from_slice(&op.to_le_bytes());
    out.extend_from_slice(&((HEADER + body.len()) as u32).to_le_bytes());
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// Decode one command record (exactly the bytes of one `write`).
pub fn parse(b: &[u8]) -> Result<Command, Errno> {
    if b.len() > MAX_RECORD {
        return Err(EMSGSIZE);
    }
    let mut r = Rd { b, at: 0 };
    let (op, len, tag) = (r.u32()?, r.u32()? as usize, r.u64()?);
    if len != b.len() || len % 8 != 0 {
        return Err(EINVAL);
    }
    let cmd = match op {
        op::CALL => {
            let (n, k) = (usize::from(r.u16()?), usize::from(r.u16()?));
            r.zero(4)?;
            let name = r.name(n)?;
            Command::Call { tag, name, fields: read_fields(&mut r, k)? }
        }
        op::REGISTER => {
            let (n, version, k, flags) = (usize::from(r.u16()?), r.u16()?, usize::from(r.u8()?), r.u8()?);
            r.zero(2)?;
            if flags & !REGISTER_PUBLIC != 0 {
                return Err(EINVAL);
            }
            let name = r.name(n)?;
            Command::Register { name, version, public: flags & REGISTER_PUBLIC != 0, fields: read_specs(&mut r, k)? }
        }
        op::ANSWER => {
            let (token, result, n) = (r.u64()?, r.u64()? as i64, r.u32()? as usize);
            r.zero(4)?;
            if n > MAX_DATA {
                return Err(EMSGSIZE);
            }
            Command::Answer { token, result, data: r.padded(n)?.to_vec() }
        }
        op::GRANT => {
            let (pid, rights, n) = (r.u32()?, r.u32()?, usize::from(r.u16()?));
            r.zero(6)?;
            Command::Grant { pid, rights, name: r.name(n)? }
        }
        op::RETIRE | op::DESCRIBE => {
            let n = usize::from(r.u16()?);
            r.zero(6)?;
            let name = r.name(n)?;
            if op == op::RETIRE { Command::Retire { name } } else { Command::Describe { tag, name } }
        }
        _ => return Err(EINVAL),
    };
    r.end()?;
    Ok(cmd)
}

/// Encode a command (clients and tests; the inverse of [`parse`]).
pub fn encode(c: &Command) -> Vec<u8> {
    let mut b = Vec::new();
    let (op, tag) = match c {
        Command::Call { tag, name, fields } => {
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&(fields.len() as u16).to_le_bytes());
            b.extend_from_slice(&[0; 4]);
            put_padded(&mut b, name.as_bytes());
            write_fields(&mut b, fields);
            (op::CALL, *tag)
        }
        Command::Register { name, version, public, fields } => {
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&version.to_le_bytes());
            b.extend_from_slice(&[fields.len() as u8, if *public { REGISTER_PUBLIC } else { 0 }, 0, 0]);
            put_padded(&mut b, name.as_bytes());
            for f in fields {
                let (code, max) = type_code(f.ty);
                b.extend_from_slice(&[code, u8::from(f.required)]);
                b.extend_from_slice(&max.to_le_bytes());
                b.extend_from_slice(&(f.name.len() as u16).to_le_bytes());
                b.extend_from_slice(&[0; 2]);
                put_padded(&mut b, f.name.as_bytes());
            }
            (op::REGISTER, 0)
        }
        Command::Answer { token, result, data } => {
            b.extend_from_slice(&token.to_le_bytes());
            b.extend_from_slice(&result.to_le_bytes());
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(&[0; 4]);
            put_padded(&mut b, data);
            (op::ANSWER, 0)
        }
        Command::Grant { pid, rights, name } => {
            b.extend_from_slice(&pid.to_le_bytes());
            b.extend_from_slice(&rights.to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&[0; 6]);
            put_padded(&mut b, name.as_bytes());
            (op::GRANT, 0)
        }
        Command::Retire { name } | Command::Describe { name, .. } => {
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&[0; 6]);
            put_padded(&mut b, name.as_bytes());
            match c {
                Command::Describe { tag, .. } => (op::DESCRIBE, *tag),
                _ => (op::RETIRE, 0),
            }
        }
    };
    record(op, tag, &b)
}

/// `REPLY`: `i64 result; u32 n; u32 0;` then `n` bytes padded to 8.
pub fn reply(tag: u64, result: i64, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(16 + pad8(data.len()));
    b.extend_from_slice(&result.to_le_bytes());
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(&[0; 4]);
    put_padded(&mut b, data);
    record(op::REPLY, tag, &b)
}

/// `DELIVERY`: `u64 token; u32 sender_pid; u16 name_len; u16 nfields;` then
/// the name padded to 8 and the fields.
pub fn delivery(token: u64, pid: u32, name: &str, fields: &[Field]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&token.to_le_bytes());
    b.extend_from_slice(&pid.to_le_bytes());
    b.extend_from_slice(&(name.len() as u16).to_le_bytes());
    b.extend_from_slice(&(fields.len() as u16).to_le_bytes());
    put_padded(&mut b, name.as_bytes());
    write_fields(&mut b, fields);
    record(op::DELIVERY, 0, &b)
}

/// `SCHEMA`: `u16 name_len; u16 version; u8 nfields; u8 flags; u16 0;` then
/// the name padded to 8 and the field specs.
pub fn schema_event(tag: u64, schema: &Schema, flags: u8) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(schema.name().len() as u16).to_le_bytes());
    b.extend_from_slice(&schema.version().to_le_bytes());
    b.extend_from_slice(&[schema.fields().len() as u8, flags, 0, 0]);
    put_padded(&mut b, schema.name().as_bytes());
    write_specs(&mut b, schema);
    record(op::SCHEMA, tag, &b)
}

/// Decoded events (clients and tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// `REPLY`.
    Reply {
        /// The call's tag.
        tag: u64,
        /// Result.
        result: i64,
        /// Data.
        data: Vec<u8>,
    },
    /// `DELIVERY`.
    Delivery {
        /// Answer with this.
        token: u64,
        /// Caller.
        pid: u32,
        /// Intent.
        name: String,
        /// Fields.
        fields: Vec<Field>,
    },
    /// `SCHEMA`.
    Schema {
        /// The request's tag.
        tag: u64,
        /// Name.
        name: String,
        /// Version.
        version: u16,
        /// [`schema_flags`].
        flags: u8,
        /// Fields.
        fields: Vec<Spec>,
    },
}

/// Decode one event record.
pub fn parse_event(b: &[u8]) -> Result<Event, Errno> {
    let mut r = Rd { b, at: 0 };
    let (op, len, tag) = (r.u32()?, r.u32()? as usize, r.u64()?);
    if len != b.len() {
        return Err(EINVAL);
    }
    let e = match op {
        op::REPLY => {
            let (result, n) = (r.u64()? as i64, r.u32()? as usize);
            r.zero(4)?;
            Event::Reply { tag, result, data: r.padded(n)?.to_vec() }
        }
        op::DELIVERY => {
            let (token, pid, n, k) = (r.u64()?, r.u32()?, usize::from(r.u16()?), usize::from(r.u16()?));
            let name = r.name(n)?;
            Event::Delivery { token, pid, name, fields: read_fields(&mut r, k)? }
        }
        op::SCHEMA => {
            let (n, version, k, flags) = (usize::from(r.u16()?), r.u16()?, usize::from(r.u8()?), r.u8()?);
            r.zero(2)?;
            let name = r.name(n)?;
            Event::Schema { tag, name, version, flags, fields: read_specs(&mut r, k)? }
        }
        _ => return Err(EINVAL),
    };
    r.end()?;
    Ok(e)
}

// ---- the kernel side -------------------------------------------------------

/// Bus work for the host (run with the personality lock dropped).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BusJob {
    /// Admit a call from `agent` (one of `caps` must give EXECUTE on the
    /// intent; `public`: the handler's capability to copy EXECUTE from).
    Call { agent: AgentId, caps: Vec<CapId>, name: String, fields: Vec<Field>, public: Option<(AgentId, CapId)> },
    /// Register an intent with the namespace capability `ns`.
    Register { agent: AgentId, ns: CapId, name: String, version: u16, fields: Vec<Spec> },
    /// Copy EXECUTE on the handler's intent capability to `to`.
    Grant { from: AgentId, cap: CapId, to: AgentId },
    /// Withdraw schema `id` (the handler's `cap`; a handler that is gone
    /// already has its schema dropped).
    Retire { agent: AgentId, cap: CapId, id: u64 },
    /// An intent's schema, and whether one of `caps` may call it.
    Describe { agent: AgentId, caps: Vec<CapId>, name: String },
}

/// What bus work produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BusVal {
    /// Admitted: schema id, message hash, and the kernel's answer for a
    /// kernel intent (`None`: a process serves it). `granted`: the EXECUTE
    /// copy a `PUBLIC` intent gave the caller.
    Called { id: u64, hash: u64, answer: Option<i64>, granted: Option<CapId> },
    /// Registered: schema id and the handler's capability.
    Registered { id: u64, cap: CapId },
    /// The copy.
    Granted(CapId),
    /// Done.
    Done,
    /// The schema.
    Schema { schema: Schema, callable: bool },
}

/// The host's side of [`run`].
pub trait BusHost {
    /// Run `f` with the bus and the registry locked (`BUS` before the registry).
    fn with_bus(&mut self, f: &mut dyn FnMut(&mut Bus, &mut Registry));
    /// Run `f` with the registry locked.
    fn with_registry(&mut self, f: &mut dyn FnMut(&mut Registry));
    /// The kernel's answer to `name` from `caller` (`None`: not a kernel
    /// intent). Called with no lock held.
    fn answer(&mut self, name: &str, caller: AgentId, msg: &MessageView<'_>) -> Option<i64>;
}

fn bus_errno(e: BusError) -> Errno {
    match e {
        BusError::Denied(_) | BusError::NotANamespace | BusError::NotAnIntent | BusError::WrongIntent => EACCES,
        BusError::NoSuchSchema | BusError::NoHandler => ENOENT,
        BusError::OutsideNamespace => EPERM,
        BusError::DuplicateName => EEXIST,
        _ => EINVAL,
    }
}

/// Encode `fields` for `schema` into message words (`EINVAL` for a field the
/// schema lacks or a value of the wrong type).
fn message(schema: &Schema, fields: &[Field]) -> Result<(Box<[AtomicU64]>, usize), Errno> {
    let mut words = dominion_bus::message::HEADER_WORDS;
    for f in fields {
        let def = schema.fields().get(usize::from(f.index)).ok_or(EINVAL)?;
        let ok = matches!(
            (def.ty(), &f.value),
            (FieldType::U64, Value::U64(_))
                | (FieldType::I64, Value::I64(_))
                | (FieldType::Bool, Value::Bool(_))
                | (FieldType::Str { .. }, Value::Str(_))
                | (FieldType::Bytes { .. }, Value::Bytes(_))
        );
        if !ok {
            return Err(EINVAL);
        }
        words += 1 + match &f.value {
            Value::Str(v) | Value::Bytes(v) => v.len().div_ceil(8),
            _ => 1,
        };
    }
    let buf = dominion_ring::zeroed(words);
    let mut w = MessageWriter::new(schema, &buf);
    for f in fields {
        let name = schema.fields()[usize::from(f.index)].name();
        w = match &f.value {
            Value::U64(v) => w.u64(name, *v),
            Value::I64(v) => w.i64(name, *v),
            Value::Bool(v) => w.bool(name, *v),
            Value::Str(v) => w.str(name, core::str::from_utf8(v).map_err(|_| EINVAL)?),
            Value::Bytes(v) => w.bytes(name, v),
        };
    }
    let n = w.finish().map_err(|_| EINVAL)?;
    Ok((buf, n))
}

/// Run bus work for the personality (both hosts share this).
pub fn run<B: BusHost>(b: &mut B, job: BusJob) -> Result<BusVal, Errno> {
    match job {
        BusJob::Call { agent, caps, name, fields, public } => call(b, agent, &caps, &name, &fields, public),
        BusJob::Register { agent, ns, name, version, fields } => {
            let defs: Vec<(&str, FieldType, bool)> =
                fields.iter().map(|f| (f.name.as_str(), f.ty, f.required)).collect();
            let schema = Schema::new(&name, version, &defs).map_err(|_| EINVAL)?;
            let mut out = Err(EINVAL);
            let mut schema = Some(schema);
            b.with_bus(&mut |bus, r| {
                if let Some(s) = schema.take() {
                    out = bus.register(r, agent, ns, s).map_err(bus_errno);
                }
            });
            out.map(|(id, cap)| BusVal::Registered { id: id.get(), cap })
        }
        BusJob::Grant { from, cap, to } => {
            let mut out = Err(EACCES);
            b.with_registry(&mut |r| out = r.grant_copy(from, cap, to, Rights::EXECUTE).map_err(|_| EACCES));
            out.map(BusVal::Granted)
        }
        BusJob::Retire { agent, cap, id } => {
            b.with_bus(&mut |bus, r| {
                if bus.retire(r, agent, cap).is_err() {
                    bus.retire_orphan(r, id);
                }
            });
            Ok(BusVal::Done)
        }
        BusJob::Describe { agent, caps, name } => {
            let mut out = Err(ENOENT);
            b.with_bus(&mut |bus, r| {
                let Some(id) = bus.find(&name) else { return };
                let Some(e) = bus.schema(id) else { return };
                let callable = holds(r, agent, &caps, id);
                out = Ok(BusVal::Schema { schema: e.schema().clone(), callable });
            });
            out
        }
    }
}

/// One of `caps` gives `agent` EXECUTE on schema `id`.
fn holds(r: &Registry, agent: AgentId, caps: &[CapId], id: SchemaId) -> bool {
    caps.iter().any(|&c| matches!(r.lookup(agent, c, Rights::EXECUTE), Ok(Object::Intent(x)) if x == id.get()))
}

/// An admitted call: schema, id, handler, message hash, the EXECUTE copy a
/// PUBLIC intent minted, and the encoded message (words, length).
type Admitted = (Schema, SchemaId, AgentId, u64, Option<CapId>, Box<[AtomicU64]>, usize);

fn call<B: BusHost>(
    b: &mut B,
    agent: AgentId,
    caps: &[CapId],
    name: &str,
    fields: &[Field],
    public: Option<(AgentId, CapId)>,
) -> Result<BusVal, Errno> {
    let mut admitted: Result<Admitted, Errno> = Err(ENOENT);
    b.with_bus(&mut |bus, r| {
        admitted = (|| {
            let id = bus.find(name).ok_or(ENOENT)?;
            let entry = bus.schema(id).ok_or(ENOENT)?.clone();
            let mut cap = caps.iter().copied().find(|&c| holds(r, agent, &[c], id));
            let mut granted = None;
            if cap.is_none()
                && let Some((handler, hcap)) = public
                && handler == entry.handler()
            {
                let c = r.grant_copy(handler, hcap, agent, Rights::EXECUTE).map_err(|_| EACCES)?;
                (cap, granted) = (Some(c), Some(c));
            }
            let Some(cap) = cap else {
                let code = BusError::Denied(ophanim_agent::AgentError::NotAnAgent).code();
                let _ = r.record(agent, AuditKind::IntentDenied, id.get(), code);
                return Err(EACCES);
            };
            let (buf, n) = message(entry.schema(), fields).inspect_err(|_| {
                let _ = r.record(agent, AuditKind::IntentRejected, id.get(), 0);
            })?;
            let (_, hash) = bus.admit(r, agent, cap, &buf[..n]).map_err(bus_errno)?;
            Ok((entry.schema().clone(), id, entry.handler(), hash, granted, buf, n))
        })();
    });
    let (schema, id, handler, hash, granted, buf, n) = admitted?;
    // The kernel's own intents are answered here, with no lock held.
    let answer = b.answer(name, agent, &MessageView::new(&schema, &buf[..n]));
    if answer.is_some() {
        b.with_registry(&mut |r| {
            let _ = r.record(handler, AuditKind::IntentHandled, id.get(), hash);
        });
    }
    Ok(BusVal::Called { id: id.get(), hash, answer, granted })
}

// ---- the personality side ----------------------------------------------------

/// An open `/dev/aetherion-bus` description.
#[derive(Debug)]
struct Desc {
    events: VecDeque<Vec<u8>>,
    /// Read edges: events queued.
    wq: Waitq,
    /// Calls it made that are not answered yet.
    calls: usize,
}

/// An intent a descriptor serves.
#[derive(Debug)]
struct Served {
    desc: u64,
    agent: AgentId,
    cap: CapId,
    id: u64,
    public: bool,
}

/// A call waiting for its handler's answer.
#[derive(Debug)]
struct Call {
    caller: u64,
    tag: u64,
    intent: String,
    id: u64,
    hash: u64,
    handler: u64,
}

/// The personality's bus bookkeeping.
#[derive(Debug, Default)]
pub struct BusState {
    descs: BTreeMap<u64, Desc>,
    served: BTreeMap<String, Served>,
    calls: BTreeMap<u64, Call>,
    next_token: u64,
}

impl BusState {
    fn push(&mut self, desc: u64, ev: Vec<u8>) -> Vec<Id> {
        match self.descs.get_mut(&desc) {
            Some(d) => {
                d.events.push_back(ev);
                d.wq.wake(Edge::Read)
            }
            None => Vec::new(),
        }
    }

    /// Fail every call to `intent` with `-ECONNRESET`.
    fn fail_calls(&mut self, intent: &str) -> Vec<Id> {
        let gone: Vec<u64> = self.calls.iter().filter(|(_, c)| c.intent == intent).map(|(&t, _)| t).collect();
        let mut wake = Vec::new();
        for t in gone {
            let c = self.calls.remove(&t).expect("listed");
            if let Some(d) = self.descs.get_mut(&c.caller) {
                d.calls -= 1;
            }
            wake.extend(self.push(c.caller, reply(c.tag, -ECONNRESET, &[])));
        }
        wake
    }
}

impl<S: UserSpace> Linux<S> {
    /// `open("/dev/aetherion-bus")`: any process (each command is checked).
    pub(crate) fn open_bus_node(&mut self) -> Result<Obj, Errno> {
        let id = self.alloc_obj();
        self.ibus.descs.insert(id, Desc { events: VecDeque::new(), wq: Waitq::default(), calls: 0 });
        Ok(Obj::BusNode(id))
    }

    fn bus_job(&mut self, j: BusJob) -> Result<BusVal, Errno> {
        match self.host_job(HostJob::Bus(j))? {
            HostVal::Bus(v) => Ok(v),
            _ => Err(EIO),
        }
    }

    /// One command written to bus descriptor `desc` by process `pid`.
    pub(crate) fn bus_node_write<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        desc: u64,
        data: &[u8],
    ) -> Result<usize, Errno> {
        let cmd = parse(data)?;
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let agent = p.agent;
        let mut wake = Vec::new();
        match cmd {
            Command::Call { tag, name, fields } => {
                if self.ibus.descs.get(&desc).ok_or(EBADF)?.calls >= MAX_CALLS {
                    return Err(EAGAIN);
                }
                let served = self.ibus.served.get(&name);
                if let Some(s) = served
                    && self.ibus.descs.get(&s.desc).is_none_or(|d| d.events.len() >= MAX_EVENTS)
                {
                    return Err(EAGAIN);
                }
                let public = served.filter(|s| s.public).map(|s| (s.agent, s.cap));
                let caps = p.intents.clone();
                let job = BusJob::Call { agent, caps, name: name.clone(), fields: fields.clone(), public };
                let BusVal::Called { id, hash, answer, granted } = self.bus_job(job)? else { return Err(EIO) };
                // After the last job: commit.
                if let (Some(c), Some(p)) = (granted, self.procs.get_mut(&pid)) {
                    p.intents.push(c);
                }
                match answer {
                    Some(r) => wake.extend(self.ibus.push(desc, reply(tag, r, &[]))),
                    None => {
                        let Some(handler) = self.ibus.served.get(&name).filter(|s| s.id == id).map(|s| s.desc) else {
                            return Err(ECONNREFUSED);
                        };
                        let token = self.ibus.next_token;
                        self.ibus.next_token += 1;
                        self.ibus
                            .calls
                            .insert(token, Call { caller: desc, tag, intent: name.clone(), id, hash, handler });
                        if let Some(d) = self.ibus.descs.get_mut(&desc) {
                            d.calls += 1;
                        }
                        wake.extend(self.ibus.push(handler, delivery(token, pid.unsigned_abs(), &name, &fields)));
                    }
                }
            }
            Command::Register { name, version, public, fields } => {
                if !name.starts_with(APP_PREFIX) {
                    return Err(EPERM);
                }
                if self.ibus.served.values().filter(|s| s.desc == desc).count() >= MAX_INTENTS {
                    return Err(ENOSPC);
                }
                let ns = p.app.ok_or(EACCES)?;
                let job = BusJob::Register { agent, ns, name: name.clone(), version, fields };
                let BusVal::Registered { id, cap } = self.bus_job(job)? else { return Err(EIO) };
                self.ibus.served.insert(name, Served { desc, agent, cap, id, public });
            }
            Command::Answer { token, result, data } => {
                let c = self.ibus.calls.get(&token).filter(|c| c.handler == desc).ok_or(ENOENT)?;
                let (id, hash) = (c.id, c.hash);
                // The handler's audit chain (the registry only: allowed under
                // the personality lock).
                host.registry(|r| {
                    let _ = r.record(agent, AuditKind::IntentHandled, id, hash);
                });
                let c = self.ibus.calls.remove(&token).expect("checked");
                if let Some(d) = self.ibus.descs.get_mut(&c.caller) {
                    d.calls -= 1;
                }
                wake.extend(self.ibus.push(c.caller, reply(c.tag, result, &data)));
            }
            Command::Grant { pid: to, rights, name } => {
                if rights != u32::from(Rights::EXECUTE.bits()) {
                    return Err(EINVAL);
                }
                let s = self.ibus.served.get(&name).filter(|s| s.desc == desc).ok_or(ENOENT)?;
                let (from, cap) = (s.agent, s.cap);
                let to = Id::try_from(to).map_err(|_| ESRCH)?;
                let to_agent = self.procs.get(&to).ok_or(ESRCH)?.agent;
                let BusVal::Granted(c) = self.bus_job(BusJob::Grant { from, cap, to: to_agent })? else {
                    return Err(EIO);
                };
                if let Some(p) = self.procs.get_mut(&to) {
                    p.intents.push(c);
                }
            }
            Command::Retire { name } => {
                let s = self.ibus.served.get(&name).filter(|s| s.desc == desc).ok_or(ENOENT)?;
                let (agent, cap, id) = (s.agent, s.cap, s.id);
                self.bus_job(BusJob::Retire { agent, cap, id })?;
                self.ibus.served.remove(&name);
                wake.extend(self.ibus.fail_calls(&name));
            }
            Command::Describe { tag, name } => {
                if self.ibus.descs.get(&desc).ok_or(EBADF)?.events.len() >= MAX_EVENTS {
                    return Err(EAGAIN);
                }
                let caps = p.intents.clone();
                let BusVal::Schema { schema, callable } =
                    self.bus_job(BusJob::Describe { agent, caps, name: name.clone() })?
                else {
                    return Err(EIO);
                };
                let served = self.ibus.served.get(&name);
                let public = served.is_some_and(|s| s.public);
                let flags = if served.is_some() { schema_flags::RING3 } else { 0 }
                    | if public { schema_flags::PUBLIC } else { 0 }
                    | if callable || public { schema_flags::CALLABLE } else { 0 };
                wake.extend(self.ibus.push(desc, schema_event(tag, &schema, flags)));
            }
        }
        self.wake_all(wake);
        Ok(data.len())
    }

    /// Read one event. `Ok(None)`: would block (waiter registered).
    pub(crate) fn bus_node_read(&mut self, tid: Id, file: u64, iov: &[(u64, usize)]) -> Result<Option<usize>, Errno> {
        let room = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1));
        let f = self.files.get(&file).ok_or(EBADF)?;
        let nonblock = f.flags & o::NONBLOCK != 0;
        let Obj::BusNode(desc) = f.obj else { return Err(EBADF) };
        let d = self.ibus.descs.get_mut(&desc).ok_or(EBADF)?;
        let Some(ev) = d.events.front() else {
            if nonblock {
                return Err(EAGAIN);
            }
            d.wq.wait(tid);
            return Ok(None);
        };
        if room < ev.len() {
            return Err(EINVAL);
        }
        let ev = ev.clone();
        let n = self.scatter(tid, iov, &ev)?;
        if let Some(d) = self.ibus.descs.get_mut(&desc) {
            d.events.pop_front();
        }
        Ok(Some(n))
    }

    /// Bytes of the next event (`FIONREAD`), 0 if none.
    pub(crate) fn bus_node_pending(&self, desc: u64) -> usize {
        self.ibus.descs.get(&desc).and_then(|d| d.events.front()).map_or(0, Vec::len)
    }

    pub(crate) fn bus_node_readiness(&self, desc: u64) -> u32 {
        match self.ibus.descs.get(&desc) {
            Some(d) if !d.events.is_empty() => ev::IN | ev::OUT,
            Some(_) => ev::OUT,
            None => ev::NVAL,
        }
    }

    pub(crate) fn bus_node_edges(&self, desc: u64) -> (u64, u64) {
        self.ibus.descs.get(&desc).map_or((0, 0), |d| d.wq.seq())
    }

    pub(crate) fn bus_node_wait(&mut self, tid: Id, desc: u64) {
        if let Some(d) = self.ibus.descs.get_mut(&desc) {
            d.wq.wait(tid);
        }
    }

    /// The description's last close: retire what it served (deferred),
    /// answer its callers `-ECONNRESET`, forget its own calls.
    pub(crate) fn close_bus_node(&mut self, desc: u64) {
        let Some(d) = self.ibus.descs.remove(&desc) else { return };
        let mut wake: Vec<Id> = d.wq.into_waiters();
        let names: Vec<String> =
            self.ibus.served.iter().filter(|(_, s)| s.desc == desc).map(|(n, _)| n.clone()).collect();
        for n in names {
            let s = self.ibus.served.remove(&n).expect("listed");
            self.deferred.close.push(crate::jobs::Close::Bus { agent: s.agent, cap: s.cap, id: s.id });
            wake.extend(self.ibus.fail_calls(&n));
        }
        self.ibus.calls.retain(|_, c| c.caller != desc);
        self.wake_all(wake);
    }

    /// `(descriptors, served intents, calls)` still open (leak accounting:
    /// `(0, 0, 0)` once every process is gone).
    pub fn bus_residue(&self) -> (usize, usize, usize) {
        (self.ibus.descs.len(), self.ibus.served.len(), self.ibus.calls.len())
    }
}
