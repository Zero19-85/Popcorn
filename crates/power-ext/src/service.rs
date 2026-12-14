//! The `ext.*` intents: `ext.load`, `ext.invoke`, `ext.unload`.
//!
//! * `ext.load { runtime, host?, classes?, hook?, fuel?, name?, module }`:
//!   WRITE on the sender's `Object::ExtRuntime` capability (`runtime`);
//!   `host`, if given, names an `Object::ExtHost(mask)` capability with
//!   EXECUTE: the extension may import from `mask & classes` (all of
//!   `mask` without `classes`), nothing without one. The module is
//!   verified, instantiated and its start function run; the reply is the
//!   handle of a new `Object::Extension(id)` capability (with the runtime
//!   capability's EXECUTE / WRITE / GRANT) minted into the sender's table as
//!   a child of `runtime`, so
//!   revoking the runtime capability revokes every extension loaded through
//!   it. Refusals: `-EACCES` (authority), `-ENOEXEC` (the module), `-E2BIG`
//!   (limits).
//! * `ext.invoke { ext, func, a0..a3?, input?, at?, fuel? }`: EXECUTE on the
//!   extension; `input` is copied into its memory at `at` first; `fuel` is
//!   capped by the extension's limit. Reply: the first result (`i32`
//!   sign-extended; 0 without results), or `-errno` for a trap (`-ETIME`
//!   out of fuel, `-EFAULT` out of bounds, `-EPERM` host call denied, ...).
//!   Results that are negative numbers are therefore ambiguous on the bus;
//!   extensions meant to be invoked over it return non-negative values.
//! * `ext.unload { ext }`: WRITE on the extension. The capability (and
//!   everything derived from it) is deleted.
//!
//! Every outcome is audited in the **sender's** chain (`ExtLoaded`,
//! `ExtInvoked`, `ExtTrapped`, `ExtUnloaded`, `ExtDenied`). A host call
//! refused at run time is audited `ExtDenied` (b = the class bits) in the
//! chain of the agent that loaded the extension, whose capability decided.
//!
//! Handling is split so the kernel can keep its locks apart: [`decode`]
//! reads the message, [`authorize`] checks capabilities (registry only),
//! [`ExtService`] runs the request (runtime only, no registry), and the
//! `finish_*` / [`audit_invoke`] functions record the outcome (registry
//! only). [`ExtService::handle`] chains them for callers holding everything.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use dominion_bus::{Delivery, FieldType, Schema};
use ophanim_agent::{AgentId, AuditKind, Object, Registry};

use crate::host::{Class, Host};
use crate::runtime::{Hook, InvokeError, LoadOptions, Outcome, Runtime};
use crate::{Limits, LoadError};

/// Intent names.
pub const EXT_LOAD: &str = "ext.load";
/// See [`EXT_LOAD`].
pub const EXT_INVOKE: &str = "ext.invoke";
/// See [`EXT_LOAD`].
pub const EXT_UNLOAD: &str = "ext.unload";

/// Largest module an `ext.load` message carries.
pub const MAX_MODULE: u16 = 4096;

/// The schemas an extension service registers (in an `ext` namespace).
pub fn schemas() -> [Schema; 3] {
    let load = Schema::new(
        EXT_LOAD,
        1,
        &[
            ("runtime", FieldType::U64, true),
            ("host", FieldType::U64, false),
            ("classes", FieldType::U64, false),
            ("hook", FieldType::U64, false),
            ("fuel", FieldType::U64, false),
            ("name", FieldType::Str { max: 32 }, false),
            ("module", FieldType::Bytes { max: MAX_MODULE }, true),
        ],
    )
    .expect("static schema");
    let invoke = Schema::new(
        EXT_INVOKE,
        1,
        &[
            ("ext", FieldType::U64, true),
            ("func", FieldType::Str { max: 64 }, true),
            ("a0", FieldType::U64, false),
            ("a1", FieldType::U64, false),
            ("a2", FieldType::U64, false),
            ("a3", FieldType::U64, false),
            ("input", FieldType::Bytes { max: 4096 }, false),
            ("at", FieldType::U64, false),
            ("fuel", FieldType::U64, false),
        ],
    )
    .expect("static schema");
    let unload = Schema::new(EXT_UNLOAD, 1, &[("ext", FieldType::U64, true)]).expect("static schema");
    [load, invoke, unload]
}

const EINVAL: i64 = 22;
const EACCES: i64 = 13;
const ENOENT: i64 = 2;

/// A decoded request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// `ext.load`.
    Load {
        /// Sender.
        client: AgentId,
        /// Runtime capability handle.
        runtime: u64,
        /// Host capability handle (0: none).
        host: u64,
        /// Classes asked for (`None`: everything the host capability has).
        classes: Option<u64>,
        /// Hook.
        hook: Option<Hook>,
        /// Fuel per invocation (0: the default).
        fuel: u64,
        /// Name.
        name: String,
        /// The binary.
        module: Vec<u8>,
    },
    /// `ext.invoke`.
    Invoke {
        /// Sender.
        client: AgentId,
        /// Extension capability handle.
        ext: u64,
        /// Exported function.
        func: String,
        /// Arguments.
        args: [u64; 4],
        /// Bytes to copy in first, and where.
        input: Option<(u64, Vec<u8>)>,
        /// Fuel (0: the extension's limit).
        fuel: u64,
    },
    /// `ext.unload`.
    Unload {
        /// Sender.
        client: AgentId,
        /// Extension capability handle.
        ext: u64,
    },
}

impl Request {
    /// The sender.
    pub fn client(&self) -> AgentId {
        match self {
            Request::Load { client, .. } | Request::Invoke { client, .. } | Request::Unload { client, .. } => *client,
        }
    }
}

/// Fuel per invocation when `ext.load` names none.
pub const DEFAULT_FUEL: u64 = 1_000_000;

/// Read a delivered `ext.*` message.
pub fn decode(d: &Delivery<'_>) -> Result<Request, i64> {
    let m = &d.message;
    let client = d.client;
    let bytes = |name: &str| {
        m.bytes(name).map(|b| {
            let mut v = alloc::vec![0u8; b.len()];
            b.copy_to(&mut v);
            v
        })
    };
    match m.schema().name() {
        EXT_LOAD => {
            let name = bytes("name").map(|v| String::from_utf8(v).map_err(|_| -EINVAL)).transpose()?;
            let hook = match m.u64("hook").unwrap_or(0) {
                0 => None,
                c => Some(Hook::from_code(c).ok_or(-EINVAL)?),
            };
            Ok(Request::Load {
                client,
                runtime: m.u64("runtime").ok_or(-EINVAL)?,
                host: m.u64("host").unwrap_or(0),
                classes: m.u64("classes"),
                hook,
                fuel: m.u64("fuel").unwrap_or(0),
                name: name.unwrap_or_default(),
                module: bytes("module").ok_or(-EINVAL)?,
            })
        }
        EXT_INVOKE => {
            let mut func = alloc::vec![0u8; 64];
            let s = m.str("func").ok_or(-EINVAL)?;
            let n = s.copy_to(&mut func);
            func.truncate(n);
            let func = String::from_utf8(func).map_err(|_| -EINVAL)?;
            let a = |n| m.u64(n).unwrap_or(0);
            let input = bytes("input").map(|b| (m.u64("at").unwrap_or(0), b));
            Ok(Request::Invoke {
                client,
                ext: m.u64("ext").ok_or(-EINVAL)?,
                func,
                args: [a("a0"), a("a1"), a("a2"), a("a3")],
                input,
                fuel: m.u64("fuel").unwrap_or(0),
            })
        }
        EXT_UNLOAD => Ok(Request::Unload { client, ext: m.u64("ext").ok_or(-EINVAL)? }),
        _ => Err(-EINVAL),
    }
}

/// Who may let an extension call host functions: the loader, through its
/// `Object::ExtHost` capability, for the classes granted at load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gate {
    /// The loading agent.
    pub agent: AgentId,
    /// Its host capability (`None`: no host functions at all).
    pub host: Option<CapId>,
    /// Classes granted at load.
    pub granted: Class,
}

/// What [`authorize`] established.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    /// Load under runtime capability `parent` with `gate`.
    Load {
        /// The sender's runtime capability (parent of the new one).
        parent: CapId,
        /// Host authority.
        gate: Gate,
    },
    /// Act on extension `id` through `cap`.
    Ext {
        /// Extension id.
        id: u64,
        /// The sender's capability.
        cap: CapId,
    },
}

fn denied(reg: &mut Registry, client: AgentId, ext: u64, errno: i64) -> i64 {
    let _ = reg.record(client, AuditKind::ExtDenied, ext, errno as u64);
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
        Request::Load { runtime, host, classes, .. } => {
            let Some((parent, Object::ExtRuntime(_))) = cap(reg, *runtime, Rights::WRITE) else {
                return Err(denied(reg, client, 0, EACCES));
            };
            let gate = if *host == 0 {
                Gate { agent: client, host: None, granted: Class::NONE }
            } else {
                let Some((h, Object::ExtHost(mask))) = cap(reg, *host, Rights::EXECUTE) else {
                    return Err(denied(reg, client, 0, EACCES));
                };
                let want = Class(classes.unwrap_or(mask));
                Gate { agent: client, host: Some(h), granted: Class(mask).and(want) }
            };
            Ok(Auth::Load { parent, gate })
        }
        Request::Invoke { ext, .. } | Request::Unload { ext, .. } => {
            let needed = if matches!(req, Request::Unload { .. }) { Rights::WRITE } else { Rights::EXECUTE };
            match cap(reg, *ext, needed) {
                Some((cap, Object::Extension(id))) => Ok(Auth::Ext { id, cap }),
                _ => Err(denied(reg, client, 0, EACCES)),
            }
        }
    }
}

/// May an extension with `gate` call a host function of `class` now? A
/// live capability lookup; a refusal is audited (`ExtDenied`, a = `ext`,
/// b = the class bits) in the loader's chain.
pub fn host_allowed(reg: &mut Registry, gate: &Gate, ext: u64, class: Class) -> bool {
    let ok = gate.granted.contains(class)
        && gate.host.is_some_and(|h| {
            matches!(reg.lookup(gate.agent, h, Rights::EXECUTE), Ok(Object::ExtHost(mask)) if Class(mask).contains(class))
        });
    if !ok {
        let _ = reg.record(gate.agent, AuditKind::ExtDenied, ext, class.0);
    }
    ok
}

/// One loaded extension's authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    /// The loader's `Object::Extension` capability (the original handed out).
    pub cap: CapId,
    /// Host authority.
    pub gate: Gate,
}

/// The runtime plus who owns what.
#[derive(Debug)]
pub struct ExtService {
    /// Loaded extensions.
    pub rt: Runtime,
    owners: BTreeMap<u64, Owner>,
}

impl ExtService {
    /// An empty service.
    pub fn new(limits: Limits, max_extensions: usize) -> Self {
        Self { rt: Runtime::new(limits, max_extensions), owners: BTreeMap::new() }
    }

    /// Owner of extension `id`.
    pub fn owner(&self, id: u64) -> Option<&Owner> {
        self.owners.get(&id)
    }

    /// Verify and instantiate an authorized `ext.load` (no registry).
    /// `host` runs the start function.
    pub fn load(&mut self, req: &Request, auth: &Auth, host: &mut dyn Host) -> Result<u64, LoadError> {
        let (Request::Load { hook, fuel, name, module, .. }, Auth::Load { gate, .. }) = (req, auth) else {
            return Err(LoadError::Malformed { at: 0, what: "not a load" });
        };
        let opts = LoadOptions {
            name: name.clone(),
            hook: *hook,
            fuel: if *fuel == 0 { DEFAULT_FUEL } else { *fuel },
            classes: gate.granted,
        };
        self.rt.load(module, opts, host)
    }

    /// Record a load's outcome (registry only): mint the extension
    /// capability and audit. A load whose capability cannot be minted is
    /// undone. Returns the reply.
    pub fn finish_load(&mut self, reg: &mut Registry, req: &Request, auth: &Auth, r: Result<u64, LoadError>) -> i64 {
        let client = req.client();
        let Auth::Load { parent, gate } = *auth else { return -EINVAL };
        let id = match r {
            Ok(id) => id,
            Err(e) => return denied(reg, client, 0, e.errno()),
        };
        // The extension capability carries the runtime capability's
        // EXECUTE (invoke), WRITE (unload) and GRANT.
        let rights = parent.rights() & (Rights::EXECUTE | Rights::WRITE | Rights::GRANT);
        match reg.mint_derived(client, parent, Object::Extension(id), rights) {
            Ok(cap) => {
                self.owners.insert(id, Owner { cap, gate });
                let d = self.rt.get(id).map_or([0; 32], |e| e.instance().module().digest());
                let _ = reg.record(client, AuditKind::ExtLoaded, id, u64::from_le_bytes(d[..8].try_into().expect("8")));
                cap.handle() as i64
            }
            Err(_) => {
                self.rt.unload(id);
                denied(reg, client, id, EACCES)
            }
        }
    }

    /// Unload an authorized `ext.unload` and delete its capability (and
    /// what was derived from it). Registry only besides the runtime.
    pub fn unload(&mut self, reg: &mut Registry, req: &Request, auth: &Auth) -> i64 {
        let Auth::Ext { id, cap } = *auth else { return -EINVAL };
        let client = req.client();
        if !self.rt.unload(id) {
            return denied(reg, client, id, ENOENT);
        }
        self.owners.remove(&id);
        let _ = reg.delete(client, cap);
        let _ = reg.record(client, AuditKind::ExtUnloaded, id, 0);
        0
    }

    /// Unload extensions whose owner capability is gone (revoked, deleted,
    /// or the owner exited). Returns their ids.
    pub fn sweep(&mut self, reg: &Registry) -> Vec<u64> {
        let dead: Vec<u64> = self
            .owners
            .iter()
            .filter(|(id, o)| reg.lookup(o.gate.agent, o.cap, Rights::NONE) != Ok(Object::Extension(**id)))
            .map(|(&id, _)| id)
            .collect();
        for id in &dead {
            self.owners.remove(id);
            self.rt.unload(*id);
        }
        dead
    }

    /// Handle one delivery end to end, running invocations to completion
    /// (host calls are gated by [`host_allowed`]; their effects are dropped).
    pub fn handle(&mut self, reg: &mut Registry, d: &Delivery<'_>) -> i64 {
        let req = match decode(d) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let auth = match authorize(reg, &req) {
            Ok(a) => a,
            Err(e) => return e,
        };
        match &req {
            Request::Load { .. } => {
                let Auth::Load { gate, .. } = auth else { return -EINVAL };
                let r = {
                    let mut h = Bridge { reg, gate, ext: 0 };
                    self.load(&req, &auth, &mut h)
                };
                self.finish_load(reg, &req, &auth, r)
            }
            Request::Invoke { func, args, input, fuel, .. } => {
                let Auth::Ext { id, .. } = auth else { return -EINVAL };
                let Some(gate) = self.owners.get(&id).map(|o| o.gate) else {
                    return denied(reg, req.client(), id, ENOENT);
                };
                let r = {
                    let mut h = Bridge { reg, gate, ext: id };
                    let input = input.as_ref().map(|(at, b)| (*at, &b[..]));
                    self.rt.invoke(id, func, args, input, *fuel, &mut h)
                };
                audit_invoke(reg, req.client(), id, r)
            }
            Request::Unload { .. } => self.unload(reg, &req, &auth),
        }
    }
}

/// Record an invocation's outcome in the sender's chain; returns the reply.
pub fn audit_invoke(reg: &mut Registry, client: AgentId, id: u64, r: Result<Outcome, InvokeError>) -> i64 {
    match r {
        Ok(o) => {
            let _ = reg.record(client, AuditKind::ExtInvoked, id, o.fuel);
            o.results.first().map_or(0, |&v| v as i64)
        }
        Err(InvokeError::Trap(t)) => {
            let _ = reg.record(client, AuditKind::ExtTrapped, id, t.code());
            -t.errno()
        }
        Err(e) => denied(reg, client, id, e.errno()),
    }
}

/// A [`Host`] over a registry-backed gate (for [`ExtService::handle`]).
struct Bridge<'a> {
    reg: &'a mut Registry,
    gate: Gate,
    ext: u64,
}

impl Host for Bridge<'_> {
    fn allowed(&mut self, class: Class) -> bool {
        host_allowed(self.reg, &self.gate, self.ext, class)
    }
    fn log(&mut self, _msg: &[u8]) {}
    fn now_ns(&mut self) -> u64 {
        0
    }
    fn emit(&mut self, _kind: u32, _value: u64) -> bool {
        true
    }
    fn random(&mut self) -> u64 {
        4
    }
}
