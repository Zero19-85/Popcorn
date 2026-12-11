//! The `adapt.*` intents and the service state.
//!
//! * `adapt.missing_symbol { case, attempt, dll, symbol, hint? }`: sent by
//!   the adapt service itself (the handler) to whoever listens: a provider
//!   is authorized by READ on this intent, which the service's owner
//!   delegates. It names no process, path or memory. The provider's reply
//!   is an acknowledgement only (0).
//! * `adapt.install_shim { adapt, case, args, tests, module? | native? }`:
//!   WRITE on the sender's `Object::Adapt` capability. The shim (a
//!   WebAssembly module, or a registered native shim's name) must pass
//!   every test vector; it is then bound to `case`'s symbol in that process
//!   only and the process resumes on trial. Reply: the handle of a new
//!   `Object::Shim(id)` capability, a child of `adapt` carrying its READ /
//!   WRITE / EXECUTE / GRANT, so revoking the service capability retires
//!   every shim installed through it. Refusals: `-EACCES`, `-ENOENT` (no
//!   such case), `-EBUSY` (the case is not waiting), `-ENOEXEC` / `-EINVAL` /
//!   `-EDOM` (the shim, its arity or a failed vector).
//! * `adapt.export_bundle { shim }`: EXECUTE on the shim (the opt-in: only
//!   an owner who opted in grants providers EXECUTE). Only a promoted shim
//!   is exported (`-EAGAIN` before). The signed bundle waits in the
//!   sender's outbox ([`Adapt::take_bundle`]); the reply is its ticket. A
//!   bundle in which a protected identifier occurs is refused (`-EPERM`).
//! * `adapt.retire_shim { shim }`: WRITE on the shim. It stops serving
//!   everywhere; a process on trial with it is rewound.
//!
//! Every outcome is audited in the sender's chain (`AdaptShimInstalled`,
//! `AdaptExported`, `AdaptRetired`, `AdaptDenied`); rollbacks and
//! promotions in the service's chain and the installer's.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use popcorn_agent::{AgentId, AuditKind, Object};
use popcorn_bus::{Delivery, FieldType, MessageError, MessageWriter, Schema};
use popcorn_cap::{CapId, Rights};
use popcorn_crypto::blake3;
use popcorn_win32_rs::{MissingSymbol, ShimRef};

use crate::bundle::{Bundle, Forbidden, SignedBundle};
use crate::engine::{Action, Engine, Event, Stage};
use crate::shim::{Code, Fault, MAX_MODULE, NativeShim, Shims, decode_tests};
use crate::{Policy, Reg};

/// Intent names.
pub const MISSING_SYMBOL: &str = "adapt.missing_symbol";
/// See [`MISSING_SYMBOL`].
pub const INSTALL_SHIM: &str = "adapt.install_shim";
/// See [`MISSING_SYMBOL`].
pub const EXPORT_BUNDLE: &str = "adapt.export_bundle";
/// See [`MISSING_SYMBOL`].
pub const RETIRE_SHIM: &str = "adapt.retire_shim";

/// Bundles waiting per agent.
pub const OUTBOX: usize = 4;

/// The schemas the service registers (in an `adapt` namespace).
pub fn schemas() -> [Schema; 4] {
    let missing = Schema::new(
        MISSING_SYMBOL,
        1,
        &[
            ("case", FieldType::U64, true),
            ("attempt", FieldType::U64, true),
            ("dll", FieldType::Str { max: 64 }, true),
            ("symbol", FieldType::Str { max: 128 }, true),
            ("hint", FieldType::Str { max: 128 }, false),
        ],
    )
    .expect("static schema");
    let install = Schema::new(
        INSTALL_SHIM,
        1,
        &[
            ("adapt", FieldType::U64, true),
            ("case", FieldType::U64, true),
            ("args", FieldType::U64, true),
            ("tests", FieldType::Bytes { max: 1024 }, true),
            ("module", FieldType::Bytes { max: MAX_MODULE as u16 }, false),
            ("native", FieldType::Str { max: 64 }, false),
        ],
    )
    .expect("static schema");
    let export = Schema::new(EXPORT_BUNDLE, 1, &[("shim", FieldType::U64, true)]).expect("static schema");
    let retire = Schema::new(RETIRE_SHIM, 1, &[("shim", FieldType::U64, true)]).expect("static schema");
    [missing, install, export, retire]
}

const ENOENT: i64 = 2;
const EAGAIN: i64 = 11;
const EACCES: i64 = 13;
const EINVAL: i64 = 22;
const ENOSPC: i64 = 28;

/// What a provider learns about a case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    /// Case number (to answer with `adapt.install_shim`).
    pub case: u64,
    /// Shims already tried for it.
    pub attempt: u64,
    /// The symbol.
    pub symbol: MissingSymbol,
}

/// Write `n` as an `adapt.missing_symbol` message.
pub fn write_notice(w: MessageWriter<'_>, n: &Notice) -> Result<usize, MessageError> {
    let w = w.u64("case", n.case).u64("attempt", n.attempt).str("dll", &n.symbol.dll).str("symbol", &n.symbol.symbol);
    if n.symbol.signature_hint.is_empty() { w.finish() } else { w.str("hint", &n.symbol.signature_hint).finish() }
}

fn text(d: &Delivery<'_>, name: &str) -> Result<Option<String>, i64> {
    match d.message.str(name) {
        Some(b) => {
            let mut v = alloc::vec![0u8; b.len()];
            b.copy_to(&mut v);
            String::from_utf8(v).map(Some).map_err(|_| -EINVAL)
        }
        None => Ok(None),
    }
}

/// Read an `adapt.missing_symbol` delivery (providers). The names are
/// re-validated.
pub fn read_notice(d: &Delivery<'_>) -> Result<Notice, i64> {
    if d.message.schema().name() != MISSING_SYMBOL {
        return Err(-EINVAL);
    }
    let m = &d.message;
    let symbol = MissingSymbol::new(
        &text(d, "dll")?.ok_or(-EINVAL)?,
        &text(d, "symbol")?.ok_or(-EINVAL)?,
        &text(d, "hint")?.unwrap_or_default(),
    )
    .ok_or(-EINVAL)?;
    Ok(Notice { case: m.u64("case").ok_or(-EINVAL)?, attempt: m.u64("attempt").ok_or(-EINVAL)?, symbol })
}

/// Who installed a shim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Owner {
    agent: AgentId,
    cap: CapId,
}

/// The soft-start service: cases, shims, bundles.
#[derive(Debug)]
pub struct Adapt {
    /// Cases.
    pub engine: Engine,
    /// Installed shims.
    pub shims: Shims,
    /// Identifiers that must never leave in a bundle.
    pub forbidden: Forbidden,
    agent: AgentId,
    owners: BTreeMap<u64, Owner>,
    promoted: BTreeSet<u64>,
    /// Secret seed of bundle keys (ratcheted after every bundle).
    seed: [u8; 32],
    outbox: BTreeMap<(AgentId, u64), Vec<u8>>,
    next_ticket: u64,
}

impl Adapt {
    /// A service run by `agent` (audits its own decisions in that chain).
    /// `seed` is secret randomness (bundle keys derive from it, ratcheted).
    pub fn new(policy: Policy, agent: AgentId, natives: &'static [NativeShim], seed: [u8; 32]) -> Self {
        Self {
            engine: Engine::new(policy),
            shims: Shims::new(natives, policy.shim_fuel),
            forbidden: Forbidden::new(),
            agent,
            owners: BTreeMap::new(),
            promoted: BTreeSet::new(),
            seed,
            outbox: BTreeMap::new(),
            next_ticket: 1,
        }
    }

    /// The service's agent.
    pub fn agent(&self) -> AgentId {
        self.agent
    }

    /// Is shim `id` promoted?
    pub fn is_promoted(&self, id: u64) -> bool {
        self.promoted.contains(&id)
    }

    /// Bundles waiting in outboxes.
    pub fn outbox_len(&self) -> usize {
        self.outbox.len()
    }

    /// The notice for `case` (what [`Action::Notify`] sends).
    pub fn notice(&self, case: u64) -> Option<Notice> {
        let c = self.engine.case(case)?;
        Some(Notice { case, attempt: u64::from(c.attempts), symbol: c.symbol.clone() })
    }

    /// `pid` called `symbol`, which nothing provides.
    pub fn missing(&mut self, pid: i32, symbol: MissingSymbol) -> Vec<Action> {
        self.engine.missing(pid, symbol)
    }

    /// The checkpoint of `case` finished.
    pub fn checkpointed(&mut self, reg: &mut impl Reg, case: u64, r: Result<u64, i64>, now: u64) -> Vec<Action> {
        let a = self.engine.checkpointed(case, r, now);
        self.settle(reg, a)
    }

    /// The rewind of `case` finished.
    pub fn rolled_back(&mut self, reg: &mut impl Reg, case: u64, r: Result<(), i64>, now: u64) -> Vec<Action> {
        let a = self.engine.rolled_back(case, r, now);
        self.settle(reg, a)
    }

    /// Something happened to `pid`.
    pub fn event(&mut self, reg: &mut impl Reg, pid: i32, ev: Event) -> Vec<Action> {
        let a = self.engine.event(pid, ev);
        self.settle(reg, a)
    }

    /// The clock moved.
    pub fn tick(&mut self, reg: &mut impl Reg, now: u64) -> Vec<Action> {
        let a = self.engine.tick(now);
        self.settle(reg, a)
    }

    /// `pid` is gone.
    pub fn exited(&mut self, reg: &mut impl Reg, pid: i32) -> Vec<Action> {
        let a = self.engine.exited(pid);
        self.settle(reg, a)
    }

    /// No provider can be told about `case`: give it up.
    pub fn give_up(&mut self, reg: &mut impl Reg, case: u64) -> Vec<Action> {
        let a = self.engine.give_up(case);
        self.settle(reg, a)
    }

    /// Call shim `id` for `pid` (the registry is not held while it runs). A
    /// failure of a shim on trial in `pid` adds the rollback to `actions`;
    /// elsewhere it only fails the call.
    pub fn call(
        &mut self,
        reg: &mut impl Reg,
        pid: i32,
        id: u64,
        args: &[u64],
        actions: &mut Vec<Action>,
    ) -> Result<u64, Fault> {
        let r = self.shims.call(id, args);
        if r.is_err()
            && self.engine.case_of(pid).is_some_and(|c| matches!(c.stage, Stage::Trial { shim, .. } if shim.id == id))
        {
            let a = self.engine.event(pid, Event::ShimTrap);
            actions.extend(self.settle(reg, a));
        }
        r
    }

    /// Audit and apply the service's side of `actions`: a rolled-back shim
    /// is retired (its capability deleted), a promoted one remembered.
    fn settle(&mut self, reg: &mut impl Reg, actions: Vec<Action>) -> Vec<Action> {
        let mut out = Vec::with_capacity(actions.len());
        for a in actions {
            match &a {
                Action::Rollback { shim, reason, .. } => {
                    let owner = self.owners.get(&shim.id).map(|o| o.agent);
                    reg.with(|r| {
                        let _ = r.record(self.agent, AuditKind::AdaptRolledBack, shim.id, *reason);
                        if let Some(o) = owner {
                            let _ = r.record(o, AuditKind::AdaptRolledBack, shim.id, *reason);
                        }
                    });
                    out.push(a.clone());
                    out.extend(self.retire(reg, shim.id, false));
                    continue;
                }
                Action::Promote { shim, symbol } => {
                    self.promoted.insert(shim.id);
                    let owner = self.owners.get(&shim.id).map(|o| o.agent);
                    reg.with(|r| {
                        let _ = r.record(self.agent, AuditKind::AdaptPromoted, shim.id, symbol.tag());
                        if let Some(o) = owner {
                            let _ = r.record(o, AuditKind::AdaptPromoted, shim.id, symbol.tag());
                        }
                    });
                }
                _ => {}
            }
            out.push(a);
        }
        out
    }

    /// Retire shim `id`: unloaded, capability deleted, unserved. With
    /// `rewind`, a case on trial with it is rolled back.
    fn retire(&mut self, reg: &mut impl Reg, id: u64, rewind: bool) -> Vec<Action> {
        let mut out = Vec::new();
        if rewind {
            let a = self.engine.shim_gone(id);
            out.extend(self.settle(reg, a));
        }
        if self.shims.remove(id).is_some() {
            self.promoted.remove(&id);
            let owner = self.owners.remove(&id);
            reg.with(|r| {
                if let Some(o) = owner {
                    let _ = r.delete(o.agent, o.cap);
                    let _ = r.record(o.agent, AuditKind::AdaptRetired, id, 0);
                }
                let _ = r.record(self.agent, AuditKind::AdaptRetired, id, 0);
            });
            out.push(Action::Retire { shim: id });
        }
        out
    }

    /// Retire shims whose capability is gone (revoked, deleted, or the
    /// installer exited).
    pub fn sweep(&mut self, reg: &mut impl Reg) -> Vec<Action> {
        let dead: Vec<u64> = reg.with(|r| {
            self.owners
                .iter()
                .filter(|(id, o)| r.lookup(o.agent, o.cap, Rights::NONE) != Ok(Object::Shim(**id)))
                .map(|(&id, _)| id)
                .collect()
        });
        dead.into_iter().flat_map(|id| self.retire(reg, id, true)).collect()
    }

    /// Take a bundle out of `agent`'s outbox.
    pub fn take_bundle(&mut self, agent: AgentId, ticket: u64) -> Option<Vec<u8>> {
        self.outbox.remove(&(agent, ticket))
    }

    fn denied(reg: &mut impl Reg, client: AgentId, a: u64, errno: i64) -> i64 {
        reg.with(|r| {
            let _ = r.record(client, AuditKind::AdaptDenied, a, errno as u64);
        });
        -errno
    }

    /// Handle one delivery of `adapt.install_shim`, `adapt.export_bundle`
    /// or `adapt.retire_shim`. Returns the reply and the actions for the
    /// kernel. The registry is taken for the capability checks, the mint
    /// and the audit only: test vectors and signing run without it.
    pub fn handle(&mut self, reg: &mut impl Reg, d: &Delivery<'_>, now: u64) -> (i64, Vec<Action>) {
        let client = d.client;
        let m = &d.message;
        let mut cap = |handle: u64, needed: Rights| {
            reg.with(|r| {
                let c = r.resolve_handle(client, handle).ok()?;
                r.lookup(client, c, needed).ok().map(|o| (c, o))
            })
        };
        match m.schema().name() {
            INSTALL_SHIM => {
                let Some((parent, Object::Adapt(_))) = cap(m.u64("adapt").unwrap_or(0), Rights::WRITE) else {
                    return (Self::denied(reg, client, 0, EACCES), Vec::new());
                };
                match self.install(reg, client, parent, d, now) {
                    Ok(r) => r,
                    Err((case, e)) => (Self::denied(reg, client, case, -e), Vec::new()),
                }
            }
            EXPORT_BUNDLE | RETIRE_SHIM => {
                let export = m.schema().name() == EXPORT_BUNDLE;
                let needed = if export { Rights::EXECUTE } else { Rights::WRITE };
                let Some((_, Object::Shim(id))) = cap(m.u64("shim").unwrap_or(0), needed) else {
                    return (Self::denied(reg, client, 0, EACCES), Vec::new());
                };
                if export {
                    (self.export(reg, client, id), Vec::new())
                } else {
                    let a = self.retire(reg, id, true);
                    (0, a)
                }
            }
            _ => (-EINVAL, Vec::new()),
        }
    }

    fn install(
        &mut self,
        reg: &mut impl Reg,
        client: AgentId,
        parent: CapId,
        d: &Delivery<'_>,
        now: u64,
    ) -> Result<(i64, Vec<Action>), (u64, i64)> {
        let m = &d.message;
        let case = m.u64("case").ok_or((0, -EINVAL))?;
        let c = self.engine.case(case).ok_or((case, -ENOENT))?;
        if !matches!(c.stage, Stage::Waiting { .. }) {
            return Err((case, -16));
        }
        let symbol = c.symbol.clone();
        let args = u8::try_from(m.u64("args").ok_or((case, -EINVAL))?).map_err(|_| (case, -EINVAL))?;
        let mut tests = alloc::vec![0u8; m.bytes("tests").map_or(0, |b| b.len())];
        m.bytes("tests").ok_or((case, -EINVAL))?.copy_to(&mut tests);
        let tests = decode_tests(&tests, args).map_err(|e| (case, -e.errno()))?;
        let code = match (m.bytes("module"), text(d, "native").map_err(|e| (case, e))?) {
            (Some(b), None) => {
                let mut v = alloc::vec![0u8; b.len()];
                b.copy_to(&mut v);
                Code::Wasm(v)
            }
            (None, Some(n)) => Code::Native(n),
            _ => return Err((case, -EINVAL)),
        };
        // Verified and run against its vectors without the registry.
        let id = self.shims.install(&symbol, args, code, tests).map_err(|e| (case, -e.errno()))?;
        let rights = parent.rights() & (Rights::READ | Rights::WRITE | Rights::EXECUTE | Rights::GRANT);
        let shim_cap = match reg.with(|r| r.mint_derived(client, parent, Object::Shim(id), rights)) {
            Ok(c) => c,
            Err(_) => {
                self.shims.remove(id);
                return Err((case, -EACCES));
            }
        };
        let actions = match self.engine.installed(case, ShimRef { id, args: usize::from(args) }, now) {
            Ok(a) => a,
            Err(e) => {
                self.shims.remove(id);
                reg.with(|r| {
                    let _ = r.delete(client, shim_cap);
                });
                return Err((case, e));
            }
        };
        self.owners.insert(id, Owner { agent: client, cap: shim_cap });
        reg.with(|r| {
            let _ = r.record(client, AuditKind::AdaptShimInstalled, id, case);
        });
        Ok((shim_cap.handle() as i64, actions))
    }

    fn export(&mut self, reg: &mut impl Reg, client: AgentId, id: u64) -> i64 {
        let Some(s) = self.shims.get(id) else { return Self::denied(reg, client, id, ENOENT) };
        if !self.promoted.contains(&id) {
            return Self::denied(reg, client, id, EAGAIN);
        }
        if self.outbox.keys().filter(|(a, _)| *a == client).count() >= OUTBOX {
            return Self::denied(reg, client, id, ENOSPC);
        }
        let bundle = match Bundle::new(&s.symbol, s.args, &s.code, &s.tests) {
            Ok(b) => b,
            Err(e) => return Self::denied(reg, client, id, e.errno()),
        };
        // A fresh key per bundle, from a ratcheted secret seed.
        let key_seed = blake3::derive_key("popcorn-adapt bundle key v1", &self.seed);
        let rnd = blake3::derive_key("popcorn-adapt bundle rnd v1", &self.seed);
        self.seed = blake3::derive_key("popcorn-adapt ratchet v1", &self.seed);
        let signed = match SignedBundle::seal(&bundle, &self.forbidden, &key_seed, &rnd) {
            Ok(b) => b,
            Err(e) => return Self::denied(reg, client, id, e.errno()),
        };
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        let tag = u64::from_le_bytes(signed.digest[..8].try_into().expect("8"));
        self.outbox.insert((client, ticket), signed.to_bytes());
        reg.with(|r| {
            let _ = r.record(client, AuditKind::AdaptExported, id, tag);
        });
        ticket as i64
    }

    /// Drop outbox entries of agents that are gone.
    pub fn sweep_outbox(&mut self, reg: &mut impl Reg) {
        let gone: Vec<(AgentId, u64)> =
            reg.with(|r| self.outbox.keys().filter(|(a, _)| r.agent(*a).is_none()).copied().collect());
        for k in gone {
            self.outbox.remove(&k);
        }
    }
}
