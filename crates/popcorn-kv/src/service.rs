//! The `kv.*` intents: `kv.status`, `kv.evict`, `kv.restore`.
//!
//! Every message names a pool by the sender's capability handle (`pool`),
//! optionally one allocation (`alloc`, 0 = the whole pool) and a tier
//! (`tier`: 0 hot / VRAM, 1 warm / DDR, 2 cold / NVMe, 3 = lost, status
//! only). Rights on the `Object::KvPool` capability: READ for `kv.status`,
//! EXECUTE for `kv.evict` / `kv.restore`. Replies: bytes (resident in the
//! tier, or moved), else a negative errno.
//!
//! Handling is split so a kernel can keep its locks apart: [`decode`] reads
//! the message, [`authorize`] checks the capability (registry only),
//! [`execute`] runs the request on the engine (tier locks only) and
//! [`audit`] records the outcome in the sender's audit chain (registry
//! only). [`handle`] chains them for callers that hold everything at once.

use popcorn_agent::{AgentError, AgentId, AuditKind, Object, Registry};
use popcorn_bus::{Delivery, FieldType, Schema};
use popcorn_cap::Rights;

use crate::pool::{Accounting, AllocId, KvError, KvManager, KvMemory, PoolId, Tier, Tiers};

/// Intent names.
pub const KV_STATUS: &str = "kv.status";
/// See [`KV_STATUS`].
pub const KV_EVICT: &str = "kv.evict";
/// See [`KV_STATUS`].
pub const KV_RESTORE: &str = "kv.restore";

/// The schemas a KV service registers (in a `kv` namespace).
pub fn schemas() -> [Schema; 3] {
    let fields: &[(&str, FieldType, bool)] =
        &[("pool", FieldType::U64, true), ("alloc", FieldType::U64, false), ("tier", FieldType::U64, true)];
    let s = |name| Schema::new(name, 1, fields).expect("static schema");
    [s(KV_STATUS), s(KV_EVICT), s(KV_RESTORE)]
}

/// What a request asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Bytes in a tier.
    Status,
    /// Move colder.
    Evict,
    /// Move warmer.
    Restore,
}

/// A decoded request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// The operation.
    pub op: Op,
    /// Sender.
    pub client: AgentId,
    /// The sender's capability handle.
    pub handle: u64,
    /// One allocation, or the whole pool.
    pub alloc: Option<AllocId>,
    /// The tier (`None`: lost; status only).
    pub tier: Option<Tier>,
}

const EINVAL: i64 = 22;
const EACCES: i64 = 13;

/// Read a delivered `kv.*` message.
pub fn decode(d: &Delivery<'_>) -> Result<Request, i64> {
    let m = &d.message;
    let op = match m.schema().name() {
        KV_STATUS => Op::Status,
        KV_EVICT => Op::Evict,
        KV_RESTORE => Op::Restore,
        _ => return Err(-EINVAL),
    };
    let handle = m.u64("pool").ok_or(-EINVAL)?;
    let alloc = m.u64("alloc").filter(|&a| a != 0).map(AllocId);
    let code = m.u64("tier").ok_or(-EINVAL)?;
    let tier = match (op, code) {
        (Op::Status, 3) => None,
        (_, c) => Some(Tier::from_code(c).ok_or(-EINVAL)?),
    };
    Ok(Request { op, client: d.client, handle, alloc, tier })
}

/// Check the sender's capability: the pool it names, or a negative errno
/// (refusals are audited as `KvDenied`).
pub fn authorize(reg: &mut Registry, req: &Request) -> Result<PoolId, i64> {
    let needed = if req.op == Op::Status { Rights::READ } else { Rights::EXECUTE };
    let r = reg.resolve_handle(req.client, req.handle).and_then(|cap| reg.lookup(req.client, cap, needed));
    match r {
        Ok(Object::KvPool(id)) => Ok(PoolId(id)),
        Ok(_) | Err(AgentError::Cap(_)) | Err(_) => {
            let _ = reg.record(req.client, AuditKind::KvDenied, 0, EACCES as u64);
            Err(-EACCES)
        }
    }
}

/// Run an authorized request.
pub fn execute<M: KvMemory>(
    kv: &mut KvManager<M>,
    t: &mut impl Tiers<Mem = M>,
    acct: &mut dyn Accounting,
    pool: PoolId,
    req: &Request,
) -> Result<u64, KvError> {
    match req.op {
        Op::Status => kv.pool_bytes(pool, req.alloc, req.tier),
        Op::Evict => kv.evict(t, acct, pool, req.alloc, req.tier.ok_or(KvError::BadSize)?),
        Op::Restore => kv.restore(t, acct, pool, req.alloc, req.tier.ok_or(KvError::BadSize)?),
    }
}

/// Record the outcome in the sender's audit chain; returns the reply.
pub fn audit(reg: &mut Registry, req: &Request, pool: PoolId, r: Result<u64, KvError>) -> i64 {
    match (req.op, r) {
        (Op::Status, Ok(b)) => b as i64,
        (Op::Evict, Ok(b)) => {
            let _ = reg.record(req.client, AuditKind::KvEvicted, pool.0, b);
            b as i64
        }
        (Op::Restore, Ok(b)) => {
            let _ = reg.record(req.client, AuditKind::KvRestored, pool.0, b);
            b as i64
        }
        (_, Err(KvError::Corrupt { alloc, .. })) => {
            let _ = reg.record(req.client, AuditKind::KvCorrupt, pool.0, alloc.0);
            -KvError::Corrupt { alloc, page: 0 }.errno()
        }
        (_, Err(e)) => {
            let _ = reg.record(req.client, AuditKind::KvDenied, pool.0, e.errno() as u64);
            -e.errno()
        }
    }
}

/// Handle one delivery end to end (the registry doubles as the accounting).
pub fn handle<M: KvMemory>(
    kv: &mut KvManager<M>,
    t: &mut impl Tiers<Mem = M>,
    reg: &mut Registry,
    d: &Delivery<'_>,
) -> i64 {
    let req = match decode(d) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let pool = match authorize(reg, &req) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let r = execute(kv, t, reg, pool, &req);
    audit(reg, &req, pool, r)
}

#[cfg(test)]
mod tests;
