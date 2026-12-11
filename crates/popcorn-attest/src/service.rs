//! The `attest.*` intents: `attest.quote`, `attest.verify`,
//! `attest.hid_batch`.
//!
//! Every message names the sender's `Object::Attest` capability by handle
//! (`cap`, READ needed). Replies (the bus carries one `i64`):
//!
//! * `attest.quote { cap, nonce: 32 bytes, mask? }`: the quote's serial
//!   number; the signed quote waits in the service's [`Outbox`] for the
//!   sender (the kernel API hands it out).
//! * `attest.verify { cap, nonce, quote, sig }`: 0 if the quote is this
//!   kernel's, for this nonce, and its PCRs replay from the live log;
//!   `-EBADMSG` (forged / tampered), `-ESTALE` (another challenge),
//!   `-EKEYREJECTED` (another kernel's key).
//! * `attest.hid_batch { cap, session, batch, sig }`: the number of events
//!   if the batch was signed by that sealed session's key, else `-EBADMSG`.
//!
//! Handling is split like `kv.*`: [`decode`] reads the message, [`authorize`]
//! checks the capability (registry only), [`execute`] runs it on the
//! [`Attestor`] (no registry: signing is slow) and [`audit`] records the
//! outcome in the sender's audit chain.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use popcorn_agent::{AgentId, AuditKind, Object, Registry};
use popcorn_bus::{Delivery, FieldType, Schema};
use popcorn_cap::Rights;

use crate::attestor::{Attestor, SignedQuote};

/// Intent names.
pub const ATTEST_QUOTE: &str = "attest.quote";
/// See [`ATTEST_QUOTE`].
pub const ATTEST_VERIFY: &str = "attest.verify";
/// See [`ATTEST_QUOTE`].
pub const ATTEST_HID_BATCH: &str = "attest.hid_batch";

const EINVAL: i64 = 22;
const EACCES: i64 = 13;

/// The schemas an attestation service registers (in an `attest` namespace).
pub fn schemas() -> [Schema; 3] {
    let sig = FieldType::Bytes { max: popcorn_crypto::mldsa::SIG_BYTES as u16 };
    let quote = Schema::new(
        ATTEST_QUOTE,
        1,
        &[
            ("cap", FieldType::U64, true),
            ("nonce", FieldType::Bytes { max: 32 }, true),
            ("mask", FieldType::U64, false),
        ],
    );
    let verify = Schema::new(
        ATTEST_VERIFY,
        1,
        &[
            ("cap", FieldType::U64, true),
            ("nonce", FieldType::Bytes { max: 32 }, true),
            ("quote", FieldType::Bytes { max: crate::quote::MAX_QUOTE_BYTES as u16 }, true),
            ("sig", sig, true),
        ],
    );
    let hid = Schema::new(
        ATTEST_HID_BATCH,
        1,
        &[
            ("cap", FieldType::U64, true),
            ("session", FieldType::U64, true),
            ("batch", FieldType::Bytes { max: crate::hid::MAX_BATCH_BYTES as u16 }, true),
            ("sig", sig, true),
        ],
    );
    [quote.expect("static schema"), verify.expect("static schema"), hid.expect("static schema")]
}

/// A decoded request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// Sign a quote.
    Quote {
        /// Challenge.
        nonce: [u8; 32],
        /// PCR selection (0 = default).
        mask: u32,
    },
    /// Verify a quote.
    Verify {
        /// Expected challenge.
        nonce: [u8; 32],
        /// Encoded quote.
        quote: Vec<u8>,
        /// Signature.
        sig: Vec<u8>,
    },
    /// Verify a HID batch.
    HidBatch {
        /// Session.
        session: u64,
        /// Encoded batch.
        batch: Vec<u8>,
        /// Signature.
        sig: Vec<u8>,
    },
}

/// A request and its sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// Sender.
    pub client: AgentId,
    /// The sender's capability handle.
    pub handle: u64,
    /// What it asks.
    pub op: Op,
}

fn blob(m: &popcorn_bus::MessageView<'_>, name: &str) -> Option<Vec<u8>> {
    m.bytes(name).map(|b| b.iter().collect())
}

/// Read a delivered `attest.*` message.
pub fn decode(d: &Delivery<'_>) -> Result<Request, i64> {
    let m = &d.message;
    let handle = m.u64("cap").ok_or(-EINVAL)?;
    let nonce = || -> Result<[u8; 32], i64> { blob(m, "nonce").and_then(|n| n.try_into().ok()).ok_or(-EINVAL) };
    let op = match m.schema().name() {
        ATTEST_QUOTE => {
            let mask = m.u64("mask").unwrap_or(0);
            Op::Quote { nonce: nonce()?, mask: u32::try_from(mask).map_err(|_| -EINVAL)? }
        }
        ATTEST_VERIFY => {
            Op::Verify { nonce: nonce()?, quote: blob(m, "quote").ok_or(-EINVAL)?, sig: blob(m, "sig").ok_or(-EINVAL)? }
        }
        ATTEST_HID_BATCH => Op::HidBatch {
            session: m.u64("session").ok_or(-EINVAL)?,
            batch: blob(m, "batch").ok_or(-EINVAL)?,
            sig: blob(m, "sig").ok_or(-EINVAL)?,
        },
        _ => return Err(-EINVAL),
    };
    Ok(Request { client: d.client, handle, op })
}

/// Check the sender's `Object::Attest` capability (READ); refusals are
/// audited as `AttestDenied`.
pub fn authorize(reg: &mut Registry, req: &Request) -> Result<u64, i64> {
    let r = reg.resolve_handle(req.client, req.handle).and_then(|cap| reg.lookup(req.client, cap, Rights::READ));
    match r {
        Ok(Object::Attest(id)) => Ok(id),
        _ => {
            let _ = reg.record(req.client, AuditKind::AttestDenied, 0, EACCES as u64);
            Err(-EACCES)
        }
    }
}

/// Signed quotes waiting for their requester (a few per agent).
#[derive(Debug, Default)]
pub struct Outbox {
    quotes: BTreeMap<(u64, u64), SignedQuote>,
}

/// Quotes kept per agent; older ones are dropped.
pub const OUTBOX_PER_AGENT: usize = 4;

impl Outbox {
    /// Keep `q` (serial `serial`) for `agent`.
    pub fn put(&mut self, agent: AgentId, serial: u64, q: SignedQuote) {
        let a = agent.get();
        while self.quotes.range((a, 0)..=(a, u64::MAX)).count() >= OUTBOX_PER_AGENT {
            let oldest = *self.quotes.range((a, 0)..=(a, u64::MAX)).next().expect("non-empty").0;
            self.quotes.remove(&oldest);
        }
        self.quotes.insert((a, serial), q);
    }

    /// Hand quote `serial` to `agent` (once).
    pub fn take(&mut self, agent: AgentId, serial: u64) -> Option<SignedQuote> {
        self.quotes.remove(&(agent.get(), serial))
    }

    /// Drop everything kept for `agent`.
    pub fn forget(&mut self, agent: AgentId) {
        let a = agent.get();
        self.quotes.retain(|k, _| k.0 != a);
    }

    /// Quotes waiting.
    pub fn len(&self) -> usize {
        self.quotes.len()
    }

    /// Nothing waiting.
    pub fn is_empty(&self) -> bool {
        self.quotes.is_empty()
    }
}

/// The outcome of [`execute`] before auditing.
#[derive(Debug)]
pub enum Outcome {
    /// A quote was signed (serial).
    Quoted(u64),
    /// A quote verified.
    Verified(u64),
    /// A HID batch verified (events).
    HidOk(usize),
    /// Failed with errno.
    Failed(i64),
}

/// Run an authorized request (`tsc`, `uptime_ns`: the clock at signing).
pub fn execute(a: &mut Attestor, out: &mut Outbox, req: &Request, tsc: u64, uptime_ns: u64) -> Outcome {
    match &req.op {
        Op::Quote { nonce, mask } => match a.quote(nonce, *mask, req.client.get(), None, None, tsc, uptime_ns) {
            Ok(q) => {
                let serial = a.stats().quotes;
                out.put(req.client, serial, q);
                Outcome::Quoted(serial)
            }
            Err(e) => Outcome::Failed(e.errno()),
        },
        Op::Verify { nonce, quote, sig } => match a.verify(quote, sig, nonce) {
            Ok(q) => Outcome::Verified(q.serial),
            Err(e) => Outcome::Failed(e.errno()),
        },
        Op::HidBatch { session, batch, sig } => match a.verify_hid(*session, batch, sig) {
            Ok(n) => Outcome::HidOk(n),
            Err(e) => Outcome::Failed(e.errno()),
        },
    }
}

/// Record the outcome in the sender's audit chain; returns the reply.
pub fn audit(reg: &mut Registry, req: &Request, o: Outcome) -> i64 {
    let c = req.client;
    match o {
        Outcome::Quoted(serial) => {
            let _ = reg.record(c, AuditKind::AttestQuoted, serial, 0);
            serial as i64
        }
        Outcome::Verified(serial) => {
            let _ = reg.record(c, AuditKind::AttestVerified, 0, serial);
            0
        }
        Outcome::HidOk(n) => {
            let _ = reg.record(c, AuditKind::AttestVerified, 0, n as u64);
            n as i64
        }
        Outcome::Failed(e) => {
            let _ = reg.record(c, AuditKind::AttestVerified, e as u64, 0);
            -e
        }
    }
}

/// Handle one delivery end to end (holding everything at once).
pub fn handle(a: &mut Attestor, out: &mut Outbox, reg: &mut Registry, d: &Delivery<'_>) -> i64 {
    let req = match decode(d) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if let Err(e) = authorize(reg, &req) {
        return e;
    }
    let o = execute(a, out, &req, 0, 0);
    audit(reg, &req, o)
}

#[cfg(test)]
mod tests;
