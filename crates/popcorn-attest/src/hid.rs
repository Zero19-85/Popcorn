//! Verifiable HID input provenance.
//!
//! Raw input events (keyboard, mouse, controller) are stamped by the kernel
//! with the CPU's timestamp counter when the hardware delivers them, given a
//! per-session sequence number, and released to a sealed enclave only in
//! **batches signed with that enclave's session key** (ML-DSA-65). A game
//! (or its server) checks with [`HidVerifier`] that each batch
//!
//! * carries a valid signature by the session key the quote attested,
//! * continues the previous batch (batch number, sequence numbers and a
//!   SHA3-256 hash chain over the previous batch's bytes: nothing dropped,
//!   reordered or replayed), and
//! * has non-decreasing hardware timestamps after the previous batch.
//!
//! Ring 3 has no way to add events: there is no injection path into a
//! session's queue (injection attempts are refused and audited by the
//! kernel), so a macro tool's synthetic input never carries a signature.

use alloc::boxed::Box;
use alloc::vec::Vec;

use popcorn_crypto::mldsa::{PublicKey, SIG_BYTES, SecretKey};
use popcorn_crypto::sha3::sha3_256;

use crate::wire::{Reader, Writer};

/// ML-DSA context string of HID batches.
pub const CONTEXT: &[u8] = b"popcorn-attest/hid/v1";
const MAGIC: &[u8; 4] = b"PHB1";
/// Encoded bytes per event.
pub const EVENT_BYTES: usize = 16;
/// Header bytes of a batch.
pub const HEADER_BYTES: usize = 4 + 8 + 8 + 8 + 4 + 4 + 8 + 32;
/// Most events in one batch.
pub const MAX_BATCH_EVENTS: usize = 240;
/// Largest encoded batch.
pub const MAX_BATCH_BYTES: usize = HEADER_BYTES + MAX_BATCH_EVENTS * EVENT_BYTES;

/// Input device class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Device {
    /// Keyboard.
    Keyboard = 1,
    /// Mouse / pointer.
    Mouse = 2,
    /// Game controller.
    Gamepad = 3,
}

impl Device {
    /// From the wire.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Keyboard,
            2 => Self::Mouse,
            3 => Self::Gamepad,
            _ => return None,
        })
    }
}

/// Event type (Linux input-event classes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// A key or button (`value`: 1 down, 0 up).
    Key = 1,
    /// A relative axis (mouse motion).
    Rel = 2,
    /// An absolute axis (sticks, triggers).
    Abs = 3,
}

impl Kind {
    /// From the wire.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Key,
            2 => Self::Rel,
            3 => Self::Abs,
            _ => return None,
        })
    }
}

/// One hardware input event, as stamped by the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidEvent {
    /// Timestamp counter when the hardware delivered it.
    pub tsc: u64,
    /// Device class.
    pub device: Device,
    /// Event type.
    pub kind: Kind,
    /// Key / button / axis code (Linux `KEY_*`, `REL_*`, `ABS_*`).
    pub code: u16,
    /// Value.
    pub value: i32,
}

impl HidEvent {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.tsc).u8(self.device as u8).u8(self.kind as u8).u16(self.code).i32(self.value);
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        let tsc = r.u64()?;
        let device = Device::from_u8(r.u8()?)?;
        let kind = Kind::from_u8(r.u8()?)?;
        Some(Self { tsc, device, kind, code: r.u16()?, value: r.i32()? })
    }
}

/// A decoded batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    /// Session.
    pub session: u64,
    /// Batch number in the session (from 0).
    pub number: u64,
    /// Sequence number of the first event.
    pub first_seq: u64,
    /// Events the kernel had to drop (queue full) before this batch.
    pub dropped: u32,
    /// TSC frequency (Hz; 0 if unknown).
    pub tsc_hz: u64,
    /// SHA3-256 of the previous batch's encoding (zeros for the first).
    pub prev: [u8; 32],
    /// The events.
    pub events: Vec<HidEvent>,
}

impl Batch {
    /// Wire encoding (what is signed).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(MAGIC).u64(self.session).u64(self.number).u64(self.first_seq);
        w.u32(self.events.len() as u32).u32(self.dropped).u64(self.tsc_hz).bytes(&self.prev);
        for e in &self.events {
            e.encode(&mut w);
        }
        w.0
    }

    /// Decode (structure only).
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        if r.bytes(4)? != MAGIC {
            return None;
        }
        let session = r.u64()?;
        let number = r.u64()?;
        let first_seq = r.u64()?;
        let count = r.u32()? as usize;
        if count == 0 || count > MAX_BATCH_EVENTS {
            return None;
        }
        let dropped = r.u32()?;
        let tsc_hz = r.u64()?;
        let prev = r.array()?;
        let mut events = Vec::with_capacity(count);
        for _ in 0..count {
            events.push(HidEvent::decode(&mut r)?);
        }
        r.is_empty().then_some(Self { session, number, first_seq, dropped, tsc_hz, prev, events })
    }
}

/// Kernel side of one session's input stream.
#[derive(Debug, Default)]
pub struct Stream {
    next_seq: u64,
    number: u64,
    prev: [u8; 32],
}

impl Stream {
    /// Sign the next batch of `events` (1..=[`MAX_BATCH_EVENTS`]) with
    /// `key`; `rnd` hedges the signature.
    pub fn sign(
        &mut self,
        session: u64,
        key: &SecretKey,
        events: Vec<HidEvent>,
        dropped: u32,
        tsc_hz: u64,
        rnd: &[u8; 32],
    ) -> (Vec<u8>, Box<[u8; SIG_BYTES]>) {
        debug_assert!(!events.is_empty() && events.len() <= MAX_BATCH_EVENTS);
        let b =
            Batch { session, number: self.number, first_seq: self.next_seq, dropped, tsc_hz, prev: self.prev, events };
        let bytes = b.encode();
        let sig = key.sign(&bytes, CONTEXT, rnd).expect("static context");
        self.next_seq += b.events.len() as u64;
        self.number += 1;
        self.prev = sha3_256(&[&bytes]);
        (bytes, sig)
    }

    /// Batches signed.
    pub fn batches(&self) -> u64 {
        self.number
    }
}

/// Why a batch was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidError {
    /// Not a well-formed batch.
    Malformed,
    /// Another session's batch.
    WrongSession,
    /// The signature is not the session key's over these bytes (forged or
    /// injected input).
    BadSignature,
    /// Out of order, replayed or a batch is missing (number, sequence or
    /// hash chain).
    Discontinuous,
    /// Timestamps run backwards.
    NonMonotonic,
}

impl HidError {
    /// Linux errno (`EBADMSG` for forgeries, `EPROTO` for a broken stream).
    pub fn errno(self) -> i64 {
        match self {
            Self::Malformed | Self::BadSignature | Self::WrongSession => 74,
            Self::Discontinuous | Self::NonMonotonic => 71,
        }
    }
}

/// Verifier of one session's batch stream.
#[derive(Debug)]
pub struct HidVerifier {
    key: PublicKey,
    session: u64,
    number: u64,
    next_seq: u64,
    prev: [u8; 32],
    last_tsc: u64,
    /// Events accepted so far.
    pub accepted: u64,
}

impl HidVerifier {
    /// Verify session `session`'s stream, signed by `key` (whose fingerprint
    /// the session's quote carries), from its first batch.
    pub fn new(session: u64, key: PublicKey) -> Self {
        Self { key, session, number: 0, next_seq: 0, prev: [0; 32], last_tsc: 0, accepted: 0 }
    }

    /// Check the next batch; on success its events.
    pub fn check(&mut self, bytes: &[u8], sig: &[u8]) -> Result<Batch, HidError> {
        let b = Batch::decode(bytes).ok_or(HidError::Malformed)?;
        if b.session != self.session {
            return Err(HidError::WrongSession);
        }
        self.key.verify(bytes, CONTEXT, sig).map_err(|_| HidError::BadSignature)?;
        if b.number != self.number || b.first_seq != self.next_seq || b.prev != self.prev {
            return Err(HidError::Discontinuous);
        }
        let mut t = self.last_tsc;
        for e in &b.events {
            if e.tsc < t {
                return Err(HidError::NonMonotonic);
            }
            t = e.tsc;
        }
        self.number += 1;
        self.next_seq += b.events.len() as u64;
        self.prev = sha3_256(&[bytes]);
        self.last_tsc = t;
        self.accepted += b.events.len() as u64;
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use popcorn_crypto::mldsa;

    fn ev(tsc: u64, code: u16) -> HidEvent {
        HidEvent { tsc, device: Device::Keyboard, kind: Kind::Key, code, value: 1 }
    }

    #[test]
    fn signed_stream_verifies_and_tamper_is_rejected() {
        let (pk, sk) = mldsa::keygen(&[3; 32]);
        let mut s = Stream::default();
        let mut v = HidVerifier::new(7, pk.clone());
        let (b0, s0) = s.sign(7, &sk, alloc::vec![ev(100, 17), ev(150, 30)], 0, 1_000_000, &[1; 32]);
        let (b1, s1) = s.sign(7, &sk, alloc::vec![ev(150, 31)], 2, 1_000_000, &[2; 32]);
        let (b2, s2) = s.sign(7, &sk, alloc::vec![ev(90, 32)], 0, 1_000_000, &[3; 32]);

        // A forged event (macro injection into the batch) breaks the signature.
        let mut forged = b0.clone();
        forged[HEADER_BYTES + 12] ^= 1; // event 0 value
        assert_eq!(v.check(&forged, &s0[..]), Err(HidError::BadSignature));
        // Another session's key cannot sign for this session.
        let (_, other) = mldsa::keygen(&[4; 32]);
        let mut s_other = Stream::default();
        let (ob, os) = s_other.sign(7, &other, alloc::vec![ev(100, 17)], 0, 0, &[0; 32]);
        assert_eq!(v.check(&ob, &os[..]), Err(HidError::BadSignature));
        // Skipping a batch breaks the chain.
        assert_eq!(v.check(&b1, &s1[..]), Err(HidError::Discontinuous));

        let got = v.check(&b0, &s0[..]).unwrap();
        assert_eq!((got.events.len(), got.first_seq), (2, 0));
        // Replaying the same batch is refused.
        assert_eq!(v.check(&b0, &s0[..]), Err(HidError::Discontinuous));
        let got = v.check(&b1, &s1[..]).unwrap();
        assert_eq!((got.first_seq, got.dropped), (2, 2));
        // Timestamps must not run backwards across batches.
        assert_eq!(v.check(&b2, &s2[..]), Err(HidError::NonMonotonic));
        assert_eq!(v.accepted, 3);
        assert_eq!(Batch::decode(&b0[..b0.len() - 1]), None);
        let mut wrong = HidVerifier::new(8, pk);
        assert_eq!(wrong.check(&b0, &s0[..]), Err(HidError::WrongSession));
    }
}
