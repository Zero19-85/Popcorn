//! Attestation quotes: a verifier-supplied nonce, the selected PCR values
//! and their digest, the measurement-log position, the security state and
//! (for a sealed enclave) the session's identity, signed with the kernel's
//! ML-DSA-65 attestation key (AK).
//!
//! Optionally the verifier sends an ML-KEM-768 encapsulation key: the quote
//! then carries a ciphertext to it, and the shared secret goes to the
//! sealed process only. A verifier that accepts the quote therefore shares
//! a key with exactly that enclave on exactly the attested kernel.
//!
//! [`verify`] is stateless and total on untrusted bytes. Check order: the
//! encoding, the AK fingerprint, the signature, then the nonce, so a
//! tampered quote is [`VerifyError::BadSignature`] and a genuine quote for
//! another challenge is [`VerifyError::WrongNonce`].

use alloc::boxed::Box;
use alloc::vec::Vec;

use popcorn_crypto::mldsa::{self, PublicKey, SIG_BYTES};
use popcorn_crypto::mlkem::CT_BYTES;

use crate::pcr::{MeasurementLog, PCRS, composite};
use crate::security::{IommuKind, SecurityState};
use crate::wire::{Reader, Writer};

/// ML-DSA context string of quotes.
pub const CONTEXT: &[u8] = b"popcorn-attest/quote/v1";
const MAGIC: &[u8; 4] = b"PCQ1";
/// Flag: the quote names a sealed session.
pub const HAS_SESSION: u32 = 1 << 0;
/// Flag: the quote carries an ML-KEM ciphertext.
pub const HAS_KEM: u32 = 1 << 1;
/// Largest encoded quote (24 PCRs + KEM ciphertext).
pub const MAX_QUOTE_BYTES: usize = 4 + 4 + 32 + 16 + 32 + 8 + PCRS * 32 + 32 + 4 + 32 + 32 + 24 + 88 + 32 + CT_BYTES;

/// The sealed session a quote speaks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionClaim {
    /// Session id.
    pub id: u64,
    /// The sealed process (personality pid).
    pub pid: u64,
    /// SHA-256 of its program.
    pub exe_digest: [u8; 32],
    /// Fingerprint of the session's ML-DSA key (signs its HID batches).
    pub key: [u8; 32],
}

/// A decoded quote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quote {
    /// The verifier's challenge.
    pub nonce: [u8; 32],
    /// Per-boot identifier.
    pub boot_id: [u8; 16],
    /// Fingerprint of the AK that signed it.
    pub ak: [u8; 32],
    /// Selected registers.
    pub pcr_mask: u32,
    /// Their values, in index order.
    pub pcrs: Vec<[u8; 32]>,
    /// SHA-256 of the concatenated values.
    pub pcr_digest: [u8; 32],
    /// Measurement-log events covered.
    pub log_len: u32,
    /// SHA-256 of the encoded log prefix.
    pub log_digest: [u8; 32],
    /// The kernel's security state.
    pub security: SecurityState,
    /// TSC at signing.
    pub tsc: u64,
    /// Nanoseconds since boot at signing.
    pub uptime_ns: u64,
    /// Quote serial number (per boot).
    pub serial: u64,
    /// The sealed session, if any.
    pub session: Option<SessionClaim>,
    /// SHA3-256 of the verifier's ML-KEM key and the ciphertext to it.
    pub kem: Option<([u8; 32], Box<[u8; CT_BYTES]>)>,
}

/// Why a quote was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// Not a well-formed quote.
    Malformed,
    /// Signed by another key.
    WrongKey,
    /// The signature does not cover these bytes.
    BadSignature,
    /// Genuine, but for another challenge (replay).
    WrongNonce,
    /// The PCR digest does not match the values.
    Inconsistent,
    /// The measurement log does not replay to the quoted registers.
    LogMismatch,
}

impl Quote {
    /// Wire encoding (what is signed).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        let mut flags = 0;
        if self.session.is_some() {
            flags |= HAS_SESSION;
        }
        if self.kem.is_some() {
            flags |= HAS_KEM;
        }
        w.bytes(MAGIC).u32(flags).bytes(&self.nonce).bytes(&self.boot_id).bytes(&self.ak);
        w.u32(self.pcr_mask).u32(self.pcrs.len() as u32);
        for v in &self.pcrs {
            w.bytes(v);
        }
        w.bytes(&self.pcr_digest).u32(self.log_len).bytes(&self.log_digest);
        let s = &self.security;
        w.u64(s.flags).u8(s.iommu as u8).bytes(&[0; 7]).u64(s.wx_pages).u64(s.wx_violations);
        w.u64(self.tsc).u64(self.uptime_ns).u64(self.serial);
        if let Some(c) = &self.session {
            w.u64(c.id).u64(c.pid).bytes(&c.exe_digest).bytes(&c.key);
        }
        if let Some((ek, ct)) = &self.kem {
            w.bytes(ek).bytes(&ct[..]);
        }
        w.0
    }

    /// Decode (structure only; see [`verify`]).
    pub fn decode(b: &[u8]) -> Result<Self, VerifyError> {
        let m = VerifyError::Malformed;
        let mut r = Reader::new(b);
        if r.bytes(4).ok_or(m)? != MAGIC {
            return Err(m);
        }
        let flags = r.u32().ok_or(m)?;
        if flags & !(HAS_SESSION | HAS_KEM) != 0 {
            return Err(m);
        }
        let nonce = r.array().ok_or(m)?;
        let boot_id = r.array().ok_or(m)?;
        let ak = r.array().ok_or(m)?;
        let pcr_mask = r.u32().ok_or(m)?;
        let count = r.u32().ok_or(m)? as usize;
        if count != pcr_mask.count_ones() as usize || count > PCRS || pcr_mask >> PCRS != 0 {
            return Err(m);
        }
        let mut pcrs = Vec::with_capacity(count);
        for _ in 0..count {
            pcrs.push(r.array().ok_or(m)?);
        }
        let pcr_digest = r.array().ok_or(m)?;
        let log_len = r.u32().ok_or(m)?;
        let log_digest = r.array().ok_or(m)?;
        let sflags = r.u64().ok_or(m)?;
        let iommu = IommuKind::from_u8(r.u8().ok_or(m)?);
        r.bytes(7).ok_or(m)?;
        let wx_pages = r.u64().ok_or(m)?;
        let wx_violations = r.u64().ok_or(m)?;
        let security = SecurityState { flags: sflags, iommu, wx_pages, wx_violations };
        let tsc = r.u64().ok_or(m)?;
        let uptime_ns = r.u64().ok_or(m)?;
        let serial = r.u64().ok_or(m)?;
        let session = if flags & HAS_SESSION != 0 {
            Some(SessionClaim {
                id: r.u64().ok_or(m)?,
                pid: r.u64().ok_or(m)?,
                exe_digest: r.array().ok_or(m)?,
                key: r.array().ok_or(m)?,
            })
        } else {
            None
        };
        let kem = if flags & HAS_KEM != 0 {
            let ek = r.array().ok_or(m)?;
            let ct: [u8; CT_BYTES] = r.array().ok_or(m)?;
            Some((ek, Box::new(ct)))
        } else {
            None
        };
        if !r.is_empty() {
            return Err(m);
        }
        Ok(Self {
            nonce,
            boot_id,
            ak,
            pcr_mask,
            pcrs,
            pcr_digest,
            log_len,
            log_digest,
            security,
            tsc,
            uptime_ns,
            serial,
            session,
            kem,
        })
    }

    /// Value of register `pcr`, if quoted.
    pub fn pcr(&self, pcr: u8) -> Option<[u8; 32]> {
        if self.pcr_mask & (1 << pcr) == 0 {
            return None;
        }
        let idx = (self.pcr_mask & ((1u32 << pcr) - 1)).count_ones() as usize;
        self.pcrs.get(idx).copied()
    }

    /// Check the quoted registers and log digest against a full `log`
    /// (replaying its first `log_len` events).
    pub fn check_log(&self, log: &MeasurementLog) -> Result<(), VerifyError> {
        let n = self.log_len as usize;
        if n > log.len() || log.digest(n) != self.log_digest {
            return Err(VerifyError::LogMismatch);
        }
        let bank = log.replay(n).map_err(|_| VerifyError::LogMismatch)?;
        if bank.select(self.pcr_mask) != self.pcrs {
            return Err(VerifyError::LogMismatch);
        }
        Ok(())
    }
}

/// Verify a signed quote for challenge `nonce` against the AK `ak`.
pub fn verify(bytes: &[u8], sig: &[u8], ak: &PublicKey, nonce: &[u8; 32]) -> Result<Quote, VerifyError> {
    let q = Quote::decode(bytes)?;
    if q.ak != ak.fingerprint() {
        return Err(VerifyError::WrongKey);
    }
    if sig.len() != SIG_BYTES {
        return Err(VerifyError::Malformed);
    }
    ak.verify(bytes, CONTEXT, sig).map_err(|e| match e {
        mldsa::Error::Malformed | mldsa::Error::BadSignature | mldsa::Error::ContextTooLong => {
            VerifyError::BadSignature
        }
    })?;
    if !popcorn_crypto::ct_eq(&q.nonce, nonce) {
        return Err(VerifyError::WrongNonce);
    }
    if composite(&q.pcrs) != q.pcr_digest {
        return Err(VerifyError::Inconsistent);
    }
    Ok(q)
}

impl VerifyError {
    /// Linux errno for the failure (`EBADMSG` for forgeries, `ESTALE` for a
    /// replayed challenge, `EKEYREJECTED` for another key).
    pub fn errno(self) -> i64 {
        match self {
            Self::Malformed | Self::BadSignature | Self::Inconsistent | Self::LogMismatch => 74,
            Self::WrongNonce => 116,
            Self::WrongKey => 129,
        }
    }
}
