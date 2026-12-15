//! The attestor: PCR bank + measurement log (mirrored into a hardware TPM
//! when there is one), the per-boot ML-DSA attestation key, sealed-enclave
//! sessions and their signed HID streams.
//!
//! Everything slow (key generation, signing) happens here, so the kernel
//! keeps it behind one sleeping mutex and never under a spinlock.
//! Measurements are deduplicated by template digest: a program loaded again
//! does not grow the log, so steady-state workloads leave it unchanged.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use cherub_crypto::mldsa::{self, PublicKey, SIG_BYTES, SecretKey};
use cherub_crypto::mlkem::{CT_BYTES, EncapsKey};
use cherub_crypto::rand::Drbg;
use cherub_crypto::secret::Key32;
use cherub_crypto::sha2::sha256;
use cherub_crypto::sha3::sha3_256;

use crate::hid::{HidEvent, MAX_BATCH_EVENTS, Stream};
use crate::pcr::{
    DEFAULT_MASK, Event, EventKind, MAX_EVENT_DATA, MeasurementLog, PCR_KEYS, PCR_PROGRAMS, PCR_SECURITY, PcrBank,
    composite,
};
use crate::quote::{self, Quote, SessionClaim, VerifyError};
use crate::security::SecurityState;
use crate::tpm::PcrDevice;

/// Events a session queues before the oldest are dropped.
pub const HID_QUEUE: usize = 1024;

/// Attestor failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestError {
    /// No such session (or not the caller's).
    NoSession,
    /// The caller is already sealed.
    AlreadySealed,
    /// Too many sessions.
    Busy,
    /// No input waiting.
    NoInput,
    /// Bad request (mask, key).
    Invalid,
}

impl AttestError {
    /// Linux errno.
    pub fn errno(self) -> i64 {
        match self {
            Self::NoSession => 3,      // ESRCH
            Self::AlreadySealed => 17, // EEXIST
            Self::Busy => 16,          // EBUSY
            Self::NoInput => 11,       // EAGAIN
            Self::Invalid => 22,       // EINVAL
        }
    }
}

/// Configuration at boot.
pub struct AttestConfig {
    /// Seed for the attestor's DRBG (keys, signing randomness); wiped when
    /// the config is dropped.
    pub seed: Key32,
    /// Seed of the attestation key: per boot, or derived from a persistent
    /// machine seed (then the AK survives reboots); wiped on drop.
    pub ak_seed: Key32,
    /// Per-boot identifier.
    pub boot_id: [u8; 16],
    /// TSC frequency (Hz; 0 if unknown).
    pub tsc_hz: u64,
    /// A hardware PCR bank to mirror every extend into.
    pub tpm: Option<Box<dyn PcrDevice>>,
}

impl core::fmt::Debug for AttestConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AttestConfig(tpm: {})", self.tpm.is_some())
    }
}

/// A sealed enclave session.
struct Session {
    owner: u64,
    pid: u64,
    exe_digest: [u8; 32],
    pk: PublicKey,
    sk: SecretKey,
    queue: VecDeque<HidEvent>,
    dropped: u32,
    stream: Stream,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AttestStats {
    /// Quotes signed.
    pub quotes: u64,
    /// Quotes verified successfully.
    pub verified: u64,
    /// Quotes rejected.
    pub rejected: u64,
    /// Sessions sealed.
    pub sealed: u64,
    /// HID events stamped and queued for a session.
    pub hid_events: u64,
    /// HID events with no sealed session to go to.
    pub hid_unrouted: u64,
    /// HID batches signed.
    pub hid_batches: u64,
    /// Hardware TPM extend failures.
    pub tpm_errors: u64,
}

/// A signed quote, and the KEM secret for the sealed process (if the
/// verifier sent a key).
#[derive(Debug)]
pub struct SignedQuote {
    /// Encoded quote.
    pub quote: Vec<u8>,
    /// ML-DSA-65 signature.
    pub sig: Box<[u8; SIG_BYTES]>,
    /// ML-KEM shared secret.
    pub secret: Option<[u8; 32]>,
}

/// The attestor.
pub struct Attestor {
    bank: PcrBank,
    log: MeasurementLog,
    templates: BTreeSet<[u8; 32]>,
    tpm: Option<Box<dyn PcrDevice>>,
    security: SecurityState,
    ak_pk: PublicKey,
    ak_sk: SecretKey,
    drbg: Drbg,
    boot_id: [u8; 16],
    tsc_hz: u64,
    sessions: BTreeMap<u64, Session>,
    next_session: u64,
    focus: Option<u64>,
    stats: AttestStats,
}

impl core::fmt::Debug for Attestor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Attestor({} events, {} sessions, ak {:?})", self.log.len(), self.sessions.len(), self.ak_pk)
    }
}

/// Most live sessions.
pub const MAX_SESSIONS: usize = 16;

impl Attestor {
    /// Start: generate the AK and measure it (and nothing else yet).
    pub fn new(cfg: AttestConfig) -> Self {
        let (ak_pk, ak_sk) = mldsa::keygen(&cfg.ak_seed);
        let mut a = Self {
            bank: PcrBank::new(),
            log: MeasurementLog::new(),
            templates: BTreeSet::new(),
            tpm: cfg.tpm,
            security: SecurityState::default(),
            ak_pk,
            ak_sk,
            drbg: Drbg::new("aetherion attestor", &cfg.seed),
            boot_id: cfg.boot_id,
            tsc_hz: cfg.tsc_hz,
            sessions: BTreeMap::new(),
            next_session: 1,
            focus: None,
            stats: AttestStats::default(),
        };
        // A hardware TPM's registers may already hold other software's
        // extends: start the software bank from them (logged).
        if let Some(t) = a.tpm.as_mut() {
            for pcr in [crate::pcr::PCR_KERNEL, PCR_PROGRAMS, PCR_SECURITY, PCR_KEYS] {
                if let Ok(v) = t.read(pcr)
                    && v != [0; 32]
                {
                    a.bank.set(pcr, v);
                    a.log.push(Event { pcr, kind: EventKind::Initial, digest: v, data: b"tpm initial value".to_vec() });
                }
            }
        }
        let ak = sha256(&[a.ak_pk.as_bytes()]);
        a.measure(PCR_KEYS, EventKind::Key, &ak, b"attestation key: ML-DSA-65");
        a
    }

    /// Extend `pcr` with an event (once per distinct template). Returns
    /// whether it was new.
    pub fn measure(&mut self, pcr: u8, kind: EventKind, digest: &[u8; 32], data: &[u8]) -> bool {
        let data = &data[..data.len().min(MAX_EVENT_DATA)];
        let e = Event { pcr, kind, digest: *digest, data: data.to_vec() };
        let t = e.template();
        if !self.templates.insert(sha256(&[&[pcr], &t])) {
            return false;
        }
        self.bank.extend(pcr, &t);
        if let Some(dev) = self.tpm.as_mut()
            && dev.extend(pcr, &t).is_err()
        {
            self.stats.tpm_errors += 1;
        }
        self.log.push(e);
        true
    }

    /// Measure a Ring-3 program by its SHA-256 (PCR 9; once per distinct
    /// (path, content)).
    pub fn measure_program(&mut self, path: &str, digest: &[u8; 32]) -> bool {
        self.measure(PCR_PROGRAMS, EventKind::Program, digest, path.as_bytes())
    }

    /// Record the security state and measure its statements (PCR 10).
    pub fn set_security(&mut self, s: SecurityState) {
        self.security = s;
        for st in s.statements() {
            self.measure(PCR_SECURITY, EventKind::Invariant, &sha256(&[st.as_bytes()]), st.as_bytes());
        }
    }

    /// The recorded security state.
    pub fn security(&self) -> SecurityState {
        self.security
    }

    /// The bank.
    pub fn bank(&self) -> &PcrBank {
        &self.bank
    }

    /// The log.
    pub fn log(&self) -> &MeasurementLog {
        &self.log
    }

    /// The AK's public key.
    pub fn ak_public(&self) -> &PublicKey {
        &self.ak_pk
    }

    /// Counters.
    pub fn stats(&self) -> AttestStats {
        self.stats
    }

    /// Whether a hardware TPM mirrors the bank.
    pub fn has_tpm(&self) -> bool {
        self.tpm.is_some()
    }

    /// Register `pcr` as the hardware TPM reports it.
    pub fn hardware_pcr(&mut self, pcr: u8) -> Option<[u8; 32]> {
        self.tpm.as_mut()?.read(pcr).ok()
    }

    /// Random bytes from the attestor's DRBG.
    pub fn random(&mut self, out: &mut [u8]) {
        self.drbg.fill(out);
    }

    /// Sign a quote over `mask` (0: [`DEFAULT_MASK`]) for challenge `nonce`.
    /// `session` names the caller's sealed session (checked against
    /// `owner`); `kem` is the verifier's ML-KEM key.
    #[allow(clippy::too_many_arguments)]
    pub fn quote(
        &mut self,
        nonce: &[u8; 32],
        mask: u32,
        owner: u64,
        session: Option<u64>,
        kem: Option<&EncapsKey>,
        tsc: u64,
        uptime_ns: u64,
    ) -> Result<SignedQuote, AttestError> {
        let mask = if mask == 0 { DEFAULT_MASK } else { mask };
        if mask >> crate::pcr::PCRS != 0 {
            return Err(AttestError::Invalid);
        }
        let claim = match session {
            Some(id) => {
                let s = self.sessions.get(&id).filter(|s| s.owner == owner).ok_or(AttestError::NoSession)?;
                Some(SessionClaim { id, pid: s.pid, exe_digest: s.exe_digest, key: s.pk.fingerprint() })
            }
            None => None,
        };
        let (kem_field, secret) = match kem {
            Some(ek) => {
                let m = self.drbg.bytes32();
                let (ss, ct) = ek.encapsulate(&m);
                (Some((sha3_256(&[ek.as_bytes()]), Box::new(ct))), Some(ss))
            }
            None => (None, None),
        };
        let pcrs = self.bank.select(mask);
        self.stats.quotes += 1;
        let q = Quote {
            nonce: *nonce,
            boot_id: self.boot_id,
            ak: self.ak_pk.fingerprint(),
            pcr_mask: mask,
            pcr_digest: composite(&pcrs),
            pcrs,
            log_len: self.log.len() as u32,
            log_digest: self.log.digest(self.log.len()),
            security: self.security,
            tsc,
            uptime_ns,
            serial: self.stats.quotes,
            session: claim,
            kem: kem_field,
        };
        let bytes = q.encode();
        let rnd = self.drbg.bytes32();
        let sig = self.ak_sk.sign(&bytes, quote::CONTEXT, &rnd).expect("static context");
        Ok(SignedQuote { quote: bytes, sig, secret })
    }

    /// Verify a quote against this kernel's AK, the challenge and the live
    /// measurement log (a replay of the events it covered).
    pub fn verify(&mut self, bytes: &[u8], sig: &[u8], nonce: &[u8; 32]) -> Result<Quote, VerifyError> {
        let r = quote::verify(bytes, sig, &self.ak_pk, nonce).and_then(|q| q.check_log(&self.log).map(|()| q));
        match r {
            Ok(_) => self.stats.verified += 1,
            Err(_) => self.stats.rejected += 1,
        }
        r
    }

    // ---- sealed sessions ---------------------------------------------------------

    /// Seal: a new session for process `pid` of agent `owner` running the
    /// program with SHA-256 `exe_digest`. Generates the session's ML-DSA
    /// key; the session receives hardware input from now on (focus).
    pub fn seal(&mut self, owner: u64, pid: u64, exe_digest: [u8; 32]) -> Result<(u64, PublicKey), AttestError> {
        if self.sessions.values().any(|s| s.owner == owner && s.pid == pid) {
            return Err(AttestError::AlreadySealed);
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(AttestError::Busy);
        }
        let xi = self.drbg.bytes32();
        let (pk, sk) = mldsa::keygen(&xi);
        let id = self.next_session;
        self.next_session += 1;
        self.sessions.insert(
            id,
            Session {
                owner,
                pid,
                exe_digest,
                pk: pk.clone(),
                sk,
                queue: VecDeque::new(),
                dropped: 0,
                stream: Stream::default(),
            },
        );
        self.focus = Some(id);
        self.stats.sealed += 1;
        Ok((id, pk))
    }

    /// End a session (its keys and queued input are dropped).
    pub fn unseal(&mut self, id: u64) -> bool {
        let gone = self.sessions.remove(&id).is_some();
        if self.focus == Some(id) {
            self.focus = self.sessions.keys().next_back().copied();
        }
        gone
    }

    /// The session's public key, if `owner` holds it.
    pub fn session_key(&self, id: u64, owner: u64) -> Option<&PublicKey> {
        self.sessions.get(&id).filter(|s| s.owner == owner).map(|s| &s.pk)
    }

    /// The session's public key (anyone may verify).
    pub fn session_public(&self, id: u64) -> Option<&PublicKey> {
        self.sessions.get(&id).map(|s| &s.pk)
    }

    /// Live sessions.
    pub fn sessions(&self) -> usize {
        self.sessions.len()
    }

    /// The session receiving hardware input.
    pub fn focus(&self) -> Option<u64> {
        self.focus
    }

    /// A hardware input event, already stamped (only the kernel's input
    /// drivers call this; Ring 3 has no path here).
    pub fn hid_input(&mut self, e: HidEvent) {
        let Some(s) = self.focus.and_then(|f| self.sessions.get_mut(&f)) else {
            self.stats.hid_unrouted += 1;
            return;
        };
        if s.queue.len() == HID_QUEUE {
            s.queue.pop_front();
            s.dropped = s.dropped.saturating_add(1);
        }
        s.queue.push_back(e);
        self.stats.hid_events += 1;
    }

    /// Events waiting for session `id`.
    pub fn hid_pending(&self, id: u64) -> usize {
        self.sessions.get(&id).map_or(0, |s| s.queue.len())
    }

    /// Sign and hand out up to `max` waiting events of `owner`'s session.
    pub fn hid_batch(
        &mut self,
        id: u64,
        owner: u64,
        max: usize,
    ) -> Result<(Vec<u8>, Box<[u8; SIG_BYTES]>), AttestError> {
        let rnd = self.drbg.bytes32();
        let s = self.sessions.get_mut(&id).filter(|s| s.owner == owner).ok_or(AttestError::NoSession)?;
        let n = s.queue.len().min(max).min(MAX_BATCH_EVENTS);
        if n == 0 {
            return Err(AttestError::NoInput);
        }
        let events: Vec<HidEvent> = s.queue.drain(..n).collect();
        let dropped = core::mem::take(&mut s.dropped);
        let r = s.stream.sign(id, &s.sk, events, dropped, self.tsc_hz, &rnd);
        self.stats.hid_batches += 1;
        Ok(r)
    }

    /// Verify a batch of session `id` statelessly (signature and structure;
    /// stream continuity is the consumer's [`crate::hid::HidVerifier`]).
    pub fn verify_hid(&self, id: u64, bytes: &[u8], sig: &[u8]) -> Result<usize, crate::hid::HidError> {
        use crate::hid::{Batch, CONTEXT, HidError};
        let pk = self.session_public(id).ok_or(HidError::WrongSession)?;
        let b = Batch::decode(bytes).ok_or(HidError::Malformed)?;
        if b.session != id {
            return Err(HidError::WrongSession);
        }
        pk.verify(bytes, CONTEXT, sig).map_err(|_| HidError::BadSignature)?;
        Ok(b.events.len())
    }

    /// Text of the log (for the boot console and `/proc`).
    pub fn describe(&self) -> Vec<String> {
        use alloc::format;
        self.log
            .events()
            .iter()
            .map(|e| format!("pcr{:<2} {:?} {} {}", e.pcr, e.kind, cherub_crypto::Hex(&e.digest[..8]), e.text()))
            .collect()
    }

    /// The registers a quote over `mask` would report (for tests).
    pub fn expected_pcrs(&self, mask: u32) -> Vec<[u8; 32]> {
        self.bank.select(mask)
    }

    /// Size of a ciphertext in a quote.
    pub const KEM_CT_BYTES: usize = CT_BYTES;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hid::{Device, HidVerifier, Kind};
    use crate::pcr::PCR_KERNEL;
    use crate::security::{IommuKind, flag};
    use crate::tpm::{Interface, Tpm, sim::SimTpm};

    fn attestor(tpm: Option<Box<dyn PcrDevice>>) -> Attestor {
        let mut a = Attestor::new(AttestConfig {
            seed: [1; 32].into(),
            ak_seed: [2; 32].into(),
            boot_id: [3; 16],
            tsc_hz: 1_000_000_000,
            tpm,
        });
        a.measure(PCR_KERNEL, EventKind::Kernel, &sha256(&[b"kernel image"]), b"kernel");
        a.set_security(SecurityState {
            flags: flag::IOMMU_ENFORCING | flag::KERNEL_WX | flag::NX,
            iommu: IommuKind::VtD,
            wx_pages: 100,
            wx_violations: 0,
        });
        a
    }

    #[test]
    fn quote_verify_tamper_and_replay() {
        let mut a = attestor(None);
        assert!(a.measure_program("/bin/lxtest", &[9; 32]));
        assert!(!a.measure_program("/bin/lxtest", &[9; 32]), "measured once");
        let n0 = [0xaa; 32];
        let q = a.quote(&n0, 0, 1, None, None, 5, 6).unwrap();
        let ak = a.ak_public().clone();
        let got = quote::verify(&q.quote, &q.sig[..], &ak, &n0).unwrap();
        assert_eq!(got.security.iommu, IommuKind::VtD);
        assert_eq!(got.pcrs, a.expected_pcrs(DEFAULT_MASK));
        assert_eq!(got.pcr(PCR_PROGRAMS), Some(a.bank().read(PCR_PROGRAMS)));
        got.check_log(a.log()).unwrap();
        a.verify(&q.quote, &q.sig[..], &n0).unwrap();
        // Wrong nonce: a replayed quote.
        assert_eq!(a.verify(&q.quote, &q.sig[..], &[0xab; 32]).unwrap_err(), VerifyError::WrongNonce);
        // Any flipped byte (e.g. claiming SEV-SNP) breaks the signature.
        let mut t = q.quote.clone();
        let flags_at = 4 + 4 + 32 + 16 + 32 + 8 + 4 * 32 + 32 + 4 + 32;
        t[flags_at + 1] ^= (flag::SEV_SNP >> 8) as u8;
        assert_eq!(a.verify(&t, &q.sig[..], &n0).unwrap_err(), VerifyError::BadSignature);
        // A forged log does not replay to the quoted registers.
        let mut log = a.log().clone();
        let mut evs = log.events().to_vec();
        evs[1].data = b"not the kernel".to_vec();
        log = MeasurementLog::new();
        for e in evs {
            log.push(e);
        }
        assert_eq!(got.check_log(&log), Err(VerifyError::LogMismatch));
        // Another kernel's AK.
        let other = Attestor::new(AttestConfig {
            seed: [1; 32].into(),
            ak_seed: [7; 32].into(),
            boot_id: [3; 16],
            tsc_hz: 0,
            tpm: None,
        });
        assert_eq!(quote::verify(&q.quote, &q.sig[..], other.ak_public(), &n0).unwrap_err(), VerifyError::WrongKey);
        assert_eq!(a.stats().verified, 1);
    }

    #[test]
    fn sealed_session_quote_kem_and_hid() {
        let mut a = attestor(None);
        let (id, pk) = a.seal(42, 7, [5; 32]).unwrap();
        assert_eq!(a.seal(42, 7, [5; 32]).unwrap_err(), AttestError::AlreadySealed);
        // Only the owner can quote for / read the session.
        assert_eq!(a.quote(&[0; 32], 0, 43, Some(id), None, 0, 0).unwrap_err(), AttestError::NoSession);
        let dk = cherub_crypto::mlkem::keygen(&[1; 32], &[2; 32]);
        let ek = dk.encaps_key();
        let q = a.quote(&[1; 32], 0, 42, Some(id), Some(&ek), 0, 0).unwrap();
        let got = quote::verify(&q.quote, &q.sig[..], a.ak_public(), &[1; 32]).unwrap();
        let claim = got.session.unwrap();
        assert_eq!((claim.id, claim.pid, claim.key), (id, 7, pk.fingerprint()));
        let (ekh, ct) = got.kem.unwrap();
        assert_eq!(ekh, sha3_256(&[ek.as_bytes()]));
        assert_eq!(dk.decapsulate(&ct), q.secret.unwrap(), "verifier and enclave share the KEM secret");
        // Hardware input goes to the focused session, signed.
        assert_eq!(a.hid_batch(id, 42, 10).unwrap_err(), AttestError::NoInput);
        for i in 0..5u64 {
            a.hid_input(HidEvent { tsc: 1000 + i, device: Device::Mouse, kind: Kind::Rel, code: 0, value: i as i32 });
        }
        assert_eq!(a.hid_pending(id), 5);
        assert_eq!(a.hid_batch(id, 99, 10).unwrap_err(), AttestError::NoSession);
        let (b, s) = a.hid_batch(id, 42, 3).unwrap();
        assert_eq!(a.verify_hid(id, &b, &s[..]), Ok(3));
        let mut v = HidVerifier::new(id, pk);
        assert_eq!(v.check(&b, &s[..]).unwrap().events.len(), 3);
        let (b2, s2) = a.hid_batch(id, 42, 10).unwrap();
        assert_eq!(v.check(&b2, &s2[..]).unwrap().first_seq, 3);
        let mut forged = b2.clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(a.verify_hid(id, &forged, &s2[..]).is_err());
        assert!(a.unseal(id));
        assert_eq!((a.sessions(), a.focus()), (0, None));
        a.hid_input(HidEvent { tsc: 1, device: Device::Keyboard, kind: Kind::Key, code: 1, value: 1 });
        assert_eq!(a.stats().hid_unrouted, 1);
    }

    #[test]
    fn hardware_tpm_mirror() {
        let mut sim = SimTpm::new(Interface::Crb);
        // Firmware already extended PCR 8.
        sim.pcrs.extend(8, &[0xee; 32]);
        let mut tpm = Tpm::new(sim, Interface::Crb);
        tpm.startup().unwrap();
        let mut a = attestor(Some(Box::new(tpm)));
        assert!(a.has_tpm());
        assert_eq!(a.log().events()[0].kind, EventKind::Initial);
        // Replaying the log (with the initial value) reproduces the bank.
        assert_eq!(a.log().replay(a.log().len()).unwrap(), *a.bank());
        a.measure_program("/x", &[1; 32]);
        assert_eq!(a.stats().tpm_errors, 0);
        for pcr in [8, 9, 10, 11] {
            assert_eq!(a.hardware_pcr(pcr), Some(a.bank().read(pcr)), "pcr {pcr} mirrored");
        }
    }
}
