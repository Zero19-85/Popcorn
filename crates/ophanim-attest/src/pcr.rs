//! PCR bank and measurement log.
//!
//! A [`PcrBank`] is 24 SHA-256 registers with TPM 2.0 semantics: a register
//! only ever changes by `extend` (`pcr = SHA-256(pcr ‖ digest)`), so its
//! value commits to the whole sequence of measurements. The
//! [`MeasurementLog`] records every extend ([`Event`]); a verifier replays
//! the log and must arrive at the quoted register values. What is extended
//! is an IMA-style *template digest* binding the event kind, the measured
//! content's digest and its description (a path, an invariant), so neither
//! can be swapped in the log without changing the registers.
//!
//! Aetherion's registers (`PCR_*`): 8 kernel image, 9 Ring-3 programs (each
//! distinct binary once, on first load), 10 kernel security invariants, 11
//! attestation keys and the machine-key source.

use alloc::string::String;
use alloc::vec::Vec;

use cherub_crypto::sha2::{Sha256, sha256};

/// Registers in a bank.
pub const PCRS: usize = 24;
/// The kernel image (text + rodata as loaded).
pub const PCR_KERNEL: u8 = 8;
/// Ring-3 ELF64 programs.
pub const PCR_PROGRAMS: u8 = 9;
/// Kernel security invariants (IOMMU, W^X, SMEP/SMAP, confidential computing).
pub const PCR_SECURITY: u8 = 10;
/// Attestation key and machine-key provenance.
pub const PCR_KEYS: u8 = 11;
/// The registers a quote covers by default.
pub const DEFAULT_MASK: u32 = (1 << PCR_KERNEL) | (1 << PCR_PROGRAMS) | (1 << PCR_SECURITY) | (1 << PCR_KEYS);
/// Longest event description kept.
pub const MAX_EVENT_DATA: usize = 160;
/// The description of the kernel-image event, the first (and only) event of
/// [`PCR_KERNEL`].
pub const KERNEL_EVENT: &[u8] = b"aetherion-kernel text+rodata";

/// The value [`PCR_KERNEL`] holds after boot in a software bank, or in a
/// TPM whose PCR 8 nothing before Aetherion extended: one extend of the
/// kernel event over zero. `image` is the kernel's text and read-only data
/// as loaded (`__text_start..__rodata_end`), which is what `cargo xtask
/// repro` publishes: a verifier computes the expected value from a release
/// build without booting it.
pub fn kernel_pcr(image: &[u8]) -> [u8; 32] {
    let event =
        Event { pcr: PCR_KERNEL, kind: EventKind::Kernel, digest: sha256(&[image]), data: KERNEL_EVENT.to_vec() };
    let mut bank = PcrBank::new();
    bank.extend(PCR_KERNEL, &event.template());
    bank.read(PCR_KERNEL)
}

/// What an event measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum EventKind {
    /// The register's starting value (a hardware TPM's register that other
    /// software already extended): replay *sets* it to `digest`.
    Initial = 0,
    /// The kernel image.
    Kernel = 1,
    /// A Ring-3 program (`data` = its path).
    Program = 2,
    /// A security invariant (`data` = its statement).
    Invariant = 3,
    /// A key (`data` = its role, `digest` = its public fingerprint).
    Key = 4,
    /// Separator / anything else.
    Note = 5,
}

impl EventKind {
    /// From the wire value.
    pub fn from_u16(v: u16) -> Option<Self> {
        Some(match v {
            0 => Self::Initial,
            1 => Self::Kernel,
            2 => Self::Program,
            3 => Self::Invariant,
            4 => Self::Key,
            5 => Self::Note,
            _ => return None,
        })
    }
}

/// One measurement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// The register.
    pub pcr: u8,
    /// What was measured.
    pub kind: EventKind,
    /// SHA-256 of the measured content.
    pub digest: [u8; 32],
    /// Description (≤ [`MAX_EVENT_DATA`] bytes).
    pub data: Vec<u8>,
}

impl Event {
    /// The value extended into the register: SHA-256(kind ‖ digest ‖ len ‖ data).
    pub fn template(&self) -> [u8; 32] {
        sha256(&[&(self.kind as u16).to_le_bytes(), &self.digest, &(self.data.len() as u16).to_le_bytes(), &self.data])
    }

    /// The description as text (lossy).
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.data).into_owned()
    }
}

/// 24 SHA-256 registers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcrBank {
    regs: [[u8; 32]; PCRS],
}

impl Default for PcrBank {
    fn default() -> Self {
        Self::new()
    }
}

impl PcrBank {
    /// All registers zero (a TPM after reset, for PCRs 0..=15).
    pub const fn new() -> Self {
        Self { regs: [[0; 32]; PCRS] }
    }

    /// `pcr = SHA-256(pcr ‖ digest)`.
    pub fn extend(&mut self, pcr: u8, digest: &[u8; 32]) {
        let r = &mut self.regs[usize::from(pcr)];
        *r = sha256(&[&r[..], digest]);
    }

    /// Set a register (only for [`EventKind::Initial`]).
    pub fn set(&mut self, pcr: u8, value: [u8; 32]) {
        self.regs[usize::from(pcr)] = value;
    }

    /// A register.
    pub fn read(&self, pcr: u8) -> [u8; 32] {
        self.regs[usize::from(pcr)]
    }

    /// The registers selected by `mask`, in index order.
    pub fn select(&self, mask: u32) -> Vec<[u8; 32]> {
        (0..PCRS).filter(|i| mask & (1 << i) != 0).map(|i| self.regs[i]).collect()
    }
}

/// SHA-256 over the concatenation of `values` (the quoted PCR digest).
pub fn composite(values: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for v in values {
        h.update(v);
    }
    h.finalize()
}

/// Every extend since boot, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeasurementLog {
    events: Vec<Event>,
}

/// Log decoding / replay failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogError {
    /// Truncated or malformed encoding.
    Malformed,
    /// Register index out of range.
    BadPcr,
}

impl MeasurementLog {
    /// Empty.
    pub const fn new() -> Self {
        Self { events: Vec::new() }
    }

    /// Append (the caller extends the bank with [`Event::template`]).
    pub fn push(&mut self, e: Event) {
        self.events.push(e);
    }

    /// The events.
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Events recorded.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// No events.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Replay the first `n` events into a fresh bank.
    pub fn replay(&self, n: usize) -> Result<PcrBank, LogError> {
        let mut b = PcrBank::new();
        for e in self.events.iter().take(n) {
            if usize::from(e.pcr) >= PCRS {
                return Err(LogError::BadPcr);
            }
            match e.kind {
                EventKind::Initial => b.set(e.pcr, e.digest),
                _ => b.extend(e.pcr, &e.template()),
            }
        }
        Ok(b)
    }

    /// Wire encoding of the first `n` events (what a verifier receives).
    pub fn encode(&self, n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"PCL1");
        out.extend_from_slice(&(n.min(self.events.len()) as u32).to_le_bytes());
        for e in self.events.iter().take(n) {
            out.push(e.pcr);
            out.extend_from_slice(&(e.kind as u16).to_le_bytes());
            out.extend_from_slice(&e.digest);
            out.extend_from_slice(&(e.data.len() as u16).to_le_bytes());
            out.extend_from_slice(&e.data);
        }
        out
    }

    /// SHA-256 of [`encode`](Self::encode)`(n)`.
    pub fn digest(&self, n: usize) -> [u8; 32] {
        sha256(&[&self.encode(n)])
    }

    /// Decode a log.
    pub fn decode(b: &[u8]) -> Result<Self, LogError> {
        let mut r = crate::wire::Reader::new(b);
        if r.bytes(4).ok_or(LogError::Malformed)? != b"PCL1" {
            return Err(LogError::Malformed);
        }
        let n = r.u32().ok_or(LogError::Malformed)? as usize;
        let mut events = Vec::new();
        for _ in 0..n {
            let pcr = r.u8().ok_or(LogError::Malformed)?;
            let kind = EventKind::from_u16(r.u16().ok_or(LogError::Malformed)?).ok_or(LogError::Malformed)?;
            let digest = r.array::<32>().ok_or(LogError::Malformed)?;
            let len = usize::from(r.u16().ok_or(LogError::Malformed)?);
            if len > MAX_EVENT_DATA {
                return Err(LogError::Malformed);
            }
            let data = r.bytes(len).ok_or(LogError::Malformed)?.to_vec();
            if usize::from(pcr) >= PCRS {
                return Err(LogError::BadPcr);
            }
            events.push(Event { pcr, kind, digest, data });
        }
        if !r.is_empty() {
            return Err(LogError::Malformed);
        }
        Ok(Self { events })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(pcr: u8, kind: EventKind, what: &[u8]) -> Event {
        Event { pcr, kind, digest: sha256(&[what]), data: what.to_vec() }
    }

    #[test]
    fn kernel_pcr_is_one_extend_of_the_kernel_event() {
        let image = b"text and rodata";
        let mut bank = PcrBank::new();
        let event =
            Event { pcr: PCR_KERNEL, kind: EventKind::Kernel, digest: sha256(&[image]), data: KERNEL_EVENT.to_vec() };
        bank.extend(PCR_KERNEL, &event.template());
        assert_eq!(kernel_pcr(image), bank.read(PCR_KERNEL));
        assert_ne!(kernel_pcr(image), kernel_pcr(b"text and rodatA"));
        assert_ne!(kernel_pcr(image), [0; 32]);
    }

    #[test]
    fn extend_is_order_sensitive_and_replayable() {
        let mut bank = PcrBank::new();
        let mut log = MeasurementLog::new();
        for e in [
            ev(PCR_KERNEL, EventKind::Kernel, b"kernel"),
            ev(PCR_PROGRAMS, EventKind::Program, b"/bin/lxtest"),
            ev(PCR_SECURITY, EventKind::Invariant, b"iommu enforcing"),
        ] {
            bank.extend(e.pcr, &e.template());
            log.push(e);
        }
        assert_eq!(log.replay(log.len()).unwrap(), bank);
        assert_ne!(bank.read(PCR_KERNEL), [0; 32]);
        assert_eq!(bank.read(0), [0; 32]);
        // TPM semantics: extend(a) then extend(b) != extend(b) then extend(a).
        let (a, b) = (sha256(&[b"a"]), sha256(&[b"b"]));
        let mut x = PcrBank::new();
        x.extend(1, &a);
        x.extend(1, &b);
        let mut y = PcrBank::new();
        y.extend(1, &b);
        y.extend(1, &a);
        assert_ne!(x.read(1), y.read(1));
        // Known answer: extend of zero register with SHA-256("abc").
        let mut z = PcrBank::new();
        z.extend(0, &sha256(&[b"abc"]));
        assert_eq!(z.read(0), sha256(&[&[0u8; 32], &sha256(&[b"abc"])]));
    }

    #[test]
    fn log_round_trip_and_tamper() {
        let mut log = MeasurementLog::new();
        log.push(Event { pcr: 11, kind: EventKind::Initial, digest: [5; 32], data: b"hw".to_vec() });
        log.push(ev(11, EventKind::Key, b"ak"));
        let enc = log.encode(2);
        assert_eq!(MeasurementLog::decode(&enc).unwrap(), log);
        assert_eq!(log.replay(1).unwrap().read(11), [5; 32]);
        // A swapped description changes the replayed register.
        let mut forged = log.clone();
        forged.events[1].data = b"evil".to_vec();
        assert_ne!(forged.replay(2).unwrap(), log.replay(2).unwrap());
        assert_eq!(MeasurementLog::decode(&enc[..enc.len() - 1]), Err(LogError::Malformed));
        let mut bad = enc.clone();
        bad[8] = 30; // pcr index of event 0
        assert_eq!(MeasurementLog::decode(&bad), Err(LogError::BadPcr));
        assert_eq!(composite(&[[1; 32], [2; 32]]), sha256(&[&[1; 32], &[2; 32]]));
    }
}
