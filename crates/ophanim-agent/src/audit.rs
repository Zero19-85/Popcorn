//! Append-only, hash-chained audit log in a bounded ring.
//!
//! Entries are immutable once written: the log has no API to edit or remove
//! one. When the ring is full the oldest entry is evicted, but every entry
//! carries the hash of its predecessor, so the retained window still verifies
//! as one unbroken chain and the head hash commits to the whole history.
//! (FNV-1a: tamper-*evidence* against kernel bugs, not a cryptographic MAC.)

use alloc::collections::VecDeque;

/// What happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum AuditKind {
    Created,
    Spawned,
    Charged,
    BudgetExceeded,
    Delegated,
    Revoked,
    Suspended,
    Resumed,
    Checkpointed,
    Note,
    /// A ring was created for the agent (a = ring id).
    RingCreated,
    /// The agent attached to a ring (a = ring id, b = role).
    RingAttached,
    /// A ring operation was refused (a = ring id or 0, b = reason code).
    RingDenied,
    /// The agent registered an intent schema (a = schema id, b = name hash).
    SchemaRegistered,
    /// The agent connected to an intent (a = schema id, b = connection id).
    IntentConnected,
    /// The agent sent an intent (a = schema id, b = message hash).
    IntentSent,
    /// An intent operation was refused for lack of authority (a = schema or
    /// namespace id, b = reason code).
    IntentDenied,
    /// The agent's intent message failed schema validation (a = schema id, b = reason code).
    IntentRejected,
    /// The agent handled an intent (a = schema id, b = message hash).
    IntentHandled,
    /// The agent gave up a capability (a = capabilities removed, its derivations included).
    Deleted,
    /// The agent destroyed a ring it owned (a = ring id).
    RingDestroyed,
    /// The agent opened a file (a = volume id, b = object number).
    FileOpened,
    /// A filesystem operation was refused (a = volume id or 0, b = reason code).
    FsDenied,
    /// The agent modified a volume (a = volume id, b = operation code).
    FsModified,
    /// The agent took a snapshot (a = volume id, b = snapshot id).
    SnapshotCreated,
    /// The agent rolled a volume back (a = volume id, b = snapshot id).
    SnapshotRolledBack,
    /// A KV-cache allocation was made (a = pool, b = bytes).
    KvAllocated,
    /// A KV-cache allocation was freed (a = pool, b = bytes).
    KvFreed,
    /// KV-cache data moved to a colder tier (a = pool, b = bytes).
    KvEvicted,
    /// KV-cache data moved to a warmer tier (a = pool, b = bytes).
    KvRestored,
    /// A cold-tier restore failed its BLAKE3 check (a = pool, b = allocation).
    KvCorrupt,
    /// A KV-cache request was refused (a = pool, b = error code).
    KvDenied,
    /// An accelerator job was admitted (a = job, b = deadline in us).
    AccelSubmitted,
    /// An accelerator job was refused (a = job or 0, b = error code).
    AccelDenied,
    /// An accelerator job finished after its deadline (a = job, b = lateness in us).
    AccelMissed,
    /// The agent obtained a signed attestation quote (a = quote serial, b = session or 0).
    AttestQuoted,
    /// The agent had a quote verified (a = 0 accepted / errno, b = quote serial or 0).
    AttestVerified,
    /// An attestation request was refused (a = 0, b = errno).
    AttestDenied,
    /// The agent's process entered a sealed game enclave (a = session, b = pid).
    EnclaveSealed,
    /// An access to a sealed enclave was blocked (a = target pid, b = operation code).
    EnclaveDenied,
    /// A batch of hardware input was signed for the agent's enclave (a = session, b = events).
    HidSigned,
    /// An attempt to inject input as hardware was refused (a = target session or 0, b = errno).
    HidSpoofDenied,
    /// The agent loaded a sandboxed kernel extension (a = extension id, b = first 8 bytes of the
    /// module's BLAKE3 digest).
    ExtLoaded,
    /// The agent invoked an extension (a = extension id, b = fuel used).
    ExtInvoked,
    /// An extension trapped (a = extension id, b = trap code); the extension stays loaded.
    ExtTrapped,
    /// The agent unloaded an extension (a = extension id).
    ExtUnloaded,
    /// An extension request or host call was refused (a = extension id or 0, b = errno, or the
    /// host-function class for a host call).
    ExtDenied,
    /// The agent took a process checkpoint (a = checkpoint id, b = pid).
    SnapCreated,
    /// The agent rewound a process to a checkpoint (a = checkpoint id, b = pid).
    SnapRestored,
    /// The agent started a process from a checkpoint (a = checkpoint id, b = new pid).
    SnapForked,
    /// The agent dropped a checkpoint (a = checkpoint id).
    SnapDropped,
    /// A checkpoint request was refused (a = checkpoint id or 0, b = errno).
    SnapDenied,
    /// A checkpoint image failed its BLAKE3 verification (a = checkpoint id, b = section code).
    SnapTampered,
    /// A Win32 handle operation was refused by its capability (a = handle, b = NTSTATUS).
    Win32Denied,
    /// A process called a Win32 symbol nothing implements (a = import slot, b = first 8 bytes
    /// of the BLAKE3 digest of `dll!symbol`).
    Win32Missing,
    /// The agent installed a shim for a missing symbol (a = shim id, b = incident id).
    AdaptShimInstalled,
    /// A shim failed its stability window and the process was rewound to the pre-shim
    /// checkpoint (a = shim id, b = reason code).
    AdaptRolledBack,
    /// A shim passed its stability window and was promoted (a = shim id, b = incident id).
    AdaptPromoted,
    /// An anonymized shim bundle was exported (a = shim id, b = first 8 bytes of its digest).
    AdaptExported,
    /// A shim was retired (a = shim id).
    AdaptRetired,
    /// An adapt request was refused (a = shim / incident id or 0, b = errno).
    AdaptDenied,
    /// The agent created a virtual machine (a = VM id, b = guest RAM pages).
    HvCreated,
    /// A VM stopped on a guest fault or a forbidden access (a = VM id, b = exit code).
    HvFault,
    /// The agent destroyed a VM (a = VM id, b = vCPU exits handled).
    HvDestroyed,
    /// The agent handed a PCIe function to a VM behind its own IOMMU domain (a = VM id,
    /// b = bus/device/function).
    HvAssigned,
    /// A DMA by a passthrough device outside its VM's memory was blocked by the IOMMU
    /// (a = VM id, b = bus/device/function).
    HvDmaBlocked,
    /// A hypervisor request was refused (a = VM id or 0, b = errno).
    HvDenied,
    /// A packet was dropped in Ring 0 by the telemetry policy or a filter extension: an
    /// outgoing one before any DMA, an incoming one before it reached a lane (a = rule id,
    /// or u64::MAX for the extension hook, b = remote endpoint: IPv4 << 16 | port).
    NetBlocked,
    /// The agent changed the telemetry policy table (a = rule id, b = operation code).
    NetPolicy,
    /// A network request was refused (a = stream id or 0, b = errno).
    NetDenied,
    /// The agent opened a framed stream (a = stream id, b = 1 if authenticated).
    StreamOpened,
    /// A received stream frame failed its checks and was dropped (a = stream id, b = reason
    /// code).
    StreamRejected,
    /// The agent closed a stream (a = stream id, b = frames sent).
    StreamClosed,
    /// The agent unlocked an encrypted volume (a = volume id, b = pid).
    DataUnlocked,
    /// An unlock of an encrypted volume was refused (a = volume id, b = errno | pid << 16;
    /// a wrong passphrase is `EKEYREJECTED`).
    DataUnlockDenied,
}

/// One immutable log record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    seq: u64,
    kind: AuditKind,
    a: u64,
    b: u64,
    prev: u64,
    hash: u64,
}

impl AuditEntry {
    /// Sequence number (0-based, never reused).
    pub fn seq(&self) -> u64 {
        self.seq
    }
    /// Event kind.
    pub fn kind(&self) -> AuditKind {
        self.kind
    }
    /// Event arguments (meaning depends on the kind).
    pub fn args(&self) -> (u64, u64) {
        (self.a, self.b)
    }
    /// Hash of this entry (covers the previous hash).
    pub fn hash(&self) -> u64 {
        self.hash
    }
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn chain_hash(prev: u64, seq: u64, kind: AuditKind, a: u64, b: u64) -> u64 {
    let mut h = FNV_OFFSET;
    for word in [prev, seq, kind as u64, a, b] {
        for byte in word.to_le_bytes() {
            h ^= u64::from(byte);
            h = h.wrapping_mul(FNV_PRIME);
        }
    }
    h
}

/// The ring.
#[derive(Clone, Debug)]
pub struct AuditLog {
    entries: VecDeque<AuditEntry>,
    capacity: usize,
    next_seq: u64,
    head: u64,
}

impl AuditLog {
    /// A log keeping the latest `capacity` entries (at least 1).
    pub fn new(capacity: usize) -> Self {
        Self { entries: VecDeque::with_capacity(capacity.max(1)), capacity: capacity.max(1), next_seq: 0, head: 0 }
    }

    /// Append an entry; returns its sequence number.
    pub fn append(&mut self, kind: AuditKind, a: u64, b: u64) -> u64 {
        let seq = self.next_seq;
        let hash = chain_hash(self.head, seq, kind, a, b);
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(AuditEntry { seq, kind, a, b, prev: self.head, hash });
        self.head = hash;
        self.next_seq += 1;
        seq
    }

    /// Retained entries, oldest first (read-only).
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &AuditEntry> {
        self.entries.iter()
    }

    /// Entries ever written.
    pub fn total(&self) -> u64 {
        self.next_seq
    }

    /// Entries evicted from the ring.
    pub fn evicted(&self) -> u64 {
        self.next_seq - self.entries.len() as u64
    }

    /// Hash of the newest entry (commits to the full history).
    pub fn head(&self) -> u64 {
        self.head
    }

    /// Re-derive the chain over the retained window.
    pub fn verify(&self) -> bool {
        let mut prev = match self.entries.front() {
            Some(e) => e.prev,
            None => return self.head == 0,
        };
        for (seq, e) in (self.evicted()..).zip(&self.entries) {
            if e.prev != prev || e.seq != seq || e.hash != chain_hash(prev, e.seq, e.kind, e.a, e.b) {
                return false;
            }
            prev = e.hash;
        }
        prev == self.head
    }

    /// Count of retained entries of `kind`.
    pub fn count(&self, kind: AuditKind) -> usize {
        self.entries.iter().filter(|e| e.kind == kind).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_verifies_and_ring_evicts() {
        let mut log = AuditLog::new(4);
        assert!(log.verify());
        for i in 0..10 {
            assert_eq!(log.append(AuditKind::Charged, i, 0), i);
        }
        assert_eq!((log.total(), log.evicted(), log.iter().count()), (10, 6, 4));
        assert_eq!(log.iter().next().unwrap().seq(), 6);
        assert!(log.verify(), "retained window still chains");
        assert_eq!(log.head(), log.iter().last().unwrap().hash());
    }

    #[test]
    fn tampering_is_detected() {
        let mut log = AuditLog::new(8);
        for i in 0..5 {
            log.append(AuditKind::Note, i, i * 2);
        }
        let mut forged = log.clone();
        forged.entries[2].a = 99; // only possible from inside this module
        assert!(!forged.verify());
        let mut reordered = log.clone();
        reordered.entries.swap(1, 3);
        assert!(!reordered.verify());
        let mut truncated = log.clone();
        truncated.entries.pop_back();
        assert!(!truncated.verify(), "head commits to the newest entry");
        assert!(log.verify());
    }
}
