//! Entropy pool and DRBG.
//!
//! [`EntropyPool`] hashes raw samples from named sources (RDRAND, TSC
//! jitter, a TPM's `GetRandom`, ...) into one SHA3-256 state and counts what
//! each source contributed; no single source is trusted alone. [`Drbg`] is a
//! SHAKE256 generator: every output call derives the bytes *and* a new key
//! from the old key and a counter, then forgets the old key, so a later
//! state compromise does not reveal earlier outputs.

use crate::sha3::{Keccak, Shake256};

/// Where entropy came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    /// The CPU's `RDRAND`.
    Rdrand,
    /// Timestamp-counter jitter.
    Jitter,
    /// A TPM's `TPM2_GetRandom`.
    Tpm,
    /// Anything else (boot facts; not counted as entropy).
    Other,
}

const SOURCES: usize = 4;

/// Accumulates samples until [`extract`](Self::extract).
#[derive(Clone)]
pub struct EntropyPool {
    st: Keccak,
    /// Bytes per source (`Source as usize`).
    bytes: [u64; SOURCES],
}

impl core::fmt::Debug for EntropyPool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "EntropyPool(rdrand {}, jitter {}, tpm {})", self.bytes[0], self.bytes[1], self.bytes[2])
    }
}

impl Default for EntropyPool {
    fn default() -> Self {
        Self::new()
    }
}

impl EntropyPool {
    /// An empty pool.
    pub fn new() -> Self {
        let mut st = Keccak::new(136, 0x06);
        st.absorb(b"aetherion entropy pool v1");
        Self { st, bytes: [0; SOURCES] }
    }

    /// Mix `data` from `src`.
    pub fn add(&mut self, src: Source, data: &[u8]) {
        self.st.absorb(&[src as u8]).absorb(&(data.len() as u32).to_le_bytes()).absorb(data);
        self.bytes[src as usize] += data.len() as u64;
    }

    /// Bytes mixed from `src`.
    pub fn contributed(&self, src: Source) -> u64 {
        self.bytes[src as usize]
    }

    /// The 32-byte seed (the pool is consumed).
    pub fn extract(mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.st.squeeze(&mut out);
        out
    }
}

/// SHAKE256 deterministic random bit generator with forward secrecy.
#[derive(Clone)]
pub struct Drbg {
    key: [u8; 32],
    counter: u64,
}

impl Drop for Drbg {
    fn drop(&mut self) {
        crate::secret::wipe(&mut self.key);
    }
}

impl core::fmt::Debug for Drbg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Drbg(#{})", self.counter)
    }
}

impl Drbg {
    /// A generator seeded with `seed` (domain-separated by `label`).
    pub fn new(label: &str, seed: &[u8; 32]) -> Self {
        let key = crate::sha3::shake256(&[b"aetherion drbg seed", label.as_bytes(), &[0], seed]);
        Self { key, counter: 0 }
    }

    /// Mix more input into the key.
    pub fn reseed(&mut self, input: &[u8]) {
        self.key = crate::sha3::shake256(&[b"aetherion drbg reseed", &self.key, input]);
    }

    /// Fill `out`, then ratchet the key.
    pub fn fill(&mut self, out: &mut [u8]) {
        let mut h = Shake256::new();
        h.update(b"aetherion drbg out").update(&self.key).update(&self.counter.to_le_bytes());
        h.squeeze(out);
        let mut next = [0u8; 32];
        h.squeeze(&mut next);
        self.key = next;
        crate::secret::wipe(&mut next);
        self.counter += 1;
    }

    /// 32 fresh bytes.
    pub fn bytes32(&mut self) -> [u8; 32] {
        let mut b = [0u8; 32];
        self.fill(&mut b);
        b
    }

    /// Outputs produced.
    pub fn generated(&self) -> u64 {
        self.counter
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_mixes_every_source() {
        let mut a = EntropyPool::new();
        a.add(Source::Rdrand, &[1; 8]);
        a.add(Source::Jitter, &[2; 8]);
        let mut b = a.clone();
        assert_eq!(a.contributed(Source::Rdrand), 8);
        b.add(Source::Tpm, &[3; 8]);
        assert_eq!(b.contributed(Source::Tpm), 8);
        assert_ne!(a.clone().extract(), b.extract());
        // The source tag matters, not just the bytes.
        let mut c = EntropyPool::new();
        c.add(Source::Jitter, &[1; 8]);
        c.add(Source::Jitter, &[2; 8]);
        assert_ne!(a.extract(), c.extract());
    }

    #[test]
    fn drbg_ratchets() {
        let mut d = Drbg::new("test", &[7; 32]);
        let mut e = d.clone();
        let x = d.bytes32();
        assert_eq!(x, e.bytes32(), "deterministic");
        assert_ne!(x, d.bytes32(), "fresh output every call");
        let mut big = [0u8; 500];
        d.fill(&mut big);
        assert!(big.iter().any(|&b| b != 0));
        e.reseed(b"more");
        assert_ne!(d.bytes32(), e.bytes32());
        assert_ne!(Drbg::new("a", &[0; 32]).bytes32(), Drbg::new("b", &[0; 32]).bytes32());
    }
}
