//! Aetherion cryptography: pure safe Rust, `no_std` + `alloc`, no
//! dependencies.
//!
//! * [`chacha20`]: ChaCha20 (RFC 8439), the AetherionFS `/data` cipher.
//! * [`blake2b`] (RFC 7693) and [`argon2`]: Argon2id (RFC 9106), the
//!   `/data` passphrase hash.
//! * [`blake3`]: BLAKE3 hash, keyed hash (MAC) and key derivation (the
//!   AetherionFS Merkle tree, KV-cache cold-tier digests, key derivation).
//! * [`sha2`]: SHA-256 (TPM 2.0 PCR banks and the measurement log).
//! * [`sha3`]: Keccak-f[1600], SHA3-256/512, SHAKE128/256 (FIPS 202).
//! * [`mlkem`]: ML-KEM-768 key encapsulation (FIPS 203).
//! * [`mldsa`]: ML-DSA-65 signatures (FIPS 204).
//! * [`rand`]: an entropy pool that mixes hardware sources (RDRAND, TSC
//!   jitter, TPM) and a SHAKE256 DRBG with forward secrecy.
//! * [`secret`]: [`secret::Secret`], values wiped when dropped, and
//!   [`secret::wipe`]; this crate's key types wipe themselves too.
//!
//! Integer-only code (the kernel is soft-float, no SIMD). The PQC
//! implementations were cross-checked against OpenSSL 3.5 (`testdata/`).
//! Secret comparisons use [`ct_eq`]; the lattice arithmetic avoids
//! secret-dependent branches where FIPS 203/204 do not require rejection
//! sampling, but no claim of side-channel hardening beyond that is made.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod argon2;
pub mod blake2b;
pub mod blake3;
pub mod chacha20;
pub mod mldsa;
pub mod mlkem;
pub mod rand;
pub mod secret;
pub mod sha2;
pub mod sha3;

/// Constant-time equality of two byte strings (length is public).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    // Fold without a data-dependent branch.
    (u32::from(d).wrapping_sub(1) >> 8) & 1 == 1
}

/// `a` if `choose_a`, else `b`, without a branch on the choice.
pub fn ct_select<const N: usize>(choose_a: bool, a: &[u8; N], b: &[u8; N]) -> [u8; N] {
    let mask = 0u8.wrapping_sub(u8::from(choose_a));
    core::array::from_fn(|i| (a[i] & mask) | (b[i] & !mask))
}

/// Lower-case hex display of bytes.
#[derive(Clone, Copy)]
pub struct Hex<'a>(pub &'a [u8]);

impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl core::fmt::Debug for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
pub(crate) fn hex(b: &[u8]) -> String {
    alloc::format!("{}", Hex(b))
}

#[cfg(test)]
use alloc::string::String;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_helpers() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
        assert_eq!(ct_select(true, &[1, 2], &[3, 4]), [1, 2]);
        assert_eq!(ct_select(false, &[1, 2], &[3, 4]), [3, 4]);
    }
}
