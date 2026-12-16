//! ChaCha20 (RFC 8439): a 256-bit key, a 96-bit nonce and a 32-bit block
//! counter generate 64-byte keystream blocks; encryption and decryption
//! are the same XOR. Integer-only (the kernel is soft-float, no SIMD).
//!
//! The cipher alone authenticates nothing: callers pair it with a MAC
//! (AetherionFS: keyed BLAKE3 over the ciphertext, checked first) and never
//! use one (key, nonce) pair for two different plaintexts.

use crate::secret::Wipe;

/// Key length in bytes.
pub const KEY_LEN: usize = 32;
/// Nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// Keystream block length in bytes.
pub const BLOCK_LEN: usize = 64;

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn le32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])
}

/// The keystream block for `counter` (RFC 8439 section 2.3).
pub fn block(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) -> [u8; BLOCK_LEN] {
    let mut init = [0u32; 16];
    init[..4].copy_from_slice(&SIGMA);
    for i in 0..8 {
        init[4 + i] = le32(key, i);
    }
    init[12] = counter;
    for i in 0..3 {
        init[13 + i] = le32(nonce, i);
    }
    let mut s = init;
    for _ in 0..10 {
        quarter(&mut s, 0, 4, 8, 12);
        quarter(&mut s, 1, 5, 9, 13);
        quarter(&mut s, 2, 6, 10, 14);
        quarter(&mut s, 3, 7, 11, 15);
        quarter(&mut s, 0, 5, 10, 15);
        quarter(&mut s, 1, 6, 11, 12);
        quarter(&mut s, 2, 7, 8, 13);
        quarter(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; BLOCK_LEN];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    s.wipe();
    init.wipe();
    out
}

/// XOR `data` with the keystream starting at block `counter` (RFC 8439
/// section 2.4): encrypts or decrypts in place.
///
/// # Panics
/// If `data` needs more blocks than the counter has left (2^32 - `counter`
/// blocks of 64 bytes): a counter must never wrap.
pub fn apply(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], counter: u32, data: &mut [u8]) {
    let blocks = data.len().div_ceil(BLOCK_LEN) as u64;
    assert!(u64::from(counter) + blocks <= 1 << 32, "ChaCha20 block counter would wrap");
    for (i, chunk) in data.chunks_mut(BLOCK_LEN).enumerate() {
        let mut ks = block(key, counter.wrapping_add(i as u32), nonce);
        for (d, k) in chunk.iter_mut().zip(&ks) {
            *d ^= k;
        }
        ks.wipe();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use crate::sha2::sha256;

    const KEY: [u8; 32] = {
        let mut k = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            k[i] = i as u8;
            i += 1;
        }
        k
    };

    #[test]
    fn rfc8439_block_function() {
        // Section 2.3.2.
        let nonce = [0, 0, 0, 0x09, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        assert_eq!(
            hex(&block(&KEY, 1, &nonce)),
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        );
    }

    #[test]
    fn rfc8439_encryption() {
        // Section 2.4.2 (OpenSSL 3.5.5 `enc -chacha20` agrees).
        let nonce = [0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let mut text = *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        apply(&KEY, &nonce, 1, &mut text);
        assert_eq!(
            hex(&text),
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d"
        );
        apply(&KEY, &nonce, 1, &mut text);
        assert!(text.starts_with(b"Ladies and Gentlemen"), "decryption is the same XOR");
    }

    #[test]
    fn rfc8439_all_zero_key() {
        // Appendix A.1, test vector #1: the first keystream block.
        assert_eq!(
            hex(&block(&[0; 32], 0, &[0; 12])),
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"
        );
    }

    #[test]
    fn openssl_interop_across_blocks() {
        // 512 bytes 00..ff twice, key 1f..00, counter 7, nonce 07 x 12:
        //   openssl enc -chacha20 -K <key> -iv 07000000070707070707070707070707 | sha256
        let key: [u8; 32] = core::array::from_fn(|i| 31 - i as u8);
        let mut data: alloc::vec::Vec<u8> = (0..512).map(|i| i as u8).collect();
        apply(&key, &[7; 12], 7, &mut data);
        assert_eq!(hex(&sha256(&[&data])), "b0dcb414e6711b355b5316c38440e9e5d0c5e9bc73743ffbcbf04a857bf158bd");
        // Piecewise at block boundaries gives the same stream.
        let mut again: alloc::vec::Vec<u8> = (0..512).map(|i| i as u8).collect();
        let (a, b) = again.split_at_mut(192);
        apply(&key, &[7; 12], 7, a);
        apply(&key, &[7; 12], 10, b);
        assert_eq!(again, data);
    }

    #[test]
    #[should_panic(expected = "wrap")]
    fn counter_never_wraps() {
        let mut data = [0u8; 65];
        apply(&KEY, &[0; 12], u32::MAX, &mut data);
    }
}
