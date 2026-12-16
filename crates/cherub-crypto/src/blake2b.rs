//! BLAKE2b (RFC 7693): 64-bit words, 128-byte blocks, digests of 1..=64
//! bytes, optionally keyed (MAC) with a key of up to 64 bytes. Here for
//! Argon2id ([`crate::argon2`]), whose `H` and `H'` are BLAKE2b; BLAKE3
//! stays the hash for everything else. Integer-only.

use crate::secret::Wipe;

/// Longest digest (and key) in bytes.
pub const OUT_MAX: usize = 64;
/// Longest key in bytes.
pub const KEY_MAX: usize = 64;
const BLOCK: usize = 128;

const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[inline(always)]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// The compression function F (RFC 7693 section 3.2).
fn compress(h: &mut [u64; 8], block: &[u8; BLOCK], t: u128, last: bool) {
    let mut m = [0u64; 16];
    for (i, w) in m.iter_mut().enumerate() {
        *w = u64::from_le_bytes(block[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for r in 0..12 {
        let s = &SIGMA[r % 10];
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
    m.wipe();
    v.wipe();
}

/// An incremental BLAKE2b computation. Its state is wiped when dropped
/// (a keyed one holds the key's first block until then).
pub struct Blake2b {
    h: [u64; 8],
    t: u128,
    buf: [u8; BLOCK],
    len: usize,
    out: usize,
}

impl core::fmt::Debug for Blake2b {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never the state: a keyed hash holds its key there.
        f.debug_struct("Blake2b").field("out", &self.out).finish_non_exhaustive()
    }
}

impl Blake2b {
    /// A hash with `out` bytes of digest (1..=64).
    ///
    /// # Panics
    /// If `out` is 0 or above [`OUT_MAX`].
    pub fn new(out: usize) -> Self {
        Self::new_keyed(out, &[])
    }

    /// A MAC with `out` bytes of digest and `key` (at most [`KEY_MAX`]
    /// bytes; empty = unkeyed).
    ///
    /// # Panics
    /// If `out` is 0 or above [`OUT_MAX`], or the key is too long.
    pub fn new_keyed(out: usize, key: &[u8]) -> Self {
        assert!((1..=OUT_MAX).contains(&out) && key.len() <= KEY_MAX, "BLAKE2b parameters");
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ ((key.len() as u64) << 8) ^ out as u64;
        let mut s = Self { h, t: 0, buf: [0; BLOCK], len: 0, out };
        if !key.is_empty() {
            s.buf[..key.len()].copy_from_slice(key);
            s.len = BLOCK;
        }
        s
    }

    /// Absorb `data`.
    pub fn update(&mut self, mut data: &[u8]) -> &mut Self {
        while !data.is_empty() {
            if self.len == BLOCK {
                // Only compressed once more input follows: the last block
                // is compressed by `finalize` with the final flag.
                self.t += BLOCK as u128;
                compress(&mut self.h, &self.buf, self.t, false);
                self.len = 0;
            }
            let n = (BLOCK - self.len).min(data.len());
            self.buf[self.len..self.len + n].copy_from_slice(&data[..n]);
            self.len += n;
            data = &data[n..];
        }
        self
    }

    /// Write the digest (`out` bytes) to `dest`, which must be that long.
    ///
    /// # Panics
    /// If `dest.len()` is not the digest length.
    pub fn finalize_into(mut self, dest: &mut [u8]) {
        assert_eq!(dest.len(), self.out, "BLAKE2b digest length");
        self.t += self.len as u128;
        self.buf[self.len..].fill(0);
        let buf = self.buf;
        compress(&mut self.h, &buf, self.t, true);
        let mut full = [0u8; 64];
        for (i, w) in self.h.iter().enumerate() {
            full[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
        }
        dest.copy_from_slice(&full[..self.out]);
        full.wipe();
    }

    /// The digest as a vector.
    pub fn finalize(self) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec![0u8; self.out];
        self.finalize_into(&mut v);
        v
    }
}

impl Drop for Blake2b {
    fn drop(&mut self) {
        self.h.wipe();
        self.buf.wipe();
    }
}

/// BLAKE2b of `data` with `out` bytes of digest, keyed by `key` (may be empty).
pub fn blake2b(out: usize, key: &[u8], data: &[u8]) -> alloc::vec::Vec<u8> {
    let mut s = Blake2b::new_keyed(out, key);
    s.update(data);
    s.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn rfc7693_abc() {
        // Appendix A (OpenSSL 3.5.5 `dgst -blake2b512` agrees).
        assert_eq!(
            hex(&blake2b(64, &[], b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    #[test]
    fn openssl_and_reference_interop() {
        // `openssl dgst -blake2b512` of nothing and of 00..ff x 5; Python's
        // hashlib (the reference C code) for the shorter, keyed ones.
        assert_eq!(
            hex(&blake2b(64, &[], b"")),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
        let long: alloc::vec::Vec<u8> = (0..1280).map(|i| i as u8).collect();
        assert_eq!(
            hex(&blake2b(64, &[], &long)),
            "a86b784c748f990b998e6d30d71e20cc95228d2b08dd85e29f63e4de8d8839bdf935f4291537af5014fe44c0b578a073e4c9217c7b05542d0c450784c30bac8a"
        );
        assert_eq!(hex(&blake2b(32, &[], b"abc")), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
        let key: alloc::vec::Vec<u8> = (0..64).collect();
        assert_eq!(
            hex(&blake2b(64, &key, &long)),
            "9afd24120073b611af61e6f69bcbbf4134cd1f794a28f1c99389ff86d8915e63233dce1ca4ab8b2ba0d77776c8ca4a904d6b3d9e1f1e3b45b86d982ad4b68dd0"
        );
        let short: alloc::vec::Vec<u8> = (0..200).collect();
        assert_eq!(hex(&blake2b(17, &[], &short)), "7d9fb494034c8408a0aae4f6ef64160924");
    }

    #[test]
    fn incremental_equals_one_shot() {
        let data: alloc::vec::Vec<u8> = (0..777).map(|i| (i * 7) as u8).collect();
        for split in [0, 1, 127, 128, 129, 256, 776, 777] {
            let mut s = Blake2b::new_keyed(48, b"k");
            s.update(&data[..split]).update(&data[split..]);
            assert_eq!(s.finalize(), blake2b(48, b"k", &data), "split at {split}");
        }
    }
}
