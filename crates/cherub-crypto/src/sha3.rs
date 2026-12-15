//! SHA-3 and SHAKE (FIPS 202) over Keccak-f[1600], pure safe Rust.
//!
//! A byte-oriented sponge: [`Keccak`] absorbs, pads once and then squeezes
//! any number of bytes. [`sha3_256`], [`sha3_512`], [`Shake128`] and
//! [`Shake256`] are the instances ML-KEM and ML-DSA need. Integer-only (the
//! kernel has no SIMD).

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];
const RHO: [u32; 24] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const PI: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

/// The Keccak-f[1600] permutation.
pub fn keccak_f1600(a: &mut [u64; 25]) {
    for rc in RC {
        // θ
        let mut c = [0u64; 5];
        for (x, cx) in c.iter_mut().enumerate() {
            *cx = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // ρ and π
        let mut last = a[1];
        for i in 0..24 {
            let j = PI[i];
            let t = a[j];
            a[j] = last.rotate_left(RHO[i]);
            last = t;
        }
        // χ
        for y in 0..5 {
            let row = [a[5 * y], a[5 * y + 1], a[5 * y + 2], a[5 * y + 3], a[5 * y + 4]];
            for x in 0..5 {
                a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        // ι
        a[0] ^= rc;
    }
}

/// A Keccak sponge with a byte-granular rate and a domain-separation byte.
#[derive(Clone)]
pub struct Keccak {
    st: [u64; 25],
    rate: usize,
    pos: usize,
    ds: u8,
    squeezing: bool,
}

/// The sponge state is wiped on drop: it absorbed keys and seeds.
impl Drop for Keccak {
    fn drop(&mut self) {
        crate::secret::Wipe::wipe(&mut self.st);
    }
}

impl core::fmt::Debug for Keccak {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Keccak(rate {}, ds {:#x})", self.rate, self.ds)
    }
}

impl Keccak {
    /// A sponge with `rate` bytes (< 200, multiple of 8) and padding byte `ds`
    /// (0x06 for SHA-3, 0x1F for SHAKE).
    pub const fn new(rate: usize, ds: u8) -> Self {
        Self { st: [0; 25], rate, pos: 0, ds, squeezing: false }
    }

    fn xor_byte(&mut self, i: usize, b: u8) {
        self.st[i / 8] ^= u64::from(b) << (8 * (i % 8));
    }

    fn byte(&self, i: usize) -> u8 {
        (self.st[i / 8] >> (8 * (i % 8))) as u8
    }

    /// Absorb `data` (panics if called after squeezing started).
    pub fn absorb(&mut self, data: &[u8]) -> &mut Self {
        assert!(!self.squeezing, "keccak: absorb after squeeze");
        for &b in data {
            self.xor_byte(self.pos, b);
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
        }
        self
    }

    fn finish(&mut self) {
        if !self.squeezing {
            self.xor_byte(self.pos, self.ds);
            self.xor_byte(self.rate - 1, 0x80);
            keccak_f1600(&mut self.st);
            self.pos = 0;
            self.squeezing = true;
        }
    }

    /// Squeeze `out.len()` bytes (continues where the last squeeze stopped).
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.finish();
        for o in out {
            if self.pos == self.rate {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
            *o = self.byte(self.pos);
            self.pos += 1;
        }
    }
}

/// SHAKE128 rate in bytes.
pub const SHAKE128_RATE: usize = 168;
/// SHAKE256 rate in bytes.
pub const SHAKE256_RATE: usize = 136;

/// SHAKE128 extendable-output function.
#[derive(Clone, Debug)]
pub struct Shake128(Keccak);

impl Default for Shake128 {
    fn default() -> Self {
        Self::new()
    }
}

impl Shake128 {
    /// Fresh state.
    pub const fn new() -> Self {
        Self(Keccak::new(SHAKE128_RATE, 0x1F))
    }
    /// Absorb.
    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.0.absorb(data);
        self
    }
    /// Squeeze.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.0.squeeze(out)
    }
}

/// SHAKE256 extendable-output function.
#[derive(Clone, Debug)]
pub struct Shake256(Keccak);

impl Default for Shake256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Shake256 {
    /// Fresh state.
    pub const fn new() -> Self {
        Self(Keccak::new(SHAKE256_RATE, 0x1F))
    }
    /// Absorb.
    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.0.absorb(data);
        self
    }
    /// Squeeze.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.0.squeeze(out)
    }
}

/// SHAKE256 of the concatenation of `parts`, `N` bytes.
pub fn shake256<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut h = Shake256::new();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; N];
    h.squeeze(&mut out);
    out
}

/// SHA3-256 of the concatenation of `parts`.
pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut k = Keccak::new(136, 0x06);
    for p in parts {
        k.absorb(p);
    }
    let mut out = [0u8; 32];
    k.squeeze(&mut out);
    out
}

/// SHA3-512 of the concatenation of `parts`.
pub fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut k = Keccak::new(72, 0x06);
    for p in parts {
        k.absorb(p);
    }
    let mut out = [0u8; 64];
    k.squeeze(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn sha3_vectors() {
        assert_eq!(hex(&sha3_256(&[])), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        assert_eq!(hex(&sha3_256(&[b"abc"])), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
        assert_eq!(
            hex(&sha3_512(&[b"abc"])),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        // Multi-block absorb, split across calls.
        let data: alloc::vec::Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        assert_eq!(sha3_256(&[&data]), sha3_256(&[&data[..137], &data[137..500], &data[500..]]));
        assert_eq!(hex(&sha3_256(&[&data])), "bd8b4d76041e0135e53fab1aaf425c7b1c129d8878ffb64cc31230ccafd7dc7c");
    }

    #[test]
    fn shake_vectors() {
        let mut out = [0u8; 32];
        Shake128::new().squeeze(&mut out);
        assert_eq!(hex(&out), "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
        Shake256::new().update(b"abc").squeeze(&mut out);
        assert_eq!(hex(&out), "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739");
        // Squeezing in pieces equals one long squeeze (crosses the rate).
        let mut long = [0u8; 400];
        Shake128::new().update(b"aetherion").squeeze(&mut long);
        let mut s = Shake128::new();
        s.update(b"aether").update(b"ion");
        let mut pieces = [0u8; 400];
        let (a, b) = pieces.split_at_mut(167);
        s.squeeze(a);
        s.squeeze(b);
        assert_eq!(long, pieces);
        assert_eq!(hex(&long[368..]), "5b17e1e3383fac91e73ca027c2d99bdc6842187aa2552eb61eb0aa7e464e63ed");
    }
}
