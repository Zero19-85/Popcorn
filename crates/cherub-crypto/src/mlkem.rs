//! ML-KEM-768 (FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism),
//! pure safe Rust.
//!
//! Parameter set ML-KEM-768 (NIST security category 3): k = 3, η1 = η2 = 2,
//! du = 10, dv = 4. Encapsulation keys are 1184 bytes, decapsulation keys
//! 2400, ciphertexts 1088, shared secrets 32.
//!
//! The structure follows the specification's algorithms one to one
//! (K-PKE.KeyGen / Encrypt / Decrypt, ML-KEM.KeyGen_internal /
//! Encaps_internal / Decaps_internal), including the encapsulation-key
//! modulus check and implicit rejection: decapsulating a tampered
//! ciphertext yields a pseudorandom key derived from the secret `z`, never
//! an error. Arithmetic is on `u32` residues mod q = 3329; secret-dependent
//! branches are avoided in decryption and in the re-encryption comparison.

use alloc::boxed::Box;

use crate::secret::Wipe;
use crate::sha3::{Shake128, sha3_256, sha3_512, shake256};

const N: usize = 256;
const Q: u32 = 3329;
const K: usize = 3;
const ETA1: usize = 2;
const ETA2: usize = 2;
const DU: u32 = 10;
const DV: u32 = 4;

/// Encapsulation key bytes.
pub const EK_BYTES: usize = 384 * K + 32;
/// Decapsulation key bytes.
pub const DK_BYTES: usize = 768 * K + 96;
/// Ciphertext bytes.
pub const CT_BYTES: usize = 32 * (DU as usize * K + DV as usize);
/// Shared secret bytes.
pub const SS_BYTES: usize = 32;

type Poly = [u32; N];

/// 17^BitRev7(i) mod q.
const fn zetas() -> [u32; 128] {
    let mut z = [0u32; 128];
    let mut i = 0;
    while i < 128 {
        let mut r = 0;
        let mut b = 0;
        while b < 7 {
            r |= ((i >> b) & 1) << (6 - b);
            b += 1;
        }
        z[i] = pow(17, r as u32);
        i += 1;
    }
    z
}

/// 17^(2·BitRev7(i)+1) mod q.
const fn gammas() -> [u32; 128] {
    let mut g = [0u32; 128];
    let mut i = 0;
    while i < 128 {
        let mut r = 0;
        let mut b = 0;
        while b < 7 {
            r |= ((i >> b) & 1) << (6 - b);
            b += 1;
        }
        g[i] = pow(17, 2 * r as u32 + 1);
        i += 1;
    }
    g
}

const fn pow(base: u32, mut e: u32) -> u32 {
    let mut r: u64 = 1;
    let mut b = base as u64;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % Q as u64;
        }
        b = b * b % Q as u64;
        e >>= 1;
    }
    r as u32
}

const ZETAS: [u32; 128] = zetas();
const GAMMAS: [u32; 128] = gammas();

fn mul(a: u32, b: u32) -> u32 {
    ((u64::from(a) * u64::from(b)) % u64::from(Q)) as u32
}

fn add(a: u32, b: u32) -> u32 {
    let s = a + b;
    s - Q * u32::from(s >= Q)
}

fn sub(a: u32, b: u32) -> u32 {
    add(a, Q - b)
}

fn ntt(f: &mut Poly) {
    let mut i = 1;
    let mut len = 128;
    while len >= 2 {
        for start in (0..N).step_by(2 * len) {
            let z = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = mul(z, f[j + len]);
                f[j + len] = sub(f[j], t);
                f[j] = add(f[j], t);
            }
        }
        len /= 2;
    }
}

fn ntt_inv(f: &mut Poly) {
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        for start in (0..N).step_by(2 * len) {
            let z = ZETAS[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = add(t, f[j + len]);
                f[j + len] = mul(z, sub(f[j + len], t));
            }
        }
        len *= 2;
    }
    for c in f.iter_mut() {
        *c = mul(*c, 3303);
    }
}

/// Multiply two NTT-domain polynomials and add the product to `acc`.
fn mul_acc(acc: &mut Poly, f: &Poly, g: &Poly) {
    for i in 0..128 {
        let (a0, a1, b0, b1) = (f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]);
        let c0 = add(mul(a0, b0), mul(mul(a1, b1), GAMMAS[i]));
        let c1 = add(mul(a0, b1), mul(a1, b0));
        acc[2 * i] = add(acc[2 * i], c0);
        acc[2 * i + 1] = add(acc[2 * i + 1], c1);
    }
}

/// SampleNTT: a uniform NTT-domain polynomial from SHAKE128(ρ ‖ j ‖ i).
fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut x = Shake128::new();
    x.update(rho).update(&[j, i]);
    let mut a = [0u32; N];
    let mut n = 0;
    let mut buf = [0u8; 168];
    while n < N {
        x.squeeze(&mut buf);
        for c in buf.as_chunks::<3>().0 {
            let d1 = u32::from(c[0]) | (u32::from(c[1] & 0x0f) << 8);
            let d2 = u32::from(c[1] >> 4) | (u32::from(c[2]) << 4);
            if d1 < Q && n < N {
                a[n] = d1;
                n += 1;
            }
            if d2 < Q && n < N {
                a[n] = d2;
                n += 1;
            }
        }
    }
    a
}

/// SamplePolyCBD_η over PRF_η(s, b) = SHAKE256(s ‖ b, 64η).
fn sample_cbd<const ETA: usize>(s: &[u8; 32], b: u8) -> Poly {
    let mut buf = [0u8; 64 * 3];
    let buf = &mut buf[..64 * ETA];
    let mut h = crate::sha3::Shake256::new();
    h.update(s).update(&[b]);
    h.squeeze(buf);
    let bit = |k: usize| u32::from((buf[k / 8] >> (k % 8)) & 1);
    let mut f = [0u32; N];
    for (i, c) in f.iter_mut().enumerate() {
        let x: u32 = (0..ETA).map(|j| bit(2 * i * ETA + j)).sum();
        let y: u32 = (0..ETA).map(|j| bit(2 * i * ETA + ETA + j)).sum();
        *c = sub(x, y);
    }
    f
}

/// ByteEncode_d of a polynomial (coefficients < 2^d, or < q for d = 12).
fn encode(f: &Poly, d: u32, out: &mut [u8]) {
    debug_assert_eq!(out.len(), 32 * d as usize);
    out.fill(0);
    let mut bitpos = 0usize;
    for &c in f {
        for b in 0..d {
            out[bitpos / 8] |= (((c >> b) & 1) as u8) << (bitpos % 8);
            bitpos += 1;
        }
    }
}

/// ByteDecode_d (reduced mod q for d = 12).
fn decode(bytes: &[u8], d: u32) -> Poly {
    debug_assert_eq!(bytes.len(), 32 * d as usize);
    let mut f = [0u32; N];
    let mut bitpos = 0usize;
    for c in f.iter_mut() {
        let mut v = 0u32;
        for b in 0..d {
            v |= u32::from((bytes[bitpos / 8] >> (bitpos % 8)) & 1) << b;
            bitpos += 1;
        }
        *c = if d == 12 { v % Q } else { v };
    }
    f
}

fn compress(x: u32, d: u32) -> u32 {
    let v = ((u64::from(x) << (d + 1)) + u64::from(Q)) / (2 * u64::from(Q));
    (v as u32) & ((1 << d) - 1)
}

fn decompress(y: u32, d: u32) -> u32 {
    ((u64::from(Q) * u64::from(y) + (1 << (d - 1))) >> d) as u32
}

/// Â, row-major, on the heap.
struct Matrix(alloc::vec::Vec<Poly>);

impl Matrix {
    fn at(&self, i: usize, j: usize) -> &Poly {
        &self.0[i * K + j]
    }
}

/// Â with Â[i][j] = SampleNTT(ρ ‖ j ‖ i).
fn expand_a(rho: &[u8; 32]) -> Matrix {
    let mut m = alloc::vec::Vec::with_capacity(K * K);
    for i in 0..K {
        for j in 0..K {
            m.push(sample_ntt(rho, j as u8, i as u8));
        }
    }
    Matrix(m)
}

fn g(parts: &[&[u8]]) -> ([u8; 32], [u8; 32]) {
    let h = sha3_512(parts);
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    b.copy_from_slice(&h[32..]);
    (a, b)
}

fn kpke_keygen(d: &[u8; 32]) -> ([u8; EK_BYTES], [u8; 384 * K]) {
    let (rho, sigma) = g(&[d, &[K as u8]]);
    let a = expand_a(&rho);
    let mut nonce = 0u8;
    let mut s = [[0u32; N]; K];
    let mut e = [[0u32; N]; K];
    for p in s.iter_mut() {
        *p = sample_cbd::<ETA1>(&sigma, nonce);
        nonce += 1;
    }
    for p in e.iter_mut() {
        *p = sample_cbd::<ETA1>(&sigma, nonce);
        nonce += 1;
    }
    for p in s.iter_mut().chain(e.iter_mut()) {
        ntt(p);
    }
    let mut ek = [0u8; EK_BYTES];
    let mut dk = [0u8; 384 * K];
    for i in 0..K {
        let mut t = e[i];
        for (j, sj) in s.iter().enumerate() {
            mul_acc(&mut t, a.at(i, j), sj);
        }
        encode(&t, 12, &mut ek[384 * i..384 * (i + 1)]);
        encode(&s[i], 12, &mut dk[384 * i..384 * (i + 1)]);
    }
    ek[384 * K..].copy_from_slice(&rho);
    let mut sigma = sigma;
    sigma.wipe();
    for p in s.iter_mut().chain(e.iter_mut()) {
        p.wipe();
    }
    (ek, dk)
}

fn kpke_encrypt(ek: &[u8; EK_BYTES], m: &[u8; 32], r: &[u8; 32]) -> [u8; CT_BYTES] {
    // Every row of t and every e1[i] is used once: they are decoded / sampled
    // where they are needed (PRF nonces as in FIPS 203: y 0..K, e1 K..2K, e2
    // 2K), so only y is held whole. This keeps the frame well under the
    // kernel's 16 KiB limit (`cargo xtask stack-check`).
    let rho: [u8; 32] = ek[384 * K..].try_into().expect("32 bytes");
    let a = expand_a(&rho);
    let mut y = [[0u32; N]; K];
    for (nonce, p) in y.iter_mut().enumerate() {
        *p = sample_cbd::<ETA1>(r, nonce as u8);
        ntt(p);
    }
    let mut c = [0u8; CT_BYTES];
    for i in 0..K {
        let mut u = [0u32; N];
        for (j, yj) in y.iter().enumerate() {
            mul_acc(&mut u, a.at(j, i), yj);
        }
        ntt_inv(&mut u);
        let mut e1 = sample_cbd::<ETA2>(r, (K + i) as u8);
        for (x, e) in u.iter_mut().zip(e1) {
            *x = compress(add(*x, e), DU);
        }
        e1.wipe();
        let w = 32 * DU as usize;
        encode(&u, DU, &mut c[w * i..w * (i + 1)]);
    }
    let mut v = [0u32; N];
    for (j, yj) in y.iter().enumerate() {
        let t = decode(&ek[384 * j..384 * (j + 1)], 12);
        mul_acc(&mut v, &t, yj);
    }
    ntt_inv(&mut v);
    let mut e2 = sample_cbd::<ETA2>(r, (2 * K) as u8);
    let mu = decode(m, 1);
    for ((x, e), b) in v.iter_mut().zip(e2).zip(mu) {
        *x = compress(add(add(*x, e), decompress(b, 1)), DV);
    }
    encode(&v, DV, &mut c[32 * DU as usize * K..]);
    // The encryption randomness recovers `m`.
    for p in y.iter_mut() {
        p.wipe();
    }
    e2.wipe();
    c
}

fn kpke_decrypt(dk: &[u8], c: &[u8; CT_BYTES]) -> [u8; 32] {
    let w = 32 * DU as usize;
    let mut acc = [0u32; N];
    for i in 0..K {
        let mut u = decode(&c[w * i..w * (i + 1)], DU);
        for x in u.iter_mut() {
            *x = decompress(*x, DU);
        }
        ntt(&mut u);
        let mut s = decode(&dk[384 * i..384 * (i + 1)], 12);
        mul_acc(&mut acc, &s, &u);
        s.wipe();
    }
    ntt_inv(&mut acc);
    let v = decode(&c[w * K..], DV);
    let mut m = [0u32; N];
    for ((o, a), b) in m.iter_mut().zip(acc).zip(v) {
        *o = compress(sub(decompress(b, DV), a), 1);
    }
    let mut out = [0u8; 32];
    encode(&m, 1, &mut out);
    acc.wipe();
    m.wipe();
    out
}

/// An ML-KEM-768 decapsulation key (with its encapsulation key).
#[derive(Clone)]
pub struct DecapsKey(Box<[u8; DK_BYTES]>);

impl Drop for DecapsKey {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl core::fmt::Debug for DecapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("mlkem::DecapsKey(..)")
    }
}

impl DecapsKey {
    /// The encoded key (FIPS 203 `dk`).
    pub fn as_bytes(&self) -> &[u8; DK_BYTES] {
        &self.0
    }

    /// Its encapsulation key.
    pub fn encaps_key(&self) -> EncapsKey {
        EncapsKey(Box::new(self.0[384 * K..768 * K + 32].try_into().expect("ek")))
    }

    /// Decode a `dk` (checks the embedded hash of `ek`, as FIPS 203 §7.3).
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b: [u8; DK_BYTES] = b.try_into().ok()?;
        let ek = &b[384 * K..768 * K + 32];
        (sha3_256(&[ek]) == b[768 * K + 32..768 * K + 64]).then(|| Self(Box::new(b)))
    }

    /// ML-KEM.Decaps: the shared secret (pseudorandom for a tampered `ct`).
    pub fn decapsulate(&self, ct: &[u8; CT_BYTES]) -> [u8; SS_BYTES] {
        let dk = &self.0;
        let ek: &[u8; EK_BYTES] = dk[384 * K..768 * K + 32].try_into().expect("ek");
        let h = &dk[768 * K + 32..768 * K + 64];
        let z = &dk[768 * K + 64..];
        let m = kpke_decrypt(&dk[..384 * K], ct);
        let (k, r) = g(&[&m, h]);
        let mut k_bar: [u8; 32] = shake256(&[z, ct]);
        let ct2 = kpke_encrypt(ek, &m, &r);
        let equal = crate::ct_eq(ct, &ct2);
        let out = crate::ct_select(equal, &k, &k_bar);
        let (mut m, mut k, mut r) = (m, k, r);
        for x in [&mut m, &mut k, &mut r, &mut k_bar] {
            x.wipe();
        }
        out
    }
}

/// An ML-KEM-768 encapsulation key.
#[derive(Clone, PartialEq, Eq)]
pub struct EncapsKey(Box<[u8; EK_BYTES]>);

impl core::fmt::Debug for EncapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "mlkem::EncapsKey({})", crate::Hex(&sha3_256(&[&self.0[..]])[..8]))
    }
}

impl EncapsKey {
    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8; EK_BYTES] {
        &self.0
    }

    /// Decode an encapsulation key, with the FIPS 203 §7.2 modulus check
    /// (every coefficient < q).
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b: [u8; EK_BYTES] = b.try_into().ok()?;
        for i in 0..K {
            let chunk = &b[384 * i..384 * (i + 1)];
            let mut re = [0u8; 384];
            encode(&decode(chunk, 12), 12, &mut re);
            if re[..] != chunk[..] {
                return None;
            }
        }
        Some(Self(Box::new(b)))
    }

    /// ML-KEM.Encaps_internal with explicit randomness `m`: (secret, ciphertext).
    pub fn encapsulate(&self, m: &[u8; 32]) -> ([u8; SS_BYTES], [u8; CT_BYTES]) {
        let (k, r) = g(&[m, &sha3_256(&[&self.0[..]])]);
        (k, kpke_encrypt(&self.0, m, &r))
    }
}

/// ML-KEM.KeyGen_internal from the seeds `d` and `z` (OpenSSL's 64-byte
/// ML-KEM seed is `d ‖ z`).
pub fn keygen(d: &[u8; 32], z: &[u8; 32]) -> DecapsKey {
    let (ek, dk_pke) = kpke_keygen(d);
    let (ek, mut dk_pke) = (ek, dk_pke);
    let mut dk = Box::new([0u8; DK_BYTES]);
    dk[..384 * K].copy_from_slice(&dk_pke);
    dk_pke.wipe();
    dk[384 * K..768 * K + 32].copy_from_slice(&ek);
    dk[768 * K + 32..768 * K + 64].copy_from_slice(&sha3_256(&[&ek]));
    dk[768 * K + 64..].copy_from_slice(z);
    DecapsKey(dk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    fn seed() -> ([u8; 32], [u8; 32]) {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        for i in 0..32 {
            d[i] = i as u8;
            z[i] = 0x20 + i as u8;
        }
        (d, z)
    }

    #[test]
    fn ntt_round_trip() {
        let mut f = [0u32; N];
        for (i, c) in f.iter_mut().enumerate() {
            *c = (i as u32 * 31 + 7) % Q;
        }
        let orig = f;
        ntt(&mut f);
        assert_ne!(f, orig);
        ntt_inv(&mut f);
        assert_eq!(f, orig);
    }

    #[test]
    fn round_trip_and_implicit_rejection() {
        let (d, z) = seed();
        let dk = keygen(&d, &z);
        let ek = dk.encaps_key();
        assert!(EncapsKey::from_bytes(ek.as_bytes()).is_some());
        for t in 0..4u8 {
            let m = [t.wrapping_mul(37); 32];
            let (k, ct) = ek.encapsulate(&m);
            assert_eq!(dk.decapsulate(&ct), k, "round trip {t}");
            let mut bad = ct;
            bad[(t as usize * 300) % CT_BYTES] ^= 1;
            let kr = dk.decapsulate(&bad);
            assert_ne!(kr, k, "tampered ciphertext must not yield the key");
            assert_eq!(kr, shake256::<32>(&[&z, &bad]), "implicit rejection key J(z ‖ c)");
        }
        // Another key pair cannot decapsulate.
        let other = keygen(&[9; 32], &[8; 32]);
        let (k, ct) = ek.encapsulate(&[5; 32]);
        assert_ne!(other.decapsulate(&ct), k);
    }

    #[test]
    fn modulus_check() {
        let (d, z) = seed();
        let mut b = *keygen(&d, &z).encaps_key().as_bytes();
        // Coefficient 0 := 0xfff (>= q).
        b[0] = 0xff;
        b[1] |= 0x0f;
        assert!(EncapsKey::from_bytes(&b).is_none());
        assert!(EncapsKey::from_bytes(&b[..100]).is_none());
    }

    /// Cross-checked against OpenSSL 3.5 (`genpkey -algorithm ML-KEM-768
    /// -pkeyopt hexseed:<d‖z>`, `pkeyutl -decap`): see testdata/README.
    #[test]
    fn openssl_vectors() {
        let (d, z) = seed();
        let dk = keygen(&d, &z);
        assert_eq!(hex(&sha3_256(&[dk.encaps_key().as_bytes()])), include_str!("../testdata/mlkem768.ek.sha3").trim());
        let ct: &[u8; CT_BYTES] = include_bytes!("../testdata/mlkem768.ct");
        assert_eq!(hex(&dk.decapsulate(ct)), include_str!("../testdata/mlkem768.ss").trim());
    }
}
