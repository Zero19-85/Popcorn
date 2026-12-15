//! ML-DSA-65 (FIPS 204, Module-Lattice-Based Digital Signature Algorithm),
//! pure safe Rust.
//!
//! Parameter set ML-DSA-65 (NIST security category 3): (k, l) = (6, 5),
//! η = 4, τ = 49, γ1 = 2^19, γ2 = (q − 1)/32, ω = 55. Public keys are 1952
//! bytes, private keys 4032, signatures 3309.
//!
//! The external "pure" interface of FIPS 204 §5.2 / §5.3: a message is
//! signed with a context string (≤ 255 bytes) as
//! `M' = 0 ‖ |ctx| ‖ ctx ‖ M`. Signing is hedged (`rnd` from the caller's
//! entropy) or deterministic (`rnd` = 0^32). Verification rejects any
//! malformed signature (hint encoding, norm bound) and is total: it never
//! panics on attacker-supplied bytes.
//!
//! Polynomials are `[i32; 256]` residues in `[0, q)`; vectors are boxed so
//! kernel stacks stay small (the expanded matrix alone is 30 KiB).

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::secret::Wipe;
use crate::sha3::{Shake128, Shake256};

const N: usize = 256;
const Q: i32 = 8_380_417;
const D: u32 = 13;
const K: usize = 6;
const L: usize = 5;
const ETA: i32 = 4;
const TAU: usize = 49;
const GAMMA1: i32 = 1 << 19;
const GAMMA2: i32 = (Q - 1) / 32;
const BETA: i32 = TAU as i32 * ETA;
const OMEGA: usize = 55;
const LAMBDA_BYTES: usize = 48; // λ/4 with λ = 192

/// Public key bytes.
pub const PK_BYTES: usize = 32 + 320 * K;
/// Private key bytes.
pub const SK_BYTES: usize = 128 + 32 * ((K + L) * 4 + 13 * K);
/// Signature bytes.
pub const SIG_BYTES: usize = LAMBDA_BYTES + L * 32 * 20 + OMEGA + K;

type Poly = [i32; N];

const fn zetas() -> [i32; N] {
    let mut z = [0i32; N];
    let mut i = 0;
    while i < N {
        let mut r = 0;
        let mut b = 0;
        while b < 8 {
            r |= ((i >> b) & 1) << (7 - b);
            b += 1;
        }
        // 1753^r mod q
        let mut acc: i64 = 1;
        let mut base: i64 = 1753;
        let mut e = r;
        while e > 0 {
            if e & 1 == 1 {
                acc = acc * base % Q as i64;
            }
            base = base * base % Q as i64;
            e >>= 1;
        }
        z[i] = acc as i32;
        i += 1;
    }
    z
}

const ZETAS: [i32; N] = zetas();

fn red(x: i64) -> i32 {
    x.rem_euclid(i64::from(Q)) as i32
}

fn mulq(a: i32, b: i32) -> i32 {
    red(i64::from(a) * i64::from(b))
}

fn addq(a: i32, b: i32) -> i32 {
    let s = a + b;
    if s >= Q { s - Q } else { s }
}

fn subq(a: i32, b: i32) -> i32 {
    let s = a - b;
    if s < 0 { s + Q } else { s }
}

fn ntt(w: &mut Poly) {
    let mut m = 0;
    let mut len = 128;
    while len >= 1 {
        let mut start = 0;
        while start < N {
            m += 1;
            let z = ZETAS[m];
            for j in start..start + len {
                let t = mulq(z, w[j + len]);
                w[j + len] = subq(w[j], t);
                w[j] = addq(w[j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

fn ntt_inv(w: &mut Poly) {
    let mut m = N;
    let mut len = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            m -= 1;
            let z = Q - ZETAS[m];
            for j in start..start + len {
                let t = w[j];
                w[j] = addq(t, w[j + len]);
                w[j + len] = mulq(z, subq(t, w[j + len]));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in w.iter_mut() {
        *c = mulq(*c, 8_347_681);
    }
}

/// Centered representative of `x` mod q in (−q/2, q/2].
fn centered(x: i32) -> i32 {
    if x > (Q - 1) / 2 { x - Q } else { x }
}

/// r mod± α (α even): the representative in (−α/2, α/2].
fn mod_pm(r: i32, alpha: i32) -> i32 {
    let m = r.rem_euclid(alpha);
    if m > alpha / 2 { m - alpha } else { m }
}

fn power2round(r: i32) -> (i32, i32) {
    let r0 = mod_pm(r, 1 << D);
    ((r - r0) >> D, r0)
}

fn decompose(r: i32) -> (i32, i32) {
    let r0 = mod_pm(r, 2 * GAMMA2);
    if r - r0 == Q - 1 { (0, r0 - 1) } else { ((r - r0) / (2 * GAMMA2), r0) }
}

fn high_bits(r: i32) -> i32 {
    decompose(r).0
}

fn low_bits(r: i32) -> i32 {
    decompose(r).1
}

fn use_hint(h: bool, r: i32) -> i32 {
    let m = (Q - 1) / (2 * GAMMA2);
    let (r1, r0) = decompose(r);
    match (h, r0 > 0) {
        (false, _) => r1,
        (true, true) => (r1 + 1).rem_euclid(m),
        (true, false) => (r1 - 1).rem_euclid(m),
    }
}

/// Infinity norm of a residue polynomial.
fn norm(p: &Poly) -> i32 {
    p.iter().map(|&c| centered(c).abs()).max().unwrap_or(0)
}

// ---- bit packing ------------------------------------------------------------

/// Pack values `v` (each < 2^bits) little-endian bit first.
fn pack(vals: impl Iterator<Item = u32>, bits: u32, out: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut n = 0u32;
    for v in vals {
        acc |= u64::from(v) << n;
        n += bits;
        while n >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            n -= 8;
        }
    }
    debug_assert_eq!(n, 0);
}

/// Unpack 256 values of `bits` bits from `b` (exactly 32·bits bytes).
fn unpack(b: &[u8], bits: u32) -> [u32; N] {
    let mut out = [0u32; N];
    let mut acc: u64 = 0;
    let mut n = 0u32;
    let mut i = 0;
    for o in out.iter_mut() {
        while n < bits {
            acc |= u64::from(b[i]) << n;
            i += 1;
            n += 8;
        }
        *o = (acc & ((1 << bits) - 1)) as u32;
        acc >>= bits;
        n -= bits;
    }
    out
}

/// BitPack(w, a, b): b − w_i in bitlen(a + b) bits.
fn bitpack(p: &Poly, b: i32, bits: u32, out: &mut Vec<u8>) {
    pack(p.iter().map(|&c| (b - centered(c)) as u32), bits, out);
}

/// BitUnpack(v, a, b) as residues.
fn bitunpack(v: &[u8], b: i32, bits: u32) -> Poly {
    let raw = unpack(v, bits);
    let mut p = [0i32; N];
    for (o, r) in p.iter_mut().zip(raw) {
        *o = red(i64::from(b) - i64::from(r));
    }
    p
}

// ---- sampling -----------------------------------------------------------------

fn rej_ntt_poly(rho: &[u8; 32], s: u8, r: u8) -> Poly {
    let mut g = Shake128::new();
    g.update(rho).update(&[s, r]);
    let mut a = [0i32; N];
    let mut n = 0;
    let mut buf = [0u8; 168];
    while n < N {
        g.squeeze(&mut buf);
        for c in buf.as_chunks::<3>().0 {
            let z = i32::from(c[0]) | (i32::from(c[1]) << 8) | (i32::from(c[2] & 0x7f) << 16);
            if z < Q && n < N {
                a[n] = z;
                n += 1;
            }
        }
    }
    a
}

fn rej_bounded_poly(rho: &[u8; 64], r: u16) -> Poly {
    let mut h = Shake256::new();
    h.update(rho).update(&r.to_le_bytes());
    let mut a = [0i32; N];
    let mut n = 0;
    let mut buf = [0u8; 136];
    while n < N {
        h.squeeze(&mut buf);
        for &z in &buf {
            for half in [z & 15, z >> 4] {
                if half < 9 && n < N {
                    a[n] = red(i64::from(ETA - i32::from(half)));
                    n += 1;
                }
            }
        }
    }
    a
}

/// Â, row-major (`K` rows of `L` polynomials), on the heap.
struct Matrix(Vec<Poly>);

impl Matrix {
    fn at(&self, r: usize, s: usize) -> &Poly {
        &self.0[r * L + s]
    }
}

fn expand_a(rho: &[u8; 32]) -> Matrix {
    let mut m = Vec::with_capacity(K * L);
    for r in 0..K {
        for s in 0..L {
            m.push(rej_ntt_poly(rho, s as u8, r as u8));
        }
    }
    Matrix(m)
}

/// Polynomial vectors, wiped on drop (s1, s2, t0 and the mask y are
/// secret; public ones pay a few hundred stores).
#[derive(Clone)]
struct Polys(Vec<Poly>);

impl core::ops::Deref for Polys {
    type Target = Vec<Poly>;
    fn deref(&self) -> &Vec<Poly> {
        &self.0
    }
}

impl core::ops::DerefMut for Polys {
    fn deref_mut(&mut self) -> &mut Vec<Poly> {
        &mut self.0
    }
}

impl Drop for Polys {
    fn drop(&mut self) {
        for p in self.0.iter_mut() {
            p.wipe();
        }
    }
}

fn zeros(n: usize) -> Polys {
    Polys(alloc::vec![[0i32; N]; n])
}

fn expand_mask(rho: &[u8; 64], kappa: u16) -> Polys {
    let mut y = zeros(L);
    let mut v = [0u8; 640];
    for (r, p) in y.iter_mut().enumerate() {
        let mut h = Shake256::new();
        h.update(rho).update(&(kappa + r as u16).to_le_bytes());
        h.squeeze(&mut v);
        *p = bitunpack(&v, GAMMA1, 20);
    }
    y
}

fn sample_in_ball(seed: &[u8]) -> Poly {
    let mut h = Shake256::new();
    h.update(seed);
    let mut s = [0u8; 8];
    h.squeeze(&mut s);
    let signs = u64::from_le_bytes(s);
    let mut c = [0i32; N];
    let mut byte = [0u8; 1];
    for i in N - TAU..N {
        let j = loop {
            h.squeeze(&mut byte);
            if usize::from(byte[0]) <= i {
                break usize::from(byte[0]);
            }
        };
        c[i] = c[j];
        c[j] = if (signs >> (i + TAU - N)) & 1 == 1 { Q - 1 } else { 1 };
    }
    c
}

fn w1_encode(w1: &[Poly], out: &mut Vec<u8>) {
    for p in w1 {
        pack(p.iter().map(|&c| c as u32), 4, out);
    }
}

// ---- keys ---------------------------------------------------------------------

fn h<const M: usize>(parts: &[&[u8]]) -> [u8; M] {
    crate::sha3::shake256(parts)
}

/// An ML-DSA-65 public key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Box<[u8; PK_BYTES]>);

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "mldsa::PublicKey({})", crate::Hex(&self.fingerprint()[..8]))
    }
}

/// An ML-DSA-65 private key.
#[derive(Clone)]
pub struct SecretKey(Box<[u8; SK_BYTES]>);

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("mldsa::SecretKey(..)")
    }
}

/// Signing / verification failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Context string longer than 255 bytes.
    ContextTooLong,
    /// Wrong length or malformed encoding.
    Malformed,
    /// The signature does not verify.
    BadSignature,
}

/// ML-DSA.KeyGen_internal from the 32-byte seed ξ (OpenSSL's ML-DSA seed).
pub fn keygen(xi: &[u8; 32]) -> (PublicKey, SecretKey) {
    let seed: [u8; 128] = h(&[xi, &[K as u8, L as u8]]);
    let rho: [u8; 32] = seed[..32].try_into().expect("32");
    let rho_p: [u8; 64] = seed[32..96].try_into().expect("64");
    let key: [u8; 32] = seed[96..].try_into().expect("32");
    let a = expand_a(&rho);
    let mut s1 = zeros(L);
    let mut s2 = zeros(K);
    for (r, p) in s1.iter_mut().enumerate() {
        *p = rej_bounded_poly(&rho_p, r as u16);
    }
    for (r, p) in s2.iter_mut().enumerate() {
        *p = rej_bounded_poly(&rho_p, (r + L) as u16);
    }
    let mut s1h = s1.clone();
    for p in s1h.iter_mut() {
        ntt(p);
    }
    let mut pk = Vec::with_capacity(PK_BYTES);
    pk.extend_from_slice(&rho);
    let mut t0 = zeros(K);
    for r in 0..K {
        let mut t = [0i32; N];
        for (s, s1) in s1h.iter().enumerate() {
            for (i, c) in t.iter_mut().enumerate() {
                *c = addq(*c, mulq(a.at(r, s)[i], s1[i]));
            }
        }
        ntt_inv(&mut t);
        let mut t1 = [0u32; N];
        for i in 0..N {
            let (hi, lo) = power2round(addq(t[i], s2[r][i]));
            t1[i] = hi as u32;
            t0[r][i] = red(i64::from(lo));
        }
        pack(t1.iter().copied(), 10, &mut pk);
    }
    let pk: Box<[u8; PK_BYTES]> = pk.into_boxed_slice().try_into().expect("pk size");
    let tr: [u8; 64] = h(&[&pk[..]]);
    let mut sk = Vec::with_capacity(SK_BYTES);
    sk.extend_from_slice(&rho);
    sk.extend_from_slice(&key);
    sk.extend_from_slice(&tr);
    for p in s1.iter() {
        bitpack(p, ETA, 4, &mut sk);
    }
    for p in s2.iter() {
        bitpack(p, ETA, 4, &mut sk);
    }
    for p in t0.iter() {
        bitpack(p, 1 << (D - 1), 13, &mut sk);
    }
    let sk: Box<[u8; SK_BYTES]> = sk.into_boxed_slice().try_into().expect("sk size");
    let (mut seed, mut rho_p, mut key) = (seed, rho_p, key);
    seed.wipe();
    rho_p.wipe();
    key.wipe();
    (PublicKey(pk), SecretKey(sk))
}

fn message_prime<'a>(ctx: &'a [u8], prefix: &'a mut [u8; 2]) -> Result<[&'a [u8]; 2], Error> {
    if ctx.len() > 255 {
        return Err(Error::ContextTooLong);
    }
    *prefix = [0, ctx.len() as u8];
    Ok([&prefix[..], ctx])
}

impl SecretKey {
    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8; SK_BYTES] {
        &self.0
    }

    /// Decode (length only; FIPS 204 private keys carry no checksum).
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        Some(Self(Box::new(b.try_into().ok()?)))
    }

    /// ML-DSA.Sign with context `ctx` and randomness `rnd` (all zeros for
    /// the deterministic variant).
    pub fn sign(&self, msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Result<Box<[u8; SIG_BYTES]>, Error> {
        let mut pre = [0u8; 2];
        let [p0, p1] = message_prime(ctx, &mut pre)?;
        Ok(self.sign_internal(&[p0, p1, msg], rnd))
    }

    fn sign_internal(&self, m_prime: &[&[u8]], rnd: &[u8; 32]) -> Box<[u8; SIG_BYTES]> {
        let sk = &self.0;
        let rho: [u8; 32] = sk[..32].try_into().expect("32");
        let key = &sk[32..64];
        let tr = &sk[64..128];
        let mut off = 128;
        let mut s1 = zeros(L);
        let mut s2 = zeros(K);
        let mut t0 = zeros(K);
        for p in s1.iter_mut() {
            *p = bitunpack(&sk[off..off + 128], ETA, 4);
            ntt(p);
            off += 128;
        }
        for p in s2.iter_mut() {
            *p = bitunpack(&sk[off..off + 128], ETA, 4);
            ntt(p);
            off += 128;
        }
        for p in t0.iter_mut() {
            *p = bitunpack(&sk[off..off + 416], 1 << (D - 1), 13);
            ntt(p);
            off += 416;
        }
        let a = expand_a(&rho);
        let mut hm = Shake256::new();
        hm.update(tr);
        for p in m_prime {
            hm.update(p);
        }
        let mut mu = [0u8; 64];
        hm.squeeze(&mut mu);
        let rho_pp = crate::secret::Secret::new(h::<64>(&[key, rnd, &mu]));
        let mut kappa: u16 = 0;
        loop {
            let y = expand_mask(&rho_pp, kappa);
            kappa = kappa.wrapping_add(L as u16);
            let mut yh = y.clone();
            for p in yh.iter_mut() {
                ntt(p);
            }
            let mut w = zeros(K);
            let mut w1 = zeros(K);
            for r in 0..K {
                for (s, y) in yh.iter().enumerate() {
                    for i in 0..N {
                        w[r][i] = addq(w[r][i], mulq(a.at(r, s)[i], y[i]));
                    }
                }
                ntt_inv(&mut w[r]);
                for i in 0..N {
                    w1[r][i] = high_bits(w[r][i]);
                }
            }
            let mut enc = Vec::with_capacity(128 * K);
            w1_encode(&w1, &mut enc);
            let c_tilde: [u8; LAMBDA_BYTES] = h(&[&mu, &enc]);
            let mut c = sample_in_ball(&c_tilde);
            ntt(&mut c);
            // z = y + c·s1
            let mut z = zeros(L);
            let mut ok = true;
            for s in 0..L {
                let mut cs1 = [0i32; N];
                for i in 0..N {
                    cs1[i] = mulq(c[i], s1[s][i]);
                }
                ntt_inv(&mut cs1);
                for i in 0..N {
                    z[s][i] = addq(y[s][i], cs1[i]);
                }
                cs1.wipe();
                if norm(&z[s]) >= GAMMA1 - BETA {
                    ok = false;
                }
            }
            if !ok {
                continue;
            }
            // r0 = LowBits(w − c·s2); hints from c·t0.
            let mut hint = alloc::vec![[false; N]; K];
            let mut ones = 0;
            for r in 0..K {
                let mut cs2 = [0i32; N];
                let mut ct0 = [0i32; N];
                for i in 0..N {
                    cs2[i] = mulq(c[i], s2[r][i]);
                    ct0[i] = mulq(c[i], t0[r][i]);
                }
                ntt_inv(&mut cs2);
                ntt_inv(&mut ct0);
                for i in 0..N {
                    let wcs2 = subq(w[r][i], cs2[i]);
                    if centered(low_bits(wcs2)).abs() >= GAMMA2 - BETA {
                        ok = false;
                    }
                    if centered(ct0[i]).abs() >= GAMMA2 {
                        ok = false;
                    }
                    // MakeHint(−ct0, w − cs2 + ct0)
                    let rr = addq(wcs2, ct0[i]);
                    let hb = high_bits(rr) != high_bits(subq(rr, ct0[i]));
                    hint[r][i] = hb;
                    ones += usize::from(hb);
                }
                cs2.wipe();
                ct0.wipe();
            }
            if !ok || ones > OMEGA {
                continue;
            }
            let mut sig = Vec::with_capacity(SIG_BYTES);
            sig.extend_from_slice(&c_tilde);
            for p in z.iter() {
                bitpack(p, GAMMA1, 20, &mut sig);
            }
            let mut hp = [0u8; OMEGA + K];
            let mut idx = 0;
            for (r, row) in hint.iter().enumerate() {
                for (j, &b) in row.iter().enumerate() {
                    if b {
                        hp[idx] = j as u8;
                        idx += 1;
                    }
                }
                hp[OMEGA + r] = idx as u8;
            }
            sig.extend_from_slice(&hp);
            return sig.into_boxed_slice().try_into().expect("signature size");
        }
    }
}

impl PublicKey {
    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8; PK_BYTES] {
        &self.0
    }

    /// Decode (length check; every 10-bit t1 value is valid).
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        Some(Self(Box::new(b.try_into().ok()?)))
    }

    /// SHA3-256 of the key: a short, stable key id.
    pub fn fingerprint(&self) -> [u8; 32] {
        crate::sha3::sha3_256(&[&self.0[..]])
    }

    /// ML-DSA.Verify of `sig` over `msg` with context `ctx`.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        let mut pre = [0u8; 2];
        let [p0, p1] = message_prime(ctx, &mut pre)?;
        self.verify_internal(&[p0, p1, msg], sig)
    }

    fn verify_internal(&self, m_prime: &[&[u8]], sig: &[u8]) -> Result<(), Error> {
        if sig.len() != SIG_BYTES {
            return Err(Error::Malformed);
        }
        let pk = &self.0;
        let rho: [u8; 32] = pk[..32].try_into().expect("32");
        let c_tilde = &sig[..LAMBDA_BYTES];
        let mut z = zeros(L);
        for (s, p) in z.iter_mut().enumerate() {
            let at = LAMBDA_BYTES + 640 * s;
            *p = bitunpack(&sig[at..at + 640], GAMMA1, 20);
            if norm(p) >= GAMMA1 - BETA {
                return Err(Error::BadSignature);
            }
        }
        // HintBitUnpack (strict: increasing indices, zero padding).
        let hp = &sig[LAMBDA_BYTES + 640 * L..];
        let mut hint = alloc::vec![[false; N]; K];
        let mut idx = 0usize;
        for (r, row) in hint.iter_mut().enumerate() {
            let end = usize::from(hp[OMEGA + r]);
            if end < idx || end > OMEGA {
                return Err(Error::Malformed);
            }
            let first = idx;
            while idx < end {
                if idx > first && hp[idx - 1] >= hp[idx] {
                    return Err(Error::Malformed);
                }
                row[usize::from(hp[idx])] = true;
                idx += 1;
            }
        }
        if hp[idx..OMEGA].iter().any(|&b| b != 0) {
            return Err(Error::Malformed);
        }
        let a = expand_a(&rho);
        let tr: [u8; 64] = h(&[&pk[..]]);
        let mut hm = Shake256::new();
        hm.update(&tr);
        for p in m_prime {
            hm.update(p);
        }
        let mut mu = [0u8; 64];
        hm.squeeze(&mut mu);
        let mut c = sample_in_ball(c_tilde);
        ntt(&mut c);
        for p in z.iter_mut() {
            ntt(p);
        }
        let mut w1 = zeros(K);
        for r in 0..K {
            let raw = unpack(&pk[32 + 320 * r..32 + 320 * (r + 1)], 10);
            let mut t1 = [0i32; N];
            for (o, v) in t1.iter_mut().zip(raw) {
                *o = red(i64::from(v) << D);
            }
            ntt(&mut t1);
            let mut w = [0i32; N];
            for i in 0..N {
                let mut acc = 0;
                for (s, zs) in z.iter().enumerate() {
                    acc = addq(acc, mulq(a.at(r, s)[i], zs[i]));
                }
                w[i] = subq(acc, mulq(c[i], t1[i]));
            }
            ntt_inv(&mut w);
            for i in 0..N {
                w1[r][i] = use_hint(hint[r][i], w[i]);
            }
        }
        let mut enc = Vec::with_capacity(128 * K);
        w1_encode(&w1, &mut enc);
        let c2: [u8; LAMBDA_BYTES] = h(&[&mu, &enc]);
        if crate::ct_eq(&c2, c_tilde) { Ok(()) } else { Err(Error::BadSignature) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    fn xi() -> [u8; 32] {
        core::array::from_fn(|i| i as u8)
    }

    #[test]
    fn sizes_and_ntt() {
        assert_eq!((PK_BYTES, SK_BYTES, SIG_BYTES), (1952, 4032, 3309));
        let mut f = [0i32; N];
        for (i, c) in f.iter_mut().enumerate() {
            *c = (i as i32 * 7919 + 11) % Q;
        }
        let orig = f;
        ntt(&mut f);
        ntt_inv(&mut f);
        assert_eq!(f, orig);
    }

    #[test]
    fn sign_verify_and_tamper() {
        let (pk, sk) = keygen(&xi());
        let msg = b"aetherion attestation quote";
        let sig = sk.sign(msg, b"ctx", &[7; 32]).unwrap();
        assert_eq!(pk.verify(msg, b"ctx", &sig[..]), Ok(()));
        assert_eq!(pk.verify(b"aetherion attestation quotE", b"ctx", &sig[..]), Err(Error::BadSignature));
        assert_eq!(pk.verify(msg, b"ctX", &sig[..]), Err(Error::BadSignature));
        for at in [0, 47, 48, 1000, 3247, SIG_BYTES - 1] {
            let mut bad = *sig;
            bad[at] ^= 0x10;
            assert!(pk.verify(msg, b"ctx", &bad[..]).is_err(), "tampered byte {at} accepted");
        }
        assert_eq!(pk.verify(msg, b"ctx", &sig[..100]), Err(Error::Malformed));
        let (other, _) = keygen(&[1; 32]);
        assert_eq!(other.verify(msg, b"ctx", &sig[..]), Err(Error::BadSignature));
        // Deterministic signing is deterministic; hedged differs.
        let d1 = sk.sign(msg, b"", &[0; 32]).unwrap();
        let d2 = sk.sign(msg, b"", &[0; 32]).unwrap();
        assert_eq!(d1, d2);
        assert_ne!(d1, sk.sign(msg, b"", &[1; 32]).unwrap());
        assert!(sk.sign(msg, &[0; 256], &[0; 32]).is_err());
    }

    /// Cross-checked against OpenSSL 3.5 (`genpkey -algorithm ML-DSA-65
    /// -pkeyopt hexseed:<ξ>`, deterministic `pkeyutl -sign`): see
    /// testdata/README.
    #[test]
    fn openssl_vectors() {
        let (pk, sk) = keygen(&xi());
        assert_eq!(hex(&crate::sha3::sha3_256(&[pk.as_bytes()])), include_str!("../testdata/mldsa65.pk.sha3").trim());
        assert_eq!(hex(&crate::sha3::sha3_256(&[sk.as_bytes()])), include_str!("../testdata/mldsa65.sk.sha3").trim());
        let msg = b"aetherion ML-DSA-65 interop vector";
        let sig = sk.sign(msg, b"", &[0; 32]).unwrap();
        assert_eq!(&sig[..], &include_bytes!("../testdata/mldsa65.sig")[..], "deterministic signature");
        let ossl: &[u8] = include_bytes!("../testdata/mldsa65.sig");
        assert_eq!(pk.verify(msg, b"", ossl), Ok(()));
    }
}
