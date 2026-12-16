//! Argon2id (RFC 9106), version 0x13: the memory-hard password hash that
//! turns an AetherionFS `/data` passphrase into the key that unwraps the
//! volume key. Integer-only, single-threaded (lanes are computed one after
//! the other; the result is the same as with parallel lanes).
//!
//! Memory is one `Vec` of 1 KiB blocks allocated fallibly
//! ([`Error::Memory`], never a panic in the kernel) and wiped before it is
//! freed. `between` runs after every segment (4 per pass), so a kernel
//! caller can let its CPU breathe (acknowledge shootdowns, run others)
//! during a hash that takes a second.

use alloc::vec::Vec;

use crate::blake2b::{Blake2b, blake2b};
use crate::secret::Wipe;

/// Argon2 version 1.3.
pub const VERSION: u32 = 0x13;
/// Argon2id's type code.
const TYPE_ID: u32 = 2;
const SYNC_POINTS: u32 = 4;
/// 64-bit words per 1 KiB block.
const WORDS: usize = 128;
const BLOCK_BYTES: usize = 1024;

type Block = [u64; WORDS];

/// Cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Memory in KiB (at least 8 per lane).
    pub m_kib: u32,
    /// Passes over memory (at least 1).
    pub t: u32,
    /// Lanes (1..=2^24 - 1).
    pub p: u32,
}

/// Why a hash was not computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A parameter outside RFC 9106's ranges (or a tag under 4 bytes, a
    /// salt under 8).
    Params,
    /// The memory could not be allocated.
    Memory,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Params => "Argon2 parameters out of range",
            Error::Memory => "Argon2 memory not available",
        })
    }
}

/// `H'`: BLAKE2b stretched to `out.len()` bytes (RFC 9106 section 3.3).
fn h_prime(out: &mut [u8], parts: &[&[u8]]) {
    let t = out.len();
    let mut first = Blake2b::new(t.min(64));
    first.update(&(t as u32).to_le_bytes());
    for p in parts {
        first.update(p);
    }
    if t <= 64 {
        first.finalize_into(out);
        return;
    }
    let mut v = [0u8; 64];
    first.finalize_into(&mut v);
    let r = t.div_ceil(32) - 2;
    out[..32].copy_from_slice(&v[..32]);
    for i in 1..r {
        let next = blake2b(64, &[], &v);
        v.copy_from_slice(&next);
        out[32 * i..32 * i + 32].copy_from_slice(&v[..32]);
    }
    let last = t - 32 * r;
    let mut tail = Blake2b::new(last);
    tail.update(&v);
    tail.finalize_into(&mut out[32 * r..]);
    v.wipe();
}

#[inline(always)]
fn fblamka(x: u64, y: u64) -> u64 {
    let m = (x & 0xffff_ffff).wrapping_mul(y & 0xffff_ffff);
    x.wrapping_add(y).wrapping_add(m.wrapping_mul(2))
}

#[inline(always)]
fn gb(v: &mut Block, a: usize, b: usize, c: usize, d: usize) {
    v[a] = fblamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = fblamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = fblamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = fblamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// The permutation P over 16 words of `v` named by `i`.
#[inline(always)]
fn permute(v: &mut Block, i: [usize; 16]) {
    gb(v, i[0], i[4], i[8], i[12]);
    gb(v, i[1], i[5], i[9], i[13]);
    gb(v, i[2], i[6], i[10], i[14]);
    gb(v, i[3], i[7], i[11], i[15]);
    gb(v, i[0], i[5], i[10], i[15]);
    gb(v, i[1], i[6], i[11], i[12]);
    gb(v, i[2], i[7], i[8], i[13]);
    gb(v, i[3], i[4], i[9], i[14]);
}

/// The compression function G: `next = P(x ^ y) ^ x ^ y`, XORed into
/// `next`'s old value when `xor` (passes after the first, version 1.3).
fn compress(x: &Block, y: &Block, next: &mut Block, xor: bool) {
    let mut r = [0u64; WORDS];
    for i in 0..WORDS {
        r[i] = x[i] ^ y[i];
    }
    let mut z = r;
    for row in 0..8 {
        permute(&mut z, core::array::from_fn(|k| 16 * row + k));
    }
    for col in 0..8 {
        permute(&mut z, core::array::from_fn(|k| 2 * col + (k / 2) * 16 + (k % 2)));
    }
    for i in 0..WORDS {
        let v = z[i] ^ r[i];
        next[i] = if xor { next[i] ^ v } else { v };
    }
    r.wipe();
    z.wipe();
}

fn to_block(bytes: &[u8]) -> Block {
    core::array::from_fn(|i| u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().expect("8 bytes")))
}

/// Argon2id of `password` with `salt`, optional `secret` and associated
/// data `ad`, written to `out` (the tag; at least 4 bytes).
pub fn argon2id(
    params: Params,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    out: &mut [u8],
    between: &mut dyn FnMut(),
) -> Result<(), Error> {
    let Params { m_kib, t, p } = params;
    if !(1..(1 << 24)).contains(&p) || t == 0 || m_kib < 8 * p || out.len() < 4 || salt.len() < 8 {
        return Err(Error::Params);
    }
    if u32::try_from(out.len()).is_err() || u32::try_from(password.len()).is_err() {
        return Err(Error::Params);
    }
    // m' = 4p * floor(m / 4p): q columns per lane, 4 segments each.
    let lanes = p as usize;
    let q = (m_kib / (SYNC_POINTS * p) * SYNC_POINTS) as usize;
    let seg = q / SYNC_POINTS as usize;
    let total = q * lanes;

    // H0.
    let mut h0 = [0u8; 72];
    {
        let mut h = Blake2b::new(64);
        for w in [p, out.len() as u32, m_kib, t, VERSION, TYPE_ID] {
            h.update(&w.to_le_bytes());
        }
        for field in [password, salt, secret, ad] {
            h.update(&(field.len() as u32).to_le_bytes()).update(field);
        }
        h.finalize_into(&mut h0[..64]);
    }

    let mut mem: Vec<Block> = Vec::new();
    mem.try_reserve_exact(total).map_err(|_| Error::Memory)?;
    mem.resize(total, [0; WORDS]);
    let mut bytes = [0u8; BLOCK_BYTES];
    for l in 0..lanes {
        for c in 0..2u32 {
            h0[64..68].copy_from_slice(&c.to_le_bytes());
            h0[68..72].copy_from_slice(&(l as u32).to_le_bytes());
            h_prime(&mut bytes, &[&h0]);
            mem[l * q + c as usize] = to_block(&bytes);
        }
    }
    h0.wipe();

    let zero = [0u64; WORDS];
    let mut input = [0u64; WORDS];
    let mut addresses = [0u64; WORDS];
    let mut tmp = [0u64; WORDS];
    for pass in 0..t {
        for slice in 0..SYNC_POINTS {
            for lane in 0..lanes {
                let independent = pass == 0 && slice < 2;
                if independent {
                    input = [0; WORDS];
                    input[0] = u64::from(pass);
                    input[1] = lane as u64;
                    input[2] = u64::from(slice);
                    input[3] = total as u64;
                    input[4] = u64::from(t);
                    input[5] = u64::from(TYPE_ID);
                }
                let next_addresses = |input: &mut Block, addresses: &mut Block, tmp: &mut Block| {
                    input[6] += 1;
                    compress(&zero, input, tmp, false);
                    compress(&zero, tmp, addresses, false);
                };
                let start = if pass == 0 && slice == 0 {
                    if independent {
                        next_addresses(&mut input, &mut addresses, &mut tmp);
                    }
                    2
                } else {
                    0
                };
                for index in start..seg {
                    let col = slice as usize * seg + index;
                    let cur = lane * q + col;
                    let prev = if col == 0 { lane * q + q - 1 } else { cur - 1 };
                    let rand = if independent {
                        if index % WORDS == 0 {
                            next_addresses(&mut input, &mut addresses, &mut tmp);
                        }
                        addresses[index % WORDS]
                    } else {
                        mem[prev][0]
                    };
                    let ref_lane = if pass == 0 && slice == 0 { lane } else { ((rand >> 32) % u64::from(p)) as usize };
                    let same = ref_lane == lane;
                    let area = if pass == 0 {
                        if slice == 0 {
                            index - 1
                        } else if same {
                            slice as usize * seg + index - 1
                        } else {
                            slice as usize * seg - usize::from(index == 0)
                        }
                    } else if same {
                        q - seg + index - 1
                    } else {
                        q - seg - usize::from(index == 0)
                    } as u64;
                    let j1 = rand & 0xffff_ffff;
                    let x = (j1 * j1) >> 32;
                    let rel = area - 1 - ((area * x) >> 32);
                    let begin = if pass == 0 || slice == SYNC_POINTS - 1 { 0 } else { (slice as usize + 1) * seg };
                    let ref_col = (begin as u64 + rel) % q as u64;
                    let r = ref_lane * q + ref_col as usize;
                    let (a, b) = (mem[prev], mem[r]);
                    compress(&a, &b, &mut mem[cur], pass > 0);
                }
            }
            between();
        }
    }
    input.wipe();
    addresses.wipe();
    tmp.wipe();

    let mut last = mem[q - 1];
    for l in 1..lanes {
        for (w, x) in last.iter_mut().zip(&mem[l * q + q - 1]) {
            *w ^= x;
        }
    }
    for (i, w) in last.iter().enumerate() {
        bytes[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
    h_prime(out, &[&bytes]);
    last.wipe();
    bytes.wipe();
    for b in mem.iter_mut() {
        b.wipe();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    fn run(params: Params, pass: &[u8], salt: &[u8], secret: &[u8], ad: &[u8], len: usize) -> String {
        let mut out = alloc::vec![0u8; len];
        let mut segments = 0;
        argon2id(params, pass, salt, secret, ad, &mut out, &mut || segments += 1).unwrap();
        assert_eq!(segments, 4 * params.t, "`between` after every segment");
        hex(&out)
    }

    use alloc::string::String;

    #[test]
    fn rfc9106_argon2id() {
        // Section 5.3 (OpenSSL 3.5.5 `kdf ARGON2ID` agrees).
        assert_eq!(
            run(Params { m_kib: 32, t: 3, p: 4 }, &[1; 32], &[2; 16], &[3; 8], &[4; 12], 32),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn openssl_interop() {
        // openssl kdf -keylen N -kdfopt pass:.. -kdfopt salt:.. -kdfopt iter:T
        //   -kdfopt memcost:M -kdfopt lanes:P ARGON2ID
        assert_eq!(
            run(Params { m_kib: 256, t: 2, p: 1 }, b"password", b"somesaltsomesalt", &[], &[], 32),
            "cab746b4621993fdc91ec50787980b414a90a692f0bc68dfe19f9c25b3cba9ec"
        );
        let salt: alloc::vec::Vec<u8> = (0..16).collect();
        assert_eq!(
            run(Params { m_kib: 1024, t: 1, p: 2 }, b"aetherion", &salt, &[], &[], 64),
            "33c3af9f552d6cc76613e2297d0995e2509921c8385630227e085cb2d73390cd8c40a0c983894fea31d3ba07ccd8b192ca51ac68b81e157dee3e1038491048 03".replace(' ', "")
        );
        // A tag longer than 64 bytes (H' with r = 2) and the smallest memory.
        assert_eq!(
            run(Params { m_kib: 8, t: 1, p: 1 }, b"x", b"saltsaltsalt", &[], &[], 100),
            "988221eb5bb5863ead37df05246f93d9596238733fccb3f50f60e3c2372818b0b8bb161e7c5cbb1a0b24f49d1ecc9764f3ec234f55f56f9826efdf9a3ee9015e2a2fd9ab3500e45f9fb621dbe41cc8f6f8a9ecf7d4e158853295e937ef340e802e5631ac"
        );
    }

    #[test]
    fn the_aetherion_default_cost() {
        // m = 64 MiB, t = 3, p = 1 (the `/data` default), as OpenSSL computes it.
        let salt: alloc::vec::Vec<u8> = (0..16).collect();
        assert_eq!(
            run(Params { m_kib: 65536, t: 3, p: 1 }, b"aetherion", &salt, &[], &[], 32),
            "64a302087636def786b1fbeb12e49d67d67b550796d7f705600284adc54e35a6"
        );
    }

    #[test]
    fn refuses_bad_parameters() {
        let mut out = [0u8; 32];
        let bad = [
            Params { m_kib: 7, t: 1, p: 1 },
            Params { m_kib: 31, t: 1, p: 4 },
            Params { m_kib: 64, t: 0, p: 1 },
            Params { m_kib: 64, t: 1, p: 0 },
        ];
        for params in bad {
            assert_eq!(argon2id(params, b"p", b"saltsalt", &[], &[], &mut out, &mut || {}), Err(Error::Params));
        }
        assert_eq!(
            argon2id(Params { m_kib: 8, t: 1, p: 1 }, b"p", b"short", &[], &[], &mut out, &mut || {}),
            Err(Error::Params),
            "salt under 8 bytes"
        );
        assert_eq!(
            argon2id(Params { m_kib: 8, t: 1, p: 1 }, b"p", b"saltsalt", &[], &[], &mut out[..3], &mut || {}),
            Err(Error::Params)
        );
    }
}
