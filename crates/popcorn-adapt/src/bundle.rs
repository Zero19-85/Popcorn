//! Anonymized upstream bundles: a verified shim, packaged for review.
//!
//! A [`Bundle`] has exactly these fields, in a canonical encoding: the DLL,
//! symbol and signature hint (each re-validated by `popcorn-win32-rs`'s
//! strict name rules, which admit no path, drive or space characters), the
//! arity, the code (a WebAssembly module with every custom section, names
//! and producers included, stripped; or a native shim's registered name)
//! and the provider's test vectors. There is no field for a process, user,
//! machine, path, time or memory content, and [`Forbidden::check`] scans the
//! encoding for every identifier the kernel registered (as UTF-8, UTF-16LE
//! and, for numbers, little-endian words) before anything is signed.
//!
//! [`SignedBundle`] adds the body's BLAKE3 digest and an ML-DSA-65
//! signature by a key made for this bundle alone (its public key travels
//! with it). The key proves the bytes were not changed after export; being
//! fresh, it links the bundle to nothing (the machine's attestation key
//! would identify the machine, and is never used here).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use popcorn_crypto::{blake3, mldsa};

use crate::shim::{Code, MAX_MODULE, MAX_TESTS, SigTest};

/// Signature context.
pub const CONTEXT: &[u8] = b"popcorn-adapt/bundle/v1";
/// Body magic + version.
const BODY_MAGIC: &[u8; 4] = b"PCSB";
const SIGNED_MAGIC: &[u8; 4] = b"PCSS";
const VERSION: u8 = 1;
/// Shortest identifier string worth scanning for.
pub const MIN_STRING: usize = 3;
/// Smallest number scanned for (smaller ones collide with ordinary data).
pub const MIN_WORD: u64 = 0x1_0000;

/// Why a bundle was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleError {
    /// Bytes do not decode (or are not canonical).
    Malformed,
    /// A name fails the strict name rules.
    BadName,
    /// The module is not a well-formed WebAssembly binary.
    BadModule,
    /// The digest does not match the body.
    BadDigest,
    /// The signature does not verify.
    BadSignature,
    /// A protected identifier occurs at this byte offset of the body.
    Leak(usize),
}

impl BundleError {
    /// The errno a client sees.
    pub fn errno(self) -> i64 {
        match self {
            BundleError::Leak(_) => 1,                                // EPERM
            BundleError::BadDigest | BundleError::BadSignature => 74, // EBADMSG
            BundleError::Malformed | BundleError::BadName | BundleError::BadModule => 22,
        }
    }
}

/// The code in a bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleCode {
    /// A WebAssembly module without custom sections.
    Wasm(Vec<u8>),
    /// A registered native shim's name.
    Native(String),
}

/// A shim prepared for upstream review.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    /// DLL (normalized).
    pub dll: String,
    /// Symbol.
    pub symbol: String,
    /// Signature hint.
    pub signature_hint: String,
    /// Arguments.
    pub args: u8,
    /// Code.
    pub code: BundleCode,
    /// Signature tests.
    pub tests: Vec<SigTest>,
}

/// Remove every custom section (id 0: `name`, `producers`, debug info,
/// anything a toolchain or a provider tucked in) from a WebAssembly binary.
pub fn strip_custom(wasm: &[u8]) -> Result<Vec<u8>, BundleError> {
    const HEADER: &[u8; 8] = b"\0asm\x01\0\0\0";
    if wasm.len() < 8 || &wasm[..8] != HEADER {
        return Err(BundleError::BadModule);
    }
    let mut out = HEADER.to_vec();
    let mut at = 8;
    while at < wasm.len() {
        let id = wasm[at];
        let (size, n) = uleb32(&wasm[at + 1..]).ok_or(BundleError::BadModule)?;
        let end = (at + 1 + n).checked_add(size as usize).filter(|&e| e <= wasm.len()).ok_or(BundleError::BadModule)?;
        if id != 0 {
            out.extend_from_slice(&wasm[at..end]);
        }
        at = end;
    }
    Ok(out)
}

fn uleb32(b: &[u8]) -> Option<(u32, usize)> {
    let mut v: u64 = 0;
    for (i, &x) in b.iter().take(5).enumerate() {
        v |= u64::from(x & 0x7f) << (7 * i);
        if x & 0x80 == 0 {
            return u32::try_from(v).ok().map(|v| (v, i + 1));
        }
    }
    None
}

fn checked_name(s: &str, f: fn(&str) -> Option<String>) -> Result<String, BundleError> {
    match f(s) {
        Some(n) if n == s => Ok(n),
        _ => Err(BundleError::BadName),
    }
}

impl Bundle {
    /// Package a shim's public parts (validated; custom sections stripped).
    pub fn new(
        symbol: &popcorn_win32_rs::MissingSymbol,
        args: u8,
        code: &Code,
        tests: &[SigTest],
    ) -> Result<Self, BundleError> {
        use popcorn_win32_rs::names;
        let hint = if symbol.signature_hint.is_empty() {
            String::new()
        } else {
            checked_name(&symbol.signature_hint, names::hint)?
        };
        if tests.len() > MAX_TESTS || tests.iter().any(|t| t.args.len() != usize::from(args)) {
            return Err(BundleError::Malformed);
        }
        let code = match code {
            Code::Wasm(w) => BundleCode::Wasm(strip_custom(w)?),
            Code::Native(n) => BundleCode::Native(checked_name(n, names::symbol)?),
        };
        Ok(Self {
            dll: checked_name(&symbol.dll, names::dll)?,
            symbol: checked_name(&symbol.symbol, names::symbol)?,
            signature_hint: hint,
            args,
            code,
            tests: tests.to_vec(),
        })
    }

    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Vec::new();
        w.extend_from_slice(BODY_MAGIC);
        w.push(VERSION);
        for s in [&self.dll, &self.symbol, &self.signature_hint] {
            w.extend_from_slice(&(s.len() as u16).to_le_bytes());
            w.extend_from_slice(s.as_bytes());
        }
        w.push(self.args);
        let (kind, code) = match &self.code {
            BundleCode::Wasm(b) => (1u8, &b[..]),
            BundleCode::Native(n) => (2u8, n.as_bytes()),
        };
        w.push(kind);
        w.extend_from_slice(&(code.len() as u32).to_le_bytes());
        w.extend_from_slice(code);
        w.push(self.tests.len() as u8);
        for t in &self.tests {
            for v in t.args.iter().chain(core::iter::once(&t.expect)) {
                w.extend_from_slice(&v.to_le_bytes());
            }
        }
        w
    }

    /// Decode a canonical encoding (names re-validated).
    pub fn decode(b: &[u8]) -> Result<Self, BundleError> {
        let mut r = Cursor { b, at: 0 };
        if r.take(4)? != BODY_MAGIC || r.u8()? != VERSION {
            return Err(BundleError::Malformed);
        }
        let mut strs = [String::new(), String::new(), String::new()];
        for s in &mut strs {
            let n = u16::from_le_bytes(r.take(2)?.try_into().expect("2"));
            *s = core::str::from_utf8(r.take(usize::from(n))?).map_err(|_| BundleError::Malformed)?.to_string();
        }
        let args = r.u8()?;
        let kind = r.u8()?;
        let len = u32::from_le_bytes(r.take(4)?.try_into().expect("4")) as usize;
        if len > MAX_MODULE {
            return Err(BundleError::Malformed);
        }
        let code = r.take(len)?;
        let code = match kind {
            1 => Code::Wasm(code.to_vec()),
            2 => Code::Native(core::str::from_utf8(code).map_err(|_| BundleError::Malformed)?.to_string()),
            _ => return Err(BundleError::Malformed),
        };
        let n = usize::from(r.u8()?);
        let mut tests = Vec::new();
        for _ in 0..n {
            let mut v = Vec::new();
            for _ in 0..=args {
                v.push(u64::from_le_bytes(r.take(8)?.try_into().expect("8")));
            }
            let expect = v.pop().expect("one word at least");
            tests.push(SigTest { args: v, expect });
        }
        if r.at != b.len() {
            return Err(BundleError::Malformed);
        }
        let symbol = popcorn_win32_rs::MissingSymbol {
            dll: strs[0].clone(),
            symbol: strs[1].clone(),
            signature_hint: strs[2].clone(),
        };
        let out = Self::new(&symbol, args, &code, &tests)?;
        // Canonical: a stripped module stays as it was, names as they were.
        if out.encode() != b {
            return Err(BundleError::Malformed);
        }
        Ok(out)
    }
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], BundleError> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.b.len()).ok_or(BundleError::Malformed)?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, BundleError> {
        Ok(self.take(1)?[0])
    }
}

/// Identifiers that must never leave the machine in a bundle.
#[derive(Clone, Debug, Default)]
pub struct Forbidden {
    strings: Vec<Vec<u8>>,
    words: Vec<u64>,
}

impl Forbidden {
    /// Nothing protected yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Protect a string (user, host or program name, path, ...). Too-short
    /// strings are ignored (they would match ordinary code bytes); a path
    /// is protected whole and component by component.
    pub fn string(&mut self, s: &str) {
        for part in core::iter::once(s).chain(s.split(['/', '\\'])) {
            if part.len() >= MIN_STRING && !self.strings.iter().any(|x| x == part.as_bytes()) {
                self.strings.push(part.as_bytes().to_vec());
            }
        }
    }

    /// Protect a number (an address, a machine or volume id, ...) of at
    /// least [`MIN_WORD`].
    pub fn word(&mut self, v: u64) {
        if v >= MIN_WORD && !self.words.contains(&v) {
            self.words.push(v);
        }
    }

    /// Protect raw bytes (a key fingerprint, a uuid).
    pub fn bytes(&mut self, b: &[u8]) {
        if b.len() >= MIN_STRING && !self.strings.iter().any(|x| x == b) {
            self.strings.push(b.to_vec());
        }
    }

    /// Identifiers registered.
    pub fn len(&self) -> usize {
        self.strings.len() + self.words.len()
    }

    /// None registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The first protected identifier in `body`, as an error.
    pub fn check(&self, body: &[u8]) -> Result<(), BundleError> {
        let find = |needle: &[u8]| body.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle));
        for s in &self.strings {
            let wide: Vec<u8> = s.iter().flat_map(|&c| [c, 0]).collect();
            if let Some(at) = find(s).or_else(|| find(&wide)) {
                return Err(BundleError::Leak(at));
            }
        }
        for w in &self.words {
            // As a 64-bit and, if it fits, a 32-bit little-endian value.
            let b = w.to_le_bytes();
            let narrow = u32::try_from(*w).is_ok();
            let exact = |n: &[u8]| body.windows(n.len()).position(|x| x == n);
            let hit = exact(&b).or_else(|| if narrow { exact(&b[..4]) } else { None });
            if let Some(at) = hit {
                return Err(BundleError::Leak(at));
            }
        }
        Ok(())
    }
}

/// A bundle with its digest and signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBundle {
    /// The canonical body.
    pub body: Vec<u8>,
    /// BLAKE3 of the body.
    pub digest: [u8; 32],
    /// The bundle's own ML-DSA-65 public key.
    pub public_key: Vec<u8>,
    /// Signature over the digest (context [`CONTEXT`]).
    pub signature: Vec<u8>,
}

impl SignedBundle {
    /// Sign `bundle` with a key derived from `seed` (fresh per bundle) and
    /// hedging randomness `rnd`, after checking it against `forbidden`.
    pub fn seal(bundle: &Bundle, forbidden: &Forbidden, seed: &[u8; 32], rnd: &[u8; 32]) -> Result<Self, BundleError> {
        let body = bundle.encode();
        forbidden.check(&body)?;
        let digest = *blake3::hash(&body).as_bytes();
        let (pk, sk) = mldsa::keygen(seed);
        let sig = sk.sign(&digest, CONTEXT, rnd).map_err(|_| BundleError::BadSignature)?;
        Ok(Self { body, digest, public_key: pk.as_bytes().to_vec(), signature: sig.to_vec() })
    }

    /// Wire form.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Vec::new();
        w.extend_from_slice(SIGNED_MAGIC);
        w.extend_from_slice(&(self.body.len() as u32).to_le_bytes());
        w.extend_from_slice(&self.body);
        w.extend_from_slice(&self.digest);
        w.extend_from_slice(&self.public_key);
        w.extend_from_slice(&self.signature);
        w
    }

    /// Parse the wire form (not yet verified).
    pub fn from_bytes(b: &[u8]) -> Result<Self, BundleError> {
        let mut r = Cursor { b, at: 0 };
        if r.take(4)? != SIGNED_MAGIC {
            return Err(BundleError::Malformed);
        }
        let n = u32::from_le_bytes(r.take(4)?.try_into().expect("4")) as usize;
        let body = r.take(n)?.to_vec();
        let digest = r.take(32)?.try_into().expect("32");
        let public_key = r.take(mldsa::PK_BYTES)?.to_vec();
        let signature = r.take(mldsa::SIG_BYTES)?.to_vec();
        if r.at != b.len() {
            return Err(BundleError::Malformed);
        }
        Ok(Self { body, digest, public_key, signature })
    }

    /// Check digest and signature, then decode. Returns the bundle and the
    /// signing key's fingerprint.
    pub fn verify(&self) -> Result<(Bundle, [u8; 32]), BundleError> {
        if *blake3::hash(&self.body).as_bytes() != self.digest {
            return Err(BundleError::BadDigest);
        }
        let pk = mldsa::PublicKey::from_bytes(&self.public_key).ok_or(BundleError::Malformed)?;
        pk.verify(&self.digest, CONTEXT, &self.signature).map_err(|_| BundleError::BadSignature)?;
        Ok((Bundle::decode(&self.body)?, pk.fingerprint()))
    }
}
