//! Shims: provider-supplied stand-ins for missing symbols.
//!
//! A WebAssembly shim is verified by `popcorn-ext` (integer subset, no
//! imports: a shim has no host functions at all) and must export `shim`
//! taking `args` integer parameters (`i32` or `i64`) and returning one
//! integer. A native shim is a safe-Rust function compiled into the kernel
//! and registered by name. Either must reproduce every signature test
//! vector before it is accepted; WebAssembly vectors run in a throw-away
//! instance, so the bound instance starts from its initial state.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use popcorn_ext::host::{Class, NoHost};
use popcorn_ext::runtime::{InvokeError, LoadOptions, Runtime};
use popcorn_ext::{Limits, Trap, ValType};
use popcorn_win32_rs::MissingSymbol;

/// The function a WebAssembly shim exports.
pub const SHIM_EXPORT: &str = "shim";
/// Largest shim module.
pub const MAX_MODULE: usize = 4096;
/// Most test vectors per shim.
pub const MAX_TESTS: usize = 16;
/// Most shims installed at once.
pub const MAX_SHIMS: usize = 64;

/// A safe-Rust shim (`None`: it failed, which counts as a fault).
pub type NativeFn = fn(&[u64]) -> Option<u64>;

/// A registered safe-Rust shim.
#[derive(Clone, Copy, Debug)]
pub struct NativeShim {
    /// Name a provider refers to.
    pub name: &'static str,
    /// Arguments it takes.
    pub args: u8,
    /// The function.
    pub f: NativeFn,
}

/// One signature test: `shim(args) == expect`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigTest {
    /// Arguments (exactly the shim's arity).
    pub args: Vec<u64>,
    /// Expected return value.
    pub expect: u64,
}

/// Encode test vectors: each is `args` then `expect`, `u64` little-endian.
pub fn encode_tests(tests: &[SigTest]) -> Vec<u8> {
    let mut out = Vec::new();
    for t in tests {
        for v in t.args.iter().chain(core::iter::once(&t.expect)) {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    out
}

/// Decode vectors for a shim of `args` arguments.
pub fn decode_tests(bytes: &[u8], args: u8) -> Result<Vec<SigTest>, ShimError> {
    let each = 8 * (usize::from(args) + 1);
    if bytes.is_empty() || !bytes.len().is_multiple_of(each) || bytes.len() / each > MAX_TESTS {
        return Err(ShimError::BadTests);
    }
    Ok(bytes
        .chunks_exact(each)
        .map(|c| {
            let mut v: Vec<u64> = c.as_chunks::<8>().0.iter().map(|w| u64::from_le_bytes(*w)).collect();
            let expect = v.pop().expect("one word at least");
            SigTest { args: v, expect }
        })
        .collect())
}

/// The shim's code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Code {
    /// A WebAssembly module.
    Wasm(Vec<u8>),
    /// A registered safe-Rust shim.
    Native(String),
}

/// Why a shim was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShimError {
    /// The module is larger than [`MAX_MODULE`].
    TooLarge,
    /// The module failed verification, imports something, or its start
    /// function trapped.
    BadModule,
    /// No suitable `shim` export.
    BadExport,
    /// The arity is out of range or does not match the hint.
    BadArity,
    /// Test vectors missing or malformed.
    BadTests,
    /// Vector `n` gave another value or trapped.
    TestFailed(u8),
    /// No native shim of that name (or of that arity).
    UnknownNative,
    /// Too many shims installed.
    Limit,
}

impl ShimError {
    /// The errno a provider sees.
    pub fn errno(self) -> i64 {
        match self {
            ShimError::TooLarge => 7,                         // E2BIG
            ShimError::BadModule | ShimError::BadExport => 8, // ENOEXEC
            ShimError::BadArity | ShimError::BadTests => 22,  // EINVAL
            ShimError::TestFailed(_) => 33,                   // EDOM
            ShimError::UnknownNative => 2,                    // ENOENT
            ShimError::Limit => 28,                           // ENOSPC
        }
    }
}

/// How a shim call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The module trapped (fuel included).
    Trap(Trap),
    /// The native shim failed.
    Native,
    /// No such shim (retired meanwhile).
    Gone,
}

impl Fault {
    /// Negative errno for the caller.
    pub fn errno(self) -> i64 {
        match self {
            Fault::Trap(t) => -t.errno(),
            Fault::Native => -5, // EIO
            Fault::Gone => -2,
        }
    }
}

/// An installed shim.
#[derive(Clone, Debug)]
pub struct Shim {
    /// Id.
    pub id: u64,
    /// What it stands in for.
    pub symbol: MissingSymbol,
    /// Arguments it takes.
    pub args: u8,
    /// Its code.
    pub code: Code,
    /// Its signature tests (all passed at install).
    pub tests: Vec<SigTest>,
    /// Calls so far.
    pub calls: u64,
    /// Failed calls so far.
    pub faults: u64,
    ext: Option<u64>,
    /// Parameter masks (`i32` parameters take the low 32 bits).
    masks: Vec<u64>,
    /// The result is an `i32` (zero-extended: a Win32 `DWORD`/`BOOL`).
    narrow: bool,
}

/// Every installed shim and the runtime their modules live in.
#[derive(Debug)]
pub struct Shims {
    rt: Runtime,
    natives: &'static [NativeShim],
    shims: BTreeMap<u64, Shim>,
    next: u64,
    fuel: u64,
}

impl Shims {
    /// No shims; `natives` are the registered safe-Rust shims; every call
    /// gets `fuel`.
    pub fn new(natives: &'static [NativeShim], fuel: u64) -> Self {
        // Each shim may hold a throw-away test instance besides its own.
        Self { rt: Runtime::new(Limits::DEFAULT, MAX_SHIMS + 1), natives, shims: BTreeMap::new(), next: 1, fuel }
    }

    /// Shims installed.
    pub fn len(&self) -> usize {
        self.shims.len()
    }

    /// None installed.
    pub fn is_empty(&self) -> bool {
        self.shims.is_empty()
    }

    /// Shim `id`.
    pub fn get(&self, id: u64) -> Option<&Shim> {
        self.shims.get(&id)
    }

    /// Ids of every shim.
    pub fn ids(&self) -> Vec<u64> {
        self.shims.keys().copied().collect()
    }

    /// WebAssembly instances alive (leak checks).
    pub fn instances(&self) -> usize {
        self.rt.len()
    }

    fn load(&mut self, bytes: &[u8]) -> Result<u64, ShimError> {
        let opts = LoadOptions { name: "shim".to_string(), hook: None, fuel: self.fuel, classes: Class::NONE };
        self.rt.load(bytes, opts, &mut NoHost).map_err(|_| ShimError::BadModule)
    }

    fn invoke(&mut self, ext: u64, args: &[u64], masks: &[u64], narrow: bool) -> Result<u64, Fault> {
        let a: Vec<u64> = args.iter().zip(masks).map(|(v, m)| v & m).collect();
        match self.rt.invoke(ext, SHIM_EXPORT, &a, None, 0, &mut NoHost) {
            Ok(o) => {
                let v = o.results.first().copied().unwrap_or(0);
                Ok(if narrow { v & 0xffff_ffff } else { v })
            }
            Err(InvokeError::Trap(t)) => Err(Fault::Trap(t)),
            Err(_) => Err(Fault::Gone),
        }
    }

    /// Verify and install a shim for `symbol` taking `args` arguments.
    pub fn install(
        &mut self,
        symbol: &MissingSymbol,
        args: u8,
        code: Code,
        tests: Vec<SigTest>,
    ) -> Result<u64, ShimError> {
        if self.shims.len() >= MAX_SHIMS {
            return Err(ShimError::Limit);
        }
        if usize::from(args) > popcorn_win32_rs::process::MAX_SHIM_ARGS
            || (!symbol.signature_hint.is_empty()
                && popcorn_win32_rs::names::hint_arity(&symbol.signature_hint) != usize::from(args))
        {
            return Err(ShimError::BadArity);
        }
        if tests.is_empty() || tests.len() > MAX_TESTS || tests.iter().any(|t| t.args.len() != usize::from(args)) {
            return Err(ShimError::BadTests);
        }
        let (ext, masks, narrow) = match &code {
            Code::Wasm(bytes) => {
                if bytes.len() > MAX_MODULE {
                    return Err(ShimError::TooLarge);
                }
                let probe = self.load(bytes)?;
                let r = self.check_wasm(probe, args, &tests);
                self.rt.unload(probe);
                let (masks, narrow) = r?;
                (Some(self.load(bytes)?), masks, narrow)
            }
            Code::Native(name) => {
                let n = self.natives.iter().find(|n| n.name == name).ok_or(ShimError::UnknownNative)?;
                if n.args != args {
                    return Err(ShimError::UnknownNative);
                }
                for (i, t) in tests.iter().enumerate() {
                    if (n.f)(&t.args) != Some(t.expect) {
                        return Err(ShimError::TestFailed(i as u8));
                    }
                }
                (None, alloc::vec![u64::MAX; usize::from(args)], false)
            }
        };
        let id = self.next;
        self.next += 1;
        self.shims.insert(
            id,
            Shim { id, symbol: symbol.clone(), args, code, tests, calls: 0, faults: 0, ext, masks, narrow },
        );
        Ok(id)
    }

    /// Check the export and run the vectors in a test instance.
    fn check_wasm(&mut self, probe: u64, args: u8, tests: &[SigTest]) -> Result<(Vec<u64>, bool), ShimError> {
        let (masks, narrow) = {
            let m = self.rt.get(probe).ok_or(ShimError::BadModule)?.instance().module();
            let ty = m.export_func(SHIM_EXPORT).and_then(|f| m.func_type(f)).ok_or(ShimError::BadExport)?;
            if ty.params.len() != usize::from(args) || ty.results.len() != 1 {
                return Err(ShimError::BadExport);
            }
            let masks: Vec<u64> =
                ty.params.iter().map(|&t| if t == ValType::I32 { 0xffff_ffff } else { u64::MAX }).collect();
            (masks, ty.results[0] == ValType::I32)
        };
        for (i, t) in tests.iter().enumerate() {
            if self.invoke(probe, &t.args, &masks, narrow) != Ok(t.expect) {
                return Err(ShimError::TestFailed(i as u8));
            }
        }
        Ok((masks, narrow))
    }

    /// Call shim `id` (arguments beyond its arity are ignored, missing
    /// ones are 0) under the per-call fuel.
    pub fn call(&mut self, id: u64, args: &[u64]) -> Result<u64, Fault> {
        let Some(s) = self.shims.get(&id) else { return Err(Fault::Gone) };
        let mut a: Vec<u64> = args.iter().copied().take(usize::from(s.args)).collect();
        a.resize(usize::from(s.args), 0);
        let r = match (&s.code, s.ext) {
            (Code::Wasm(_), Some(ext)) => {
                let (masks, narrow) = (s.masks.clone(), s.narrow);
                self.invoke(ext, &a, &masks, narrow)
            }
            (Code::Native(name), _) => {
                match self.natives.iter().find(|n| n.name == name.as_str()).and_then(|n| (n.f)(&a)) {
                    Some(v) => Ok(v),
                    None => Err(Fault::Native),
                }
            }
            _ => Err(Fault::Gone),
        };
        if let Some(s) = self.shims.get_mut(&id) {
            s.calls += 1;
            if r.is_err() {
                s.faults += 1;
            }
        }
        r
    }

    /// Remove shim `id` (its instance is unloaded).
    pub fn remove(&mut self, id: u64) -> Option<Shim> {
        let s = self.shims.remove(&id)?;
        if let Some(ext) = s.ext {
            self.rt.unload(ext);
        }
        Some(s)
    }
}
