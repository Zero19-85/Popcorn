//! The symbol / ordinal dispatch table.
//!
//! [`Win32Registry`] maps `(dll, symbol)` to what implements it:
//!
//! * a **native** fast path ([`Func`]): clean-room safe Rust in this crate,
//!   over Aetherion's own services;
//! * a **promoted shim** (a shim that passed Virtue soft-start verification:
//!   virtue-adapt), by shim id.
//!
//! Anything else resolves to [`Binding::Missing`]: calling it raises a
//! structured [`MissingSymbol`] instead of crashing the process. Natives
//! always win: a shim can never replace a native implementation.

use alloc::collections::BTreeMap;
use alloc::string::String;

use crate::names;

/// The native fast paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[allow(missing_docs)]
pub enum Func {
    // ntdll: objects and synchronization (NT-sync engine).
    NtClose,
    NtDuplicateObject,
    NtCreateEvent,
    NtSetEvent,
    NtResetEvent,
    NtCreateSemaphore,
    NtReleaseSemaphore,
    NtCreateMutant,
    NtReleaseMutant,
    NtWaitForSingleObject,
    NtWaitForMultipleObjects,
    // Timing.
    NtQueryPerformanceCounter,
    QueryPerformanceCounter,
    QueryPerformanceFrequency,
    // Virtual memory (W^X).
    NtAllocateVirtualMemory,
    NtFreeVirtualMemory,
    NtProtectVirtualMemory,
    // Files (AetherionFS).
    NtCreateFile,
    NtReadFile,
    NtWriteFile,
    // DXGI fast path (GPU bypass lane).
    DxgiOpenLane,
    DxgiPresent,
    DxgiSubmit,
}

/// How a native returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Returns {
    /// An `NTSTATUS`.
    Status,
    /// A Win32 `BOOL` (failures set no last-error: there is none here).
    Bool,
}

/// A native's signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sig {
    /// Arguments it reads.
    pub args: usize,
    /// It writes caller memory through pointer arguments (refused for
    /// value-only calls).
    pub writes: bool,
    /// Return convention.
    pub returns: Returns,
    /// The documented C signature (shown in status, never parsed).
    pub hint: &'static str,
}

const fn sig(args: usize, writes: bool, returns: Returns, hint: &'static str) -> Sig {
    Sig { args, writes, returns, hint }
}

use Returns::{Bool, Status};

/// Every native: (dll, symbol, function, signature).
pub const NATIVES: &[(&str, &str, Func, Sig)] = &[
    ("ntdll.dll", "NtClose", Func::NtClose, sig(1, false, Status, "NTSTATUS(HANDLE)")),
    (
        "ntdll.dll",
        "NtDuplicateObject",
        Func::NtDuplicateObject,
        sig(7, true, Status, "NTSTATUS(HANDLE,HANDLE,HANDLE,PHANDLE,u32,u32,u32)"),
    ),
    ("ntdll.dll", "NtCreateEvent", Func::NtCreateEvent, sig(5, true, Status, "NTSTATUS(PHANDLE,u32,ptr,u32,u8)")),
    ("ntdll.dll", "NtSetEvent", Func::NtSetEvent, sig(2, true, Status, "NTSTATUS(HANDLE,ptr)")),
    ("ntdll.dll", "NtResetEvent", Func::NtResetEvent, sig(2, true, Status, "NTSTATUS(HANDLE,ptr)")),
    (
        "ntdll.dll",
        "NtCreateSemaphore",
        Func::NtCreateSemaphore,
        sig(5, true, Status, "NTSTATUS(PHANDLE,u32,ptr,i32,i32)"),
    ),
    ("ntdll.dll", "NtReleaseSemaphore", Func::NtReleaseSemaphore, sig(3, true, Status, "NTSTATUS(HANDLE,i32,ptr)")),
    ("ntdll.dll", "NtCreateMutant", Func::NtCreateMutant, sig(4, true, Status, "NTSTATUS(PHANDLE,u32,ptr,u8)")),
    ("ntdll.dll", "NtReleaseMutant", Func::NtReleaseMutant, sig(2, true, Status, "NTSTATUS(HANDLE,ptr)")),
    (
        "ntdll.dll",
        "NtWaitForSingleObject",
        Func::NtWaitForSingleObject,
        sig(3, false, Status, "NTSTATUS(HANDLE,u8,ptr)"),
    ),
    (
        "ntdll.dll",
        "NtWaitForMultipleObjects",
        Func::NtWaitForMultipleObjects,
        sig(5, false, Status, "NTSTATUS(u32,ptr,u32,u8,ptr)"),
    ),
    (
        "ntdll.dll",
        "NtQueryPerformanceCounter",
        Func::NtQueryPerformanceCounter,
        sig(2, true, Status, "NTSTATUS(ptr,ptr)"),
    ),
    ("kernel32.dll", "QueryPerformanceCounter", Func::QueryPerformanceCounter, sig(1, true, Bool, "BOOL(ptr)")),
    ("kernel32.dll", "QueryPerformanceFrequency", Func::QueryPerformanceFrequency, sig(1, true, Bool, "BOOL(ptr)")),
    (
        "ntdll.dll",
        "NtAllocateVirtualMemory",
        Func::NtAllocateVirtualMemory,
        sig(6, true, Status, "NTSTATUS(HANDLE,ptr,u64,ptr,u32,u32)"),
    ),
    (
        "ntdll.dll",
        "NtFreeVirtualMemory",
        Func::NtFreeVirtualMemory,
        sig(4, true, Status, "NTSTATUS(HANDLE,ptr,ptr,u32)"),
    ),
    (
        "ntdll.dll",
        "NtProtectVirtualMemory",
        Func::NtProtectVirtualMemory,
        sig(5, true, Status, "NTSTATUS(HANDLE,ptr,ptr,u32,ptr)"),
    ),
    (
        "ntdll.dll",
        "NtCreateFile",
        Func::NtCreateFile,
        sig(11, true, Status, "NTSTATUS(PHANDLE,u32,ptr,ptr,ptr,u32,u32,u32,u32,ptr,u32)"),
    ),
    (
        "ntdll.dll",
        "NtReadFile",
        Func::NtReadFile,
        sig(9, true, Status, "NTSTATUS(HANDLE,HANDLE,ptr,ptr,ptr,ptr,u32,ptr,ptr)"),
    ),
    (
        "ntdll.dll",
        "NtWriteFile",
        Func::NtWriteFile,
        sig(9, true, Status, "NTSTATUS(HANDLE,HANDLE,ptr,ptr,ptr,ptr,u32,ptr,ptr)"),
    ),
    ("aetherion_dxgi.dll", "AetherionDxgiOpenLane", Func::DxgiOpenLane, sig(2, true, Status, "NTSTATUS(i32,PHANDLE)")),
    (
        "aetherion_dxgi.dll",
        "AetherionDxgiPresent",
        Func::DxgiPresent,
        sig(6, false, Status, "NTSTATUS(HANDLE,u32,u32,u32,u32,u32)"),
    ),
    ("aetherion_dxgi.dll", "AetherionDxgiSubmit", Func::DxgiSubmit, sig(3, true, Status, "NTSTATUS(HANDLE,u32,ptr)")),
];

/// The signature of `f`.
pub fn signature(f: Func) -> Sig {
    NATIVES.iter().find(|n| n.2 == f).map(|n| n.3).expect("every Func has a row")
}

/// A shim bound to a symbol (virtue-adapt).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShimRef {
    /// Shim id (the kernel's).
    pub id: u64,
    /// Arguments it takes (from its declared signature).
    pub args: usize,
}

/// What a symbol resolves to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Binding {
    /// A native fast path.
    Native(Func),
    /// A shim (sandboxed for this process, or promoted).
    Shim(ShimRef),
    /// Nothing implements it yet: calling it raises [`MissingSymbol`].
    Missing,
    /// Soft-start gave up on it for this process: calls fail with
    /// `STATUS_ENTRYPOINT_NOT_FOUND`.
    Unavailable,
}

/// A structured trap: the process called a symbol nothing implements.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MissingSymbol {
    /// Canonical DLL name.
    pub dll: String,
    /// Symbol (or `#ordinal`).
    pub symbol: String,
    /// The importer's signature hint (validated, maybe empty).
    pub signature_hint: String,
}

impl MissingSymbol {
    /// Validate and canonicalize.
    pub fn new(dll: &str, symbol: &str, hint: &str) -> Option<Self> {
        Some(Self { dll: names::dll(dll)?, symbol: names::symbol(symbol)?, signature_hint: names::hint(hint)? })
    }

    /// `dll!symbol`.
    pub fn qualified(&self) -> String {
        alloc::format!("{}!{}", self.dll, self.symbol)
    }

    /// First 8 bytes of the BLAKE3 digest of `dll!symbol` (audit records).
    pub fn tag(&self) -> u64 {
        let d = cherub_crypto::blake3::hash(self.qualified().as_bytes());
        u64::from_le_bytes(d.as_bytes()[..8].try_into().expect("8 bytes"))
    }
}

/// The global table: natives plus promoted shims.
#[derive(Clone, Debug, Default)]
pub struct Win32Registry {
    promoted: BTreeMap<(String, String), ShimRef>,
}

impl Win32Registry {
    /// Natives only.
    pub fn new() -> Self {
        Self::default()
    }

    /// The native for `(dll, symbol)` (canonical names).
    pub fn native(dll: &str, symbol: &str) -> Option<Func> {
        NATIVES.iter().find(|n| n.0 == dll && n.1 == symbol).map(|n| n.2)
    }

    /// Resolve canonical `(dll, symbol)`.
    pub fn resolve(&self, dll: &str, symbol: &str) -> Binding {
        if let Some(f) = Self::native(dll, symbol) {
            return Binding::Native(f);
        }
        match self.promoted.get(&(String::from(dll), String::from(symbol))) {
            Some(s) => Binding::Shim(*s),
            None => Binding::Missing,
        }
    }

    /// Promote a verified shim for every process. Refused for a symbol with
    /// a native implementation or one already promoted.
    pub fn promote(&mut self, m: &MissingSymbol, shim: ShimRef) -> bool {
        if Self::native(&m.dll, &m.symbol).is_some() {
            return false;
        }
        let key = (m.dll.clone(), m.symbol.clone());
        if self.promoted.contains_key(&key) {
            return false;
        }
        self.promoted.insert(key, shim);
        true
    }

    /// Withdraw shim `id` everywhere; returns whether it was promoted.
    pub fn retire(&mut self, id: u64) -> bool {
        let before = self.promoted.len();
        self.promoted.retain(|_, s| s.id != id);
        self.promoted.len() != before
    }

    /// Promoted shims.
    pub fn promoted(&self) -> usize {
        self.promoted.len()
    }
}
