//! The kernel's security state, as measured into PCR 10 and quoted.

use alloc::string::String;
use alloc::vec::Vec;

/// Flag bits of [`SecurityState::flags`].
pub mod flag {
    /// At least one IOMMU unit enforces DMA translation (default deny).
    pub const IOMMU_ENFORCING: u64 = 1 << 0;
    /// No kernel mapping is both writable and executable (checked by a walk
    /// of the live kernel page tables, not only by construction).
    pub const KERNEL_WX: u64 = 1 << 1;
    /// EFER.NXE: no-execute enforced.
    pub const NX: u64 = 1 << 2;
    /// CR4.SMEP.
    pub const SMEP: u64 = 1 << 3;
    /// CR4.SMAP.
    pub const SMAP: u64 = 1 << 4;
    /// Framekernel: `unsafe` confined to popcorn-frame (build guardrail).
    pub const FRAMEKERNEL: u64 = 1 << 5;
    /// AMD SEV is active for this guest.
    pub const SEV: u64 = 1 << 8;
    /// AMD SEV-ES is active.
    pub const SEV_ES: u64 = 1 << 9;
    /// AMD SEV-SNP is active.
    pub const SEV_SNP: u64 = 1 << 10;
    /// Running as an Intel TDX trust domain.
    pub const TDX: u64 = 1 << 11;
    /// A hardware TPM 2.0 mirrors the PCR bank.
    pub const HW_TPM: u64 = 1 << 16;
    /// The PCR bank is software only (no TPM).
    pub const SOFT_PCR: u64 = 1 << 17;
    /// The machine key is persisted in TPM NV storage.
    pub const KEY_TPM_NV: u64 = 1 << 18;
    /// The machine key is per boot (no sealed storage).
    pub const KEY_EPHEMERAL: u64 = 1 << 19;
    /// Sealed game enclaves are hardware-backed (SEV-SNP or TDX memory
    /// encryption of the whole guest) in addition to kernel isolation.
    pub const ENCLAVE_HW: u64 = 1 << 24;
    /// Sealed game enclaves are enforced by the kernel.
    pub const ENCLAVE_KERNEL: u64 = 1 << 25;
}

/// Which IOMMU enforces DMA.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum IommuKind {
    /// None.
    #[default]
    None = 0,
    /// Intel VT-d.
    VtD = 1,
    /// AMD-Vi.
    AmdVi = 2,
}

impl IommuKind {
    /// From the wire.
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::VtD,
            2 => Self::AmdVi,
            _ => Self::None,
        }
    }

    /// Name.
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::VtD => "vt-d",
            Self::AmdVi => "amd-vi",
        }
    }
}

/// What the kernel found about itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityState {
    /// [`flag`] bits.
    pub flags: u64,
    /// The enforcing IOMMU.
    pub iommu: IommuKind,
    /// Kernel leaf mappings checked for W^X.
    pub wx_pages: u64,
    /// Of those, mappings that were both writable and executable (must be 0).
    pub wx_violations: u64,
}

impl SecurityState {
    /// Whether every bit of `f` is set.
    pub fn has(&self, f: u64) -> bool {
        self.flags & f == f
    }

    /// The invariant statements measured into PCR 10, one event each, in a
    /// fixed order (so a verifier can compute the expected register).
    pub fn statements(&self) -> Vec<String> {
        use alloc::format;
        let on = |f| if self.has(f) { "on" } else { "off" };
        let mut v = alloc::vec![
            format!(
                "iommu: {} {}",
                self.iommu.name(),
                if self.has(flag::IOMMU_ENFORCING) { "enforcing, default deny" } else { "absent" }
            ),
            format!("kernel w^x: {} mappings checked, {} writable+executable", self.wx_pages, self.wx_violations),
            format!("nx: {}, smep: {}, smap: {}", on(flag::NX), on(flag::SMEP), on(flag::SMAP)),
            format!("framekernel: unsafe confined to popcorn-frame: {}", on(flag::FRAMEKERNEL)),
        ];
        let cc = match (self.has(flag::SEV_SNP), self.has(flag::TDX), self.has(flag::SEV)) {
            (true, _, _) => "sev-snp",
            (_, true, _) => "tdx",
            (_, _, true) => "sev",
            _ => "none",
        };
        v.push(format!(
            "confidential computing: {cc}; sealed enclaves: {}",
            if self.has(flag::ENCLAVE_HW) { "hardware + kernel" } else { "kernel" }
        ));
        v
    }
}
