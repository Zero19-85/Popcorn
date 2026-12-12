//! Backend-neutral VM-exit reasons, decoded from AMD-V `#VMEXIT` codes and
//! Intel VT-x exit reasons. Every exit leaves the guest at the trapping
//! instruction (all intercepts here are fault-like); the handler decodes
//! that instruction itself, so no backend needs next-RIP or decode assists.

use popcorn_frame::{svm, vmx};

/// Why the guest stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawExit {
    /// Port I/O.
    Io {
        /// Port.
        port: u16,
        /// Bytes (1, 2 or 4).
        size: u8,
        /// `OUT` (else `IN`).
        write: bool,
    },
    /// Nested / EPT page fault: an access to a guest physical address that
    /// is not RAM with the needed permission (MMIO windows land here).
    Npf {
        /// Guest physical address.
        gpa: u64,
        /// A write.
        write: bool,
        /// An instruction fetch.
        fetch: bool,
    },
    /// `CPUID`.
    Cpuid,
    /// `HLT`.
    Hlt,
    /// `VMMCALL` / `VMCALL`.
    Hypercall,
    /// A guest exception (vector).
    Exception(u8),
    /// A host interrupt (or the emulator's slice) ended the run.
    Interrupted,
    /// The guest shut down (triple fault).
    Shutdown,
    /// An intercepted instruction a guest may never run (CR / DR / MSR
    /// writes, `VMRUN` and the rest of SVM, `XSETBV`, ...): the hardware
    /// exit code.
    Forbidden(u64),
    /// The hardware refused to enter the guest.
    Invalid,
}

impl RawExit {
    /// A stable code for audit records.
    pub fn code(self) -> u64 {
        match self {
            RawExit::Io { port, .. } => 0x1_0000 | u64::from(port),
            RawExit::Npf { write, fetch, .. } => 0x2_0000 | u64::from(write) | (u64::from(fetch) << 1),
            RawExit::Cpuid => 0x3_0000,
            RawExit::Hlt => 0x4_0000,
            RawExit::Hypercall => 0x5_0000,
            RawExit::Exception(v) => 0x6_0000 | u64::from(v),
            RawExit::Interrupted => 0x7_0000,
            RawExit::Shutdown => 0x8_0000,
            RawExit::Forbidden(c) => 0x9_0000_0000 | (c & 0xFFFF_FFFF),
            RawExit::Invalid => 0xA_0000,
        }
    }
}

/// Decode an AMD-V `#VMEXIT` (exit code, EXITINFO1, EXITINFO2).
pub fn classify_svm(code: u64, info1: u64, info2: u64) -> RawExit {
    match code {
        c if (svm::exit::EXCP_BASE..svm::exit::EXCP_BASE + 32).contains(&c) => {
            RawExit::Exception((c - svm::exit::EXCP_BASE) as u8)
        }
        svm::exit::INTR | svm::exit::NMI | svm::exit::SMI | svm::exit::INIT => RawExit::Interrupted,
        svm::exit::CPUID => RawExit::Cpuid,
        svm::exit::HLT => RawExit::Hlt,
        svm::exit::VMMCALL => RawExit::Hypercall,
        svm::exit::IOIO => {
            // EXITINFO1: bit 0 IN, bits 4..6 operand size, bits 16..31 port.
            let size = if info1 & (1 << 4) != 0 {
                1
            } else if info1 & (1 << 5) != 0 {
                2
            } else {
                4
            };
            RawExit::Io { port: (info1 >> 16) as u16, size, write: info1 & 1 == 0 }
        }
        svm::exit::NPF => {
            // EXITINFO1: #PF-style error code (bit 1 write, bit 4 fetch).
            RawExit::Npf { gpa: info2, write: info1 & 2 != 0, fetch: info1 & (1 << 4) != 0 }
        }
        svm::exit::SHUTDOWN => RawExit::Shutdown,
        svm::exit::INVALID => RawExit::Invalid,
        c => RawExit::Forbidden(c),
    }
}

/// Decode an Intel VT-x exit (basic exit reason, exit qualification, exit
/// interruption information, guest-physical address).
pub fn classify_vmx(reason: u32, qualification: u64, intr_info: u32, gpa: u64) -> RawExit {
    if reason & (1 << 31) != 0 {
        return RawExit::Invalid; // VM-entry failure
    }
    match reason as u16 {
        vmx::reason::EXCEPTION_NMI => RawExit::Exception(intr_info as u8),
        vmx::reason::EXTERNAL_INTERRUPT => RawExit::Interrupted,
        vmx::reason::TRIPLE_FAULT => RawExit::Shutdown,
        vmx::reason::CPUID => RawExit::Cpuid,
        vmx::reason::HLT => RawExit::Hlt,
        vmx::reason::VMCALL => RawExit::Hypercall,
        vmx::reason::IO_INSTRUCTION => {
            // Bits 2:0 size - 1, bit 3 IN, bits 31:16 port.
            let size = (qualification & 7) as u8 + 1;
            RawExit::Io { port: (qualification >> 16) as u16, size, write: qualification & 8 == 0 }
        }
        vmx::reason::EPT_VIOLATION => {
            RawExit::Npf { gpa, write: qualification & 2 != 0, fetch: qualification & 4 != 0 }
        }
        vmx::reason::INVALID_GUEST_STATE => RawExit::Invalid,
        r => RawExit::Forbidden(u64::from(r)),
    }
}
