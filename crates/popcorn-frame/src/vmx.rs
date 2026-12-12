//! Intel VT-x (VMX) detection and clean-room VMCS / EPT structures.
//!
//! Mechanism only, and read-only: CPUID and the `IA32_FEATURE_CONTROL` /
//! `IA32_VMX_*` capability MSRs (read only when CPUID reports VMX, so they
//! exist), plus the architectural VMCS field encodings and EPT entry format
//! (Intel SDM vol. 3, appendix B and §29.3), validated by host tests.
//! `VMXON` / `VMLAUNCH` are not issued: the guest runtime on Intel parts is
//! `popcorn-hv`'s emulated backend until a launch path can be exercised
//! (QEMU's TCG does not implement VMX).

/// `IA32_FEATURE_CONTROL`.
const MSR_FEATURE_CONTROL: u32 = 0x3A;
/// `IA32_VMX_BASIC`.
const MSR_VMX_BASIC: u32 = 0x480;
/// `IA32_VMX_PINBASED_CTLS` (true variant at +0xD when `BASIC[55]`).
const MSR_VMX_PINBASED: u32 = 0x481;
const MSR_VMX_PROCBASED: u32 = 0x482;
const MSR_VMX_EXIT: u32 = 0x483;
const MSR_VMX_ENTRY: u32 = 0x484;
const MSR_VMX_PROCBASED2: u32 = 0x48B;
const MSR_VMX_EPT_VPID_CAP: u32 = 0x48C;
const MSR_VMX_TRUE_PINBASED: u32 = 0x48D;

/// VMCS field encodings (SDM vol. 3, appendix B): bit 0 access type
/// (high half), bits 9:1 index, bits 11:10 type (0 control, 1 exit
/// information, 2 guest state, 3 host state), bits 14:13 width (0 16-bit,
/// 1 64-bit, 2 32-bit, 3 natural width).
pub mod field {
    /// VPID.
    pub const VPID: u32 = 0x0000;
    /// Guest ES selector.
    pub const GUEST_ES_SELECTOR: u32 = 0x0800;
    /// Guest CS selector.
    pub const GUEST_CS_SELECTOR: u32 = 0x0802;
    /// Host CS selector.
    pub const HOST_CS_SELECTOR: u32 = 0x0C02;
    /// Host TR selector.
    pub const HOST_TR_SELECTOR: u32 = 0x0C0C;
    /// I/O bitmap A address.
    pub const IO_BITMAP_A: u32 = 0x2000;
    /// MSR bitmap address.
    pub const MSR_BITMAP: u32 = 0x2004;
    /// EPT pointer.
    pub const EPT_POINTER: u32 = 0x201A;
    /// Guest-physical address of an EPT violation (read-only).
    pub const GUEST_PHYSICAL_ADDRESS: u32 = 0x2400;
    /// VMCS link pointer.
    pub const VMCS_LINK_POINTER: u32 = 0x2800;
    /// Guest IA32_EFER.
    pub const GUEST_EFER: u32 = 0x2806;
    /// Host IA32_EFER.
    pub const HOST_EFER: u32 = 0x2C02;
    /// Pin-based execution controls.
    pub const PIN_BASED_CONTROLS: u32 = 0x4000;
    /// Primary processor-based execution controls.
    pub const PROC_BASED_CONTROLS: u32 = 0x4002;
    /// Exception bitmap.
    pub const EXCEPTION_BITMAP: u32 = 0x4004;
    /// VM-exit controls.
    pub const EXIT_CONTROLS: u32 = 0x400C;
    /// VM-entry controls.
    pub const ENTRY_CONTROLS: u32 = 0x4012;
    /// Secondary processor-based execution controls.
    pub const SECONDARY_CONTROLS: u32 = 0x401E;
    /// VM-instruction error (read-only).
    pub const VM_INSTRUCTION_ERROR: u32 = 0x4400;
    /// Exit reason (read-only).
    pub const EXIT_REASON: u32 = 0x4402;
    /// VM-exit instruction length (read-only).
    pub const EXIT_INSTRUCTION_LENGTH: u32 = 0x440C;
    /// Guest CS access rights.
    pub const GUEST_CS_AR: u32 = 0x4816;
    /// Exit qualification (read-only).
    pub const EXIT_QUALIFICATION: u32 = 0x6400;
    /// Guest CR0.
    pub const GUEST_CR0: u32 = 0x6800;
    /// Guest CR3.
    pub const GUEST_CR3: u32 = 0x6802;
    /// Guest RSP.
    pub const GUEST_RSP: u32 = 0x681C;
    /// Guest RIP.
    pub const GUEST_RIP: u32 = 0x681E;
    /// Guest RFLAGS.
    pub const GUEST_RFLAGS: u32 = 0x6820;
    /// Host CR3.
    pub const HOST_CR3: u32 = 0x6C02;
    /// Host RSP.
    pub const HOST_RSP: u32 = 0x6C14;
    /// Host RIP.
    pub const HOST_RIP: u32 = 0x6C16;
}

/// Width of a VMCS field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    /// 16-bit.
    W16,
    /// 64-bit (full).
    W64,
    /// 32-bit.
    W32,
    /// Natural width.
    Natural,
}

/// Which group a VMCS field belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    /// Control.
    Control,
    /// VM-exit information (read-only).
    ExitInfo,
    /// Guest state.
    Guest,
    /// Host state.
    Host,
}

/// Decode a VMCS field encoding; `None` for a malformed one (reserved bits
/// 12 and 15..31 set, or the high half of a non-64-bit field).
pub fn decode(enc: u32) -> Option<(Width, Group, u32)> {
    if enc & 0xFFFF_9000 != 0 {
        return None;
    }
    let width = match (enc >> 13) & 3 {
        0 => Width::W16,
        1 => Width::W64,
        2 => Width::W32,
        _ => Width::Natural,
    };
    if enc & 1 != 0 && width != Width::W64 {
        return None;
    }
    let group = match (enc >> 10) & 3 {
        0 => Group::Control,
        1 => Group::ExitInfo,
        2 => Group::Guest,
        _ => Group::Host,
    };
    Some((width, group, (enc >> 1) & 0x1FF))
}

/// Exit reasons `popcorn-hv` names (basic exit reason, low 16 bits).
pub mod reason {
    /// Exception or NMI.
    pub const EXCEPTION_NMI: u16 = 0;
    /// External interrupt.
    pub const EXTERNAL_INTERRUPT: u16 = 1;
    /// Triple fault.
    pub const TRIPLE_FAULT: u16 = 2;
    /// `CPUID`.
    pub const CPUID: u16 = 10;
    /// `HLT`.
    pub const HLT: u16 = 12;
    /// `VMCALL`.
    pub const VMCALL: u16 = 18;
    /// I/O instruction.
    pub const IO_INSTRUCTION: u16 = 30;
    /// Entry failed: invalid guest state.
    pub const INVALID_GUEST_STATE: u16 = 33;
    /// EPT violation.
    pub const EPT_VIOLATION: u16 = 48;
    /// EPT misconfiguration.
    pub const EPT_MISCONFIG: u16 = 49;
}

/// An EPT leaf entry for 4 KiB page `pa` (write-back memory type, ignore
/// PAT clear). `None` for a writable + executable request (W^X holds for
/// guests too) or an unaligned address.
pub fn ept_leaf(pa: u64, read: bool, write: bool, exec: bool) -> Option<u64> {
    if (write && exec) || (write && !read) || !pa.is_multiple_of(4096) || pa >> 52 != 0 {
        return None;
    }
    Some(pa | u64::from(read) | (u64::from(write) << 1) | (u64::from(exec) << 2) | (6 << 3))
}

/// An EPT pointer: 4-level walk (or 5 with `five`), write-back paging
/// structures, accessed/dirty flags off.
pub fn ept_pointer(root: u64, five: bool) -> Option<u64> {
    root.is_multiple_of(4096).then_some(root | 6 | (if five { 4 } else { 3 } << 3))
}

/// Apply a capability MSR's allowed settings to wanted controls: bits that
/// must be 1 (low half) are set, bits that may not be 1 (high half clear)
/// are refused. `Err` with the offending bits.
pub fn adjust(cap: u64, wanted: u32) -> Result<u32, u32> {
    let must = cap as u32;
    let may = (cap >> 32) as u32;
    let v = wanted | must;
    if v & !may != 0 { Err(v & !may) } else { Ok(v) }
}

/// What the CPU offers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmxCaps {
    /// CPUID.1:ECX.VMX.
    pub vmx: bool,
    /// `IA32_FEATURE_CONTROL` lock + VMXON-outside-SMX: firmware allows it.
    pub allowed: bool,
    /// VMCS revision identifier.
    pub revision: u32,
    /// VMCS region size.
    pub vmcs_size: u32,
    /// `TRUE_*` control MSRs exist.
    pub true_controls: bool,
    /// Pin / primary / exit / entry control capabilities.
    pub pin: u64,
    /// Primary processor-based.
    pub proc: u64,
    /// Exit.
    pub exit: u64,
    /// Entry.
    pub entry: u64,
    /// Secondary processor-based (0 if not available).
    pub proc2: u64,
    /// EPT / VPID capabilities (0 if not available).
    pub ept_vpid: u64,
}

impl VmxCaps {
    /// EPT is available (secondary controls bit 1 may be set, 4-level walks
    /// and write-back paging structures supported).
    pub fn ept(&self) -> bool {
        (self.proc2 >> 32) & 2 != 0 && self.ept_vpid & (1 << 6) != 0 && self.ept_vpid & (1 << 14) != 0
    }
}

/// Read the CPU's VMX capabilities (MSRs only when CPUID reports VMX).
pub fn detect() -> VmxCaps {
    if crate::cpu::cpuid(1, 0).ecx & (1 << 5) == 0 {
        return VmxCaps::default();
    }
    // SAFETY: every MSR below exists on a CPU reporting VMX; the secondary
    // and EPT ones only when the primary controls allow secondary controls.
    unsafe {
        let rd = |m| crate::cpu::read_msr(m);
        let fc = rd(MSR_FEATURE_CONTROL);
        let basic = rd(MSR_VMX_BASIC);
        let true_controls = basic & (1 << 55) != 0;
        let off = if true_controls { MSR_VMX_TRUE_PINBASED - MSR_VMX_PINBASED } else { 0 };
        let proc = rd(MSR_VMX_PROCBASED + off);
        let (proc2, ept_vpid) =
            if (proc >> 32) & (1 << 31) != 0 { (rd(MSR_VMX_PROCBASED2), rd(MSR_VMX_EPT_VPID_CAP)) } else { (0, 0) };
        VmxCaps {
            vmx: true,
            allowed: fc & 1 != 0 && fc & (1 << 2) != 0,
            revision: basic as u32 & 0x7FFF_FFFF,
            vmcs_size: ((basic >> 32) & 0x1FFF) as u32,
            true_controls,
            pin: rd(MSR_VMX_PINBASED + off),
            proc,
            exit: rd(MSR_VMX_EXIT + off),
            entry: rd(MSR_VMX_ENTRY + off),
            proc2,
            ept_vpid,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmcs_encodings_decode_to_their_groups_and_widths() {
        use Group::*;
        use Width::*;
        let cases = [
            (field::VPID, W16, Control),
            (field::GUEST_CS_SELECTOR, W16, Guest),
            (field::HOST_TR_SELECTOR, W16, Host),
            (field::EPT_POINTER, W64, Control),
            (field::GUEST_PHYSICAL_ADDRESS, W64, ExitInfo),
            (field::GUEST_EFER, W64, Guest),
            (field::HOST_EFER, W64, Host),
            (field::PROC_BASED_CONTROLS, W32, Control),
            (field::EXIT_REASON, W32, ExitInfo),
            (field::GUEST_CS_AR, W32, Guest),
            (field::EXIT_QUALIFICATION, Natural, ExitInfo),
            (field::GUEST_RIP, Natural, Guest),
            (field::HOST_RIP, Natural, Host),
        ];
        for (enc, w, g) in cases {
            let (dw, dg, _) = decode(enc).unwrap_or_else(|| panic!("{enc:#x}"));
            assert_eq!((dw, dg), (w, g), "{enc:#x}");
        }
        // High halves exist only for 64-bit fields; reserved bits refused.
        assert!(decode(field::EPT_POINTER | 1).is_some());
        assert!(decode(field::GUEST_RIP | 1).is_none());
        assert!(decode(0x1000).is_none());
        assert!(decode(0x1_0000).is_none());
    }

    #[test]
    fn ept_entries_keep_w_xor_x() {
        assert!(ept_leaf(0x1000, true, true, true).is_none());
        assert!(ept_leaf(0x1000, false, true, false).is_none(), "write-only is a misconfiguration");
        assert!(ept_leaf(0x1001, true, false, false).is_none());
        assert_eq!(ept_leaf(0x5000, true, false, true), Some(0x5000 | 1 | 4 | 0x30));
        assert_eq!(ept_leaf(0x5000, true, true, false), Some(0x5000 | 3 | 0x30));
        assert_eq!(ept_pointer(0x9000, false), Some(0x9000 | 6 | 0x18));
        assert_eq!(ept_pointer(0x9000, true), Some(0x9000 | 6 | 0x20));
    }

    #[test]
    fn controls_respect_the_capability_msrs() {
        // Must-be-one bits 1-3, may-be-one bits 0-7.
        let cap = 0x0000_00FF_0000_000E;
        assert_eq!(adjust(cap, 1 << 0), Ok(0xF));
        assert_eq!(adjust(cap, 1 << 9), Err(1 << 9));
    }
}
