//! Global Descriptor Table and Task State Segment (one of each per CPU).
//!
//! Layout (selectors; the Ring-3 ones are Linux's, so Wine's hard-coded
//! WoW64 selectors work unchanged):
//!
//! | sel  | descriptor                                        |
//! |------|---------------------------------------------------|
//! | 0x00 | null                                              |
//! | 0x08 | kernel code, 64-bit (L=1), DPL 0                  |
//! | 0x10 | kernel data, DPL 0                                |
//! | 0x18 | null (reserved)                                   |
//! | 0x23 | user code, 32-bit (compatibility mode), DPL 3     |
//! | 0x2b | user data / stack, DPL 3                          |
//! | 0x33 | user code, 64-bit, DPL 3                          |
//! | 0x38 | null (reserved)                                   |
//! | 0x40 | TSS (16-byte system descriptor)                   |
//! | 0x50 | LDT (16-byte system descriptor: this CPU's copy)  |
//! | 0x58 | null (reserved)                                   |
//! | 0x63 | TLS 0 (`set_thread_area`, per thread)             |
//! | 0x6b | TLS 1                                             |
//! | 0x73 | TLS 2                                             |
//!
//! The user entries are ordered for `SYSRET` with `STAR[63:48] = 0x23`
//! (64-bit SYSRET: CS = base+16 = 0x33, SS = base+8 = 0x2b). The base
//! carries RPL 3 because AMD does not OR it into SS. The kernel never runs
//! 32-bit code: the 32-bit code segment is DPL 3 only. The TLS slots and
//! the LDT are written by `user::run` from the entering context (see
//! [`crate::seg`]); they only ever hold DPL-3 32-bit data segments.

use core::mem::size_of;
#[cfg(target_os = "none")]
use core::sync::atomic::AtomicU64;

/// Segment selectors (RPL included for user selectors).
pub mod selector {
    /// Kernel 64-bit code.
    pub const KERNEL_CODE: u16 = 0x08;
    /// Kernel data / stack.
    pub const KERNEL_DATA: u16 = 0x10;
    /// User 32-bit (compatibility-mode) code (RPL 3), Linux's `__USER32_CS`.
    pub const USER_CODE32: u16 = 0x20 | 3;
    /// User data / stack (RPL 3), Linux's `__USER_DS`.
    pub const USER_DATA: u16 = 0x28 | 3;
    /// User 64-bit code (RPL 3), Linux's `__USER_CS`.
    pub const USER_CODE: u16 = 0x30 | 3;
    /// Task State Segment.
    pub const TSS: u16 = 0x40;
    /// This CPU's Local Descriptor Table.
    pub const LDT: u16 = 0x50;
    /// GDT index of the first TLS slot (Linux's `GDT_ENTRY_TLS_MIN`).
    pub const TLS_MIN: u16 = 12;
    /// Number of TLS slots (Linux's `GDT_ENTRY_TLS_ENTRIES`).
    pub const TLS_ENTRIES: u16 = 3;
}

/// Access-byte bits.
pub mod access {
    /// Segment present.
    pub const PRESENT: u8 = 1 << 7;
    /// Descriptor privilege level 3.
    pub const DPL3: u8 = 3 << 5;
    /// Code/data (as opposed to system) descriptor.
    pub const CODE_DATA: u8 = 1 << 4;
    /// Executable (code segment).
    pub const EXECUTABLE: u8 = 1 << 3;
    /// Readable (code) / writable (data).
    pub const READ_WRITE: u8 = 1 << 1;
    /// Pre-set so the CPU never needs to write the GDT to set it.
    pub const ACCESSED: u8 = 1 << 0;
    /// System type: available 64-bit TSS.
    pub const TSS_AVAILABLE: u8 = 0x9;
    /// System type: LDT.
    pub const LDT: u8 = 0x2;
}

/// Flags nibble bits.
pub mod flags {
    /// 4 KiB limit granularity.
    pub const GRANULARITY: u8 = 1 << 3;
    /// Default operand size 32 (data segments; must be 0 for 64-bit code).
    pub const SIZE_32: u8 = 1 << 2;
    /// 64-bit code segment.
    pub const LONG_MODE: u8 = 1 << 1;
}

/// Encode a flat code/data descriptor (base 0, limit 0xFFFFF; both ignored in
/// 64-bit mode but kept conventional).
pub const fn segment(access: u8, flags: u8) -> u64 {
    0xFFFF | (0xF << 48) | ((access as u64) << 40) | (((flags & 0xF) as u64) << 52)
}

/// Kernel 64-bit code descriptor.
pub const KERNEL_CODE64: u64 = segment(
    access::PRESENT | access::CODE_DATA | access::EXECUTABLE | access::READ_WRITE | access::ACCESSED,
    flags::GRANULARITY | flags::LONG_MODE,
);
/// Kernel data descriptor.
pub const KERNEL_DATA: u64 = segment(
    access::PRESENT | access::CODE_DATA | access::READ_WRITE | access::ACCESSED,
    flags::GRANULARITY | flags::SIZE_32,
);
/// User 32-bit code descriptor (D=1, L=0: compatibility mode, 4 GiB limit).
pub const USER_CODE32: u64 = segment(
    access::PRESENT | access::DPL3 | access::CODE_DATA | access::EXECUTABLE | access::READ_WRITE | access::ACCESSED,
    flags::GRANULARITY | flags::SIZE_32,
);
/// User data descriptor (B=1: a 32-bit stack in compatibility mode).
pub const USER_DATA: u64 = segment(
    access::PRESENT | access::DPL3 | access::CODE_DATA | access::READ_WRITE | access::ACCESSED,
    flags::GRANULARITY | flags::SIZE_32,
);
/// User 64-bit code descriptor.
pub const USER_CODE64: u64 = segment(
    access::PRESENT | access::DPL3 | access::CODE_DATA | access::EXECUTABLE | access::READ_WRITE | access::ACCESSED,
    flags::GRANULARITY | flags::LONG_MODE,
);

/// Encode a 16-byte system descriptor (TSS, LDT) of `kind`.
const fn system_descriptor(kind: u8, base: u64, limit: u32) -> [u64; 2] {
    let low = (limit as u64 & 0xFFFF)
        | ((base & 0xFF_FFFF) << 16)
        | (((access::PRESENT | kind) as u64) << 40)
        | (((limit as u64 >> 16) & 0xF) << 48)
        | (((base >> 24) & 0xFF) << 56);
    [low, base >> 32]
}

/// Encode the 16-byte system descriptor for a 64-bit TSS.
pub const fn tss_descriptor(base: u64, limit: u32) -> [u64; 2] {
    system_descriptor(access::TSS_AVAILABLE, base, limit)
}

/// Encode the 16-byte system descriptor for an LDT of
/// [`crate::seg::LDT_ENTRIES`] entries at `base`.
pub const fn ldt_descriptor(base: u64) -> [u64; 2] {
    system_descriptor(access::LDT, base, (crate::seg::LDT_ENTRIES * 8 - 1) as u32)
}

/// 64-bit Task State Segment.
#[derive(Clone, Copy, Debug)]
#[repr(C, packed(4))]
pub struct TaskStateSegment {
    reserved0: u32,
    /// RSP0..RSP2: stacks loaded on privilege change (RSP0 set when Ring 3 lands).
    pub privilege_stacks: [u64; 3],
    reserved1: u64,
    /// IST1..IST7 (index 0 = IST1).
    pub interrupt_stacks: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    /// Offset of the I/O permission bitmap; `size_of` = none.
    pub iomap_base: u16,
}

impl TaskStateSegment {
    /// An empty TSS with no I/O bitmap.
    pub const fn new() -> Self {
        Self {
            reserved0: 0,
            privilege_stacks: [0; 3],
            reserved1: 0,
            interrupt_stacks: [0; 7],
            reserved2: 0,
            reserved3: 0,
            iomap_base: size_of::<Self>() as u16,
        }
    }
}

impl Default for TaskStateSegment {
    fn default() -> Self {
        Self::new()
    }
}

/// Number of 8-byte GDT slots (the TSS and LDT descriptors use two each).
pub const GDT_ENTRIES: usize = 15;

/// Build the GDT image for a TSS at `tss_base` and an LDT at `ldt_base`
/// (TLS slots empty).
pub const fn build_gdt(tss_base: u64, ldt_base: u64) -> [u64; GDT_ENTRIES] {
    let tss = tss_descriptor(tss_base, size_of::<TaskStateSegment>() as u32 - 1);
    let ldt = ldt_descriptor(ldt_base);
    [0, KERNEL_CODE64, KERNEL_DATA, 0, USER_CODE32, USER_DATA, USER_CODE64, 0, tss[0], tss[1], ldt[0], ldt[1], 0, 0, 0]
}

// ---------------------------------------------------------------------------
// Per-CPU instances (see `smp::PerCpu`)
// ---------------------------------------------------------------------------

/// IST index (1-based, as stored in IDT gates) for #DF.
pub const IST_DOUBLE_FAULT: u8 = 1;
/// IST index for NMI.
pub const IST_NMI: u8 = 2;
/// IST index for #MC.
pub const IST_MACHINE_CHECK: u8 = 3;

/// Fill `gdt` for the TSS at `tss_base`, load GDTR, reload all segment
/// registers, and `ltr`. Runs once per CPU, on that CPU, with its own GDT
/// (atomics because the CPU itself writes it: `ltr` sets the TSS busy bit).
#[cfg(target_os = "none")]
pub(crate) fn load(gdt: &'static [AtomicU64; GDT_ENTRIES], tss_base: u64, ldt_base: u64) {
    use core::arch::asm;
    use core::sync::atomic::Ordering;

    use crate::cpu::DescriptorTablePointer;

    for (slot, value) in gdt.iter().zip(build_gdt(tss_base, ldt_base)) {
        slot.store(value, Ordering::Relaxed);
    }
    let gdtr =
        DescriptorTablePointer { limit: (size_of::<[u64; GDT_ENTRIES]>() - 1) as u16, base: gdt.as_ptr() as u64 };

    // SAFETY: GDTR points at a 'static, fully initialised GDT whose code and data
    // descriptors are valid for the current privilege level. The far return
    // reloads CS with the 64-bit kernel code selector at the very next
    // instruction; the data selectors are valid writable segments; the TSS
    // descriptor references this CPU's 'static TSS and is loaded once per CPU
    // (ltr would #GP on a busy TSS); `lldt` with the null selector only
    // marks LDTR unusable. GS is not reloaded, so its base is kept.
    unsafe {
        asm!(
            "lgdt [{gdtr}]",
            "push {cs}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ds, {ds:e}",
            "mov es, {ds:e}",
            "mov ss, {ds:e}",
            "ltr {tss:x}",
            // No LDT until a context with one enters Ring 3.
            "lldt {null:x}",
            gdtr = in(reg) &raw const gdtr,
            cs = in(reg) u64::from(selector::KERNEL_CODE),
            ds = in(reg) u32::from(selector::KERNEL_DATA),
            tss = in(reg) selector::TSS,
            null = in(reg) 0u16,
            tmp = out(reg) _,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_and_data_descriptors_match_reference_encodings() {
        assert_eq!(KERNEL_CODE64, 0x00AF_9B00_0000_FFFF);
        assert_eq!(KERNEL_DATA, 0x00CF_9300_0000_FFFF);
        assert_eq!(USER_DATA, 0x00CF_F300_0000_FFFF);
        assert_eq!(USER_CODE64, 0x00AF_FB00_0000_FFFF);
        assert_eq!(USER_CODE32, 0x00CF_FB00_0000_FFFF);
    }

    #[test]
    fn user_code32_is_compatibility_mode() {
        assert_eq!(USER_CODE32 & (1 << 53), 0, "L clear");
        assert_ne!(USER_CODE32 & (1 << 54), 0, "D set: 32-bit operands");
        assert_eq!((USER_CODE32 >> 45) & 3, 3, "DPL 3");
        assert_ne!(USER_CODE32 & (1 << 55), 0, "4 KiB granularity: 4 GiB limit");
    }

    #[test]
    fn code_segments_are_long_mode_without_d_bit() {
        for d in [KERNEL_CODE64, USER_CODE64] {
            assert_ne!(d & (1 << 53), 0, "L bit");
            assert_eq!(d & (1 << 54), 0, "D bit must be clear when L=1");
            assert_ne!(d & (1 << 43), 0, "executable");
        }
        assert_eq!((KERNEL_CODE64 >> 45) & 3, 0, "kernel DPL 0");
        assert_eq!((USER_CODE64 >> 45) & 3, 3, "user DPL 3");
    }

    #[test]
    fn tss_layout_is_architectural() {
        assert_eq!(size_of::<TaskStateSegment>(), 104);
        assert_eq!(core::mem::offset_of!(TaskStateSegment, privilege_stacks), 0x04);
        assert_eq!(core::mem::offset_of!(TaskStateSegment, interrupt_stacks), 0x24);
        assert_eq!(core::mem::offset_of!(TaskStateSegment, iomap_base), 0x66);
        let iomap = TaskStateSegment::new().iomap_base;
        assert_eq!(iomap, 104);
    }

    #[test]
    fn tss_descriptor_splits_base_and_limit() {
        let base = 0xFFFF_FFFF_8012_3456;
        let [low, high] = tss_descriptor(base, 103);
        assert_eq!(low & 0xFFFF, 103, "limit[15:0]");
        assert_eq!((low >> 16) & 0xFF_FFFF, 0x12_3456, "base[23:0]");
        assert_eq!((low >> 40) & 0xFF, 0x89, "present, DPL0, available 64-bit TSS");
        assert_eq!((low >> 48) & 0xF, 0, "limit[19:16]");
        assert_eq!(low >> 56, 0x80, "base[31:24]");
        assert_eq!(high, 0xFFFF_FFFF, "base[63:32], upper dword reserved zero");
    }

    #[test]
    fn gdt_order_matches_selectors_and_sysret() {
        let gdt = build_gdt(0x1000, 0x2000);
        assert_eq!(gdt[0], 0);
        assert_eq!(gdt[usize::from(selector::KERNEL_CODE >> 3)], KERNEL_CODE64);
        assert_eq!(gdt[usize::from(selector::KERNEL_DATA >> 3)], KERNEL_DATA);
        assert_eq!(gdt[usize::from(selector::USER_CODE32 >> 3)], USER_CODE32);
        assert_eq!(gdt[usize::from(selector::USER_DATA >> 3)], USER_DATA);
        assert_eq!(gdt[usize::from(selector::USER_CODE >> 3)], USER_CODE64);
        let tss = usize::from(selector::TSS >> 3);
        assert_eq!(gdt[tss..tss + 2], tss_descriptor(0x1000, 103));
        let ldt = usize::from(selector::LDT >> 3);
        assert_eq!(gdt[ldt..ldt + 2], ldt_descriptor(0x2000));
        assert_eq!((gdt[ldt] >> 40) & 0xFF, 0x82, "present, DPL 0, LDT");
        assert_eq!(gdt[ldt] & 0xFFFF, (crate::seg::LDT_ENTRIES * 8 - 1) as u64);
        let tls = usize::from(selector::TLS_MIN);
        assert_eq!(&gdt[tls..tls + 3], &[0, 0, 0], "TLS slots start empty");
        assert_eq!(gdt.len(), tls + 3);
        for reserved in [3, 7, 11] {
            assert!(reserved == ldt + 1 || gdt[reserved] == 0);
        }
        // Linux's user selectors (Wine's WoW64 code hard-codes 0x23).
        assert_eq!((selector::USER_CODE32, selector::USER_DATA, selector::USER_CODE), (0x23, 0x2b, 0x33));
        // SYSRET (64-bit): SS = STAR.base + 8, CS = STAR.base + 16, with base
        // 0x23 (RPL 3 in the base: AMD does not OR it into SS).
        assert_eq!(selector::USER_DATA, selector::USER_CODE32 + 8);
        assert_eq!(selector::USER_CODE, selector::USER_CODE32 + 16);
    }
}
