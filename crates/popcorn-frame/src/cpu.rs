//! CPU control and identification primitives.

use core::arch::asm;

/// Disable maskable interrupts on the current CPU.
#[inline]
pub fn disable_interrupts() {
    // SAFETY: `cli` only clears RFLAGS.IF; it touches no memory. Disabling
    // interrupts can never violate memory safety.
    unsafe { asm!("cli", options(nomem, nostack)) }
}

/// Stop this CPU forever (interrupts off, `hlt` loop).
pub fn halt_forever() -> ! {
    loop {
        // SAFETY: `cli; hlt` touches no memory; with IF clear only NMI/SMI can
        // wake the core, and the loop re-halts it.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) }
    }
}

/// Raw `CPUID` result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Cpuid {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// Execute `CPUID` with the given leaf/subleaf.
pub fn cpuid(leaf: u32, subleaf: u32) -> Cpuid {
    #[allow(unused_unsafe)]
    // SAFETY: CPUID is architecturally guaranteed on every x86_64 CPU and has no
    // side effects beyond its output registers.
    let r = unsafe { core::arch::x86_64::__cpuid_count(leaf, subleaf) };
    Cpuid { eax: r.eax, ebx: r.ebx, ecx: r.ecx, edx: r.edx }
}

/// x86-64-v3 feature requirement: (name, leaf, subleaf, register, bit).
#[derive(Clone, Copy)]
enum Reg {
    Ebx,
    Ecx,
}

const V3_FEATURES: &[(&str, u32, u32, Reg, u32)] = &[
    // v2
    ("cx16", 1, 0, Reg::Ecx, 13),
    ("popcnt", 1, 0, Reg::Ecx, 23),
    ("sse3", 1, 0, Reg::Ecx, 0),
    ("ssse3", 1, 0, Reg::Ecx, 9),
    ("sse4.1", 1, 0, Reg::Ecx, 19),
    ("sse4.2", 1, 0, Reg::Ecx, 20),
    ("lahf_lm", 0x8000_0001, 0, Reg::Ecx, 0),
    // v3
    ("fma", 1, 0, Reg::Ecx, 12),
    ("movbe", 1, 0, Reg::Ecx, 22),
    ("xsave", 1, 0, Reg::Ecx, 26),
    ("avx", 1, 0, Reg::Ecx, 28),
    ("f16c", 1, 0, Reg::Ecx, 29),
    ("bmi1", 7, 0, Reg::Ebx, 3),
    ("avx2", 7, 0, Reg::Ebx, 5),
    ("bmi2", 7, 0, Reg::Ebx, 8),
    ("lzcnt", 0x8000_0001, 0, Reg::Ecx, 5),
];

/// Names of x86-64-v3 features this CPU lacks (empty iterator = compliant).
pub fn missing_x86_64_v3_features() -> impl Iterator<Item = &'static str> {
    let max_basic = cpuid(0, 0).eax;
    let max_ext = cpuid(0x8000_0000, 0).eax;
    V3_FEATURES.iter().filter_map(move |&(name, leaf, sub, reg, bit)| {
        let supported_leaf = if leaf >= 0x8000_0000 { leaf <= max_ext } else { leaf <= max_basic };
        let present = supported_leaf && {
            let r = cpuid(leaf, sub);
            let v = match reg {
                Reg::Ebx => r.ebx,
                Reg::Ecx => r.ecx,
            };
            v & (1 << bit) != 0
        };
        (!present).then_some(name)
    })
}

/// CPU brand string (e.g. "AMD Ryzen 9 ..."), trimmed, written into `buf`.
pub fn brand_string(buf: &mut [u8; 48]) -> &str {
    if cpuid(0x8000_0000, 0).eax < 0x8000_0004 {
        return "unknown CPU";
    }
    for (i, leaf) in (0x8000_0002u32..=0x8000_0004).enumerate() {
        let r = cpuid(leaf, 0);
        for (j, reg) in [r.eax, r.ebx, r.ecx, r.edx].into_iter().enumerate() {
            buf[i * 16 + j * 4..i * 16 + j * 4 + 4].copy_from_slice(&reg.to_le_bytes());
        }
    }
    for b in buf.iter_mut() {
        if !(0x20..0x7f).contains(b) {
            *b = b' ';
        }
    }
    core::str::from_utf8(buf).map(str::trim).unwrap_or("unknown CPU")
}

/// Operand of `lgdt`/`lidt`/`sgdt`/`sidt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, packed(2))]
#[allow(missing_docs)]
pub struct DescriptorTablePointer {
    pub limit: u16,
    pub base: u64,
}

macro_rules! read_cr {
    ($(#[$m:meta])* $name:ident, $reg:literal) => {
        $(#[$m])*
        #[inline]
        pub fn $name() -> u64 {
            let v: u64;
            // SAFETY: reading a control register in ring 0 has no side effects.
            unsafe { asm!(concat!("mov {}, ", $reg), out(reg) v, options(nomem, nostack, preserves_flags)) }
            v
        }
    };
}

read_cr!(
    /// CR0 (protection/paging control).
    read_cr0,
    "cr0"
);
read_cr!(
    /// CR2: linear address of the most recent page fault.
    read_cr2,
    "cr2"
);
read_cr!(
    /// CR3: physical address of the active top-level page table (+ flags).
    read_cr3,
    "cr3"
);
read_cr!(
    /// CR4 (architectural extensions).
    read_cr4,
    "cr4"
);

/// Current GDTR (`sgdt`).
pub fn read_gdtr() -> DescriptorTablePointer {
    let mut p = DescriptorTablePointer { limit: 0, base: 0 };
    // SAFETY: `sgdt` stores 10 bytes into `p`, which is exactly that size.
    unsafe { asm!("sgdt [{}]", in(reg) &raw mut p, options(nostack, preserves_flags)) }
    p
}

/// Current IDTR (`sidt`).
pub fn read_idtr() -> DescriptorTablePointer {
    let mut p = DescriptorTablePointer { limit: 0, base: 0 };
    // SAFETY: `sidt` stores 10 bytes into `p`, which is exactly that size.
    unsafe { asm!("sidt [{}]", in(reg) &raw mut p, options(nostack, preserves_flags)) }
    p
}

/// Current task register selector (`str`).
pub fn read_tr() -> u16 {
    let v: u16;
    // SAFETY: `str` only reads the task register.
    unsafe { asm!("str {0:x}", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

/// Current code segment selector.
pub fn read_cs() -> u16 {
    let v: u16;
    // SAFETY: reading CS has no side effects.
    unsafe { asm!("mov {0:x}, cs", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}
