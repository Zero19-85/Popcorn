//! CPU control and identification primitives.

use core::arch::asm;

/// Disable maskable interrupts on the current CPU.
#[inline]
pub fn disable_interrupts() {
    // SAFETY: `cli` only clears RFLAGS.IF; it touches no memory. Disabling
    // interrupts can never violate memory safety.
    unsafe { asm!("cli", options(nomem, nostack)) }
}

/// Enable maskable interrupts on the current CPU.
///
/// Sound as a safe function: every vector has a present gate whose stub
/// saves the full register file, and every lock that an interrupt handler
/// may take disables interrupts while held (see `sync::SpinLock`).
#[inline]
pub fn enable_interrupts() {
    // SAFETY: see above; `sti` only sets RFLAGS.IF.
    unsafe { asm!("sti", options(nomem, nostack)) }
}

/// Whether RFLAGS.IF is set on the current CPU.
#[inline]
pub fn interrupts_enabled() -> bool {
    let flags: u64;
    // SAFETY: `pushfq; pop` reads RFLAGS through the stack only.
    unsafe { asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags)) }
    flags & (1 << 9) != 0
}

/// Wait for the next interrupt with interrupts enabled (`sti; hlt`, which
/// cannot lose a wake-up between the two), then return with them enabled.
#[inline]
pub fn wait_for_interrupt() {
    // SAFETY: as for `enable_interrupts`; `hlt` only pauses the core.
    unsafe { asm!("sti", "hlt", options(nomem, nostack)) }
}

/// Time-stamp counter.
#[inline]
pub fn rdtsc() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: RDTSC only reads the counter (CR4.TSD is clear in ring 0).
    unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) }
    (u64::from(hi) << 32) | u64::from(lo)
}

/// A 64-bit value from the CPU's hardware random number generator
/// (`RDRAND`, retried a few times), or `None` if the CPU has none or it
/// keeps failing. Callers mix it with other sources; never trust it alone.
pub fn rdrand64() -> Option<u64> {
    if cpuid(1, 0).ecx & (1 << 30) == 0 {
        return None;
    }
    for _ in 0..10 {
        let (value, ok): (u64, u8);
        // SAFETY: CPUID.1:ECX.RDRAND[bit 30] is set, so the instruction
        // exists; it only writes the output register and CF.
        unsafe { asm!("rdrand {v}", "setc {ok}", v = out(reg) value, ok = out(reg_byte) ok, options(nomem, nostack)) }
        if ok != 0 {
            return Some(value);
        }
    }
    None
}

/// Flush the cache line holding `va` to memory (for non-snooping IOMMU walks).
pub(crate) fn clflush(va: u64) {
    // SAFETY: CLFLUSH writes back/invalidates a line; it never changes the
    // contents of memory as observed by any agent.
    unsafe { asm!("clflush [{}]", in(reg) va, options(nostack, preserves_flags)) }
}

/// Full memory barrier, plus LFENCE so a following WRMSR (x2APIC ICR,
/// which is not serializing) cannot overtake earlier stores.
#[inline]
pub(crate) fn store_fence_before_wrmsr() {
    // SAFETY: fences only order memory operations.
    unsafe { asm!("mfence", "lfence", options(nostack, preserves_flags)) }
}

/// IA32_GS_BASE.
pub(crate) const MSR_GS_BASE: u32 = 0xC000_0101;
/// IA32_KERNEL_GS_BASE (swapped in by `swapgs`).
pub(crate) const MSR_KERNEL_GS_BASE: u32 = 0xC000_0102;

/// CPUID: x2APIC supported.
pub fn has_x2apic() -> bool {
    cpuid(1, 0).ecx & (1 << 21) != 0
}

/// CPUID: physical address width in bits (36 if not enumerated).
pub fn phys_addr_bits() -> u32 {
    if cpuid(0x8000_0000, 0).eax >= 0x8000_0008 { cpuid(0x8000_0008, 0).eax & 0xff } else { 36 }
}

/// Stop this CPU forever (interrupts off, `hlt` loop). The CPU first leaves
/// the set of online CPUs, so nobody waits for it (e.g. TLB shootdowns).
pub fn halt_forever() -> ! {
    #[cfg(target_os = "none")]
    crate::smp::go_offline();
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

/// CR0.WP: enforce read-only pages in ring 0.
pub const CR0_WP: u64 = 1 << 16;
/// CR4.PGE: global pages.
pub const CR4_PGE: u64 = 1 << 7;
/// CR4.LA57: 5-level paging.
pub const CR4_LA57: u64 = 1 << 12;
/// IA32_EFER MSR.
pub(crate) const MSR_EFER: u32 = 0xC000_0080;
/// IA32_PAT MSR.
pub(crate) const MSR_PAT: u32 = 0x277;
/// EFER.NXE: enable the no-execute bit.
pub const EFER_NXE: u64 = 1 << 11;

/// Read an MSR.
///
/// # Safety
/// `msr` must exist on this CPU (otherwise `rdmsr` raises #GP).
pub(crate) unsafe fn read_msr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: forwarded caller contract; rdmsr only reads.
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) }
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Write an MSR.
///
/// # Safety
/// `msr` must exist and `value` must not break any memory-safety invariant
/// (e.g. EFER.LME/NXE consistency with live page tables, PAT vs. mappings).
pub(crate) unsafe fn write_msr(msr: u32, value: u64) {
    // SAFETY: forwarded caller contract.
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nostack, preserves_flags))
    }
}

/// IA32_EFER.
pub fn read_efer() -> u64 {
    // SAFETY: EFER exists on every x86_64 CPU.
    unsafe { read_msr(MSR_EFER) }
}

/// IA32_PAT.
pub fn read_pat() -> u64 {
    // SAFETY: PAT is architectural on every x86_64 CPU.
    unsafe { read_msr(MSR_PAT) }
}

/// Load CR3.
///
/// # Safety
/// `value` must reference a valid top-level table that maps all code, stack
/// and data currently in use at the same virtual addresses.
pub(crate) unsafe fn write_cr3(value: u64) {
    // SAFETY: forwarded caller contract.
    unsafe { asm!("mov cr3, {}", in(reg) value, options(nostack, preserves_flags)) }
}

/// Load CR0.
///
/// # Safety
/// Must not disable paging/protection or otherwise invalidate the current
/// execution environment.
pub(crate) unsafe fn write_cr0(value: u64) {
    // SAFETY: forwarded caller contract.
    unsafe { asm!("mov cr0, {}", in(reg) value, options(nostack, preserves_flags)) }
}

/// Load CR4.
///
/// # Safety
/// Must not toggle LA57/PAE or other bits incompatible with the active tables.
pub(crate) unsafe fn write_cr4(value: u64) {
    // SAFETY: forwarded caller contract.
    unsafe { asm!("mov cr4, {}", in(reg) value, options(nostack, preserves_flags)) }
}

/// Invalidate the TLB entry for `va`.
pub(crate) fn invlpg(va: u64) {
    // SAFETY: invalidating a translation can only cause a refetch from the
    // page tables; it never makes memory accessible that the tables don't map.
    unsafe { asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) }
}

/// Flush the whole TLB including global entries (toggles CR4.PGE if set).
pub(crate) fn flush_tlb_all() {
    let cr4 = read_cr4();
    if cr4 & CR4_PGE != 0 {
        // SAFETY: clearing then restoring PGE flushes all TLB entries and
        // changes nothing else about the execution environment.
        unsafe {
            write_cr4(cr4 & !CR4_PGE);
            write_cr4(cr4);
        }
    } else {
        // SAFETY: reloading the current CR3 value is always valid.
        unsafe { write_cr3(read_cr3()) }
    }
}

/// CPUID: 1 GiB pages supported.
pub fn has_1g_pages() -> bool {
    cpuid(0x8000_0000, 0).eax >= 0x8000_0001 && cpuid(0x8000_0001, 0).edx & (1 << 26) != 0
}

/// Confidential-computing state of this guest (AMD SEV family, Intel TDX).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Confidential {
    /// AMD SEV memory encryption is active.
    pub sev: bool,
    /// SEV-ES (encrypted register state) is active.
    pub sev_es: bool,
    /// SEV-SNP (secure nested paging, memory integrity) is active.
    pub sev_snp: bool,
    /// Running as an Intel TDX trust domain.
    pub tdx: bool,
    /// Raw `SEV_STATUS` MSR (0 if not read).
    pub sev_status: u64,
}

/// MSR_AMD64_SEV (`SEV_STATUS`).
const MSR_SEV_STATUS: u32 = 0xC001_0131;

/// Detect AMD SEV / SEV-ES / SEV-SNP (CPUID 0x8000001F, then the
/// `SEV_STATUS` MSR, which exists whenever that leaf reports SEV) and Intel
/// TDX (CPUID leaf 0x21 vendor "IntelTDX    "). Read-only; nothing is
/// enabled.
pub fn confidential() -> Confidential {
    let mut c = Confidential::default();
    let v = cpuid(0, 0);
    let amd = (v.ebx, v.edx, v.ecx) == (0x6874_7541, 0x6974_6e65, 0x444d_4163); // "AuthenticAMD"
    if amd && cpuid(0x8000_0000, 0).eax >= 0x8000_001F && cpuid(0x8000_001F, 0).eax & (1 << 1) != 0 {
        // SAFETY: CPUID 0x8000001F.EAX[1] (SEV) is set, so SEV_STATUS exists;
        // reading it has no side effects.
        let st = unsafe { read_msr(MSR_SEV_STATUS) };
        c.sev_status = st;
        c.sev = st & 1 != 0;
        c.sev_es = st & 2 != 0;
        c.sev_snp = st & 4 != 0;
    }
    if v.eax >= 0x21 {
        let t = cpuid(0x21, 0);
        c.tdx = (t.ebx, t.edx, t.ecx) == (0x6574_6e49, 0x5844_546c, 0x2020_2020); // "IntelTDX    "
    }
    c
}

/// AMD memory-encryption features of this *host* CPU (as opposed to
/// [`Confidential`], which says whether Aetherion itself runs encrypted).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryEncryption {
    /// CPUID 0x8000001F.EAX[0]: Secure Memory Encryption supported.
    pub sme: bool,
    /// EAX[1]: SEV supported.
    pub sev: bool,
    /// EAX[3]: SEV-ES supported.
    pub sev_es: bool,
    /// EAX[4]: SEV-SNP supported.
    pub sev_snp: bool,
    /// `SYSCFG.MemEncryptionModEn` (bit 23): firmware turned SME on.
    pub sme_enabled: bool,
    /// `SYSCFG.SNPEn` (bit 24): firmware set up SEV-SNP (RMP table).
    pub snp_enabled: bool,
    /// Encrypted guests supported at once (EAX[1] set: ECX).
    pub max_guests: u32,
}

/// `SYSCFG` (AMD system configuration MSR).
const MSR_SYSCFG: u32 = 0xC001_0010;

fn is_amd() -> bool {
    let v = cpuid(0, 0);
    (v.ebx, v.edx, v.ecx) == (0x6874_7541, 0x6974_6e65, 0x444d_4163) // "AuthenticAMD"
}

/// Read the host's AMD memory-encryption capabilities (CPUID 0x8000001F)
/// and, when CPUID reports SME or SEV, the `SYSCFG` enable bits. Read-only;
/// nothing is enabled. All false on other vendors.
pub fn memory_encryption() -> MemoryEncryption {
    if !is_amd() || cpuid(0x8000_0000, 0).eax < 0x8000_001F {
        return MemoryEncryption::default();
    }
    let f = cpuid(0x8000_001F, 0);
    let mut m = MemoryEncryption {
        sme: f.eax & 1 != 0,
        sev: f.eax & (1 << 1) != 0,
        sev_es: f.eax & (1 << 3) != 0,
        sev_snp: f.eax & (1 << 4) != 0,
        max_guests: if f.eax & (1 << 1) != 0 { f.ecx } else { 0 },
        ..MemoryEncryption::default()
    };
    if m.sme || m.sev {
        // SAFETY: SYSCFG exists on every AMD CPU that reports SME or SEV in
        // CPUID 0x8000001F (it holds their enable bits); reading it has no
        // side effects.
        let syscfg = unsafe { read_msr(MSR_SYSCFG) };
        m.sme_enabled = syscfg & (1 << 23) != 0;
        m.snp_enabled = syscfg & (1 << 24) != 0;
    }
    m
}

/// CPUID vendor string ("AuthenticAMD", "GenuineIntel", ...), written into
/// `buf`.
pub fn vendor_string(buf: &mut [u8; 12]) -> &str {
    let v = cpuid(0, 0);
    buf[0..4].copy_from_slice(&v.ebx.to_le_bytes());
    buf[4..8].copy_from_slice(&v.edx.to_le_bytes());
    buf[8..12].copy_from_slice(&v.ecx.to_le_bytes());
    core::str::from_utf8(buf).unwrap_or("unknown").trim_end_matches('\0')
}

/// CR4.SMEP / CR4.SMAP / EFER.NXE as they are on this CPU.
pub fn protections() -> (bool, bool, bool) {
    let cr4 = read_cr4();
    (cr4 & (1 << 20) != 0, cr4 & (1 << 21) != 0, read_efer() & EFER_NXE != 0)
}

/// CPUID: 5-level paging supported.
pub fn has_la57() -> bool {
    cpuid(0, 0).eax >= 7 && cpuid(7, 0).ecx & (1 << 16) != 0
}
