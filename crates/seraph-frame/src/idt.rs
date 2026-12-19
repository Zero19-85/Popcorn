//! 256-entry Interrupt Descriptor Table and assembly entry stubs.

use core::arch::naked_asm;

use crate::gdt;
use crate::trap::{self, has_error_code};

/// Gate type: 64-bit interrupt gate (IF cleared on entry).
pub const INTERRUPT_GATE: u8 = 0xE;
/// Gate type: 64-bit trap gate (IF preserved).
pub const TRAP_GATE: u8 = 0xF;

/// One 16-byte IDT gate descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Gate {
    offset_low: u16,
    selector: u16,
    ist: u8,
    attributes: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl Gate {
    /// A not-present gate (any delivery raises #NP / #GP).
    pub const MISSING: Self =
        Self { offset_low: 0, selector: 0, ist: 0, attributes: 0, offset_mid: 0, offset_high: 0, reserved: 0 };

    /// Encode a present gate. `ist` is 0 (no stack switch) or 1..=7.
    pub const fn new(handler: u64, selector: u16, ist: u8, dpl: u8, gate_type: u8) -> Self {
        assert!(ist <= 7, "IST index out of range");
        assert!(dpl <= 3, "DPL out of range");
        Self {
            offset_low: handler as u16,
            selector,
            ist,
            attributes: 0x80 | (dpl << 5) | (gate_type & 0xF),
            offset_mid: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }

    /// Kernel interrupt gate on the 64-bit kernel code segment.
    pub const fn kernel(handler: u64, ist: u8) -> Self {
        Self::new(handler, gdt::selector::KERNEL_CODE, ist, 0, INTERRUPT_GATE)
    }

    /// Handler address encoded in the gate.
    pub const fn handler(&self) -> u64 {
        self.offset_low as u64 | ((self.offset_mid as u64) << 16) | ((self.offset_high as u64) << 32)
    }

    /// IST index (0 = none).
    pub const fn ist(&self) -> u8 {
        self.ist & 0x7
    }

    /// Raw type/attribute byte.
    pub const fn attributes(&self) -> u8 {
        self.attributes
    }

    /// Code segment selector.
    pub const fn selector(&self) -> u16 {
        self.selector
    }
}

/// Number of IDT vectors.
pub const IDT_ENTRIES: usize = 256;

/// The IST slot used for `vector`, if it gets a dedicated stack.
pub const fn ist_for(vector: u8) -> u8 {
    match vector {
        8 => gdt::IST_DOUBLE_FAULT,
        2 => gdt::IST_NMI,
        18 => gdt::IST_MACHINE_CHECK,
        _ => 0,
    }
}

/// #BP, a vector Ring 3 may raise itself (`int3`).
pub const BREAKPOINT: u8 = 3;
/// `int $0x80`, the other one (the i386 system-call gate).
pub const SYSCALL: u8 = crate::irq::SYSCALL_VECTOR;

/// The IDT image.
#[derive(Clone, Copy, Debug)]
#[repr(C, align(16))]
pub struct Idt(pub [Gate; IDT_ENTRIES]);

impl Idt {
    /// Build the table from per-vector handler addresses. Every gate is a
    /// DPL 0 interrupt gate except #BP ([`BREAKPOINT`]) and `int $0x80`
    /// ([`SYSCALL`]), DPL 3 as on Linux: a Ring-3 `int3` raises #BP (not
    /// #GP), which `trap::dispatch` turns into an `Exit::Fault` like any
    /// other user exception, and `int $0x80` is an i386 system call
    /// (interrupt gate: IF off until the context is saved). A software
    /// `int n` from Ring 3 to any other vector still raises #GP.
    pub fn build(handler_address: impl Fn(u8) -> u64) -> Self {
        let mut idt = Self([Gate::MISSING; IDT_ENTRIES]);
        for (v, gate) in idt.0.iter_mut().enumerate() {
            let v = v as u8;
            *gate = if v == BREAKPOINT || v == SYSCALL {
                Gate::new(handler_address(v), gdt::selector::KERNEL_CODE, ist_for(v), 3, INTERRUPT_GATE)
            } else {
                Gate::kernel(handler_address(v), ist_for(v))
            };
        }
        idt
    }
}

// ---------------------------------------------------------------------------
// Entry stubs
// ---------------------------------------------------------------------------

type Stub = unsafe extern "C" fn();

/// Stub for vectors where the CPU pushes no error code: push a dummy 0 so
/// every frame has the same layout.
#[unsafe(naked)]
unsafe extern "C" fn stub_no_error<const V: u8>() {
    naked_asm!("push 0", "push {v}", "jmp {common}", v = const V, common = sym common_entry)
}

/// Stub for vectors where the CPU already pushed an error code.
#[unsafe(naked)]
unsafe extern "C" fn stub_with_error<const V: u8>() {
    naked_asm!("push {v}", "jmp {common}", v = const V, common = sym common_entry)
}

/// Save all GPRs, make the kernel GS base active, call
/// `trap::dispatch(&TrapFrame)`, restore, `iretq`.
///
/// GS: the decision to `swapgs` is made from the GS base itself (kernel
/// per-CPU blocks live in the higher half; user code can never load a
/// higher-half GS base: no FSGSBASE, and segment loads give 32-bit bases), so
/// it is also right for an NMI/#MC that hits between a `swapgs` and the
/// following `sysretq`/`iretq`, or in the first instruction of the SYSCALL
/// entry. RBX (callee-saved, already pushed) remembers it for the way out.
/// RFLAGS is reset to 0x2 (DF and AC clear) before Rust runs.
///
/// Alignment: in 64-bit mode the CPU aligns RSP to 16 before pushing its
/// 5-qword frame; with error code + vector (7 qwords) and 15 GPRs the total is
/// 176 bytes, so RSP is 16-byte aligned at the `call` as the SysV ABI requires.
/// The target disables the red zone, and kernel code is soft-float, so no
/// SIMD state needs saving.
#[unsafe(naked)]
unsafe extern "C" fn common_entry() {
    naked_asm!(
        "push rax",
        "push rbx",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push rbp",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "xor ebx, ebx",
        "mov ecx, {gs_base}",
        "rdmsr",
        "test edx, edx",
        "js 2f",
        "swapgs",
        "mov ebx, 1",
        "2:",
        "push 2",
        "popfq",
        "mov rdi, rsp",
        "call {dispatch}",
        "test ebx, ebx",
        "jz 3f",
        "swapgs",
        "3:",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rbp",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rbx",
        "pop rax",
        "add rsp, 16",
        "iretq",
        dispatch = sym trap::dispatch,
        gs_base = const crate::cpu::MSR_GS_BASE,
    )
}

const fn stub<const V: u8>() -> Stub {
    if has_error_code(V) { stub_with_error::<V> } else { stub_no_error::<V> }
}

macro_rules! stub_row {
    ($row:literal) => {
        [
            stub::<{ $row * 16 }>(),
            stub::<{ $row * 16 + 1 }>(),
            stub::<{ $row * 16 + 2 }>(),
            stub::<{ $row * 16 + 3 }>(),
            stub::<{ $row * 16 + 4 }>(),
            stub::<{ $row * 16 + 5 }>(),
            stub::<{ $row * 16 + 6 }>(),
            stub::<{ $row * 16 + 7 }>(),
            stub::<{ $row * 16 + 8 }>(),
            stub::<{ $row * 16 + 9 }>(),
            stub::<{ $row * 16 + 10 }>(),
            stub::<{ $row * 16 + 11 }>(),
            stub::<{ $row * 16 + 12 }>(),
            stub::<{ $row * 16 + 13 }>(),
            stub::<{ $row * 16 + 14 }>(),
            stub::<{ $row * 16 + 15 }>(),
        ]
    };
}

/// Entry stub for every vector, indexed `[v / 16][v % 16]`.
static STUBS: [[Stub; 16]; 16] = [
    stub_row!(0),
    stub_row!(1),
    stub_row!(2),
    stub_row!(3),
    stub_row!(4),
    stub_row!(5),
    stub_row!(6),
    stub_row!(7),
    stub_row!(8),
    stub_row!(9),
    stub_row!(10),
    stub_row!(11),
    stub_row!(12),
    stub_row!(13),
    stub_row!(14),
    stub_row!(15),
];

fn stub_address(vector: u8) -> u64 {
    STUBS[usize::from(vector / 16)][usize::from(vector % 16)] as usize as u64
}

#[cfg(target_os = "none")]
static IDT: crate::sync::InitOnce<Idt> = crate::sync::InitOnce::new(Idt([Gate::MISSING; IDT_ENTRIES]));

/// Build the shared IDT and load it on the BSP. Requires the GDT (kernel CS)
/// and TSS (ISTs) loaded.
#[cfg(target_os = "none")]
pub(crate) fn init() {
    IDT.init(|idt| *idt = Idt::build(stub_address)).expect("IDT initialised twice");
    load();
}

/// Load the (shared, immutable) IDT on the current CPU.
#[cfg(target_os = "none")]
pub(crate) fn load() {
    use crate::cpu::DescriptorTablePointer;
    use core::mem::size_of;

    let idt = IDT.get().expect("IDT not built");
    let idtr = DescriptorTablePointer { limit: (size_of::<Idt>() - 1) as u16, base: idt as *const Idt as u64 };
    // SAFETY: IDTR points at a 'static, immutable IDT whose every gate targets a
    // valid entry stub on the loaded kernel code selector, with IST indices
    // backed by the loaded TSS.
    unsafe { core::arch::asm!("lidt [{}]", in(reg) &raw const idtr, options(readonly, nostack, preserves_flags)) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn gate_is_16_bytes() {
        assert_eq!(size_of::<Gate>(), 16);
        assert_eq!(size_of::<Idt>(), 4096);
        assert_eq!(core::mem::align_of::<Idt>(), 16);
    }

    #[test]
    fn gate_bit_packing() {
        let h = 0xFFFF_FFFF_8012_3456u64;
        let g = Gate::kernel(h, 1);
        // Reinterpret as raw bytes to check the architectural layout.
        let raw: [u8; 16] = unsafe_free_bytes(&g);
        assert_eq!(u16::from_le_bytes([raw[0], raw[1]]), 0x3456, "offset[15:0]");
        assert_eq!(u16::from_le_bytes([raw[2], raw[3]]), 0x08, "selector");
        assert_eq!(raw[4], 1, "IST");
        assert_eq!(raw[5], 0x8E, "present, DPL0, 64-bit interrupt gate");
        assert_eq!(u16::from_le_bytes([raw[6], raw[7]]), 0x8012, "offset[31:16]");
        assert_eq!(u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]), 0xFFFF_FFFF, "offset[63:32]");
        assert_eq!(&raw[12..], &[0; 4], "reserved");
        assert_eq!(g.handler(), h);

        let user_trap = Gate::new(h, 0x08, 0, 3, TRAP_GATE);
        assert_eq!(user_trap.attributes(), 0xEF);
    }

    /// Byte view without `unsafe`: re-encode the fields in declaration order.
    fn unsafe_free_bytes(g: &Gate) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..2].copy_from_slice(&g.offset_low.to_le_bytes());
        b[2..4].copy_from_slice(&g.selector.to_le_bytes());
        b[4] = g.ist;
        b[5] = g.attributes;
        b[6..8].copy_from_slice(&g.offset_mid.to_le_bytes());
        b[8..12].copy_from_slice(&g.offset_high.to_le_bytes());
        b[12..16].copy_from_slice(&g.reserved.to_le_bytes());
        assert_eq!(core::mem::offset_of!(Gate, offset_low), 0);
        assert_eq!(core::mem::offset_of!(Gate, selector), 2);
        assert_eq!(core::mem::offset_of!(Gate, ist), 4);
        assert_eq!(core::mem::offset_of!(Gate, attributes), 5);
        assert_eq!(core::mem::offset_of!(Gate, offset_mid), 6);
        assert_eq!(core::mem::offset_of!(Gate, offset_high), 8);
        assert_eq!(core::mem::offset_of!(Gate, reserved), 12);
        b
    }

    #[test]
    fn idt_covers_all_vectors_with_ist_for_df_nmi_mc() {
        let idt = Idt::build(|v| 0xFFFF_FFFF_8000_0000 + u64::from(v) * 0x10);
        for (v, g) in idt.0.iter().enumerate() {
            let expect_attr = if v == 3 || v == 0x80 { 0xEE } else { 0x8E };
            assert_eq!(g.attributes(), expect_attr, "vector {v} present interrupt gate (DPL 3 for #BP and 0x80 only)");
            assert_eq!(g.selector(), gdt::selector::KERNEL_CODE);
            assert_eq!(g.handler(), 0xFFFF_FFFF_8000_0000 + v as u64 * 0x10);
            let expect_ist = match v {
                8 => 1,
                2 => 2,
                18 => 3,
                _ => 0,
            };
            assert_eq!(g.ist(), expect_ist, "vector {v}");
        }
    }

    #[test]
    fn every_vector_has_a_distinct_stub() {
        let mut addrs: Vec<u64> = (0..=255u8).map(stub_address).collect();
        addrs.sort_unstable();
        addrs.dedup();
        assert_eq!(addrs.len(), 256);
    }
}
