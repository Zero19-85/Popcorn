//! CPU exceptions and interrupts: register frame, exception metadata, and the
//! safe handler hook.
//!
//! Flow: IDT gate -> per-vector stub (pushes error code / vector) -> common
//! stub (saves all GPRs) -> [`dispatch`] -> registered [`TrapHandler`].
//! Handlers receive the frame **read-only**: safe code cannot redirect RIP,
//! CS or SS on return.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::{cpu, serial};

/// Register state at the time of the trap, as laid out on the stack by the
/// entry stubs and the CPU (lowest address first).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
#[allow(missing_docs)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    /// Vector number (pushed by the stub).
    pub vector: u64,
    /// CPU error code, or 0 for vectors without one.
    pub error_code: u64,
    // ---- pushed by the CPU (InterruptStackFrame) ----
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

/// Number of general-purpose registers saved by the common stub.
pub const SAVED_GPRS: usize = 15;

impl TrapFrame {
    /// General-purpose registers in conventional order, with names.
    pub fn gprs(&self) -> [(&'static str, u64); SAVED_GPRS] {
        [
            ("rax", self.rax),
            ("rbx", self.rbx),
            ("rcx", self.rcx),
            ("rdx", self.rdx),
            ("rsi", self.rsi),
            ("rdi", self.rdi),
            ("rbp", self.rbp),
            ("r8", self.r8),
            ("r9", self.r9),
            ("r10", self.r10),
            ("r11", self.r11),
            ("r12", self.r12),
            ("r13", self.r13),
            ("r14", self.r14),
            ("r15", self.r15),
        ]
    }
}

/// Control-register context captured on entry, before anything can fault again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrapContext {
    /// CR2 (page-fault linear address; meaningful for #PF and #DF-after-#PF).
    pub cr2: u64,
    /// CR3 (active page-table root).
    pub cr3: u64,
}

/// Architectural exception classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExceptionKind {
    /// Reported before the faulting instruction; RIP points at it.
    Fault,
    /// Reported after the instruction; RIP points past it.
    Trap,
    /// Not reliably restartable.
    Abort,
    /// External interrupt (NMI).
    Interrupt,
    /// Reserved vector.
    Reserved,
}

/// Static description of an exception vector (0..32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExceptionInfo {
    /// Short mnemonic, e.g. `"#PF"`.
    pub mnemonic: &'static str,
    /// Descriptive name.
    pub name: &'static str,
    /// Class.
    pub kind: ExceptionKind,
}

const fn ex(mnemonic: &'static str, name: &'static str, kind: ExceptionKind) -> ExceptionInfo {
    ExceptionInfo { mnemonic, name, kind }
}

use ExceptionKind::{Abort, Fault, Interrupt, Reserved, Trap};

/// Vectors 0..32 as defined by the Intel SDM / AMD APM.
pub const EXCEPTIONS: [ExceptionInfo; 32] = [
    ex("#DE", "Divide Error", Fault),
    ex("#DB", "Debug", Trap),
    ex("NMI", "Non-Maskable Interrupt", Interrupt),
    ex("#BP", "Breakpoint", Trap),
    ex("#OF", "Overflow", Trap),
    ex("#BR", "Bound Range Exceeded", Fault),
    ex("#UD", "Invalid Opcode", Fault),
    ex("#NM", "Device Not Available", Fault),
    ex("#DF", "Double Fault", Abort),
    ex("#CSO", "Coprocessor Segment Overrun", Reserved),
    ex("#TS", "Invalid TSS", Fault),
    ex("#NP", "Segment Not Present", Fault),
    ex("#SS", "Stack-Segment Fault", Fault),
    ex("#GP", "General Protection", Fault),
    ex("#PF", "Page Fault", Fault),
    ex("#15", "Reserved", Reserved),
    ex("#MF", "x87 Floating-Point", Fault),
    ex("#AC", "Alignment Check", Fault),
    ex("#MC", "Machine Check", Abort),
    ex("#XM", "SIMD Floating-Point", Fault),
    ex("#VE", "Virtualization", Fault),
    ex("#CP", "Control Protection", Fault),
    ex("#22", "Reserved", Reserved),
    ex("#23", "Reserved", Reserved),
    ex("#24", "Reserved", Reserved),
    ex("#25", "Reserved", Reserved),
    ex("#26", "Reserved", Reserved),
    ex("#27", "Reserved", Reserved),
    ex("#HV", "Hypervisor Injection", Fault),
    ex("#VC", "VMM Communication", Fault),
    ex("#SX", "Security", Fault),
    ex("#31", "Reserved", Reserved),
];

/// Metadata for an exception vector (`None` for 32..=255).
pub fn exception_info(vector: u64) -> Option<&'static ExceptionInfo> {
    EXCEPTIONS.get(usize::try_from(vector).ok()?)
}

/// Whether the CPU pushes an error code for `vector`.
pub const fn has_error_code(vector: u8) -> bool {
    matches!(vector, 8 | 10..=14 | 17 | 21 | 29 | 30)
}

/// Whether returning from a handler for `vector` resumes sensibly in Phase 1.3
/// (traps, NMI and external interrupts). Faults/aborts would re-execute the
/// faulting instruction forever, so the frame halts if a handler returns.
pub const fn is_resumable(vector: u8) -> bool {
    matches!(vector, 1..=4) || vector >= 32
}

/// Decoded #PF error code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageFaultError(pub u64);

impl PageFaultError {
    /// Protection violation (vs. not-present page).
    pub fn protection(self) -> bool {
        self.0 & 1 != 0
    }
    /// Write access (vs. read).
    pub fn write(self) -> bool {
        self.0 & 2 != 0
    }
    /// Access from CPL 3.
    pub fn user(self) -> bool {
        self.0 & 4 != 0
    }
    /// Reserved bit set in a paging entry.
    pub fn reserved_bit(self) -> bool {
        self.0 & 8 != 0
    }
    /// Instruction fetch.
    pub fn instruction_fetch(self) -> bool {
        self.0 & 16 != 0
    }
    /// Protection-key violation.
    pub fn protection_key(self) -> bool {
        self.0 & 32 != 0
    }
    /// Shadow-stack access.
    pub fn shadow_stack(self) -> bool {
        self.0 & 64 != 0
    }
}

impl fmt::Display for PageFaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let access = if self.instruction_fetch() {
            "fetch"
        } else if self.write() {
            "write"
        } else {
            "read"
        };
        let cause = if self.protection() { "protection" } else { "not-present" };
        let mode = if self.user() { "user" } else { "supervisor" };
        write!(f, "{access}, {cause}, {mode}")?;
        for (set, name) in [
            (self.reserved_bit(), "reserved-bit"),
            (self.protection_key(), "pkey"),
            (self.shadow_stack(), "shadow-stack"),
        ] {
            if set {
                write!(f, ", {name}")?;
            }
        }
        Ok(())
    }
}

/// Decoded selector error code (#TS, #NP, #SS, #GP).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectorError(pub u64);

impl fmt::Display for SelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == 0 {
            return f.write_str("no selector");
        }
        let table = match (self.0 >> 1) & 3 {
            0 => "GDT",
            2 => "LDT",
            _ => "IDT",
        };
        let ext = if self.0 & 1 != 0 { ", external" } else { "" };
        write!(f, "{table} index {}{ext}", (self.0 & 0xFFFF) >> 3)
    }
}

/// A kernel trap handler. Return to resume (only honoured for resumable
/// vectors, see [`is_resumable`]); diverge to stop.
pub type TrapHandler = fn(&TrapFrame, &TrapContext);

static HANDLER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Install the kernel's trap handler (replacing any previous one).
pub fn set_handler(handler: TrapHandler) {
    HANDLER.store(handler as *mut (), Ordering::Release);
}

fn handler() -> Option<TrapHandler> {
    let p = HANDLER.load(Ordering::Acquire);
    if p.is_null() {
        return None;
    }
    // SAFETY: the only non-null values ever stored are `TrapHandler` function
    // pointers (see `set_handler`); fn pointers and `*mut ()` have the same size.
    Some(unsafe { core::mem::transmute::<*mut (), TrapHandler>(p) })
}

/// Last-resort handler used before the kernel registers one: serial only.
fn fallback(frame: &TrapFrame, ctx: &TrapContext) {
    let name = exception_info(frame.vector).map_or("interrupt", |e| e.mnemonic);
    let _ = write!(
        serial::Writer,
        "\naetherion-frame: unhandled {name} (vector {}) err={:#x} rip={:#x} rsp={:#x} cr2={:#x}\n",
        frame.vector,
        frame.error_code,
        frame.rip,
        frame.rsp,
        ctx.cr2
    );
    cpu::halt_forever();
}

/// Rust side of the common entry stub.
pub(crate) extern "C" fn dispatch(frame: &TrapFrame) {
    let from_user = frame.cs & 3 == 3;
    // External interrupts and IPIs (never exceptions: devices and IPIs can
    // only target allocated vectors >= 0x40 or frame vectors).
    if frame.vector >= 32 {
        let vector = frame.vector as u8;
        // `int $0x80` from Ring 3 (the i386 system-call gate): no device can
        // raise vector 0x80 (`irq::alloc_vector` never hands it out), so it
        // is a system call, not an interrupt to acknowledge.
        if from_user && vector == crate::irq::SYSCALL_VECTOR {
            crate::user::exit_from_trap(frame, 0, crate::user::TrapExit::Int80);
        }
        crate::irq::dispatch(vector);
        // The timer and the wake-up IPI (a reschedule request, see
        // `smp::kick`) preempt Ring 3: hand control back to the kernel.
        if from_user && (vector == crate::irq::TIMER_VECTOR || vector == crate::irq::WAKE_VECTOR) {
            crate::user::exit_from_trap(frame, 0, crate::user::TrapExit::Interrupted);
        }
        return;
    }
    // Capture CR2 first: any nested #PF would overwrite it.
    let ctx = TrapContext { cr2: cpu::read_cr2(), cr3: cpu::read_cr3() };
    // Exceptions raised by user code become an exit of `user::run`, never a
    // kernel fault. NMI, #DF and #MC are machine events, not user faults.
    if from_user && !matches!(frame.vector, 2 | 8 | 18) {
        crate::user::exit_from_trap(frame, ctx.cr2, crate::user::TrapExit::Fault);
    }
    match handler() {
        Some(h) => h(frame, &ctx),
        None => fallback(frame, &ctx),
    }
    let vector = frame.vector as u8;
    if !is_resumable(vector) {
        let _ = write!(
            serial::Writer,
            "\naetherion-frame: handler returned from non-resumable vector {vector} (rip={:#x}); halting\n",
            frame.rip
        );
        cpu::halt_forever();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn trap_frame_layout_matches_stub_push_order() {
        assert_eq!(size_of::<TrapFrame>(), (SAVED_GPRS + 2 + 5) * 8);
        assert_eq!(offset_of!(TrapFrame, r15), 0, "last GPR pushed sits at the lowest address");
        assert_eq!(offset_of!(TrapFrame, rax), 14 * 8);
        assert_eq!(offset_of!(TrapFrame, vector), 15 * 8);
        assert_eq!(offset_of!(TrapFrame, error_code), 16 * 8);
        assert_eq!(offset_of!(TrapFrame, rip), 17 * 8);
        assert_eq!(offset_of!(TrapFrame, ss), 21 * 8);
        // The common stub calls Rust with RSP = &TrapFrame; the CPU 16-byte
        // aligns RSP before pushing, so the frame must be a multiple of 16.
        assert_eq!(size_of::<TrapFrame>() % 16, 0);
    }

    #[test]
    fn error_code_vectors() {
        let with: Vec<u8> = (0..=255u8).filter(|&v| has_error_code(v)).collect();
        assert_eq!(with, [8, 10, 11, 12, 13, 14, 17, 21, 29, 30]);
    }

    #[test]
    fn exception_table() {
        assert_eq!(EXCEPTIONS[6].mnemonic, "#UD");
        assert_eq!(EXCEPTIONS[8].kind, ExceptionKind::Abort);
        assert_eq!(EXCEPTIONS[14].name, "Page Fault");
        assert_eq!(EXCEPTIONS[18].mnemonic, "#MC");
        assert!(exception_info(32).is_none());
        assert!(is_resumable(3) && !is_resumable(14) && !is_resumable(8) && is_resumable(200));
    }

    #[test]
    fn decoders() {
        assert_eq!(std::format!("{}", PageFaultError(0b10)), "write, not-present, supervisor");
        assert_eq!(std::format!("{}", PageFaultError(0b10101)), "fetch, protection, user");
        assert_eq!(std::format!("{}", SelectorError(0)), "no selector");
        assert_eq!(std::format!("{}", SelectorError(0x28)), "GDT index 5");
        assert_eq!(std::format!("{}", SelectorError((14 << 3) | 2)), "IDT index 14");
    }
}
