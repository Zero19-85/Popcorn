//! Deliberate CPU exceptions for boot-time self-tests (feature `selftest`).
//! Never enabled in normal builds.
//!
//! The fatal triggers are sound as safe functions: they never return. The
//! kernel's handler halts, and if a handler ever returned from these
//! non-resumable vectors the frame's dispatcher would halt instead.

use core::arch::{asm, naked_asm};

use crate::{cpu, port, stack};

/// Lives in `.rodata`; the W^X self-test tries to write it.
static RODATA_TARGET: u64 = 0x0bad_c0de;

/// Sentinel loaded into GPR number `n` (hardware encoding: rax=0, rcx=1,
/// rdx=2, rbx=3, rbp=5, rsi=6, rdi=7, r8..r15=8..15) before a fault, so the
/// register dump can be checked exactly.
pub const fn sentinel(n: u64) -> u64 {
    0x5ca1_ab1e_0000_0000 | n
}

/// Exit QEMU via the `isa-debug-exit` device at port 0xF4.
/// QEMU's exit status becomes `(code << 1) | 1`.
pub fn qemu_exit(code: u8) -> ! {
    // SAFETY: selftest builds are only run under QEMU with
    // `-device isa-debug-exit,iobase=0xf4,iosize=0x04`; writing it terminates
    // the VM. On anything else port 0xF4 is unassigned and the write is ignored.
    unsafe { port::outb(0xF4, code) };
    cpu::halt_forever()
}

/// `ud2` with every GPR (except RSP) set to [`sentinel`].
pub fn invalid_opcode() -> ! {
    // SAFETY: never returns (`ud2` -> #UD -> handler halts), so clobbering
    // every register, including the ones LLVM reserves, is unobservable.
    unsafe {
        asm!(
            "mov rax, {s0}", "mov rcx, {s1}", "mov rdx, {s2}", "mov rbx, {s3}",
            "mov rbp, {s5}", "mov rsi, {s6}", "mov rdi, {s7}",
            "mov r8, {s8}", "mov r9, {s9}", "mov r10, {s10}", "mov r11, {s11}",
            "mov r12, {s12}", "mov r13, {s13}", "mov r14, {s14}", "mov r15, {s15}",
            "ud2",
            s0 = const sentinel(0), s1 = const sentinel(1), s2 = const sentinel(2), s3 = const sentinel(3),
            s5 = const sentinel(5), s6 = const sentinel(6), s7 = const sentinel(7),
            s8 = const sentinel(8), s9 = const sentinel(9), s10 = const sentinel(10), s11 = const sentinel(11),
            s12 = const sentinel(12), s13 = const sentinel(13), s14 = const sentinel(14), s15 = const sentinel(15),
            options(noreturn, nostack),
        )
    }
}

/// `int3`, which the kernel resumes from. Returns `true` if every GPR that can
/// be an asm operand came back unchanged, proving the stubs save and restore
/// the full register file across a real trap round trip.
pub fn breakpoint_round_trip() -> bool {
    let mut r = [0u64; 16];
    for (n, v) in r.iter_mut().enumerate() {
        *v = sentinel(n as u64);
    }
    let (mut a, mut c, mut d, mut si, mut di) = (r[0], r[1], r[2], r[6], r[7]);
    let (mut r8, mut r9, mut r10, mut r11) = (r[8], r[9], r[10], r[11]);
    let (mut r12, mut r13, mut r14, mut r15) = (r[12], r[13], r[14], r[15]);
    // SAFETY: `int3` raises #BP; the handler returns and the stub restores all
    // registers before `iretq`. Every register the asm could observe changing
    // is declared `inout`, so even a buggy stub cannot violate Rust's model.
    unsafe {
        asm!(
            "int3",
            inout("rax") a, inout("rcx") c, inout("rdx") d, inout("rsi") si, inout("rdi") di,
            inout("r8") r8, inout("r9") r9, inout("r10") r10, inout("r11") r11,
            inout("r12") r12, inout("r13") r13, inout("r14") r14, inout("r15") r15,
        )
    }
    [a, c, d, si, di, r8, r9, r10, r11, r12, r13, r14, r15]
        == [r[0], r[1], r[2], r[6], r[7], r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]]
}

/// Read the (unmapped) boot-stack guard page -> #PF with CR2 = that address.
pub fn page_fault() -> ! {
    // SAFETY: never returns: the load faults (guard page is not present) and
    // the #PF handler halts. Nothing is read into Rust-visible state.
    unsafe {
        asm!("mov rax, qword ptr [{a}]", "ud2", a = in(reg) stack::boot_stack_guard(), options(noreturn, nostack))
    }
}

/// Load through a non-canonical address -> #GP(0).
pub fn general_protection() -> ! {
    // SAFETY: never returns: non-canonical access raises #GP before any memory
    // is touched, and the handler halts.
    unsafe { asm!("mov rax, 0x8000000000000000", "mov rax, qword ptr [rax]", "ud2", options(noreturn, nostack)) }
}

/// `div` by zero -> #DE.
pub fn divide_error() -> ! {
    // SAFETY: never returns: the division raises #DE and the handler halts.
    unsafe { asm!("xor edx, edx", "mov eax, 1", "xor ecx, ecx", "div ecx", "ud2", options(noreturn, nostack)) }
}

/// Write to a `.rodata` word -> #PF (write, protection) when W^X and CR0.WP
/// are enforced. `announce` receives the target address first.
pub fn write_rodata(announce: fn(u64)) -> ! {
    let target = &raw const RODATA_TARGET as u64;
    announce(target);
    // SAFETY: never returns: with Popcorn's tables the store faults before
    // modifying anything and the #PF handler halts. (If W^X were broken the
    // store would land and `ud2` would stop the CPU immediately, which the
    // self-test reports as a failure.)
    unsafe { asm!("mov qword ptr [{t}], 1", "ud2", t = in(reg) target, options(noreturn, nostack)) }
}

/// Jump into a `ret` placed on the stack -> #PF (instruction fetch,
/// protection) when the stack is NX. `announce` receives the address first.
pub fn execute_stack(announce: fn(u64)) -> ! {
    let code = core::hint::black_box([0xC3u8; 16]); // ret
    let target = code.as_ptr() as u64;
    announce(target);
    // SAFETY: never returns: fetching from an NX page faults and the handler
    // halts. If NX were broken, `ret` returns to `ud2` and the CPU stops.
    unsafe { asm!("call {t}", "ud2", t = in(reg) target, options(noreturn)) }
}

/// Load from `va` and stop: used to prove an unmapped page faults.
pub fn read_and_halt(va: u64) -> ! {
    // SAFETY: never returns: either the load faults (expected) and the handler
    // halts, or it succeeds into a discarded register and `ud2` stops the CPU.
    unsafe { asm!("mov rax, qword ptr [{a}]", "ud2", a = in(reg) va, options(noreturn, nostack)) }
}

/// Call `f` with [`sentinel`]` ^ salt` in every callee-saved GPR (rbx, rbp,
/// r12-r15) and check them afterwards. `f` may context-switch: this proves
/// the switch path restores *this* context's registers (give each context a
/// different `salt`, so another context's values cannot pass for ours).
/// Returns `true` if all came back intact.
pub fn callee_saved_round_trip(f: extern "C" fn(), salt: u64) -> bool {
    // SAFETY: `check_callee_saved` saves and restores every callee-saved
    // register it overwrites, keeps the stack aligned for the call, and
    // returns per the C ABI; `f` is a valid `extern "C" fn()`.
    unsafe { check_callee_saved(f, salt) == 0 }
}

/// Returns the OR of (expected XOR value) over the six registers: 0 = intact.
///
/// # Safety
/// `f` must be a valid function following the C ABI.
#[unsafe(naked)]
unsafe extern "C" fn check_callee_saved(f: extern "C" fn(), salt: u64) -> u64 {
    naked_asm!(
        "push rbp", "push rbx", "push r12", "push r13", "push r14", "push r15",
        "sub rsp, 8",
        "mov [rsp], rsi",
        "mov rax, rdi",
        "mov rbx, {s3}", "xor rbx, rsi",
        "mov rbp, {s5}", "xor rbp, rsi",
        "mov r12, {s12}", "xor r12, rsi",
        "mov r13, {s13}", "xor r13, rsi",
        "mov r14, {s14}", "xor r14, rsi",
        "mov r15, {s15}", "xor r15, rsi",
        "call rax",
        "mov rdx, [rsp]",
        "xor eax, eax",
        "mov rcx, {s3}", "xor rcx, rdx", "xor rcx, rbx", "or rax, rcx",
        "mov rcx, {s5}", "xor rcx, rdx", "xor rcx, rbp", "or rax, rcx",
        "mov rcx, {s12}", "xor rcx, rdx", "xor rcx, r12", "or rax, rcx",
        "mov rcx, {s13}", "xor rcx, rdx", "xor rcx, r13", "or rax, rcx",
        "mov rcx, {s14}", "xor rcx, rdx", "xor rcx, r14", "or rax, rcx",
        "mov rcx, {s15}", "xor rcx, rdx", "xor rcx, r15", "or rax, rcx",
        "add rsp, 8",
        "pop r15", "pop r14", "pop r13", "pop r12", "pop rbx", "pop rbp",
        "ret",
        s3 = const sentinel(3), s5 = const sentinel(5),
        s12 = const sentinel(12), s13 = const sentinel(13), s14 = const sentinel(14), s15 = const sentinel(15),
    )
}
