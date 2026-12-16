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
    // SAFETY: never returns: with Aetherion's tables the store faults before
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

// ---------------------------------------------------------------------------
// Ring-3 test program
// ---------------------------------------------------------------------------

/// Modes of the Ring-3 test program (passed in RDI; see [`user_test_program`]).
pub mod user_mode {
    /// RSI = n: `n` echo syscalls (nr 1, expects arg + 1), with sentinels in
    /// every other register checked afterwards; also loads a null GS selector
    /// and checks that an unknown syscall returns -38. Exits (0, n).
    pub const ECHO: u64 = 0;
    /// RSI = SQ ring, RDX = CQ ring, R10 = n, R8 = SQ capacity, R9 = CQ
    /// capacity: submit `n` ADD SQEs (4 words: op 1, user_data i, i, 1000)
    /// through a shared-memory SPSC ring, ring the doorbell (nr 2), reap the
    /// CQEs (user_data, result) in order. Exits (0, sum of results, doorbells).
    pub const RING: u64 = 1;
    /// Read the address in RSI (a kernel address: must fault).
    pub const READ_KERNEL: u64 = 2;
    /// Execute `cli` (privileged: must fault).
    pub const PRIVILEGED: u64 = 3;
    /// Write to its own (read-only) code page (must fault).
    pub const WRITE_CODE: u64 = 4;
    /// Spin forever counting in RBX (only the timer gets it out).
    pub const SPIN: u64 = 5;
    /// Jump onto its (no-execute) stack (must fault).
    pub const EXEC_STACK: u64 = 6;
    /// Resume hygiene: a `REWRITE` syscall (the kernel sets RCX = sentinel 1,
    /// R11 = sentinel 11 and CF in RFLAGS) must come back with exactly those
    /// registers and CF set (IRETQ); then a plain echo must come back with
    /// RCX = the address after its `syscall` and R11 = RFLAGS (SYSRETQ); SS
    /// reads 0x1b both times. Exits (0, 2) or (6 + failed step, step).
    pub const RESUME: u64 = 7;
    /// `sgdt` onto its stack: with UMIP it must fault (#GP(0)); without it
    /// exits (0, GDT base, GDT limit).
    pub const SGDT: u64 = 8;
}

/// Syscall numbers used by the test program.
pub mod user_sys {
    /// exit(status, value, extra).
    pub const EXIT: u64 = 0;
    /// echo(x) -> x + 1.
    pub const ECHO: u64 = 1;
    /// ring doorbell -> entries processed (negative = error).
    pub const RING_ENTER: u64 = 2;
    /// -> 0, with RCX, R11 and RFLAGS.CF rewritten (see `user_mode::RESUME`).
    pub const REWRITE: u64 = 3;
}

core::arch::global_asm!(
    ".pushsection .rodata.aetherion_user_test, \"a\"",
    ".balign 16",
    ".global __aetherion_user_test_start",
    ".hidden __aetherion_user_test_start",
    "__aetherion_user_test_start:",
    "cmp rdi, 0", "je 10f",
    "cmp rdi, 1", "je 20f",
    "cmp rdi, 2", "je 30f",
    "cmp rdi, 3", "je 40f",
    "cmp rdi, 4", "je 50f",
    "cmp rdi, 5", "je 60f",
    "cmp rdi, 6", "je 70f",
    "cmp rdi, 7", "je 80f",
    "cmp rdi, 8", "je 90f",
    "mov edi, 0xdead",
    "jmp 99f",
    // ---- echo ----
    "10:",
    "xor eax, eax",
    "mov gs, ax",
    "mov r15, rsi",
    "xor r14d, r14d",
    "mov rbx, {s3}", "mov rbp, {s5}", "mov r12, {s12}", "mov r13, {s13}",
    "mov rdx, {s2}", "mov r8, {s8}", "mov r9, {s9}", "mov r10, {s10}", "mov rsi, {s6}",
    "11:",
    "cmp r14, r15",
    "jae 12f",
    "mov eax, 1",
    "mov rdi, r14",
    "syscall",
    "lea rcx, [r14 + 1]",
    "cmp rax, rcx",
    "jne 18f",
    "inc r14",
    "jmp 11b",
    "12:",
    "mov rcx, {s3}", "cmp rbx, rcx", "jne 18f",
    "mov rcx, {s5}", "cmp rbp, rcx", "jne 18f",
    "mov rcx, {s12}", "cmp r12, rcx", "jne 18f",
    "mov rcx, {s13}", "cmp r13, rcx", "jne 18f",
    "mov rcx, {s2}", "cmp rdx, rcx", "jne 18f",
    "mov rcx, {s8}", "cmp r8, rcx", "jne 18f",
    "mov rcx, {s9}", "cmp r9, rcx", "jne 18f",
    "mov rcx, {s10}", "cmp r10, rcx", "jne 18f",
    "mov rcx, {s6}", "cmp rsi, rcx", "jne 18f",
    "mov eax, 0x7777",
    "syscall",
    "cmp rax, -38",
    "jne 18f",
    "xor edi, edi",
    "mov rsi, r14",
    "jmp 99f",
    "18:",
    "mov edi, 1",
    "mov rsi, r14",
    "jmp 99f",
    // ---- ring ----
    "20:",
    "mov r12, rsi",
    "mov r13, rdx",
    "mov r14, r10",
    "mov rbx, r8",
    "dec rbx",
    "dec r9",
    "xor r15d, r15d",
    "xor ebp, ebp",
    "xor r8d, r8d",
    "xor r10d, r10d",
    "21:",
    "cmp r15, r14",
    "jae 24f",
    "mov rax, [r12 + 64]",
    "mov rcx, r15",
    "sub rcx, rax",
    "cmp rcx, rbx",
    "ja 24f",
    "mov rcx, r15",
    "and rcx, rbx",
    "shl rcx, 5",
    "lea rcx, [r12 + rcx + 128]",
    "mov qword ptr [rcx], 1",
    "mov [rcx + 8], r15",
    "mov [rcx + 16], r15",
    "mov qword ptr [rcx + 24], 1000",
    "inc r15",
    "mov [r12], r15",
    "jmp 21b",
    "24:",
    "mov eax, 2",
    "inc r10",
    "syscall",
    "test rax, rax",
    "js 28f",
    "25:",
    "mov rax, [r13]",
    "cmp rbp, rax",
    "je 26f",
    "mov rcx, rbp",
    "and rcx, r9",
    "shl rcx, 4",
    "lea rcx, [r13 + rcx + 128]",
    "mov rax, [rcx]",
    "cmp rax, rbp",
    "jne 28f",
    "add r8, [rcx + 8]",
    "inc rbp",
    "mov [r13 + 64], rbp",
    "jmp 25b",
    "26:",
    "cmp rbp, r14",
    "jb 21b",
    "xor edi, edi",
    "mov rsi, r8",
    "mov rdx, r10",
    "jmp 99f",
    "28:",
    "mov edi, 2",
    "mov rsi, rbp",
    "jmp 99f",
    // ---- faults ----
    "30:",
    "mov rax, [rsi]",
    "mov edi, 3",
    "jmp 99f",
    "40:",
    "cli",
    "mov edi, 4",
    "jmp 99f",
    "50:",
    "lea rax, [rip + 50b]",
    "mov qword ptr [rax], rax",
    "mov edi, 5",
    "jmp 99f",
    "60:",
    "xor ebx, ebx",
    "61:",
    "inc rbx",
    "jmp 61b",
    "70:",
    "mov rax, rsp",
    "sub rax, 64",
    "jmp rax",
    // ---- resume hygiene ----
    "80:",
    "mov esi, 1",
    "mov eax, 3",
    "clc",
    "syscall",
    "jnc 88f",
    "mov rdx, {s1}", "cmp rcx, rdx", "jne 88f",
    "mov rdx, {s11}", "cmp r11, rdx", "jne 88f",
    "mov edx, ss", "cmp edx, 0x1b", "jne 88f",
    "mov esi, 2",
    "mov eax, 1",
    "xor edi, edi",
    "syscall",
    "81:",
    "pushfq",
    "pop rdx",
    "cmp r11, rdx", "jne 88f",
    "lea rdx, [rip + 81b]", "cmp rcx, rdx", "jne 88f",
    "cmp rax, 1", "jne 88f",
    "mov edx, ss", "cmp edx, 0x1b", "jne 88f",
    "xor edi, edi",
    "jmp 99f",
    "88:",
    "lea edi, [rsi + 6]",
    "jmp 99f",
    // ---- sgdt (UMIP) ----
    "90:",
    "sub rsp, 16",
    "sgdt [rsp]",
    "movzx edx, word ptr [rsp]",
    "mov rsi, [rsp + 2]",
    "add rsp, 16",
    "xor edi, edi",
    "jmp 99f",
    // ---- exit(rdi, rsi, rdx) ----
    "99:",
    "xor eax, eax",
    "syscall",
    "ud2",
    ".global __aetherion_user_test_end",
    ".hidden __aetherion_user_test_end",
    "__aetherion_user_test_end:",
    ".popsection",
    s1 = const sentinel(1), s2 = const sentinel(2), s3 = const sentinel(3), s5 = const sentinel(5),
    s6 = const sentinel(6), s8 = const sentinel(8), s9 = const sentinel(9), s10 = const sentinel(10),
    s11 = const sentinel(11), s12 = const sentinel(12), s13 = const sentinel(13),
);

unsafe extern "C" {
    static __aetherion_user_test_start: u8;
    static __aetherion_user_test_end: u8;
}

/// Machine code of the position-independent Ring-3 test program (entry at
/// offset 0; mode in RDI, see [`user_mode`]). Plain bytes in `.rodata`:
/// the kernel copies them into a user page.
pub fn user_test_program() -> &'static [u8] {
    let start = &raw const __aetherion_user_test_start;
    let end = &raw const __aetherion_user_test_end;
    // SAFETY: both symbols delimit the bytes emitted by the `global_asm!`
    // above, in this order, in the kernel's read-only data, which is mapped
    // for the kernel's whole lifetime and never written.
    unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
}
