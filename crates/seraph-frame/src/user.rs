//! Ring 3: SYSCALL/SYSRET setup and the user-mode entry/exit path.
//!
//! Model: user code runs *inside a call*. [`run`] enters Ring 3 with a
//! [`UserContext`] in an [`AddressSpace`] and returns an [`Exit`] when the
//! user code leaves it again:
//!
//! * `SYSCALL` -> [`Exit::Syscall`] (the kernel reads the arguments from the
//!   context, writes the result into `rax` and calls [`run`] again, which
//!   resumes with `SYSRET` if RCX/R11 still hold RIP/RFLAGS, see
//!   [`sysret_ok`], and with `IRETQ` otherwise);
//! * a CPU exception raised by user code -> [`Exit::Fault`] (the kernel is
//!   never harmed by what user code does: its exceptions become values);
//! * the LAPIC timer firing while user code runs -> [`Exit::Interrupted`]
//!   (preemption point; other interrupts are serviced and user code resumes).
//!
//! Mechanics: `enter_user` saves the caller's callee-saved registers on its
//! kernel stack, records that stack pointer in the per-CPU block and in
//! TSS.RSP0 (so interrupts from Ring 3 land just below the suspended
//! caller), loads the user registers and `IRETQ`s or `SYSRETQ`s. Every exit
//! path stores the user registers into the context and resumes the caller
//! from the saved stack pointer. GS: the kernel's GS base is swapped out
//! (`SWAPGS`) while Ring 3 runs; every entry swaps it back (see
//! `idt::common_entry`, which decides from the GS base itself, so NMIs
//! between `SWAPGS` and `SYSRETQ`/`IRETQ` are handled too).
//!
//! Soundness of the safe API: user code can only touch pages mapped with
//! the USER bit in its own address space (kernel pages are supervisor-only,
//! SMEP/SMAP keep the kernel off user pages); RIP/RSP are checked to be
//! canonical user addresses before entry (so `SYSRETQ`/`IRETQ` can never
//! fault in Ring 0) and RFLAGS is sanitised (IF on, IOPL 0, no NT/AC/TF/VM).
//!
//! Per-context state beyond the GPRs: the FS and GS bases (Linux TLS;
//! checked to be user addresses, loaded on every entry: user code cannot
//! change them itself because CR4.FSGSBASE stays off) and the x87/SSE state
//! (`FXSAVE64` area, restored before and saved after every Ring-3 stint; the
//! kernel itself never touches x87/SSE). The area is private to the frame
//! and starts in the architectural reset state, so `FXRSTOR64` can never
//! fault: only `FXSAVE64` of user-chosen (CPU-validated) state writes it, and
//! `signal::sigreturn` copies a user image in only after checking its MXCSR
//! against this CPU's MXCSR_MASK.
//!
//! Segments (32-bit WoW64 code, see [`crate::seg`]): a context carries its
//! CS, SS, DS, ES, FS and GS selectors and three TLS descriptors. CS is
//! `0x33` (64-bit) or `0x23` (compatibility mode, RIP below 4 GiB); every
//! other selector is checked against the descriptors the entering CPU will
//! use (its GDT TLS slots and LDT copy, written here with interrupts off)
//! before the frame loads it, so neither a segment load in Ring 0 nor the
//! `IRETQ` can fault. A selector that no longer checks out (its LDT entry
//! was cleared) is loaded as null, as Linux does; an SS or CS that does not
//! is refused ([`Refusal::BadSegment`]). DS/ES/FS/GS are what user code left
//! in them on every exit (the kernel never changes them), so a 32-bit thread
//! gets its `%fs` TEB back after every system call, interrupt and context
//! switch. Ring 3 reaches the kernel by `SYSCALL` from 64-bit code, by `int
//! $0x80` (the i386 ABI, [`SyscallAbi::Int80`]; vector 0x80 is a DPL-3 gate
//! that no device can be given), and by nothing else: a compatibility-mode
//! `SYSCALL` (AMD's `CSTAR`) is reported as the `#UD` Intel raises for it,
//! and `SYSENTER` faults (`IA32_SYSENTER_CS` = 0: `#GP`, or `#UD` on AMD).
//!
//! FS/GS bases are written to their MSRs only when they changed: each CPU
//! shadows the values it last wrote and the *token* of the context that
//! owned them ([`UserContext`]s get a fresh token whenever their bases are
//! set through [`UserContext::set_fs_base`] / [`UserContext::set_gs_base`],
//! or when cloned). Resuming the same context on the same CPU with the same
//! values skips both `WRMSR`s; any other context, or any other value, writes
//! them. A context whose FS or GS holds a non-null selector gets its base
//! from that descriptor instead (the selector is reloaded on entry and no
//! MSR is written for it). (Ring 3 can still change its own live base by
//! loading a segment selector; that only ever affects the context that did
//! it.)

use core::arch::naked_asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::cpu;
use crate::gdt::selector;
use crate::paging::{self, AddressSpace};
use crate::seg;
use crate::smp::{GS_TSS_RSP0, GS_USER_CTX, GS_USER_KRSP, GS_USER_SCRATCH};

/// IA32_STAR.
const MSR_STAR: u32 = 0xC000_0081;
/// IA32_LSTAR (64-bit SYSCALL target).
const MSR_LSTAR: u32 = 0xC000_0082;
/// IA32_CSTAR (compatibility-mode SYSCALL target, AMD: `syscall32_entry`).
const MSR_CSTAR: u32 = 0xC000_0083;
/// IA32_SYSENTER_CS / _ESP / _EIP (all 0: SYSENTER faults).
const MSR_SYSENTER_CS: u32 = 0x174;
const MSR_SYSENTER_ESP: u32 = 0x175;
const MSR_SYSENTER_EIP: u32 = 0x176;
/// IA32_FMASK (RFLAGS bits cleared on SYSCALL).
const MSR_FMASK: u32 = 0xC000_0084;
/// EFER.SCE: SYSCALL/SYSRET enable.
const EFER_SCE: u64 = 1 << 0;
/// CR4.SMEP / CR4.SMAP.
/// User-mode instruction prevention: SGDT/SIDT/SLDT/SMSW/STR fault in Ring 3.
const CR4_UMIP: u64 = 1 << 11;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
/// CR4.OSFXSR (FXSAVE/FXRSTOR + SSE) / CR4.OSXMMEXCPT (#XM for SIMD faults).
const CR4_OSFXSR: u64 = 1 << 9;
const CR4_OSXMMEXCPT: u64 = 1 << 10;
/// CR4.FSGSBASE: kept clear, so only the kernel sets FS/GS bases.
const CR4_FSGSBASE: u64 = 1 << 16;
/// CR0.MP / CR0.EM / CR0.TS.
const CR0_MP: u64 = 1 << 1;
const CR0_EM: u64 = 1 << 2;
const CR0_TS: u64 = 1 << 3;
/// IA32_FS_BASE.
const MSR_FS_BASE: u32 = 0xC000_0100;

/// RFLAGS bits.
mod flags {
    pub const CF: u64 = 1 << 0;
    pub const RESERVED1: u64 = 1 << 1;
    pub const PF: u64 = 1 << 2;
    pub const AF: u64 = 1 << 4;
    pub const ZF: u64 = 1 << 6;
    pub const SF: u64 = 1 << 7;
    pub const TF: u64 = 1 << 8;
    pub const IF: u64 = 1 << 9;
    pub const DF: u64 = 1 << 10;
    pub const OF: u64 = 1 << 11;
    pub const IOPL: u64 = 3 << 12;
    pub const NT: u64 = 1 << 14;
    pub const RF: u64 = 1 << 16;
    pub const AC: u64 = 1 << 18;
}

/// RFLAGS cleared on SYSCALL entry: interrupts stay off until the kernel
/// stack is live, and the kernel never runs with TF/DF/AC/NT/IOPL from user.
pub const SYSCALL_FMASK: u64 = flags::TF | flags::IF | flags::DF | flags::IOPL | flags::NT | flags::AC | flags::RF;

/// User-controllable RFLAGS bits (arithmetic flags and DF).
const USER_FLAGS: u64 = flags::CF | flags::PF | flags::AF | flags::ZF | flags::SF | flags::DF | flags::OF;

/// IA32_STAR value: SYSCALL loads CS = 0x08 / SS = 0x10; 64-bit SYSRET loads
/// CS = 0x23 + 16 = 0x33 (user code), SS = 0x23 + 8 = 0x2b (user data), as
/// Linux's `(__USER32_CS << 48) | (__KERNEL_CS << 32)` does. 32-bit SYSRET
/// (which would load CS = 0x23) is never used.
///
/// The SYSRET base carries RPL 3: Intel ORs 3 into both selectors, but AMD
/// forces it into CS only and loads SS with the base + 8 as is. With a base
/// of RPL 0 Ring 3 ran with an RPL-0 SS on AMD, and the next IRETQ back to
/// Ring 3 after an interrupt raised #GP (SS.RPL != CS.RPL). TCG follows
/// Intel, so only KVM on AMD (and real Zen hardware) showed it.
pub const STAR_VALUE: u64 = ((selector::USER_CODE32 as u64) << 48) | ((selector::KERNEL_CODE as u64) << 32);

/// Force a user RFLAGS value into the allowed set (IF on, bit 1 set).
pub const fn sanitize_rflags(rflags: u64) -> u64 {
    (rflags & USER_FLAGS) | flags::IF | flags::RESERVED1
}

/// Whether a context that left Ring 3 by SYSCALL may resume with SYSRETQ:
/// only when RCX still holds RIP and R11 still holds the (sanitised) RFLAGS,
/// i.e. when SYSRETQ restores exactly the registers IRETQ would. Anything
/// the kernel rewrote since the SYSCALL (a signal frame, a restarted call,
/// a checkpoint, a debugger-style register edit) resumes with IRETQ and
/// gets every register back as written. Linux's `do_syscall_64` decides the
/// same way (its other conditions hold by construction here: CS/SS are
/// always the user selectors and RF/TF are never in a sanitised RFLAGS).
///
/// RIP itself needs no test here: [`run`] refuses any RIP at or above
/// `paging::user_limit()`, so it is canonical and the Intel SYSRET #GP on a
/// non-canonical RCX (taken in Ring 0 with the user's RSP) cannot happen.
/// Nor can a `SYSCALL` produce RCX = `user_limit()`: the top user page is
/// never mapped (`paging::user_top`), so no instruction ends at the
/// boundary; a context rewritten to that RIP is refused (`BadRip`).
pub const fn sysret_ok(regs: &UserRegs) -> bool {
    regs.rcx == regs.rip && regs.r11 == regs.rflags
}

/// Segment selectors of a Ring-3 context (see the module docs). A new
/// context runs 64-bit (`CS` 0x33, `SS` 0x2b) with null DS/ES/FS/GS, as a
/// Linux x86-64 process starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segments {
    /// Code segment (`0x33` or `0x23`).
    pub cs: u16,
    /// Stack segment.
    pub ss: u16,
    /// Data segments.
    pub ds: u16,
    /// Extra segment.
    pub es: u16,
    /// FS (a non-null selector names the base: e.g. Wine's 32-bit TEB).
    pub fs: u16,
    /// GS.
    pub gs: u16,
}

impl Default for Segments {
    fn default() -> Self {
        Self { cs: selector::USER_CODE, ss: selector::USER_DATA, ds: 0, es: 0, fs: 0, gs: 0 }
    }
}

impl Segments {
    /// `uc_mcontext`'s `REG_CSGSFS` word: CS, GS, FS, SS (16 bits each).
    /// GS and FS are written as 0, as Linux's `setup_sigcontext` does (the
    /// selectors themselves survive the handler untouched).
    pub const fn csgsfs(&self) -> u64 {
        self.cs as u64 | ((self.ss as u64) << 48)
    }
}

/// How the last system call entered the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SyscallAbi {
    /// `SYSCALL` from 64-bit code: x86-64 numbers, RDI, RSI, RDX, R10, R8, R9.
    #[default]
    Syscall64,
    /// `int $0x80` (from 32- or 64-bit code): i386 numbers and arguments in
    /// EBX, ECX, EDX, ESI, EDI, EBP (zero-extended), result in EAX.
    Int80,
}

/// User-mode general-purpose registers plus RIP/RSP/RFLAGS. Field order is
/// used by the assembly below (offsets are checked at compile time).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
#[allow(missing_docs)]
pub struct UserRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
}

mod off {
    use super::UserRegs;
    use core::mem::offset_of;
    pub const RAX: usize = offset_of!(UserRegs, rax);
    pub const RBX: usize = offset_of!(UserRegs, rbx);
    pub const RCX: usize = offset_of!(UserRegs, rcx);
    pub const RDX: usize = offset_of!(UserRegs, rdx);
    pub const RSI: usize = offset_of!(UserRegs, rsi);
    pub const RDI: usize = offset_of!(UserRegs, rdi);
    pub const RBP: usize = offset_of!(UserRegs, rbp);
    pub const R8: usize = offset_of!(UserRegs, r8);
    pub const R9: usize = offset_of!(UserRegs, r9);
    pub const R10: usize = offset_of!(UserRegs, r10);
    pub const R11: usize = offset_of!(UserRegs, r11);
    pub const R12: usize = offset_of!(UserRegs, r12);
    pub const R13: usize = offset_of!(UserRegs, r13);
    pub const R14: usize = offset_of!(UserRegs, r14);
    pub const R15: usize = offset_of!(UserRegs, r15);
    pub const RIP: usize = offset_of!(UserRegs, rip);
    pub const RSP: usize = offset_of!(UserRegs, rsp);
    pub const RFLAGS: usize = offset_of!(UserRegs, rflags);
}

/// x87/SSE state in `FXSAVE64` layout (512 bytes, 16-byte aligned).
#[derive(Clone)]
#[repr(C, align(16))]
struct FpuState([u8; 512]);

impl Default for FpuState {
    /// The `FNINIT` + default MXCSR state: FCW 0x037F, all exceptions
    /// masked, empty x87 stack, MXCSR 0x1F80.
    fn default() -> Self {
        let mut a = [0u8; 512];
        a[0..2].copy_from_slice(&0x037fu16.to_le_bytes());
        a[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
        Self(a)
    }
}

impl core::fmt::Debug for FpuState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mxcsr = u32::from_le_bytes([self.0[24], self.0[25], self.0[26], self.0[27]]);
        write!(f, "FpuState {{ mxcsr: {mxcsr:#x}, .. }}")
    }
}

/// A Ring-3 execution context (registers + why it last left Ring 3).
#[derive(Debug, Default)]
#[repr(C)]
pub struct UserContext {
    /// User registers. Safe code may set any value: [`run`] validates RIP
    /// and RSP and sanitises RFLAGS before entering.
    pub regs: UserRegs,
    /// FS base (thread pointer for x86-64 TLS). Must be a user address.
    pub fs_base: u64,
    /// GS base seen by user code. Must be a user address.
    pub gs_base: u64,
    fpu: FpuState,
    fault_vector: u64,
    fault_error: u64,
    fault_cr2: u64,
    /// The last exit was a SYSCALL: resume with SYSRETQ.
    after_syscall: bool,
    entries: u64,
    /// Syscall User Dispatch configuration (`signal`), if enabled.
    dispatch: Option<crate::signal::SyscallDispatch>,
    /// FS/GS shadow token (0: never matches a CPU's shadow).
    seg_token: u64,
    /// Segment selectors (validated on every entry).
    seg: Segments,
    /// The three TLS slots (`set_thread_area`), always valid descriptors.
    tls: [u64; selector::TLS_ENTRIES as usize],
    /// How the last system call came in.
    abi: SyscallAbi,
}

const _: () = assert!(core::mem::offset_of!(UserContext, regs) == 0);

impl Clone for UserContext {
    /// A copy (fork / new thread). The copy gets no shadow token, so its
    /// first entry always writes the FS/GS base MSRs.
    fn clone(&self) -> Self {
        Self {
            regs: self.regs,
            fs_base: self.fs_base,
            gs_base: self.gs_base,
            fpu: self.fpu.clone(),
            fault_vector: self.fault_vector,
            fault_error: self.fault_error,
            fault_cr2: self.fault_cr2,
            after_syscall: self.after_syscall,
            entries: self.entries,
            dispatch: self.dispatch,
            seg_token: 0,
            seg: self.seg,
            tls: self.tls,
            abi: self.abi,
        }
    }
}

/// Source of FS/GS shadow tokens (0 is reserved for "none").
static SEG_TOKENS: AtomicU64 = AtomicU64::new(1);

/// This CPU's MXCSR_MASK (from `FXSAVE`); 0 until probed.
static MXCSR_MASK: AtomicU32 = AtomicU32::new(0);

/// MXCSR bits user state may set on this machine (the architectural
/// default 0xFFBF if the CPU reported none or it was not probed yet).
pub(crate) fn mxcsr_mask() -> u32 {
    match MXCSR_MASK.load(Ordering::Relaxed) {
        0 => 0xffbf,
        m => m,
    }
}

/// System-call arguments (Aetherion native ABI: number in RAX, arguments in
/// RDI, RSI, RDX, R10, R8, R9; result in RAX; RCX and R11 are clobbered).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Syscall {
    /// Call number.
    pub nr: u64,
    /// Arguments.
    pub args: [u64; 6],
}

impl UserContext {
    /// A context that starts at `rip` with stack `rsp` (other registers 0).
    pub fn new(rip: u64, rsp: u64) -> Self {
        Self {
            regs: UserRegs { rip, rsp, rflags: flags::IF | flags::RESERVED1, ..UserRegs::default() },
            ..Self::default()
        }
    }

    /// The system call that caused the last [`Exit::Syscall`], in the
    /// registers of its ABI ([`syscall_abi`](Self::syscall_abi)).
    pub fn syscall(&self) -> Syscall {
        let r = &self.regs;
        match self.abi {
            SyscallAbi::Syscall64 => Syscall { nr: r.rax, args: [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9] },
            SyscallAbi::Int80 => {
                let w = |v: u64| v & 0xFFFF_FFFF;
                Syscall { nr: w(r.rax), args: [w(r.rbx), w(r.rcx), w(r.rdx), w(r.rsi), w(r.rdi), w(r.rbp)] }
            }
        }
    }

    /// How the last system call entered the kernel.
    pub fn syscall_abi(&self) -> SyscallAbi {
        self.abi
    }

    /// Mark the pending system call as made through `abi` (what the frame
    /// records on every syscall exit; for emulators and tests). It only
    /// changes how [`syscall`](Self::syscall) reads the registers; an
    /// `int $0x80` context resumes with IRETQ.
    pub fn set_syscall_abi(&mut self, abi: SyscallAbi) {
        self.abi = abi;
        if abi == SyscallAbi::Int80 {
            self.after_syscall = false;
        }
    }

    /// The segment selectors (as user code last left them).
    pub fn segments(&self) -> Segments {
        self.seg
    }

    #[cfg(test)]
    pub(crate) fn segments_mut(&mut self) -> &mut Segments {
        &mut self.seg
    }

    /// Whether anything about this context's segments differs from a fresh
    /// 64-bit context (32-bit code, a loaded DS/ES/FS/GS selector, a TLS
    /// slot): such state is not part of a [`ContextImage`].
    pub fn has_segment_state(&self) -> bool {
        self.seg != Segments::default() || self.tls.iter().any(|&d| d != 0)
    }

    /// `set_thread_area`: set the TLS slot `d.entry_number` (GDT index
    /// 12..=14, or `u32::MAX` = the first empty slot, Linux's `get_free_idx`)
    /// to `d` ([`seg::Descriptor::tls`]). Returns the slot's GDT index. A
    /// selector loaded from the slot sees the new descriptor on the next
    /// entry (it is reloaded every time).
    pub fn set_tls(&mut self, d: &seg::UserDesc) -> Result<u32, seg::DescError> {
        let min = u32::from(selector::TLS_MIN);
        let n = u32::from(selector::TLS_ENTRIES);
        let index = if d.entry_number == u32::MAX {
            (0..n).find(|&i| self.tls[i as usize] == 0).ok_or(seg::DescError::NoFreeSlot)? + min
        } else {
            d.entry_number
        };
        if !(min..min + n).contains(&index) {
            return Err(seg::DescError::Invalid);
        }
        let desc = seg::Descriptor::tls(d)?;
        self.tls[(index - min) as usize] = desc.raw();
        Ok(index)
    }

    /// `get_thread_area`: TLS slot `index` (GDT index 12..=14) as a
    /// `user_desc`.
    pub fn tls(&self, index: u32) -> Option<seg::UserDesc> {
        let i = index.checked_sub(u32::from(selector::TLS_MIN))?;
        let raw = *self.tls.get(i as usize)?;
        Some(seg::Descriptor::from_raw_ldt(raw).to_user(index))
    }

    /// Clear every TLS slot and return to a fresh 64-bit context's segments
    /// (exec).
    pub fn reset_segments(&mut self) {
        self.seg = Segments::default();
        self.tls = [0; selector::TLS_ENTRIES as usize];
        self.seg_token = 0;
        self.after_syscall = false;
    }

    /// Restore CS and SS saved in a signal frame (`rt_sigreturn`); [`run`]
    /// refuses the context if they do not name a user code segment and a
    /// writable user stack segment. RPL 3 is forced, as on Linux.
    pub(crate) fn set_cs_ss(&mut self, cs: u16, ss: u16) {
        self.seg.cs = cs | 3;
        self.seg.ss = ss | 3;
        self.after_syscall = false;
    }

    /// Set the system call's return value.
    pub fn set_return(&mut self, value: u64) {
        self.regs.rax = value;
    }

    /// Times this context entered Ring 3.
    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// MXCSR of the saved SSE state (as user code last left it).
    pub fn mxcsr(&self) -> u32 {
        u32::from_le_bytes([self.fpu.0[24], self.fpu.0[25], self.fpu.0[26], self.fpu.0[27]])
    }

    /// x87 control and status words of the saved state (`FCW`, `FSW`):
    /// what a `#MF` reports (read-only).
    pub fn x87_status(&self) -> (u16, u16) {
        (u16::from_le_bytes([self.fpu.0[0], self.fpu.0[1]]), u16::from_le_bytes([self.fpu.0[2], self.fpu.0[3]]))
    }

    /// Reset the x87/SSE state to its initial value (e.g. on exec).
    pub fn reset_fpu(&mut self) {
        self.fpu = FpuState::default();
    }

    /// Set the FS base (e.g. `arch_prctl(ARCH_SET_FS)`). Forces the next
    /// entry to write the MSR even if the value did not change.
    pub fn set_fs_base(&mut self, base: u64) {
        self.fs_base = base;
        // Linux's ARCH_SET_FS: the base now comes from the MSR, FS is null.
        self.seg.fs = 0;
        self.seg_token = 0;
    }

    /// Set the user GS base (`arch_prctl(ARCH_SET_GS)`); see
    /// [`set_fs_base`](Self::set_fs_base).
    pub fn set_gs_base(&mut self, base: u64) {
        self.gs_base = base;
        self.seg.gs = 0;
        self.seg_token = 0;
    }

    /// The Syscall User Dispatch configuration, if enabled.
    pub fn syscall_dispatch(&self) -> Option<crate::signal::SyscallDispatch> {
        self.dispatch
    }

    /// Enable (`Some`) or disable Syscall User Dispatch for this context;
    /// build the configuration with [`crate::signal::SyscallDispatch::configure`].
    pub fn set_syscall_dispatch(&mut self, d: Option<crate::signal::SyscallDispatch>) {
        self.dispatch = d;
    }

    /// The x87/SSE state as an `FXSAVE64` image (what user code left).
    pub(crate) fn fpu_image(&self) -> [u8; 512] {
        self.fpu.0
    }

    /// Load an `FXSAVE64` image: refused (state unchanged) if its MXCSR sets
    /// a bit this CPU's MXCSR_MASK does not allow (`FXRSTOR64` would #GP in
    /// Ring 0). Every other field is accepted as is.
    pub(crate) fn load_fpu_image(&mut self, img: &[u8; 512]) -> bool {
        let mxcsr = u32::from_le_bytes([img[24], img[25], img[26], img[27]]);
        if mxcsr & !mxcsr_mask() != 0 {
            return false;
        }
        self.fpu.0 = *img;
        // MXCSR_MASK is an output of FXSAVE; keep the image self-consistent.
        self.fpu.0[28..32].copy_from_slice(&mxcsr_mask().to_le_bytes());
        true
    }

    /// Take `other`'s x87/SSE state (already validated when it got there).
    pub(crate) fn copy_fpu_from(&mut self, other: &UserContext) {
        self.fpu = other.fpu.clone();
    }

    /// Resume with `IRETQ` (every register restored, RCX/R11 included):
    /// for contexts the kernel rewrote wholesale (signal delivery / return).
    /// [`sysret_ok`] would pick IRETQ for them anyway unless RCX/R11 happen
    /// to equal RIP/RFLAGS, when both instructions restore the same state.
    pub(crate) fn resume_with_iret(&mut self) {
        self.after_syscall = false;
    }

    /// The context as a checkpoint image (see [`ContextImage`]): registers,
    /// FS/GS bases, Syscall User Dispatch and the `FXSAVE64` state. Nothing
    /// CPU-local (shadow token, fault record, entry count) is included.
    pub fn save_image(&self) -> ContextImage {
        let mut b = [0u8; CONTEXT_IMAGE_BYTES];
        let mut put = |at: usize, v: u64| b[at..at + 8].copy_from_slice(&v.to_le_bytes());
        put(img::HEAD, img::VERSION | (u64::from(self.dispatch.is_some()) << 32));
        let r = &self.regs;
        let regs = [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
            r.rip, r.rsp, r.rflags,
        ];
        for (i, v) in regs.into_iter().enumerate() {
            put(img::REGS + 8 * i, v);
        }
        put(img::FS, self.fs_base);
        put(img::GS, self.gs_base);
        if let Some(d) = self.dispatch {
            put(img::SUD, d.offset());
            put(img::SUD + 8, d.len());
            put(img::SUD + 16, d.selector());
        }
        b[img::FPU..].copy_from_slice(&self.fpu.0);
        ContextImage(b)
    }

    /// Rebuild a context from a checkpoint image (restore / fork from a
    /// checkpoint). Validated like every other way in: RIP, RSP and the
    /// FS/GS bases must be user addresses, the SUD configuration must be one
    /// `prctl` would accept, and the `FXSAVE64` MXCSR must pass this CPU's
    /// MXCSR_MASK; RFLAGS is sanitised. The context resumes with `IRETQ`
    /// (every register exact, RCX/R11 included) and writes the FS/GS MSRs
    /// on its first entry. `limit` is the first address the caller's user
    /// half does not use (e.g. the personality's top of user memory); it is
    /// clamped to `1 << 47`, which is inside the user half in both paging
    /// modes (and [`run`] re-checks RIP/RSP and the bases on every entry).
    pub fn from_image(image: &ContextImage, limit: u64) -> Result<Self, ImageError> {
        let limit = limit.min(1 << 47);
        let b = &image.0;
        let get = |at: usize| {
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[at..at + 8]);
            u64::from_le_bytes(w)
        };
        let head = get(img::HEAD);
        if head as u32 != img::VERSION as u32 {
            return Err(ImageError::Version);
        }
        let sud = match head >> 32 {
            0 => false,
            1 => true,
            _ => return Err(ImageError::Flags),
        };
        let r: [u64; 18] = core::array::from_fn(|i| get(img::REGS + 8 * i));
        let regs = UserRegs {
            rax: r[0],
            rbx: r[1],
            rcx: r[2],
            rdx: r[3],
            rsi: r[4],
            rdi: r[5],
            rbp: r[6],
            r8: r[7],
            r9: r[8],
            r10: r[9],
            r11: r[10],
            r12: r[11],
            r13: r[12],
            r14: r[13],
            r15: r[14],
            rip: r[15],
            rsp: r[16],
            rflags: sanitize_rflags(r[17]),
        };
        let (fs, gs) = (get(img::FS), get(img::GS));
        if regs.rip < crate::paging::USER_MIN || regs.rip >= limit || regs.rsp >= limit || fs >= limit || gs >= limit {
            return Err(ImageError::Address);
        }
        let (offset, len, selector) = (get(img::SUD), get(img::SUD + 8), get(img::SUD + 16));
        let dispatch = if sud {
            crate::signal::SyscallDispatch::configure(crate::signal::dispatch::ON, offset, len, selector, limit)
                .map_err(|_| ImageError::Dispatch)?
        } else {
            if offset | len | selector != 0 {
                return Err(ImageError::Dispatch);
            }
            None
        };
        let mut ctx = Self { regs, fs_base: fs, gs_base: gs, dispatch, ..Self::default() };
        let mut fpu = [0u8; 512];
        fpu.copy_from_slice(&b[img::FPU..]);
        if !ctx.load_fpu_image(&fpu) {
            return Err(ImageError::Fpu);
        }
        ctx.resume_with_iret();
        Ok(ctx)
    }
}

/// Bytes of a [`ContextImage`].
pub const CONTEXT_IMAGE_BYTES: usize = img::FPU + 512;

/// Layout of a context image (little-endian).
mod img {
    /// Version (low 32 bits) | flags (bit 32: SUD enabled).
    pub const HEAD: usize = 0;
    pub const VERSION: u64 = 1;
    /// RAX..R15, RIP, RSP, RFLAGS.
    pub const REGS: usize = 8;
    pub const FS: usize = REGS + 18 * 8;
    pub const GS: usize = FS + 8;
    /// SUD offset, length, selector (all 0 when disabled).
    pub const SUD: usize = GS + 8;
    /// `FXSAVE64` image.
    pub const FPU: usize = SUD + 24;
}

/// A [`UserContext`] as plain bytes, for checkpoints (`ophanim-snap`).
/// Saving is total; [`UserContext::from_image`] validates everything.
#[derive(Clone, PartialEq, Eq)]
pub struct ContextImage(pub [u8; CONTEXT_IMAGE_BYTES]);

impl ContextImage {
    /// The image bytes.
    pub fn bytes(&self) -> &[u8; CONTEXT_IMAGE_BYTES] {
        &self.0
    }

    /// An image from bytes (validated only by [`UserContext::from_image`]).
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        Some(Self(bytes.try_into().ok()?))
    }

    /// The saved RIP (to rewind a thread parked in a system call).
    pub fn rip(&self) -> u64 {
        u64::from_le_bytes(self.0[img::REGS + 15 * 8..img::REGS + 16 * 8].try_into().unwrap_or([0; 8]))
    }
}

impl core::fmt::Debug for ContextImage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ContextImage {{ rip: {:#x}, .. }}", self.rip())
    }
}

/// Why [`UserContext::from_image`] refused an image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageError {
    /// Unknown image version.
    Version,
    /// Unknown flag bits.
    Flags,
    /// RIP, RSP or an FS/GS base outside the user half.
    Address,
    /// A Syscall User Dispatch configuration `prctl` would refuse.
    Dispatch,
    /// An MXCSR this CPU's MXCSR_MASK does not allow.
    Fpu,
}

/// Why user code stopped running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// It executed `SYSCALL` (see [`UserContext::syscall`]).
    Syscall,
    /// It raised a CPU exception.
    Fault {
        /// Exception vector.
        vector: u8,
        /// Error code (0 if the vector has none).
        error_code: u64,
        /// CR2 (page-fault address; meaningful for vector 14).
        cr2: u64,
    },
    /// The timer or a wake-up IPI ([`crate::smp::kick`]) interrupted it
    /// (preemption point); [`run`] resumes it.
    Interrupted {
        /// The interrupt vector.
        vector: u8,
    },
    /// Ring 3 was not entered.
    Refused(Refusal),
}

/// Why [`run`] refused to enter Ring 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The kernel's own address space has no user half.
    KernelSpace,
    /// RIP is not a canonical user address.
    BadRip,
    /// RSP is not a canonical user address.
    BadRsp,
    /// The FS or GS base is not a user address.
    BadSegmentBase,
    /// CS is not a user code selector, or SS not a writable user stack
    /// segment (e.g. a signal frame's `REG_CSGSFS`).
    BadSegment,
    /// SYSCALL/SYSRET is not set up on this CPU.
    NotReady,
}

const EXIT_SYSCALL: u64 = 1;
const EXIT_FAULT: u64 = 2;
const EXIT_INTERRUPT: u64 = 3;
/// A `SYSCALL` from compatibility mode (CSTAR): reported as `#UD`.
const EXIT_SYSCALL32: u64 = 4;
/// `int $0x80`.
const EXIT_INT80: u64 = 5;

/// Why a trap ended a Ring-3 run ([`exit_from_trap`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrapExit {
    /// A CPU exception.
    Fault,
    /// The timer or the wake IPI.
    Interrupted,
    /// `int $0x80`.
    Int80,
}

/// What the frame enabled for Ring 3 on the boot CPU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserFeatures {
    /// SYSCALL/SYSRET MSRs programmed.
    pub syscall: bool,
    /// Supervisor-mode execution prevention.
    pub smep: bool,
    /// Supervisor-mode access prevention.
    pub smap: bool,
    /// User-mode instruction prevention (no SGDT/SIDT/SLDT/SMSW/STR in Ring 3).
    pub umip: bool,
    /// IA32_STAR as programmed.
    pub star: u64,
    /// IA32_LSTAR as programmed.
    pub lstar: u64,
    /// IA32_FMASK as programmed.
    pub fmask: u64,
    /// IA32_CSTAR names the frame's compatibility-mode SYSCALL guard.
    pub cstar: bool,
    /// IA32_SYSENTER_CS as programmed (0: SYSENTER faults).
    pub sysenter_cs: u64,
}

/// Read back this CPU's Ring-3 configuration.
pub fn features() -> UserFeatures {
    let efer = cpu::read_efer();
    let cr4 = cpu::read_cr4();
    // SAFETY: STAR/LSTAR/FMASK are architectural on every x86_64 CPU.
    let (star, lstar, fmask) = unsafe { (cpu::read_msr(MSR_STAR), cpu::read_msr(MSR_LSTAR), cpu::read_msr(MSR_FMASK)) };
    // SAFETY: CSTAR exists on every x86_64 CPU; the SYSENTER MSRs on every
    // CPU with SEP, which every x86_64 CPU has.
    let (cstar, sysenter_cs) = unsafe { (cpu::read_msr(MSR_CSTAR), cpu::read_msr(MSR_SYSENTER_CS)) };
    UserFeatures {
        syscall: efer & EFER_SCE != 0 && lstar == syscall_entry as *const () as u64,
        smep: cr4 & CR4_SMEP != 0,
        smap: cr4 & CR4_SMAP != 0,
        umip: cr4 & CR4_UMIP != 0,
        star,
        lstar,
        fmask,
        cstar: cstar == syscall32_entry as *const () as u64,
        sysenter_cs,
    }
}

/// Program SYSCALL/SYSRET and turn on SMEP/SMAP (where supported) on the
/// current CPU. Needs this CPU's GDT and Aetherion's page tables (no page the
/// kernel uses may carry the USER bit). Called by the frame for every CPU.
pub(crate) fn init_cpu() {
    let (leaf7, leaf7_ecx) = if cpu::cpuid(0, 0).eax >= 7 {
        let r = cpu::cpuid(7, 0);
        (r.ebx, r.ecx)
    } else {
        (0, 0)
    };
    let mut cr4 = cpu::read_cr4();
    if leaf7 & (1 << 7) != 0 {
        cr4 |= CR4_SMEP;
    }
    if leaf7 & (1 << 20) != 0 {
        cr4 |= CR4_SMAP;
    }
    // UMIP: without it any Ring-3 SGDT/SIDT reads this CPU's GDT and IDT
    // addresses (kernel image addresses: they would give a KASLR slide
    // away), STR/SLDT the selectors, SMSW CR0's low bits.
    if leaf7_ecx & (1 << 2) != 0 {
        cr4 |= CR4_UMIP;
    }
    // SSE for user code (x86-64 always has FXSR/SSE2); FS/GS bases stay
    // kernel-controlled.
    cr4 = (cr4 | CR4_OSFXSR | CR4_OSXMMEXCPT) & !CR4_FSGSBASE;
    let cr0 = (cpu::read_cr0() | CR0_MP) & !(CR0_EM | CR0_TS);
    // SAFETY: STAR selects the GDT's kernel/user selectors (fixed layout, see
    // `gdt`); LSTAR points at the frame's SYSCALL entry and CSTAR at its
    // compatibility-mode guard (same entry discipline); FMASK clears IF etc.
    // on entry; zero SYSENTER MSRs make SYSENTER fault in Ring 3. SCE only enables the SYSCALL instruction, which can only be
    // executed meaningfully from Ring 3 (the kernel never executes it).
    // SMEP/SMAP: the kernel never executes or accesses user pages, and only
    // user-half leaves (made by `AddressSpace::map_user_*`) carry the USER bit.
    // UMIP only makes SGDT/SIDT/SLDT/SMSW/STR fault at CPL > 0; the frame
    // reads GDTR/IDTR at CPL 0, which it does not affect.
    // OSFXSR/OSXMMEXCPT/MP and clearing EM/TS only enable SSE instructions
    // and FXSAVE/FXRSTOR; the soft-float kernel never executes them.
    unsafe {
        cpu::write_cr0(cr0);
        cpu::write_msr(MSR_STAR, STAR_VALUE);
        cpu::write_msr(MSR_LSTAR, syscall_entry as *const () as u64);
        // A compatibility-mode SYSCALL (AMD) lands in a guard that saves
        // the user registers and reports #UD; never an unset target, which
        // would run Ring 0 at address 0 on the user's stack.
        cpu::write_msr(MSR_CSTAR, syscall32_entry as *const () as u64);
        // SYSENTER_CS = 0: SYSENTER raises #GP(0) (Intel; AMD raises #UD in
        // long mode), whatever firmware left in these MSRs.
        cpu::write_msr(MSR_SYSENTER_CS, 0);
        cpu::write_msr(MSR_SYSENTER_ESP, 0);
        cpu::write_msr(MSR_SYSENTER_EIP, 0);
        cpu::write_msr(MSR_FMASK, SYSCALL_FMASK);
        cpu::write_msr(cpu::MSR_EFER, cpu::read_efer() | EFER_SCE);
        cpu::write_cr4(cr4);
    }
    // MXCSR_MASK (bytes 28..32 of an FXSAVE image; 0 means 0xFFBF).
    let mut probe = FpuState::default();
    // SAFETY: `probe` is a 16-byte aligned 512-byte area owned by this frame;
    // FXSAVE64 only writes it (CR4.OSFXSR was just set). The kernel never
    // uses x87/SSE, so this does not observe any kernel state.
    unsafe { core::arch::asm!("fxsave64 [{}]", in(reg) probe.0.as_mut_ptr(), options(nostack, preserves_flags)) };
    let mask = u32::from_le_bytes([probe.0[28], probe.0[29], probe.0[30], probe.0[31]]);
    // Every CPU of a machine reports the same mask; keep the smallest seen.
    let mask = if mask == 0 { 0xffbf } else { mask };
    if MXCSR_MASK.compare_exchange(0, mask, Ordering::Relaxed, Ordering::Relaxed).is_err() {
        MXCSR_MASK.fetch_and(mask, Ordering::Relaxed);
    }
}

/// Run `ctx` in Ring 3 in `space` until it exits; see the module docs.
/// Interrupts are disabled on the calling CPU while user code is not
/// running; the caller's interrupt state is restored on return.
pub fn run(ctx: &mut UserContext, space: &AddressSpace) -> Exit {
    if space.is_kernel() {
        return Exit::Refused(Refusal::KernelSpace);
    }
    let limit = paging::user_limit();
    if ctx.regs.rip >= limit {
        return Exit::Refused(Refusal::BadRip);
    }
    if ctx.regs.rsp >= limit {
        return Exit::Refused(Refusal::BadRsp);
    }
    if ctx.fs_base >= limit || ctx.gs_base >= limit {
        return Exit::Refused(Refusal::BadSegmentBase);
    }
    match ctx.seg.cs {
        selector::USER_CODE => {}
        // Compatibility mode: IRETQ checks EIP against the 4 GiB limit (in
        // Ring 0); refuse instead.
        selector::USER_CODE32 if ctx.regs.rip <= u64::from(u32::MAX) => {}
        selector::USER_CODE32 => return Exit::Refused(Refusal::BadRip),
        _ => return Exit::Refused(Refusal::BadSegment),
    }
    if !features().syscall {
        return Exit::Refused(Refusal::NotReady);
    }
    ctx.regs.rflags = sanitize_rflags(ctx.regs.rflags);

    let irq = cpu::interrupts_enabled();
    cpu::disable_interrupts();
    let me = crate::smp::current();
    // The descriptors this entry may use: the context's TLS slots and its
    // process LDT, in this CPU's GDT and LDT (only this CPU writes them, and
    // interrupts are off), then every selector checked against them.
    install_tls(me, &ctx.tls);
    let ldt_key = space.sync_ldt(me);
    {
        let gdt = |i: usize| me.gdt[i].load(Ordering::Relaxed);
        let ldt = |i: usize| if ldt_key == 0 { 0 } else { me.ldt[i].load(Ordering::Relaxed) };
        if !seg::check(ctx.seg.ss, seg::Use::Stack, gdt, ldt) {
            if irq {
                cpu::enable_interrupts();
            }
            return Exit::Refused(Refusal::BadSegment);
        }
        let s = &mut ctx.seg;
        for sel in [&mut s.ds, &mut s.es, &mut s.fs, &mut s.gs] {
            if !seg::check(*sel, seg::Use::Data, gdt, ldt) {
                *sel = 0;
            }
        }
    }
    load_ldtr(ldt_key != 0);
    let old_cr3 = cpu::read_cr3();
    let root = space.root();
    if old_cr3 & crate::pte::bits::ADDR != root {
        // SAFETY: `root` is a live process root (the borrowed `space` keeps it
        // alive until we switch back below) whose kernel half is a copy of the
        // kernel's frozen top-level entries, so all kernel code, data and
        // stacks stay mapped at the same addresses.
        unsafe { cpu::write_cr3(root) };
    }
    let old_rsp0 = me.rsp0();
    let sysret = ctx.after_syscall
        && sysret_ok(&ctx.regs)
        && ctx.seg.cs == selector::USER_CODE
        && ctx.seg.ss == selector::USER_DATA;
    let counter = if sysret { &me.ret_sysret } else { &me.ret_iret };
    counter.fetch_add(1, Ordering::Relaxed);
    // SS: a trap from Ring 3 loads a null SS (long mode does that on every
    // CPL change through the IDT) and the kernel carries on with it. AMD's
    // SYSRETQ then loads the user selector but keeps the null descriptor's
    // "unusable" attributes, so Ring 3 would run with an unusable SS: fatal
    // for compatibility-mode code and for anything that reads SS's
    // attributes (Linux's X86_BUG_SYSRET_SS_ATTRS, fixed the same way). Put
    // the kernel data selector back before any way into Ring 3.
    let ss: u16;
    // SAFETY: reading a segment selector has no side effects.
    unsafe { core::arch::asm!("mov {:x}, ss", out(reg) ss, options(nomem, nostack, preserves_flags)) };
    if ss != selector::KERNEL_DATA {
        // SAFETY: KERNEL_DATA is a present, writable DPL-0 data descriptor
        // in this CPU's GDT and we run at CPL 0, so loading it into SS cannot
        // fault; in long mode its base and limit are ignored, so the current
        // stack stays as it is. Interrupts are off (the one-instruction
        // interrupt shadow of `mov ss` changes nothing).
        unsafe {
            core::arch::asm!("mov ss, {:x}", in(reg) selector::KERNEL_DATA, options(nomem, nostack, preserves_flags))
        };
        me.ss_reloads.fetch_add(1, Ordering::Relaxed);
    }
    ctx.entries += 1;
    // Data segments: each was checked above, so no load can fault. One that
    // reads a descriptor Ring 3 can change (TLS, LDT) is reloaded even when
    // the register already holds it.
    let cur = read_data_segments();
    let want = ctx.seg;
    if cur[0] != want.ds || seg::is_dynamic(want.ds) {
        // SAFETY: `want.ds` passed `seg::check` against this CPU's tables.
        unsafe { core::arch::asm!("mov ds, {:x}", in(reg) want.ds, options(nostack, preserves_flags)) };
    }
    if cur[1] != want.es || seg::is_dynamic(want.es) {
        // SAFETY: as for DS.
        unsafe { core::arch::asm!("mov es, {:x}", in(reg) want.es, options(nostack, preserves_flags)) };
    }
    // A non-null FS/GS takes its base from the descriptor; a null one gets
    // the context's base through the MSR (after the null load, which may or
    // may not clear the base depending on the vendor).
    let mut forced = false;
    if want.fs != 0 && (cur[2] != want.fs || seg::is_dynamic(want.fs)) {
        // SAFETY: as for DS; the kernel does not use FS.
        unsafe { core::arch::asm!("mov fs, {:x}", in(reg) want.fs, options(nostack, preserves_flags)) };
    } else if want.fs == 0 && cur[2] != 0 {
        // SAFETY: a null selector always loads.
        unsafe { core::arch::asm!("mov fs, {:x}", in(reg) 0u16, options(nostack, preserves_flags)) };
        forced = true;
    }
    if want.gs != 0 && (cur[3] != want.gs || seg::is_dynamic(want.gs)) {
        load_user_gs(want.gs);
    } else if want.gs == 0 && cur[3] != 0 {
        load_user_gs(0);
        forced = true;
    }
    let (fs_msr, gs_msr) = (want.fs == 0, want.gs == 0);
    // FS/GS base MSRs: skip both WRMSRs when this CPU last loaded exactly
    // these values for this very context (see the module docs).
    let same = fs_msr
        && gs_msr
        && !forced
        && ctx.seg_token != 0
        && me.seg_token.load(Ordering::Relaxed) == ctx.seg_token
        && me.seg_fs.load(Ordering::Relaxed) == ctx.fs_base
        && me.seg_gs.load(Ordering::Relaxed) == ctx.gs_base;
    if same {
        me.seg_skips.fetch_add(1, Ordering::Relaxed);
    } else {
        // SAFETY: both bases were checked to be user (lower-half, canonical)
        // addresses, so the WRMSRs cannot fault and `common_entry`'s sign
        // test still tells the user GS base from a kernel one. The kernel
        // uses neither FS nor the swapped-out GS; KERNEL_GS_BASE is only read
        // by SWAPGS.
        unsafe {
            if fs_msr {
                cpu::write_msr(MSR_FS_BASE, ctx.fs_base);
            }
            if gs_msr {
                cpu::write_msr(cpu::MSR_KERNEL_GS_BASE, ctx.gs_base);
            }
        }
        if fs_msr && gs_msr {
            if ctx.seg_token == 0 {
                ctx.seg_token = SEG_TOKENS.fetch_add(1, Ordering::Relaxed);
            }
            me.seg_token.store(ctx.seg_token, Ordering::Relaxed);
            me.seg_fs.store(ctx.fs_base, Ordering::Relaxed);
            me.seg_gs.store(ctx.gs_base, Ordering::Relaxed);
        } else {
            me.seg_token.store(0, Ordering::Relaxed);
        }
        me.seg_writes.fetch_add(1, Ordering::Relaxed);
    }
    let fpu = ctx.fpu.0.as_mut_ptr();
    // SAFETY: `fpu` is the context's 16-byte aligned 512-byte area, which
    // only ever holds the reset state or what FXSAVE64 stored (so its MXCSR
    // has no reserved bits set and FXRSTOR64 cannot #GP); CR4.OSFXSR is set
    // on every CPU by `init_cpu`. The kernel never uses x87/SSE, so loading
    // the user's state here cannot disturb kernel code.
    unsafe { core::arch::asm!("fxrstor64 [{}]", in(reg) fpu, options(nostack, readonly, preserves_flags)) };
    let ptr: *mut UserContext = ctx;
    me.user_ctx.store(ptr as u64, Ordering::Relaxed);
    // SAFETY: `ptr` is valid for reads and writes for the whole call (it comes
    // from `&mut UserContext`, which is not used until the call returns); RIP
    // and RSP were checked to be canonical user addresses and RFLAGS was
    // sanitised, so neither IRETQ nor SYSRETQ can fault in Ring 0. Interrupts
    // are off; CR3 holds a root whose user half only maps pages the user may
    // touch. Every way out of Ring 3 returns here through `return_to_kernel`
    // with the callee-saved registers restored.
    let code = unsafe { enter_user(ptr, u64::from(sysret), u64::from(want.cs), u64::from(want.ss)) };
    // DS/ES/FS/GS still hold what user code left in them: nothing between
    // its exit and here loads a segment register.
    let left = read_data_segments();
    (ctx.seg.ds, ctx.seg.es, ctx.seg.fs, ctx.seg.gs) = (left[0], left[1], left[2], left[3]);
    if left[2] != 0 || left[3] != 0 {
        // The live bases come from descriptors now, not from the shadow.
        me.seg_token.store(0, Ordering::Relaxed);
    }
    // SAFETY: as above; FXSAVE64 stores this CPU's x87/SSE state (what user
    // code left) into the context's area. `ptr` is not used any more.
    unsafe { core::arch::asm!("fxsave64 [{}]", in(reg) ctx.fpu.0.as_mut_ptr(), options(nostack, preserves_flags)) };
    me.user_ctx.store(0, Ordering::Relaxed);
    me.set_rsp0(old_rsp0);
    if old_cr3 & crate::pte::bits::ADDR != root {
        // SAFETY: switching back to the root that was loaded on entry, which
        // the caller's context still holds.
        unsafe { cpu::write_cr3(old_cr3) };
    }
    if irq {
        cpu::enable_interrupts();
    }
    ctx.after_syscall = code == EXIT_SYSCALL;
    match code {
        EXIT_SYSCALL => {
            // SYSCALL from 64-bit code (a compatibility-mode one goes to CSTAR).
            (ctx.seg.cs, ctx.seg.ss) = (selector::USER_CODE, selector::USER_DATA);
            ctx.abi = SyscallAbi::Syscall64;
            Exit::Syscall
        }
        EXIT_INT80 => {
            ctx.abi = SyscallAbi::Int80;
            Exit::Syscall
        }
        EXIT_SYSCALL32 => {
            // Report what Intel raises for a compatibility-mode SYSCALL: #UD
            // at the instruction (RCX/R11 hold what SYSCALL put there).
            ctx.regs.rip = ctx.regs.rip.wrapping_sub(2) & 0xFFFF_FFFF;
            (ctx.seg.cs, ctx.seg.ss) = (selector::USER_CODE32, selector::USER_DATA);
            (ctx.fault_vector, ctx.fault_error, ctx.fault_cr2) = (6, 0, 0);
            Exit::Fault { vector: 6, error_code: 0, cr2: 0 }
        }
        EXIT_INTERRUPT => Exit::Interrupted { vector: ctx.fault_vector as u8 },
        _ => Exit::Fault { vector: ctx.fault_vector as u8, error_code: ctx.fault_error, cr2: ctx.fault_cr2 },
    }
}

/// Write the context's TLS descriptors into this CPU's GDT slots 12..=14
/// (only those that differ). Interrupts must be off.
fn install_tls(me: &crate::smp::PerCpu, tls: &[u64; selector::TLS_ENTRIES as usize]) {
    let min = usize::from(selector::TLS_MIN);
    for (i, &d) in tls.iter().enumerate() {
        let slot = &me.gdt[min + i];
        if slot.load(Ordering::Relaxed) != d {
            // Only valid DPL-3 data descriptors (or 0) ever get here
            // (`seg::Descriptor`); a segment register already loaded from
            // the slot keeps its cached copy until it is reloaded.
            slot.store(d, Ordering::Relaxed);
        }
    }
}

/// LDTR = this CPU's LDT (`on`) or null.
fn load_ldtr(on: bool) {
    let want = if on { selector::LDT } else { 0 };
    let cur: u16;
    // SAFETY: SLDT only reads LDTR (UMIP affects CPL > 0 only).
    unsafe { core::arch::asm!("sldt {:x}", out(reg) cur, options(nomem, nostack, preserves_flags)) };
    if cur != want {
        // SAFETY: `want` is null or the GDT's present LDT descriptor, which
        // names this CPU's 'static LDT array; nothing in Ring 0 uses the LDT.
        unsafe { core::arch::asm!("lldt {:x}", in(reg) want, options(nostack, preserves_flags)) };
    }
}

/// DS, ES, FS, GS selectors as they are now.
fn read_data_segments() -> [u16; 4] {
    let (ds, es, fs, gs): (u16, u16, u16, u16);
    // SAFETY: reading segment selectors has no side effects.
    unsafe {
        core::arch::asm!(
            "mov {0:x}, ds", "mov {1:x}, es", "mov {2:x}, fs", "mov {3:x}, gs",
            out(reg) ds, out(reg) es, out(reg) fs, out(reg) gs,
            options(nomem, nostack, preserves_flags),
        )
    };
    [ds, es, fs, gs]
}

/// Load the *user* GS selector (Linux's `load_gs_index`): swap to the user
/// GS base, load, swap back, so the descriptor's base ends up in
/// KERNEL_GS_BASE and the kernel's own GS base is active again. Interrupts
/// must be off; an NMI in between sees a user GS base (lower half) and swaps
/// itself (`idt::common_entry`).
fn load_user_gs(sel: u16) {
    // SAFETY: `sel` is null or passed `seg::check` against this CPU's tables,
    // so the load cannot fault; between the two SWAPGS the active base is a
    // user one (an MSR value checked to be lower-half, or a 32-bit
    // descriptor base), which `common_entry` recognises.
    unsafe { core::arch::asm!("swapgs", "mov gs, {:x}", "swapgs", in(reg) sel, options(nostack, preserves_flags)) };
}

/// Called by `trap::dispatch` for a trap taken in Ring 3: save the user
/// state into the running context and resume the caller of [`run`].
///
/// Must be called last in the dispatcher, with no live values that need
/// dropping (the frames between here and `run` are discarded).
pub(crate) fn exit_from_trap(frame: &crate::trap::TrapFrame, cr2: u64, why: TrapExit) -> ! {
    let p = crate::smp::current().user_ctx.load(Ordering::Relaxed) as *mut UserContext;
    if p.is_null() {
        // CS was a user selector, so Ring 3 was entered through `run`, which
        // always sets the pointer. Anything else is a frame bug.
        crate::serial::write_str("seraph-frame: Ring-3 trap without a user context; halting\n");
        cpu::halt_forever();
    }
    let regs = UserRegs {
        rax: frame.rax,
        rbx: frame.rbx,
        rcx: frame.rcx,
        rdx: frame.rdx,
        rsi: frame.rsi,
        rdi: frame.rdi,
        rbp: frame.rbp,
        r8: frame.r8,
        r9: frame.r9,
        r10: frame.r10,
        r11: frame.r11,
        r12: frame.r12,
        r13: frame.r13,
        r14: frame.r14,
        r15: frame.r15,
        rip: frame.rip,
        rsp: frame.rsp,
        rflags: frame.rflags,
    };
    // SAFETY: `p` is the context `run` is executing on this CPU (set before
    // entering Ring 3, cleared after); `run`'s caller is suspended inside
    // `enter_user` and does not touch it. Field writes only, no reference.
    unsafe {
        (*p).regs = regs;
        (*p).fault_vector = frame.vector;
        (*p).fault_error = frame.error_code;
        (*p).fault_cr2 = cr2;
        // CS/SS as Ring 3 had them (0x23 for 32-bit code).
        (*p).seg.cs = frame.cs as u16;
        (*p).seg.ss = frame.ss as u16;
    }
    let code = match why {
        TrapExit::Fault => EXIT_FAULT,
        TrapExit::Interrupted => EXIT_INTERRUPT,
        TrapExit::Int80 => EXIT_INT80,
    };
    // SAFETY: we are on this CPU's kernel stack below the frame `enter_user`
    // saved (TSS.RSP0 pointed there), with the kernel GS base active; the
    // discarded frames (entry stub, dispatcher, this function) hold nothing
    // that needs dropping.
    unsafe { return_to_kernel(code) }
}

/// Enter Ring 3 with the registers in `*ctx`; returns an `EXIT_*` code when
/// user code leaves Ring 3 (through `return_to_kernel`).
///
/// # Safety
/// See the call in [`run`]: interrupts off, valid context pointer, validated
/// RIP/RSP/RFLAGS, a user address space loaded; `cs` / `ss` validated user
/// selectors for the IRETQ (SYSRETQ loads 0x33 / 0x2b itself).
#[unsafe(naked)]
unsafe extern "C" fn enter_user(ctx: *mut UserContext, sysret: u64, cs: u64, ss: u64) -> u64 {
    naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov gs:[{krsp}], rsp",
        // Interrupts from Ring 3 push their frame right below ours.
        "mov gs:[{rsp0}], rsp",
        "mov gs:[{uctx}], rdi",
        "test rsi, rsi",
        "jnz 2f",
        // ---- IRETQ path (first entry, or resume after a fault/interrupt) ----
        "push rcx",
        "push qword ptr [rdi + {o_rsp}]",
        "push qword ptr [rdi + {o_rflags}]",
        "push rdx",
        "push qword ptr [rdi + {o_rip}]",
        "mov rax, [rdi + {o_rax}]",
        "mov rbx, [rdi + {o_rbx}]",
        "mov rcx, [rdi + {o_rcx}]",
        "mov rdx, [rdi + {o_rdx}]",
        "mov rsi, [rdi + {o_rsi}]",
        "mov rbp, [rdi + {o_rbp}]",
        "mov r8, [rdi + {o_r8}]",
        "mov r9, [rdi + {o_r9}]",
        "mov r10, [rdi + {o_r10}]",
        "mov r11, [rdi + {o_r11}]",
        "mov r12, [rdi + {o_r12}]",
        "mov r13, [rdi + {o_r13}]",
        "mov r14, [rdi + {o_r14}]",
        "mov r15, [rdi + {o_r15}]",
        "mov rdi, [rdi + {o_rdi}]",
        "swapgs",
        "iretq",
        // ---- SYSRETQ path (resume after a SYSCALL) ----
        "2:",
        "mov rcx, [rdi + {o_rip}]",
        "mov r11, [rdi + {o_rflags}]",
        "mov rax, [rdi + {o_rax}]",
        "mov rbx, [rdi + {o_rbx}]",
        "mov rdx, [rdi + {o_rdx}]",
        "mov rsi, [rdi + {o_rsi}]",
        "mov rbp, [rdi + {o_rbp}]",
        "mov r8, [rdi + {o_r8}]",
        "mov r9, [rdi + {o_r9}]",
        "mov r10, [rdi + {o_r10}]",
        "mov r12, [rdi + {o_r12}]",
        "mov r13, [rdi + {o_r13}]",
        "mov r14, [rdi + {o_r14}]",
        "mov r15, [rdi + {o_r15}]",
        "mov rsp, [rdi + {o_rsp}]",
        "mov rdi, [rdi + {o_rdi}]",
        "swapgs",
        "sysretq",
        krsp = const GS_USER_KRSP,
        rsp0 = const GS_TSS_RSP0,
        uctx = const GS_USER_CTX,
        o_rax = const off::RAX, o_rbx = const off::RBX, o_rcx = const off::RCX, o_rdx = const off::RDX,
        o_rsi = const off::RSI, o_rdi = const off::RDI, o_rbp = const off::RBP,
        o_r8 = const off::R8, o_r9 = const off::R9, o_r10 = const off::R10, o_r11 = const off::R11,
        o_r12 = const off::R12, o_r13 = const off::R13, o_r14 = const off::R14, o_r15 = const off::R15,
        o_rip = const off::RIP, o_rsp = const off::RSP, o_rflags = const off::RFLAGS,
    )
}

/// SYSCALL entry (IA32_LSTAR). CPL 0, IF/DF/AC/TF cleared by FMASK, RCX =
/// user RIP, R11 = user RFLAGS, RSP still the user's. Store every user
/// register into the running context, then resume the caller of [`run`].
#[unsafe(naked)]
extern "C" fn syscall_entry() -> ! {
    naked_asm!(
        "swapgs",
        "mov gs:[{scratch}], rsp",
        // RSP only as a base register (no stack use; NMI/#MC switch to IST stacks).
        "mov rsp, gs:[{uctx}]",
        "mov [rsp + {o_rax}], rax",
        "mov [rsp + {o_rbx}], rbx",
        "mov [rsp + {o_rcx}], rcx",
        "mov [rsp + {o_rdx}], rdx",
        "mov [rsp + {o_rsi}], rsi",
        "mov [rsp + {o_rdi}], rdi",
        "mov [rsp + {o_rbp}], rbp",
        "mov [rsp + {o_r8}], r8",
        "mov [rsp + {o_r9}], r9",
        "mov [rsp + {o_r10}], r10",
        "mov [rsp + {o_r11}], r11",
        "mov [rsp + {o_r12}], r12",
        "mov [rsp + {o_r13}], r13",
        "mov [rsp + {o_r14}], r14",
        "mov [rsp + {o_r15}], r15",
        "mov [rsp + {o_rip}], rcx",
        "mov [rsp + {o_rflags}], r11",
        "mov rax, gs:[{scratch}]",
        "mov [rsp + {o_rsp}], rax",
        "mov edi, {code}",
        "jmp {ret}",
        scratch = const GS_USER_SCRATCH,
        uctx = const GS_USER_CTX,
        code = const EXIT_SYSCALL,
        ret = sym return_to_kernel,
        o_rax = const off::RAX, o_rbx = const off::RBX, o_rcx = const off::RCX, o_rdx = const off::RDX,
        o_rsi = const off::RSI, o_rdi = const off::RDI, o_rbp = const off::RBP,
        o_r8 = const off::R8, o_r9 = const off::R9, o_r10 = const off::R10, o_r11 = const off::R11,
        o_r12 = const off::R12, o_r13 = const off::R13, o_r14 = const off::R14, o_r15 = const off::R15,
        o_rip = const off::RIP, o_rsp = const off::RSP, o_rflags = const off::RFLAGS,
    )
}

/// Compatibility-mode SYSCALL entry (IA32_CSTAR; AMD only, Intel raises
/// #UD itself). Same entry discipline as [`syscall_entry`]: store every user
/// register into the running context, then resume the caller of [`run`],
/// which reports the #UD Intel would have raised.
#[unsafe(naked)]
extern "C" fn syscall32_entry() -> ! {
    naked_asm!(
        "swapgs",
        "mov gs:[{scratch}], rsp",
        "mov rsp, gs:[{uctx}]",
        "mov [rsp + {o_rax}], rax",
        "mov [rsp + {o_rbx}], rbx",
        "mov [rsp + {o_rcx}], rcx",
        "mov [rsp + {o_rdx}], rdx",
        "mov [rsp + {o_rsi}], rsi",
        "mov [rsp + {o_rdi}], rdi",
        "mov [rsp + {o_rbp}], rbp",
        "mov [rsp + {o_r8}], r8",
        "mov [rsp + {o_r9}], r9",
        "mov [rsp + {o_r10}], r10",
        "mov [rsp + {o_r11}], r11",
        "mov [rsp + {o_r12}], r12",
        "mov [rsp + {o_r13}], r13",
        "mov [rsp + {o_r14}], r14",
        "mov [rsp + {o_r15}], r15",
        "mov [rsp + {o_rip}], rcx",
        "mov [rsp + {o_rflags}], r11",
        "mov rax, gs:[{scratch}]",
        "mov [rsp + {o_rsp}], rax",
        "mov edi, {code}",
        "jmp {ret}",
        scratch = const GS_USER_SCRATCH,
        uctx = const GS_USER_CTX,
        code = const EXIT_SYSCALL32,
        ret = sym return_to_kernel,
        o_rax = const off::RAX, o_rbx = const off::RBX, o_rcx = const off::RCX, o_rdx = const off::RDX,
        o_rsi = const off::RSI, o_rdi = const off::RDI, o_rbp = const off::RBP,
        o_r8 = const off::R8, o_r9 = const off::R9, o_r10 = const off::R10, o_r11 = const off::R11,
        o_r12 = const off::R12, o_r13 = const off::R13, o_r14 = const off::R14, o_r15 = const off::R15,
        o_rip = const off::RIP, o_rsp = const off::RSP, o_rflags = const off::RFLAGS,
    )
}

/// Resume the caller of `enter_user` with `code` as its return value:
/// reload the kernel RSP it saved, clean RFLAGS (IF, AC, DF off), restore the
/// callee-saved registers and return. Kernel GS base must be active.
///
/// # Safety
/// Only from a Ring-3 exit path on a CPU that is inside `enter_user`.
#[unsafe(naked)]
unsafe extern "C" fn return_to_kernel(code: u64) -> ! {
    naked_asm!(
        "mov rsp, gs:[{krsp}]",
        "push 2",
        "popfq",
        "mov rax, rdi",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
        krsp = const GS_USER_KRSP,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn star_matches_gdt_layout() {
        assert_eq!((STAR_VALUE >> 32) & 0xffff, 0x08, "SYSCALL CS");
        let base = (STAR_VALUE >> 48) & 0xffff;
        assert_eq!(base, 0x23, "Linux's __USER32_CS");
        // Intel: selector = (base + n) | 3.
        assert_eq!((base + 16) | 3, u64::from(selector::USER_CODE), "SYSRET CS (Intel)");
        assert_eq!((base + 8) | 3, u64::from(selector::USER_DATA), "SYSRET SS (Intel)");
        // AMD: CS = (base + 16) | 3, SS = base + 8 unmodified: RPL 3 must be in the base.
        assert_eq!(base + 8, u64::from(selector::USER_DATA), "SYSRET SS (AMD)");
    }

    #[test]
    fn sysret_only_when_rcx_r11_match() {
        let mut r = UserRegs { rip: 0x40_1002, rcx: 0x40_1002, rflags: 0x246, r11: 0x246, ..UserRegs::default() };
        assert!(sysret_ok(&r), "a plain SYSCALL return");
        r.rip -= 2; // rewound to re-issue the call
        assert!(!sysret_ok(&r));
        r.rip += 2;
        r.rcx = 7; // the kernel wrote RCX (a signal frame, a checkpoint)
        assert!(!sysret_ok(&r));
        r.rcx = r.rip;
        r.r11 = 0x246 | flags::TF | flags::AC; // what SYSCALL saved
        r.rflags = sanitize_rflags(r.r11); // what `run` loads
        assert!(!sysret_ok(&r), "R11 must equal the RFLAGS actually loaded");
        r.r11 = r.rflags;
        assert!(sysret_ok(&r));
    }

    #[test]
    fn rflags_are_sanitised() {
        let evil = flags::IOPL | flags::NT | flags::AC | flags::TF | flags::RF | (1 << 17) | flags::CF | flags::DF;
        let f = sanitize_rflags(evil);
        assert_eq!(f, flags::CF | flags::DF | flags::IF | flags::RESERVED1);
        assert_eq!(sanitize_rflags(0), 0x202);
        assert_ne!(SYSCALL_FMASK & flags::IF, 0);
        assert_ne!(SYSCALL_FMASK & flags::AC, 0);
        assert_ne!(SYSCALL_FMASK & flags::DF, 0);
    }

    #[test]
    fn fpu_starts_in_reset_state() {
        let ctx = UserContext::new(0x40_0000, 0x7000);
        assert_eq!(ctx.mxcsr(), 0x1f80);
        assert_eq!(&ctx.fpu.0[0..2], &[0x7f, 0x03]);
        assert_eq!(core::mem::align_of::<UserContext>(), 16);
        assert_eq!((ctx.fs_base, ctx.gs_base), (0, 0));
    }

    #[test]
    fn context_images_round_trip_and_are_validated() {
        const LIMIT: u64 = 1 << 47;
        let mut ctx = UserContext::new(0x40_1000, 0x7fff_0000);
        ctx.regs.rax = 1;
        ctx.regs.rcx = 0xdead;
        ctx.regs.r11 = 0x246;
        ctx.regs.r15 = u64::MAX;
        ctx.regs.rflags = flags::CF | flags::IF | flags::RESERVED1;
        ctx.set_fs_base(0x7000_0000);
        ctx.set_gs_base(0x7000_1000);
        ctx.fpu.0[160] = 0x5a; // an XMM register byte
        ctx.fpu.0[24..28].copy_from_slice(&0x1fa0u32.to_le_bytes());
        ctx.after_syscall = true;
        ctx.entries = 9;
        ctx.seg_token = 3;
        ctx.set_syscall_dispatch(
            crate::signal::SyscallDispatch::configure(signal_on(), 0x40_0000, 0x1000, 0x60_0000, LIMIT).unwrap(),
        );
        let image = ctx.save_image();
        assert_eq!(image.rip(), 0x40_1000);
        let back = UserContext::from_image(&image, LIMIT).unwrap();
        assert_eq!(back.regs, ctx.regs);
        assert_eq!((back.fs_base, back.gs_base, back.dispatch), (ctx.fs_base, ctx.gs_base, ctx.dispatch));
        assert_eq!(&back.fpu.0[..28], &ctx.fpu.0[..28]);
        assert_eq!(&back.fpu.0[32..], &ctx.fpu.0[32..]);
        assert!(!back.after_syscall, "IRETQ: RCX/R11 exact");
        assert_eq!((back.entries, back.seg_token), (0, 0));
        assert_eq!(back.save_image().0[..img::FPU + 28], image.0[..img::FPU + 28]);
        // Validation: each bad field alone is refused.
        let bad = |at: usize, v: u64| {
            let mut i = image.clone();
            i.0[at..at + 8].copy_from_slice(&v.to_le_bytes());
            UserContext::from_image(&i, LIMIT).map(|_| ())
        };
        assert_eq!(bad(img::HEAD, 2), Err(ImageError::Version));
        assert_eq!(bad(img::HEAD, 1 | (2 << 32)), Err(ImageError::Flags));
        assert_eq!(bad(img::REGS + 15 * 8, 0xffff_8000_0000_0000), Err(ImageError::Address));
        assert_eq!(bad(img::REGS + 15 * 8, 0), Err(ImageError::Address));
        assert_eq!(bad(img::REGS + 16 * 8, LIMIT), Err(ImageError::Address));
        assert_eq!(bad(img::FS, u64::MAX), Err(ImageError::Address));
        assert_eq!(bad(img::GS, LIMIT), Err(ImageError::Address));
        assert_eq!(bad(img::SUD + 16, LIMIT), Err(ImageError::Dispatch));
        assert_eq!(bad(img::HEAD, 1), Err(ImageError::Dispatch), "disabled SUD with a range");
        let mut i = image.clone();
        i.0[img::FPU + 24..img::FPU + 28].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        assert_eq!(UserContext::from_image(&i, LIMIT).map(|_| ()), Err(ImageError::Fpu));
        // Privileged RFLAGS bits never survive.
        let evil = bad(img::REGS + 17 * 8, flags::IOPL | flags::TF | flags::AC);
        assert!(evil.is_ok());
        let mut i = image.clone();
        i.0[img::REGS + 17 * 8..img::REGS + 18 * 8].copy_from_slice(&(flags::IOPL | flags::TF).to_le_bytes());
        assert_eq!(UserContext::from_image(&i, LIMIT).unwrap().regs.rflags, 0x202);
        assert!(ContextImage::from_slice(&[0; 10]).is_none());
        assert_eq!(ContextImage::from_slice(&image.0).unwrap(), image);
    }

    fn signal_on() -> u64 {
        crate::signal::dispatch::ON
    }

    #[test]
    fn segments_start_64_bit_and_follow_the_abi() {
        let mut ctx = UserContext::new(0x40_0000, 0x7000);
        let seg = ctx.segments();
        assert_eq!((seg.cs, seg.ss, seg.ds, seg.es, seg.fs, seg.gs), (0x33, 0x2b, 0, 0, 0, 0));
        assert!(!ctx.has_segment_state());
        assert_eq!(seg.csgsfs(), 0x33 | (0x2b << 48));
        // int $0x80: i386 registers, truncated to 32 bits.
        let r = &mut ctx.regs;
        (r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp) = (243, 1 << 32 | 0x1000, 2, 3, 4, 5, 6);
        r.r10 = 99;
        ctx.after_syscall = true;
        ctx.set_syscall_abi(SyscallAbi::Int80);
        assert!(!ctx.after_syscall, "int $0x80 resumes with IRETQ");
        assert_eq!(ctx.syscall(), Syscall { nr: 243, args: [0x1000, 2, 3, 4, 5, 6] });
        ctx.set_syscall_abi(SyscallAbi::Syscall64);
        assert_eq!(ctx.syscall().args[3], 99);
    }

    #[test]
    fn tls_slots_are_set_like_set_thread_area() {
        use crate::seg::{DescError, UserDesc, flag};
        let mut ctx = UserContext::new(0x40_0000, 0x7000);
        let teb = UserDesc {
            entry_number: u32::MAX,
            base_addr: 0x7ffd_e000,
            limit: 0xfff,
            flags: flag::SEG_32BIT | flag::USEABLE,
        };
        assert_eq!(ctx.set_tls(&teb), Ok(12), "first free slot");
        assert!(ctx.has_segment_state());
        assert_eq!(ctx.set_tls(&teb), Ok(13));
        assert_eq!(ctx.set_tls(&UserDesc { entry_number: 14, ..teb }), Ok(14));
        assert_eq!(ctx.set_tls(&teb), Err(DescError::NoFreeSlot));
        assert_eq!(ctx.tls(12).unwrap().base_addr, 0x7ffd_e000);
        assert_eq!(ctx.set_tls(&UserDesc { entry_number: 11, ..teb }), Err(DescError::Invalid));
        assert_eq!(ctx.set_tls(&UserDesc { entry_number: 15, ..teb }), Err(DescError::Invalid));
        assert!(ctx.tls(11).is_none() && ctx.tls(15).is_none());
        // Clearing with an all-zero descriptor.
        assert_eq!(ctx.set_tls(&UserDesc { entry_number: 13, ..UserDesc::default() }), Ok(13));
        assert_eq!(ctx.tls[1], 0);
        // A copy (new thread) keeps the slots; exec resets them.
        let copy = ctx.clone();
        assert_eq!(copy.tls, ctx.tls);
        ctx.reset_segments();
        assert!(!ctx.has_segment_state());
    }

    #[test]
    fn arch_prctl_bases_null_the_selector() {
        let mut ctx = UserContext::new(0x40_0000, 0x7000);
        ctx.seg.fs = 0x63;
        ctx.seg.gs = 0x07;
        ctx.set_fs_base(0x1000);
        ctx.set_gs_base(0x2000);
        assert_eq!((ctx.seg.fs, ctx.seg.gs), (0, 0));
        ctx.set_cs_ss(0x20, 0x28);
        assert_eq!((ctx.seg.cs, ctx.seg.ss), (0x23, 0x2b), "RPL 3 forced");
    }

    #[test]
    fn register_offsets_are_dense() {
        assert_eq!(off::RAX, 0);
        assert_eq!(off::R15, 14 * 8);
        assert_eq!((off::RIP, off::RSP, off::RFLAGS), (15 * 8, 16 * 8, 17 * 8));
        let ctx = UserContext::new(0x40_0000, 0x7000);
        assert_eq!(ctx.regs.rflags, 0x202);
        assert_eq!(ctx.syscall(), Syscall { nr: 0, args: [0; 6] });
    }
}
