//! User signal frames and Syscall User Dispatch: the mechanism that turns a
//! Ring-3 `SYSCALL` (or any event a personality decides to report) into a
//! call of a user signal handler, and back.
//!
//! The layout is the x86-64 System V / Linux `rt_sigframe`, the de facto
//! Ring-3 ABI for signal handlers on this architecture (Wine/Proton's
//! `SIGSYS` path depends on it byte for byte):
//!
//! ```text
//!   higher addresses
//!   [ red zone: 128 bytes below the interrupted RSP (skipped) ]
//!   [ FXSAVE64 image, 512 bytes, 64-byte aligned ]   <- uc_mcontext.fpstate
//!   [ siginfo_t, 128 bytes ]                         <- handler RSI
//!   [ ucontext_t, 304 bytes ]                        <- handler RDX
//!   [ pretcode = sa_restorer ]                       <- handler RSP (16n + 8)
//! ```
//!
//! [`deliver`] saves the interrupted registers (with the interrupted CS, GS,
//! FS and SS in `REG_CSGSFS`: 0x23 for 32-bit code; segment bases are left
//! as they are), the x87/SSE state and the caller-supplied mask into that frame
//! (on the alternate stack if asked), then points RIP at the handler with
//! `(signo, &info, &uc)` in RDI/RSI/RDX and a reset FPU. [`deliver_fault`]
//! does the same for a CPU exception Ring 3 raised ([`crate::user::Exit::Fault`]):
//! the context is the one saved at the faulting instruction, and the
//! exception's vector, error code and CR2 go into `uc_mcontext`'s
//! `REG_TRAPNO` / `REG_ERR` / `REG_CR2` ([`Trap`]); `si_addr` is the caller's
//! ([`SigInfo::fault`]). Neither lets the caller choose RIP: it becomes the
//! handler's address, and only the frame (what [`sigreturn`] restores) can
//! name another. [`sigreturn`] (what
//! the restorer's `rt_sigreturn` asks for) validates and restores it: the
//! general registers and RIP/RSP/RFLAGS are whatever the frame says (`user::run`
//! refuses kernel-half RIP/RSP and sanitises RFLAGS on the next entry), CS/SS
//! are the frame's `REG_CSGSFS` values with RPL 3 forced, as on Linux (so a
//! handler can return into 32-bit code: `user::run` refuses anything but a
//! user code selector and a writable user stack segment, and a 32-bit RIP
//! above 4 GiB), and the FPU image is loaded only if its
//! MXCSR passes this CPU's MXCSR_MASK (a bad one would make `FXRSTOR64` #GP
//! in Ring 0); otherwise nothing changes and the caller kills the thread.
//! Both resume with `IRETQ`, so RCX/R11 come back exactly.
//!
//! Syscall User Dispatch (`prctl(PR_SET_SYSCALL_USER_DISPATCH)`): a context
//! may name an exclusion range `[offset, offset + len)` and a selector byte.
//! A `SYSCALL` whose return address lies outside the range is *redirected*
//! when the selector reads `SYSCALL_DISPATCH_FILTER_BLOCK` (or there is no
//! selector): instead of running the system call the personality calls
//! [`redirect_syscall`], which rolls RAX back to the call number and
//! delivers `SIGSYS` with `si_code = SYS_USER_DISPATCH`, the call address,
//! number and `AUDIT_ARCH_X86_64` in the `_sigsys` fields. [`SyscallDispatch::filter`]
//! is the decision; the policy around it (is `SIGSYS` handled? blocked?) is
//! the personality's.
//!
//! User memory is reached only through [`UserMemory`] (bounds- and
//! permission-checked copies, e.g. `AddressSpace::read_user` /
//! `write_user`); nothing here dereferences a user address.

use crate::gdt::selector;
use crate::paging::AddressSpace;
use crate::user::UserContext;

/// Copies to and from a user address space (validated by the implementor).
pub trait UserMemory {
    /// Copy `buf.len()` bytes from `va`; `Err(addr)` names the failing address.
    fn read(&mut self, va: u64, buf: &mut [u8]) -> Result<(), u64>;
    /// Copy `data` to `va` (writable user memory only).
    fn write(&mut self, va: u64, data: &[u8]) -> Result<(), u64>;
}

impl UserMemory for &AddressSpace {
    fn read(&mut self, va: u64, buf: &mut [u8]) -> Result<(), u64> {
        self.read_user(va, buf).map_err(|f| f.addr)
    }
    fn write(&mut self, va: u64, data: &[u8]) -> Result<(), u64> {
        self.write_user(va, data).map_err(|f| f.addr)
    }
}

/// `SIGSYS`.
pub const SIGSYS: u32 = 31;
/// `si_code` of a Syscall User Dispatch `SIGSYS`.
pub const SYS_USER_DISPATCH: i32 = 2;
/// `AUDIT_ARCH_X86_64` (`_sigsys._arch`).
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;

/// `prctl(PR_SET_SYSCALL_USER_DISPATCH)` modes and selector values.
pub mod dispatch {
    /// `PR_SET_SYSCALL_USER_DISPATCH`.
    pub const PR_SET_SYSCALL_USER_DISPATCH: u64 = 59;
    /// `PR_SYS_DISPATCH_OFF`.
    pub const OFF: u64 = 0;
    /// `PR_SYS_DISPATCH_ON`.
    pub const ON: u64 = 1;
    /// `SYSCALL_DISPATCH_FILTER_ALLOW`: run system calls normally.
    pub const FILTER_ALLOW: u8 = 0;
    /// `SYSCALL_DISPATCH_FILTER_BLOCK`: redirect them to `SIGSYS`.
    pub const FILTER_BLOCK: u8 = 1;
}

/// `sigaction` flags.
#[allow(missing_docs)]
pub mod sa {
    pub const SIGINFO: u64 = 0x4;
    pub const ONSTACK: u64 = 0x0800_0000;
    pub const RESTORER: u64 = 0x0400_0000;
    pub const RESTART: u64 = 0x1000_0000;
    pub const NODEFER: u64 = 0x4000_0000;
    pub const RESETHAND: u64 = 0x8000_0000;
}

/// `sigaltstack` flags.
#[allow(missing_docs)]
pub mod ss {
    pub const ONSTACK: u32 = 1;
    pub const DISABLE: u32 = 2;
    pub const AUTODISARM: u32 = 1 << 31;
    /// Smallest alternate stack accepted (`MINSIGSTKSZ`).
    pub const MINSIGSTKSZ: u64 = 2048;
}

/// Size of `siginfo_t`.
pub const SIGINFO_BYTES: usize = 128;
/// Size of the kernel `ucontext` (x86-64).
pub const UCONTEXT_BYTES: usize = 304;
/// Size of the `FXSAVE64` image in the frame.
pub const FPSTATE_BYTES: usize = 512;
/// `rt_sigframe`: return address + ucontext + siginfo.
pub const SIGFRAME_BYTES: usize = 8 + UCONTEXT_BYTES + SIGINFO_BYTES;
/// Bytes below the interrupted RSP that a frame never touches.
pub const RED_ZONE: u64 = 128;

/// Offsets inside the frame / ucontext.
mod at {
    pub const UC: usize = 8;
    pub const INFO: usize = UC + super::UCONTEXT_BYTES;
    // ucontext
    pub const UC_FLAGS: usize = 0;
    pub const UC_STACK_SP: usize = 16;
    pub const UC_STACK_FLAGS: usize = 24;
    pub const UC_STACK_SIZE: usize = 32;
    pub const MCONTEXT: usize = 40;
    pub const SIGMASK: usize = 296;
    // sigcontext (relative to MCONTEXT), in gregs order
    pub const GREGS: usize = 0;
    pub const CSGSFS: usize = 18 * 8;
    pub const ERR: usize = 19 * 8;
    pub const TRAPNO: usize = 20 * 8;
    pub const OLDMASK: usize = 21 * 8;
    pub const CR2: usize = 22 * 8;
    pub const FPSTATE: usize = 23 * 8;
}

/// `uc_flags`: `UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS` (no XSAVE area).
const UC_FLAGS: u64 = 0x2 | 0x4;

/// RFLAGS bits a handler starts without: TF, DF, RF.
const HANDLER_CLEARS: u64 = (1 << 8) | (1 << 10) | (1 << 16);

/// Why [`SyscallDispatch::configure`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchError {
    /// Bad mode, or arguments that do not fit it (`EINVAL`).
    Invalid,
    /// The selector is not a user address (`EFAULT`).
    Fault,
}

/// A Syscall User Dispatch configuration (see the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyscallDispatch {
    offset: u64,
    len: u64,
    selector: u64,
}

/// What to do with a `SYSCALL` under Syscall User Dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filter {
    /// Run it (inside the exclusion range, or the selector allows it).
    Allow,
    /// Redirect it to `SIGSYS` ([`redirect_syscall`]).
    Dispatch,
    /// The selector byte cannot be read (Linux: fatal `SIGSEGV`).
    SelectorFault(u64),
    /// The selector holds neither ALLOW nor BLOCK (Linux: fatal `SIGSYS`).
    BadSelector(u8),
}

impl SyscallDispatch {
    /// Validate `prctl(PR_SET_SYSCALL_USER_DISPATCH, mode, offset, len,
    /// selector)` as Linux does: `OFF` needs all three zero (`Ok(None)`);
    /// `ON` refuses an empty or wrapping range with a non-zero offset and a
    /// selector at or above `user_limit` (`Fault`). `selector` 0 means "no
    /// selector": every call outside the range is redirected.
    pub fn configure(
        mode: u64,
        offset: u64,
        len: u64,
        selector: u64,
        user_limit: u64,
    ) -> Result<Option<Self>, DispatchError> {
        match mode {
            dispatch::OFF => {
                if offset != 0 || len != 0 || selector != 0 {
                    return Err(DispatchError::Invalid);
                }
                Ok(None)
            }
            dispatch::ON => {
                if offset != 0 && offset.checked_add(len).is_none_or(|end| end <= offset) {
                    return Err(DispatchError::Invalid);
                }
                if selector != 0 && selector >= user_limit {
                    return Err(DispatchError::Fault);
                }
                Ok(Some(Self { offset, len, selector }))
            }
            _ => Err(DispatchError::Invalid),
        }
    }

    /// Start of the exclusion range.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Length of the exclusion range.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the exclusion range is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Address of the selector byte (0: none).
    pub fn selector(&self) -> u64 {
        self.selector
    }

    /// Decide for a `SYSCALL` whose return address is `ip`; `read` fetches
    /// the selector byte (`None`: unreadable).
    pub fn filter(&self, ip: u64, read: impl FnOnce(u64) -> Option<u8>) -> Filter {
        if ip.wrapping_sub(self.offset) < self.len {
            return Filter::Allow;
        }
        if self.selector == 0 {
            return Filter::Dispatch;
        }
        match read(self.selector) {
            None => Filter::SelectorFault(self.selector),
            Some(dispatch::FILTER_ALLOW) => Filter::Allow,
            Some(dispatch::FILTER_BLOCK) => Filter::Dispatch,
            Some(other) => Filter::BadSelector(other),
        }
    }
}

impl UserContext {
    /// Syscall User Dispatch decision for the `SYSCALL` this context just
    /// made ([`Filter::Allow`] when dispatch is off).
    pub fn dispatch_filter(&self, mem: &mut dyn UserMemory) -> Filter {
        match self.syscall_dispatch() {
            None => Filter::Allow,
            Some(d) => d.filter(self.regs.rip, |addr| {
                let mut b = [0u8];
                mem.read(addr, &mut b).ok().map(|()| b[0])
            }),
        }
    }
}

/// A `siginfo_t` (128 bytes).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SigInfo([u8; SIGINFO_BYTES]);

impl core::fmt::Debug for SigInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SigInfo {{ signo: {}, code: {} }}", self.signo(), self.code())
    }
}

impl SigInfo {
    /// `si_signo`, `si_errno`, `si_code` set, the union zeroed.
    pub fn new(signo: u32, errno: i32, code: i32) -> Self {
        let mut b = [0u8; SIGINFO_BYTES];
        b[0..4].copy_from_slice(&signo.to_le_bytes());
        b[4..8].copy_from_slice(&errno.to_le_bytes());
        b[8..12].copy_from_slice(&code.to_le_bytes());
        Self(b)
    }

    /// The `SIGSYS` of a dispatched system call: `_sigsys = { call_addr,
    /// syscall, arch }`.
    pub fn user_dispatch(call_addr: u64, nr: u64) -> Self {
        let mut s = Self::new(SIGSYS, 0, SYS_USER_DISPATCH);
        s.0[16..24].copy_from_slice(&call_addr.to_le_bytes());
        s.0[24..28].copy_from_slice(&(nr as i32).to_le_bytes());
        s.0[28..32].copy_from_slice(&AUDIT_ARCH_X86_64.to_le_bytes());
        s
    }

    /// A synchronous fault (`_sigfault = { si_addr }`): `SIGSEGV`,
    /// `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGTRAP` with their `si_code`.
    pub fn fault(signo: u32, code: i32, addr: u64) -> Self {
        let mut s = Self::new(signo, 0, code);
        s.0[16..24].copy_from_slice(&addr.to_le_bytes());
        s
    }

    /// `si_addr` of a fault (bytes 16..24).
    pub fn addr(&self) -> u64 {
        u64::from_le_bytes(self.0[16..24].try_into().expect("8 bytes"))
    }

    /// A signal sent by a process (`SI_USER`, `_kill = { pid, uid }`).
    pub fn user(signo: u32, pid: i32, uid: u32) -> Self {
        let mut s = Self::new(signo, 0, 0);
        s.0[16..20].copy_from_slice(&pid.to_le_bytes());
        s.0[20..24].copy_from_slice(&uid.to_le_bytes());
        s
    }

    /// A signal sent with `si_code` `code` (`SI_USER` 0, `SI_TKILL` -6,
    /// `SI_KERNEL` 0x80) by process `pid` (`_kill = { pid, uid }`).
    pub fn sender(signo: u32, code: i32, pid: i32, uid: u32) -> Self {
        let mut s = Self::new(signo, 0, code);
        s.0[16..20].copy_from_slice(&pid.to_le_bytes());
        s.0[20..24].copy_from_slice(&uid.to_le_bytes());
        s
    }

    /// A `SIGCHLD` (`_sigchld = { pid, uid, status, utime, stime }`, the
    /// times 0): `code` is `CLD_EXITED` (1, `status` = the exit code) or
    /// `CLD_KILLED` (2, `status` = the signal).
    pub fn child(pid: i32, uid: u32, code: i32, status: i32) -> Self {
        let mut s = Self::sender(17, code, pid, uid);
        s.0[24..28].copy_from_slice(&status.to_le_bytes());
        s
    }

    /// `si_signo`.
    pub fn signo(&self) -> u32 {
        u32::from_le_bytes([self.0[0], self.0[1], self.0[2], self.0[3]])
    }

    /// `si_code`.
    pub fn code(&self) -> i32 {
        i32::from_le_bytes([self.0[8], self.0[9], self.0[10], self.0[11]])
    }

    /// The raw bytes.
    pub fn bytes(&self) -> &[u8; SIGINFO_BYTES] {
        &self.0
    }
}

/// A handler (`struct sigaction` as the x86-64 kernel sees it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigAction {
    /// `sa_handler` / `sa_sigaction` (0 = `SIG_DFL`, 1 = `SIG_IGN`).
    pub handler: u64,
    /// `SA_*` flags.
    pub flags: u64,
    /// `sa_restorer` (the code that issues `rt_sigreturn`).
    pub restorer: u64,
    /// Signals blocked while the handler runs.
    pub mask: u64,
}

/// An alternate signal stack (`stack_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AltStack {
    /// Base.
    pub sp: u64,
    /// `SS_*` flags as configured (`SS_DISABLE`, `SS_AUTODISARM`).
    pub flags: u32,
    /// Size in bytes.
    pub size: u64,
}

impl Default for AltStack {
    fn default() -> Self {
        Self { sp: 0, flags: ss::DISABLE, size: 0 }
    }
}

impl AltStack {
    /// Whether it is configured.
    pub fn enabled(&self) -> bool {
        self.flags & ss::DISABLE == 0 && self.size != 0
    }

    /// Whether `sp` lies on it.
    pub fn contains(&self, sp: u64) -> bool {
        self.enabled() && sp > self.sp && sp - self.sp <= self.size
    }

    /// `ss_flags` as `sigaltstack` reports it for a thread at `sp`.
    pub fn report_flags(&self, sp: u64) -> u32 {
        if !self.enabled() {
            ss::DISABLE
        } else if self.contains(sp) {
            ss::ONSTACK
        } else {
            self.flags & ss::AUTODISARM
        }
    }
}

/// The CPU exception a fault signal reports (`uc_mcontext`'s `REG_TRAPNO`,
/// `REG_ERR`, `REG_CR2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trap {
    /// Exception vector.
    pub vector: u8,
    /// Error code (0 if the vector has none).
    pub error_code: u64,
    /// CR2 (the page-fault address; 0 for other vectors).
    pub cr2: u64,
}

/// Where a frame went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivered {
    /// The frame (handler RSP).
    pub frame: u64,
    /// It is on the alternate stack.
    pub on_altstack: bool,
}

/// Why a frame could not be built (the context is unchanged).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliverError {
    /// The handler has no `SA_RESTORER` (x86-64 needs one).
    NoRestorer,
    /// The stack is not writable at this address.
    Fault(u64),
}

/// What [`sigreturn`] restored besides the registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Restored {
    /// The signal mask saved at delivery (`uc_sigmask`).
    pub mask: u64,
    /// The alternate stack as the frame describes it (`uc_stack`).
    pub altstack: AltStack,
}

/// Why [`sigreturn`] refused (the context is unchanged).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigreturnError {
    /// The frame or its FPU image is not readable here.
    Fault(u64),
    /// The FPU image's MXCSR sets bits this CPU does not allow.
    BadFpu,
}

fn put(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn get(buf: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[at..at + 8]);
    u64::from_le_bytes(b)
}

/// General registers in `gregs` order (R8..R15, RDI, RSI, RBP, RBX, RDX,
/// RAX, RCX, RSP, RIP, EFLAGS).
fn gregs(ctx: &UserContext) -> [u64; 18] {
    let r = &ctx.regs;
    [
        r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15, r.rdi, r.rsi, r.rbp, r.rbx, r.rdx, r.rax, r.rcx, r.rsp,
        r.rip, r.rflags,
    ]
}

/// Build a signal frame for `signo` in user memory and point `ctx` at
/// `act`'s handler (see the module docs). `blocked` is the mask to restore
/// on return; `alt` the thread's alternate stack. On error nothing in
/// `ctx` changed (bytes may have been written below the stack pointer).
pub fn deliver(
    ctx: &mut UserContext,
    mem: &mut dyn UserMemory,
    signo: u32,
    info: &SigInfo,
    act: &SigAction,
    blocked: u64,
    alt: AltStack,
) -> Result<Delivered, DeliverError> {
    build(ctx, mem, signo, info, act, blocked, alt, Trap::default())
}

/// Deliver the fault signal of the exception `trap` that `ctx` (saved at
/// the faulting instruction by [`crate::user::run`]) just raised: as
/// [`deliver`], with `trap` in `REG_TRAPNO` / `REG_ERR` / `REG_CR2`. On
/// error nothing in `ctx` changed.
#[allow(clippy::too_many_arguments)]
pub fn deliver_fault(
    ctx: &mut UserContext,
    mem: &mut dyn UserMemory,
    signo: u32,
    info: &SigInfo,
    act: &SigAction,
    blocked: u64,
    alt: AltStack,
    trap: Trap,
) -> Result<Delivered, DeliverError> {
    build(ctx, mem, signo, info, act, blocked, alt, trap)
}

#[allow(clippy::too_many_arguments)]
fn build(
    ctx: &mut UserContext,
    mem: &mut dyn UserMemory,
    signo: u32,
    info: &SigInfo,
    act: &SigAction,
    blocked: u64,
    alt: AltStack,
    trap: Trap,
) -> Result<Delivered, DeliverError> {
    if act.flags & sa::RESTORER == 0 || act.restorer == 0 {
        return Err(DeliverError::NoRestorer);
    }
    let rsp = ctx.regs.rsp;
    let mut sp = rsp.wrapping_sub(RED_ZONE);
    let on_altstack = act.flags & sa::ONSTACK != 0 && alt.enabled() && !alt.contains(rsp);
    if on_altstack {
        sp = alt.sp.wrapping_add(alt.size);
    }
    let fpstate = sp.wrapping_sub(FPSTATE_BYTES as u64) & !63;
    let frame = (fpstate.wrapping_sub(SIGFRAME_BYTES as u64) & !15).wrapping_sub(8);

    let mut img = ctx.fpu_image();
    // fpx_sw_bytes (bytes 464..512): magic1 = 0, i.e. a plain FXSAVE image.
    img[464..512].fill(0);
    mem.write(fpstate, &img).map_err(DeliverError::Fault)?;

    let mut f = [0u8; SIGFRAME_BYTES];
    put(&mut f, 0, act.restorer);
    let uc = at::UC;
    put(&mut f, uc + at::UC_FLAGS, UC_FLAGS);
    put(&mut f, uc + at::UC_STACK_SP, alt.sp);
    f[uc + at::UC_STACK_FLAGS..uc + at::UC_STACK_FLAGS + 4].copy_from_slice(&alt.report_flags(rsp).to_le_bytes());
    put(&mut f, uc + at::UC_STACK_SIZE, alt.size);
    let mc = uc + at::MCONTEXT;
    for (i, v) in gregs(ctx).into_iter().enumerate() {
        put(&mut f, mc + at::GREGS + i * 8, v);
    }
    // cs, gs, fs, ss (16 bits each), as the interrupted code had them.
    put(&mut f, mc + at::CSGSFS, ctx.segments().csgsfs());
    put(&mut f, mc + at::ERR, trap.error_code);
    put(&mut f, mc + at::TRAPNO, u64::from(trap.vector));
    put(&mut f, mc + at::OLDMASK, blocked);
    put(&mut f, mc + at::CR2, trap.cr2);
    put(&mut f, mc + at::FPSTATE, fpstate);
    put(&mut f, uc + at::SIGMASK, blocked);
    f[at::INFO..at::INFO + SIGINFO_BYTES].copy_from_slice(info.bytes());
    mem.write(frame, &f).map_err(DeliverError::Fault)?;

    let r = &mut ctx.regs;
    r.rdi = u64::from(signo);
    r.rsi = frame + at::INFO as u64;
    r.rdx = frame + at::UC as u64;
    r.rax = 0;
    r.rip = act.handler;
    r.rsp = frame;
    r.rflags &= !HANDLER_CLEARS;
    // The handler is 64-bit code on the user stack segment (Linux's
    // `__USER_CS` / `__USER_DS`); DS/ES/FS/GS stay as they were.
    ctx.set_cs_ss(selector::USER_CODE, selector::USER_DATA);
    ctx.reset_fpu();
    ctx.resume_with_iret();
    Ok(Delivered { frame, on_altstack })
}

/// Make the `SYSCALL` `ctx` just trapped on run again when it resumes
/// (Linux's restart of a call a signal interrupted under `SA_RESTART`): RIP
/// back over the two-byte instruction, RAX = the call number `nr`. A signal
/// frame built afterwards saves the rewound context, so the handler's
/// `rt_sigreturn` issues the call again. The context resumes with IRETQ.
pub fn restart_syscall(ctx: &mut UserContext, nr: u64) {
    let r = &mut ctx.regs;
    r.rip = r.rip.wrapping_sub(2);
    r.rax = nr;
    ctx.resume_with_iret();
}

/// Redirect the `SYSCALL` `ctx` just made (Syscall User Dispatch): roll RAX
/// back to the call number and deliver `SIGSYS` (`SYS_USER_DISPATCH`) to
/// `act`. Call it *instead of* running the system call.
pub fn redirect_syscall(
    ctx: &mut UserContext,
    mem: &mut dyn UserMemory,
    act: &SigAction,
    blocked: u64,
    alt: AltStack,
) -> Result<Delivered, DeliverError> {
    let call = ctx.syscall();
    ctx.regs.rax = call.nr;
    let info = SigInfo::user_dispatch(ctx.regs.rip, call.nr);
    deliver(ctx, mem, SIGSYS, &info, act, blocked, alt)
}

/// `rt_sigreturn`: restore the context saved by [`deliver`] from the frame
/// at `RSP - 8` (the handler returned into the restorer, popping the return
/// address). All or nothing: on error `ctx` is unchanged.
pub fn sigreturn(ctx: &mut UserContext, mem: &mut dyn UserMemory) -> Result<Restored, SigreturnError> {
    let frame = ctx.regs.rsp.wrapping_sub(8);
    let mut uc = [0u8; UCONTEXT_BYTES];
    let base = frame.wrapping_add(at::UC as u64);
    mem.read(base, &mut uc).map_err(SigreturnError::Fault)?;
    let mc = at::MCONTEXT;
    let fpstate = get(&uc, mc + at::FPSTATE);
    let mut img = None;
    if fpstate != 0 {
        let mut b = [0u8; FPSTATE_BYTES];
        mem.read(fpstate, &mut b).map_err(SigreturnError::Fault)?;
        img = Some(b);
    }
    // Validate the FPU image on a copy first, so a refusal leaves `ctx` intact.
    let mut next = ctx.clone();
    match img {
        Some(b) => {
            if !next.load_fpu_image(&b) {
                return Err(SigreturnError::BadFpu);
            }
        }
        None => next.reset_fpu(),
    }
    let g = |i: usize| get(&uc, mc + at::GREGS + i * 8);
    let r = &mut ctx.regs;
    (r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15) = (g(0), g(1), g(2), g(3), g(4), g(5), g(6), g(7));
    (r.rdi, r.rsi, r.rbp, r.rbx, r.rdx, r.rax, r.rcx, r.rsp) = (g(8), g(9), g(10), g(11), g(12), g(13), g(14), g(15));
    (r.rip, r.rflags) = (g(16), crate::user::sanitize_rflags(g(17)));
    // CS and SS from REG_CSGSFS (RPL 3 forced); FS/GS are not restored, as
    // on Linux x86-64. `user::run` validates both on the next entry.
    let csgsfs = get(&uc, mc + at::CSGSFS);
    ctx.set_cs_ss(csgsfs as u16, (csgsfs >> 48) as u16);
    ctx.copy_fpu_from(&next);
    ctx.resume_with_iret();
    let flags = u32::from_le_bytes([
        uc[at::UC_STACK_FLAGS],
        uc[at::UC_STACK_FLAGS + 1],
        uc[at::UC_STACK_FLAGS + 2],
        uc[at::UC_STACK_FLAGS + 3],
    ]);
    Ok(Restored {
        mask: get(&uc, at::SIGMASK),
        altstack: AltStack { sp: get(&uc, at::UC_STACK_SP), flags, size: get(&uc, at::UC_STACK_SIZE) },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    const LIMIT: u64 = 1 << 47;

    /// One flat region of user memory.
    struct Flat {
        base: u64,
        bytes: Vec<u8>,
        writable: bool,
    }

    impl Flat {
        fn new(base: u64, len: usize) -> Self {
            Self { base, bytes: vec![0; len], writable: true }
        }
        fn range(&self, va: u64, len: usize) -> Result<usize, u64> {
            let off = va.checked_sub(self.base).ok_or(va)?;
            if off as usize + len > self.bytes.len() {
                return Err(va);
            }
            Ok(off as usize)
        }
        fn u64_at(&self, va: u64) -> u64 {
            let o = self.range(va, 8).unwrap();
            get(&self.bytes, o)
        }
    }

    impl UserMemory for Flat {
        fn read(&mut self, va: u64, buf: &mut [u8]) -> Result<(), u64> {
            let o = self.range(va, buf.len())?;
            buf.copy_from_slice(&self.bytes[o..o + buf.len()]);
            Ok(())
        }
        fn write(&mut self, va: u64, data: &[u8]) -> Result<(), u64> {
            if !self.writable {
                return Err(va);
            }
            let o = self.range(va, data.len())?;
            self.bytes[o..o + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    fn act() -> SigAction {
        SigAction { handler: 0x40_1000, flags: sa::SIGINFO | sa::RESTORER, restorer: 0x40_2000, mask: 0 }
    }

    fn ctx() -> UserContext {
        let mut c = UserContext::new(0x40_5005, 0x7fff_f000);
        let r = &mut c.regs;
        (r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp) = (0x55, 2, 0x40_5005, 4, 5, 6, 7);
        (r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15) = (8, 9, 10, 0x246, 12, 13, 14, 15);
        r.rflags = 0x246 | (1 << 10);
        c
    }

    #[test]
    fn dispatch_configuration_is_validated_like_linux() {
        use dispatch::*;
        assert_eq!(SyscallDispatch::configure(OFF, 0, 0, 0, LIMIT), Ok(None));
        assert_eq!(SyscallDispatch::configure(OFF, 1, 0, 0, LIMIT), Err(DispatchError::Invalid));
        assert_eq!(SyscallDispatch::configure(OFF, 0, 0, 8, LIMIT), Err(DispatchError::Invalid));
        assert_eq!(SyscallDispatch::configure(7, 0, 0, 0, LIMIT), Err(DispatchError::Invalid));
        // offset + len wraps, or is empty with a non-zero offset.
        assert_eq!(SyscallDispatch::configure(ON, u64::MAX - 1, 4, 0, LIMIT), Err(DispatchError::Invalid));
        assert_eq!(SyscallDispatch::configure(ON, 0x1000, 0, 0, LIMIT), Err(DispatchError::Invalid));
        // offset 0, len 0: no exclusion range at all.
        let d = SyscallDispatch::configure(ON, 0, 0, 0x6000, LIMIT).unwrap().unwrap();
        assert!(d.is_empty());
        assert_eq!(SyscallDispatch::configure(ON, 0x1000, 0x10, LIMIT, LIMIT), Err(DispatchError::Fault));
        assert_eq!(SyscallDispatch::configure(ON, 0x1000, 0x10, u64::MAX, LIMIT), Err(DispatchError::Fault));
    }

    #[test]
    fn dispatch_filters_by_range_then_selector() {
        use dispatch::*;
        let d = SyscallDispatch::configure(ON, 0x40_0000, 0x1000, 0x60_0000, LIMIT).unwrap().unwrap();
        let never = |_| -> Option<u8> { panic!("selector read inside the range") };
        assert_eq!(d.filter(0x40_0000, never), Filter::Allow);
        assert_eq!(d.filter(0x40_0fff, never), Filter::Allow);
        assert_eq!(d.filter(0x40_1000, |_| Some(FILTER_BLOCK)), Filter::Dispatch);
        assert_eq!(d.filter(0x3f_ffff, |_| Some(FILTER_BLOCK)), Filter::Dispatch);
        assert_eq!(d.filter(0x50_0000, |_| Some(FILTER_ALLOW)), Filter::Allow);
        assert_eq!(d.filter(0x50_0000, |_| Some(7)), Filter::BadSelector(7));
        assert_eq!(d.filter(0x50_0000, |a| (a != 0x60_0000).then_some(0)), Filter::SelectorFault(0x60_0000));
        // No selector: everything outside the range is dispatched.
        let all = SyscallDispatch::configure(ON, 0x40_0000, 0x10, 0, LIMIT).unwrap().unwrap();
        assert_eq!(all.filter(0x40_000f, never), Filter::Allow);
        assert_eq!(all.filter(0x40_0010, never), Filter::Dispatch);
        // Through the context, reading the selector from user memory.
        let mut mem = Flat::new(0x60_0000, 16);
        let mut c = ctx();
        assert_eq!(c.dispatch_filter(&mut mem), Filter::Allow, "dispatch off");
        c.set_syscall_dispatch(Some(d));
        assert_eq!(c.dispatch_filter(&mut mem), Filter::Allow, "selector ALLOW");
        mem.bytes[0] = FILTER_BLOCK;
        assert_eq!(c.dispatch_filter(&mut mem), Filter::Dispatch);
        c.regs.rip = 0x40_0800;
        assert_eq!(c.dispatch_filter(&mut mem), Filter::Allow, "inside the exclusion range");
        // Clones (fork) keep the configuration; the personality clears it.
        assert_eq!(c.clone().syscall_dispatch(), Some(d));
    }

    #[test]
    fn sigsys_frame_round_trips() {
        let mut mem = Flat::new(0x7ffe_0000, 0x2_0000);
        let mut c = ctx();
        let before = c.clone();
        let got = redirect_syscall(&mut c, &mut mem, &act(), 0x1234, AltStack::default()).unwrap();
        assert!(!got.on_altstack);
        // The frame sits below the red zone, RSP = 16n + 8 at handler entry.
        assert!(got.frame + (SIGFRAME_BYTES as u64) <= before.regs.rsp - RED_ZONE);
        assert_eq!(got.frame % 16, 8);
        assert_eq!(c.regs.rsp, got.frame);
        assert_eq!(mem.u64_at(got.frame), 0x40_2000, "return address = restorer");
        assert_eq!((c.regs.rip, c.regs.rdi), (0x40_1000, u64::from(SIGSYS)));
        assert_eq!(c.regs.rflags & (1 << 10), 0, "DF cleared for the handler");
        // siginfo: SIGSYS / SYS_USER_DISPATCH / call address / nr / arch.
        let info = c.regs.rsi;
        let o = mem.range(info, SIGINFO_BYTES).unwrap();
        let si = &mem.bytes[o..o + SIGINFO_BYTES];
        assert_eq!(u32::from_le_bytes(si[0..4].try_into().unwrap()), 31);
        assert_eq!(i32::from_le_bytes(si[8..12].try_into().unwrap()), SYS_USER_DISPATCH);
        assert_eq!(get(si, 16), 0x40_5005, "si_call_addr");
        assert_eq!(i32::from_le_bytes(si[24..28].try_into().unwrap()), 0x55, "si_syscall");
        assert_eq!(u32::from_le_bytes(si[28..32].try_into().unwrap()), AUDIT_ARCH_X86_64);
        // ucontext: RAX rolled back to the call number, RIP after SYSCALL.
        let uc = c.regs.rdx;
        let greg = |i: u64| mem.u64_at(uc + 40 + i * 8);
        assert_eq!((greg(13), greg(16), greg(15)), (0x55, 0x40_5005, 0x7fff_f000));
        assert_eq!(mem.u64_at(uc + 296), 0x1234, "uc_sigmask");
        let fp = greg(23);
        assert_eq!(fp % 64, 0);
        assert!(fp > got.frame && fp + 512 <= before.regs.rsp - RED_ZONE);
        // The handler rewrites RIP / RAX (an emulated call), then returns.
        let new_rip = 0x40_9000u64;
        let o = mem.range(uc + 40 + 16 * 8, 8).unwrap();
        mem.bytes[o..o + 8].copy_from_slice(&new_rip.to_le_bytes());
        c.regs.rsp = got.frame + 8; // `ret` into the restorer popped pretcode
        c.regs.rax = 15; // rt_sigreturn
        let back = sigreturn(&mut c, &mut mem).unwrap();
        assert_eq!(back.mask, 0x1234);
        assert_eq!(back.altstack, AltStack::default());
        let mut want = before.regs;
        want.rip = new_rip;
        assert_eq!(c.regs, want, "every register restored (RCX/R11 too)");
        assert_eq!(c.mxcsr(), before.mxcsr());
    }

    #[test]
    fn fault_frames_carry_the_exception_and_resume_where_the_handler_says() {
        let mut mem = Flat::new(0x7ffe_0000, 0x2_0000);
        let mut c = ctx();
        c.regs.rip = 0x40_6000; // the faulting instruction
        let before = c.clone();
        // A page fault (read, user, present) at 0x50_0123: SEGV_ACCERR.
        let trap = Trap { vector: 14, error_code: 0x5, cr2: 0x50_0123 };
        let info = SigInfo::fault(11, 2, 0x50_0123);
        assert_eq!((info.signo(), info.code(), info.addr()), (11, 2, 0x50_0123));
        let a = act();
        let d = deliver_fault(&mut c, &mut mem, 11, &info, &a, 0x40, AltStack::default(), trap).unwrap();
        assert_eq!((c.regs.rip, c.regs.rdi, c.regs.rsp), (0x40_1000, 11, d.frame));
        let si = mem.range(c.regs.rsi, SIGINFO_BYTES).unwrap();
        assert_eq!(&mem.bytes[si..si + SIGINFO_BYTES], info.bytes(), "siginfo as given");
        let uc = c.regs.rdx;
        let greg = |i: u64| mem.u64_at(uc + 40 + i * 8);
        assert_eq!((greg(19), greg(20), greg(22)), (0x5, 14, 0x50_0123), "REG_ERR, REG_TRAPNO, REG_CR2");
        assert_eq!((greg(16), greg(15), greg(13)), (0x40_6000, 0x7fff_f000, 0x55), "RIP/RSP/RAX at the fault");
        assert_eq!(greg(21), 0x40, "oldmask");
        // The handler skips the faulting instruction (here 3 bytes) and returns.
        let o = mem.range(uc + 40 + 16 * 8, 8).unwrap();
        mem.bytes[o..o + 8].copy_from_slice(&0x40_6003u64.to_le_bytes());
        c.regs.rsp = d.frame + 8;
        let back = sigreturn(&mut c, &mut mem).unwrap();
        assert_eq!(back.mask, 0x40);
        let mut want = before.regs;
        want.rip = 0x40_6003;
        assert_eq!(c.regs, want, "resumed past the fault, every other register as it was");
        // Other vectors: no CR2.
        let mut c2 = before.clone();
        let t = Trap { vector: 6, error_code: 0, cr2: 0 };
        deliver_fault(&mut c2, &mut mem, 4, &SigInfo::fault(4, 2, 0x40_6000), &a, 0, AltStack::default(), t).unwrap();
        let uc2 = c2.regs.rdx;
        assert_eq!((mem.u64_at(uc2 + 40 + 20 * 8), mem.u64_at(uc2 + 40 + 22 * 8)), (6, 0));
        // A stack that cannot hold the frame: nothing changes.
        mem.writable = false;
        let mut c3 = before.clone();
        let r = deliver_fault(&mut c3, &mut mem, 11, &info, &a, 0, AltStack::default(), trap);
        assert!(matches!(r, Err(DeliverError::Fault(_))));
        assert_eq!(c3.regs, before.regs);
    }

    #[test]
    fn x87_status_is_read_from_the_saved_state() {
        let c = ctx();
        assert_eq!(c.x87_status(), (0x037f, 0), "FNINIT's control word, clear status");
    }

    #[test]
    fn frames_go_on_the_alternate_stack_once() {
        let mut mem = Flat::new(0x1000_0000, 0x10_0000);
        let alt = AltStack { sp: 0x1008_0000, flags: 0, size: 0x8000 };
        let mut c = UserContext::new(0x40_0000, 0x1000_f000);
        let a = SigAction { flags: act().flags | sa::ONSTACK, ..act() };
        let d = deliver(&mut c, &mut mem, 31, &SigInfo::new(31, 0, 0), &a, 0, alt).unwrap();
        assert!(d.on_altstack);
        assert!(alt.contains(d.frame));
        // Nested delivery while already on it stays on it (below the frame).
        let d2 = deliver(&mut c, &mut mem, 31, &SigInfo::new(31, 0, 0), &a, 0, alt).unwrap();
        assert!(!d2.on_altstack && alt.contains(d2.frame) && d2.frame < d.frame);
        let uc = c.regs.rdx;
        let o = mem.range(uc + 24, 4).unwrap();
        assert_eq!(u32::from_le_bytes(mem.bytes[o..o + 4].try_into().unwrap()), ss::ONSTACK);
    }

    #[test]
    fn bad_frames_change_nothing() {
        let mut mem = Flat::new(0x7ffe_0000, 0x2_0000);
        let mut c = ctx();
        let before = c.clone();
        let no_restorer = SigAction { flags: sa::SIGINFO, ..act() };
        assert_eq!(
            redirect_syscall(&mut c, &mut mem, &no_restorer, 0, AltStack::default()),
            Err(DeliverError::NoRestorer)
        );
        mem.writable = false;
        assert!(matches!(
            redirect_syscall(&mut c, &mut mem, &act(), 0, AltStack::default()),
            Err(DeliverError::Fault(_))
        ));
        assert_eq!(c.regs, before.regs);
        mem.writable = true;
        // A frame whose FPU image has a reserved MXCSR bit is refused whole.
        let d = redirect_syscall(&mut c, &mut mem, &act(), 0, AltStack::default()).unwrap();
        let fp = mem.u64_at(c.regs.rdx + 40 + 23 * 8);
        let o = mem.range(fp + 24, 4).unwrap();
        mem.bytes[o..o + 4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        c.regs.rsp = d.frame + 8;
        let handler_regs = c.regs;
        assert_eq!(sigreturn(&mut c, &mut mem), Err(SigreturnError::BadFpu));
        assert_eq!(c.regs, handler_regs);
        // fpstate = NULL: the FPU comes back in its reset state.
        let o = mem.range(c.regs.rsp - 8 + 8 + 40 + 23 * 8, 8).unwrap();
        mem.bytes[o..o + 8].fill(0);
        sigreturn(&mut c, &mut mem).unwrap();
        assert_eq!(c.mxcsr(), 0x1f80);
        // Unreadable frame.
        c.regs.rsp = 8;
        assert!(matches!(sigreturn(&mut c, &mut mem), Err(SigreturnError::Fault(_))));
    }

    #[test]
    fn frame_layout_matches_the_abi() {
        assert_eq!(SIGFRAME_BYTES, 440);
        assert_eq!(at::INFO, 312);
        assert_eq!(at::MCONTEXT + 256, at::SIGMASK);
        assert_eq!(at::FPSTATE, 184);
        let mut c = ctx();
        c.regs.rsp = 0x7fff_f000;
        let mut mem = Flat::new(0x7ffe_0000, 0x2_0000);
        let d = deliver(&mut c, &mut mem, 10, &SigInfo::user(10, 7, 0), &act(), 0, AltStack::default()).unwrap();
        // RSI / RDX point at siginfo / ucontext inside the frame.
        assert_eq!(c.regs.rsi - d.frame, 312);
        assert_eq!(c.regs.rdx - d.frame, 8);
        let csgsfs = mem.u64_at(c.regs.rdx + 40 + 18 * 8);
        assert_eq!(csgsfs & 0xffff, u64::from(selector::USER_CODE));
        assert_eq!(csgsfs >> 48, u64::from(selector::USER_DATA));
    }

    #[test]
    fn a_32_bit_context_survives_a_signal() {
        let mut c = ctx();
        c.regs.rip = 0x1000_0005;
        c.regs.rsp = 0x1001_0f00;
        {
            let s = c.segments_mut();
            (s.cs, s.ss, s.ds, s.es, s.fs) = (selector::USER_CODE32, selector::USER_DATA, 0x2b, 0x2b, 0x63);
        }
        let mut mem = Flat::new(0x1000_0000, 0x2_0000);
        let d = deliver(&mut c, &mut mem, 11, &SigInfo::fault(11, 1, 0), &act(), 0, AltStack::default()).unwrap();
        let csgsfs = mem.u64_at(c.regs.rdx + 40 + 18 * 8);
        assert_eq!(csgsfs, 0x23 | (0x2b << 48), "REG_CSGSFS = cs | ss << 48 (gs, fs 0 as on Linux)");
        // The handler runs 64-bit on the user data segment; FS untouched.
        let h = c.segments();
        assert_eq!((h.cs, h.ss, h.fs, h.ds), (selector::USER_CODE, selector::USER_DATA, 0x63, 0x2b));
        // Return: CS/SS come back from the frame.
        c.regs.rsp = d.frame + 8;
        sigreturn(&mut c, &mut mem).unwrap();
        assert_eq!(
            (c.segments().cs, c.segments().ss, c.regs.rip),
            (selector::USER_CODE32, selector::USER_DATA, 0x1000_0005)
        );
        // A forged frame: RPL 3 is forced, `user::run` refuses what remains
        // (a kernel code selector here).
        let d = deliver(&mut c, &mut mem, 11, &SigInfo::fault(11, 1, 0), &act(), 0, AltStack::default()).unwrap();
        let o = mem.range(c.regs.rdx + 40 + 18 * 8, 8).unwrap();
        mem.bytes[o..o + 8].copy_from_slice(&(0x08u64 | (0x10 << 48)).to_le_bytes());
        c.regs.rsp = d.frame + 8;
        sigreturn(&mut c, &mut mem).unwrap();
        assert_eq!((c.segments().cs, c.segments().ss), (0x0b, 0x13));
    }
}
