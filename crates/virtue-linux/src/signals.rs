//! Signal handlers, masks and alternate stacks, and Syscall User Dispatch.
//!
//! Handlers run for asynchronous signals (`kill`, `tgkill`, the terminal,
//! `SIGCHLD`: [`crate::asig`]) and, synchronously, for two sources:
//!
//! * a `SIGSYS` raised by Syscall User Dispatch
//!   (`prctl(PR_SET_SYSCALL_USER_DISPATCH)`, the mechanism Wine/Proton uses
//!   to catch Windows system calls made by PE code);
//! * a **synchronous fault** of the thread itself: an exception Ring 3
//!   raised that demand paging could not serve ([`Linux::fault_to_handler`]):
//!   `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE` or `SIGTRAP`, with Linux's
//!   `si_code` / `si_addr` ([`classify`]) and the vector, error code and CR2
//!   in the `ucontext` (`REG_TRAPNO` / `REG_ERR` / `REG_CR2`). JavaScript
//!   engines and Rust's stack-overflow report rely on it. As in Linux the
//!   process is killed instead when the signal is blocked (a second fault
//!   inside its own handler without `SA_NODEFER`), ignored or at its
//!   default action, and killed with `SIGSEGV` when the frame cannot be
//!   written (no usable stack or alternate stack).
//!
//! * `rt_sigaction` keeps per-process actions (`CLONE_SIGHAND` threads share
//!   them; `fork` copies; `execve` resets handled signals to `SIG_DFL`).
//! * `rt_sigprocmask` / `sigaltstack` keep per-thread state (inherited by
//!   new threads and forks).
//! * A dispatched `SYSCALL` is redirected by the frame
//!   ([`seraph_frame::signal::redirect_syscall`]): the frame owns the
//!   `rt_sigframe` layout, the register save/restore and the FPU image
//!   validation; this module decides *whether* (handler installed, not
//!   blocked or ignored) and updates the mask / alternate stack. As in
//!   Linux, a blocked, ignored or default `SIGSYS` kills the process, an
//!   unreadable selector kills it with `SIGSEGV` and a selector that is
//!   neither ALLOW nor BLOCK with `SIGSYS`.
//! * `rt_sigreturn` asks the frame to restore the saved context; a frame it
//!   refuses (unreadable, or an FPU image whose MXCSR would fault) kills the
//!   process with `SIGSEGV`.
//! * The dispatch configuration lives in the thread's [`UserContext`]; new
//!   threads and forks start without it (as in Linux), and `execve` clears it.

use seraph_frame::signal::{
    self as fsig, AltStack, DeliverError, Delivered, DispatchError, Filter, SigAction, SyscallDispatch, Trap,
    UserMemory, sa, ss,
};
use seraph_frame::user::UserContext;

use crate::errno::*;
use crate::linux::{ExitStatus, Host, Id, Linux, Ret, SysResult, sig};
use crate::mm::{Mm, UserSpace};

/// Signals that can neither be caught nor blocked.
pub(crate) const UNBLOCKABLE: u64 = (1 << (sig::KILL - 1)) | (1 << (19 - 1));
/// `SIGSYS`.
pub(crate) const SIGSYS: i32 = 31;
/// Size of the kernel `sigset_t`.
const SIGSET_BYTES: u64 = 8;

/// `si_code` values of synchronous faults (Linux's).
pub(crate) mod code {
    pub const SEGV_MAPERR: i32 = 1;
    pub const SEGV_ACCERR: i32 = 2;
    pub const BUS_ADRALN: i32 = 1;
    pub const BUS_ADRERR: i32 = 2;
    pub const ILL_ILLOPN: i32 = 2;
    pub const FPE_INTDIV: i32 = 1;
    pub const FPE_FLTDIV: i32 = 3;
    pub const FPE_FLTOVF: i32 = 4;
    pub const FPE_FLTUND: i32 = 5;
    pub const FPE_FLTRES: i32 = 6;
    pub const FPE_FLTINV: i32 = 7;
    pub const TRAP_BRKPT: i32 = 1;
    /// Sent by the kernel with no address (`#GP`, `int3`, segment faults).
    pub const SI_KERNEL: i32 = 0x80;
}

/// What a CPU exception in Ring 3 is, as a signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FaultSignal {
    pub signo: i32,
    pub code: i32,
    /// `si_addr`.
    pub addr: u64,
}

/// The x87 / SSE exception code of a `#MF` / `#XM` (Linux's
/// `fpu__exception_code`): from the unmasked exception flags.
fn fpe_code(err: u32) -> i32 {
    if err & 0x001 != 0 {
        code::FPE_FLTINV
    } else if err & 0x004 != 0 {
        code::FPE_FLTDIV
    } else if err & 0x008 != 0 {
        code::FPE_FLTOVF
    } else if err & 0x012 != 0 {
        code::FPE_FLTUND
    } else if err & 0x020 != 0 {
        code::FPE_FLTRES
    } else {
        // No unmasked flag (spurious): reported, not retried.
        code::FPE_FLTINV
    }
}

/// The signal Linux sends for exception `vector` raised at `rip`
/// (`mapped`: a page fault's address lies in a mapping, so the access was
/// refused rather than unmapped; `x87` = (FCW, FSW); `mxcsr`).
pub(crate) fn classify(vector: u8, cr2: u64, rip: u64, mapped: bool, x87: (u16, u16), mxcsr: u32) -> FaultSignal {
    let f = |signo, code, addr| FaultSignal { signo, code, addr };
    match vector {
        0 => f(sig::FPE, code::FPE_INTDIV, rip),
        1 => f(sig::TRAP, code::TRAP_BRKPT, rip),
        // `int3`: Linux's do_trap -> force_sig, i.e. SI_KERNEL, no address.
        3 => f(sig::TRAP, code::SI_KERNEL, 0),
        6 => f(sig::ILL, code::ILL_ILLOPN, rip),
        11 | 12 => f(sig::BUS, code::SI_KERNEL, 0),
        14 => f(sig::SEGV, if mapped { code::SEGV_ACCERR } else { code::SEGV_MAPERR }, cr2),
        16 => f(sig::FPE, fpe_code(u32::from(x87.1 & !x87.0)), rip),
        17 => f(sig::BUS, code::BUS_ADRALN, 0),
        19 => f(sig::FPE, fpe_code(!(mxcsr >> 7) & mxcsr), rip),
        _ => f(sig::SEGV, code::SI_KERNEL, 0),
    }
}

/// A file-backed page that could not be filled: `SIGBUS` / `BUS_ADRERR`
/// at the faulting address, as Linux reports a mapping it cannot read.
pub(crate) fn bus_adrerr(addr: u64) -> FaultSignal {
    FaultSignal { signo: sig::BUS, code: code::BUS_ADRERR, addr }
}

/// How a fault signal went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FaultDelivery {
    /// The thread resumes in its handler.
    Delivered,
    /// No handler can take it (blocked, ignored, default): Linux kills.
    Unhandled,
    /// The frame could not be written at this address (no restorer: 0):
    /// Linux kills with `SIGSEGV`.
    NoFrame(u64),
}

/// Per-thread signal state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ThreadSignals {
    /// Blocked signals (bit `n - 1` for signal `n`).
    pub mask: u64,
    /// Alternate signal stack.
    pub alt: AltStack,
    /// The mask `rt_sigsuspend` replaced, restored by the handler's frame.
    pub saved: Option<u64>,
    /// The set a `rt_sigtimedwait` waits for (0: none).
    pub waiting: u64,
}

impl ThreadSignals {
    /// What a new thread or a fork's thread inherits: the mask and the
    /// alternate stack, never a wait in progress.
    pub fn inherited(self) -> Self {
        Self { mask: self.mask, alt: self.alt, ..Self::default() }
    }
}

/// Per-process handler table (signals 1..=64).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Actions(alloc::collections::BTreeMap<i32, SigAction>);

impl FromIterator<(i32, SigAction)> for Actions {
    fn from_iter<I: IntoIterator<Item = (i32, SigAction)>>(it: I) -> Self {
        Self(it.into_iter().collect())
    }
}

impl Actions {
    pub fn get(&self, signo: i32) -> SigAction {
        self.0.get(&signo).copied().unwrap_or_default()
    }

    /// Handlers that are not `SIG_DFL`, by signal.
    pub fn iter(&self) -> impl Iterator<Item = (i32, SigAction)> + '_ {
        self.0.iter().map(|(&s, &a)| (s, a))
    }

    fn set(&mut self, signo: i32, act: SigAction) {
        if act == SigAction::default() {
            self.0.remove(&signo);
        } else {
            self.0.insert(signo, act);
        }
    }

    /// `execve`: handled signals go back to `SIG_DFL` (ignored stay ignored).
    pub fn reset_for_exec(&mut self) {
        self.0.retain(|_, a| a.handler == 1);
        for a in self.0.values_mut() {
            *a = SigAction { handler: 1, ..SigAction::default() };
        }
    }
}

/// A [`UserMemory`] over a personality address space (demand paging
/// included: frame bytes may land on not yet touched stack pages).
pub(crate) struct UMem<'a, S: UserSpace>(pub &'a mut Mm<S>);

impl<S: UserSpace> UserMemory for UMem<'_, S> {
    fn read(&mut self, va: u64, buf: &mut [u8]) -> Result<(), u64> {
        self.0.copy_in(va, buf).map_err(|_| va)
    }
    fn write(&mut self, va: u64, data: &[u8]) -> Result<(), u64> {
        self.0.copy_out(va, data).map_err(|_| va)
    }
}

pub(crate) fn bit(signo: i32) -> u64 {
    1 << (signo - 1)
}

impl<S: UserSpace> Linux<S> {
    /// `rt_sigaction(signo, act, oldact, sigsetsize)`.
    pub(crate) fn rt_sigaction(&mut self, tid: Id, signo: i32, act: u64, old: u64, size: u64) -> SysResult {
        if size != SIGSET_BYTES || !(1..=64).contains(&signo) {
            return Err(EINVAL);
        }
        let pid = self.pid_of(tid)?;
        let new = if act != 0 {
            if matches!(signo, sig::KILL | 19) {
                return Err(EINVAL);
            }
            let mut b = [0u8; 32];
            self.mm(tid)?.copy_in(act, &mut b)?;
            let w = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
            Some(SigAction { handler: w(0), flags: w(1), restorer: w(2), mask: w(3) & !UNBLOCKABLE })
        } else {
            None
        };
        let cur = self.procs.get(&pid).ok_or(ESRCH)?.actions.get(signo);
        if old != 0 {
            let mut b = [0u8; 32];
            for (i, v) in [cur.handler, cur.flags, cur.restorer, cur.mask].into_iter().enumerate() {
                b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
            }
            self.put_bytes(tid, old, &b)?;
        }
        if let Some(a) = new {
            self.procs.get_mut(&pid).ok_or(ESRCH)?.actions.set(signo, a);
        }
        Ok(Ret::Val(0))
    }

    /// `rt_sigprocmask(how, set, oldset, sigsetsize)`.
    pub(crate) fn rt_sigprocmask(&mut self, tid: Id, how: u64, set: u64, old: u64, size: u64) -> SysResult {
        const BLOCK: u64 = 0;
        const UNBLOCK: u64 = 1;
        const SETMASK: u64 = 2;
        if size != SIGSET_BYTES {
            return Err(EINVAL);
        }
        let cur = self.threads.get(&tid).ok_or(ESRCH)?.sig.mask;
        let new = if set != 0 {
            let v = self.mm(tid)?.read_u64(set)?;
            Some(match how {
                BLOCK => cur | v,
                UNBLOCK => cur & !v,
                SETMASK => v,
                _ => return Err(EINVAL),
            })
        } else {
            None
        };
        if old != 0 {
            self.put_bytes(tid, old, &cur.to_le_bytes())?;
        }
        if let Some(m) = new {
            self.threads.get_mut(&tid).ok_or(ESRCH)?.sig.mask = m & !UNBLOCKABLE;
        }
        Ok(Ret::Val(0))
    }

    /// `sigaltstack(ss, old_ss)`.
    pub(crate) fn sigaltstack(&mut self, tid: Id, ctx: &UserContext, new: u64, old: u64) -> SysResult {
        let cur = self.threads.get(&tid).ok_or(ESRCH)?.sig.alt;
        let rsp = ctx.regs.rsp;
        let next = if new != 0 {
            let mut b = [0u8; 24];
            self.mm(tid)?.copy_in(new, &mut b)?;
            let sp = u64::from_le_bytes(b[0..8].try_into().expect("8"));
            let flags = u32::from_le_bytes(b[8..12].try_into().expect("4"));
            let size = u64::from_le_bytes(b[16..24].try_into().expect("8"));
            if cur.contains(rsp) {
                return Err(EPERM);
            }
            Some(validate_altstack(sp, flags, size)?)
        } else {
            None
        };
        if old != 0 {
            let mut b = [0u8; 24];
            b[0..8].copy_from_slice(&cur.sp.to_le_bytes());
            b[8..12].copy_from_slice(&cur.report_flags(rsp).to_le_bytes());
            b[16..24].copy_from_slice(&cur.size.to_le_bytes());
            self.put_bytes(tid, old, &b)?;
        }
        if let Some(a) = next {
            self.threads.get_mut(&tid).ok_or(ESRCH)?.sig.alt = a;
        }
        Ok(Ret::Val(0))
    }

    /// `prctl(PR_SET_SYSCALL_USER_DISPATCH, mode, offset, len, selector)`.
    pub(crate) fn set_syscall_dispatch(&mut self, ctx: &mut UserContext, a: [u64; 6]) -> SysResult {
        let d = SyscallDispatch::configure(a[1], a[2], a[3], a[4], crate::elf::USER_TOP).map_err(|e| match e {
            DispatchError::Invalid => EINVAL,
            DispatchError::Fault => EFAULT,
        })?;
        ctx.set_syscall_dispatch(d);
        Ok(Ret::Val(0))
    }

    /// `rt_sigreturn`: restore what the frame saved (or kill with SIGSEGV).
    pub(crate) fn rt_sigreturn<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        ctx: &mut UserContext,
    ) -> SysResult {
        let r = fsig::sigreturn(ctx, &mut UMem(self.mm(tid)?));
        match r {
            Ok(back) => {
                let t = self.threads.get_mut(&tid).ok_or(ESRCH)?;
                t.sig.mask = back.mask & !UNBLOCKABLE;
                if let Ok(a) = validate_altstack(back.altstack.sp, back.altstack.flags, back.altstack.size)
                    && !t.sig.alt.contains(ctx.regs.rsp)
                {
                    t.sig.alt = a;
                }
                self.stats.sigreturns += 1;
                Ok(Ret::Exec)
            }
            Err(e) => {
                let pid = self.pid_of(tid)?;
                host.log(format_args!("linux: pid {pid}: rt_sigreturn refused ({e:?}): killed by SIGSEGV"));
                self.stats.kills += 1;
                self.exit_group(host, pid, ExitStatus::Signal(sig::SEGV), Some(tid));
                Ok(Ret::Exit)
            }
        }
    }

    /// Syscall User Dispatch, before a system call runs: `None` to run it,
    /// `Some(r)` if it was redirected to a `SIGSYS` handler (or the process
    /// was killed instead).
    pub(crate) fn user_dispatch<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        ctx: &mut UserContext,
    ) -> Option<SysResult> {
        ctx.syscall_dispatch()?;
        let mm = match self.mm(tid) {
            Ok(m) => m,
            Err(e) => return Some(Err(e)),
        };
        let fatal = match ctx.dispatch_filter(&mut UMem(mm)) {
            Filter::Allow => return None,
            Filter::Dispatch => None,
            Filter::SelectorFault(_) => Some(sig::SEGV),
            Filter::BadSelector(_) => Some(SIGSYS),
        };
        let pid = self.pid_of(tid).ok()?;
        let act = self.procs.get(&pid)?.actions.get(SIGSYS);
        let st = self.threads.get(&tid)?.sig;
        let handled = act.handler > 1 && st.mask & bit(SIGSYS) == 0;
        let signo = match fatal {
            Some(s) => s,
            None if !handled => SIGSYS,
            None => {
                let r = fsig::redirect_syscall(ctx, &mut UMem(self.mm(tid).ok()?), &act, st.mask, st.alt);
                match r {
                    Ok(d) => {
                        self.entered_handler(tid, pid, SIGSYS, &act, st, d);
                        self.stats.dispatched += 1;
                        return Some(Ok(Ret::Exec));
                    }
                    Err(DeliverError::NoRestorer | DeliverError::Fault(_)) => sig::SEGV,
                }
            }
        };
        host.log(format_args!(
            "linux: pid {pid}: system call {} at {:#x} under syscall user dispatch: killed by signal {signo}",
            ctx.regs.rax, ctx.regs.rip
        ));
        self.stats.kills += 1;
        self.exit_group(host, pid, ExitStatus::Signal(signo), Some(tid));
        Some(Ok(Ret::Exit))
    }

    /// A handler for `signo` was entered with frame `d`: block `sa_mask`
    /// and the signal itself (unless `SA_NODEFER`), disarm an
    /// `SS_AUTODISARM` alternate stack the frame went on, reset the action
    /// under `SA_RESETHAND`.
    pub(crate) fn entered_handler(
        &mut self,
        tid: Id,
        pid: Id,
        signo: i32,
        act: &SigAction,
        st: ThreadSignals,
        d: Delivered,
    ) {
        if let Some(t) = self.threads.get_mut(&tid) {
            let mut mask = st.mask | act.mask;
            if act.flags & sa::NODEFER == 0 {
                mask |= bit(signo);
            }
            t.sig.mask = mask & !UNBLOCKABLE;
            if d.on_altstack && st.alt.flags & ss::AUTODISARM != 0 {
                t.sig.alt = AltStack::default();
            }
        }
        if act.flags & sa::RESETHAND != 0
            && let Some(p) = self.procs.get_mut(&pid)
        {
            p.actions.set(signo, SigAction::default());
        }
    }

    /// Deliver fault signal `f` (exception `trap`, `ctx` saved at the
    /// faulting instruction) to the thread's handler, if one can take it.
    pub(crate) fn fault_to_handler(
        &mut self,
        tid: Id,
        ctx: &mut UserContext,
        f: FaultSignal,
        trap: Trap,
    ) -> FaultDelivery {
        let (Ok(pid), Some(st)) = (self.pid_of(tid), self.threads.get(&tid).map(|t| t.sig)) else {
            return FaultDelivery::Unhandled;
        };
        let act = self.procs.get(&pid).map(|p| p.actions.get(f.signo)).unwrap_or_default();
        if act.handler <= 1 || st.mask & bit(f.signo) != 0 {
            return FaultDelivery::Unhandled;
        }
        let Ok(mm) = self.mm(tid) else { return FaultDelivery::Unhandled };
        let info = fsig::SigInfo::fault(f.signo as u32, f.code, f.addr);
        match fsig::deliver_fault(ctx, &mut UMem(mm), f.signo as u32, &info, &act, st.mask, st.alt, trap) {
            Ok(d) => {
                self.entered_handler(tid, pid, f.signo, &act, st, d);
                self.stats.fault_signals += 1;
                FaultDelivery::Delivered
            }
            Err(DeliverError::Fault(at)) => FaultDelivery::NoFrame(at),
            Err(DeliverError::NoRestorer) => FaultDelivery::NoFrame(0),
        }
    }

    fn put_bytes(&mut self, tid: Id, addr: u64, data: &[u8]) -> Result<(), Errno> {
        self.mm(tid)?.copy_out(addr, data)
    }
}

/// Check a `stack_t` the way `sigaltstack` does.
pub(crate) fn validate_altstack(sp: u64, flags: u32, size: u64) -> Result<AltStack, Errno> {
    let mode = flags & !ss::AUTODISARM;
    match mode {
        ss::DISABLE => Ok(AltStack::default()),
        0 | ss::ONSTACK => {
            if size < ss::MINSIGSTKSZ {
                return Err(ENOMEM);
            }
            if sp.checked_add(size).is_none_or(|e| e > crate::elf::USER_TOP) {
                return Err(EFAULT);
            }
            Ok(AltStack { sp, flags: flags & ss::AUTODISARM, size })
        }
        _ => Err(EINVAL),
    }
}
