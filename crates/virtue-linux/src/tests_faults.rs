//! Synchronous fault signals ([`crate::signals`]): `SIGSEGV`, `SIGBUS`,
//! `SIGILL`, `SIGFPE`, `SIGTRAP` delivered to the faulting thread's handler,
//! and the paths where Linux kills instead.

use super::*;
use crate::ExitStatus::Signal;
use crate::signals::{FaultSignal, classify, code};

const SIGSEGV: u64 = 11;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;
/// Where the "faulting instruction" is.
const AT: u64 = 0x40_6000;

/// `uc_mcontext.gregs[i]` of the frame `tid` is in.
fn greg(w: &mut World, tid: Id, i: u64) -> u64 {
    // The ucontext follows the return address at the handler's RSP (the
    // test's own system calls clobber RDX).
    let uc = w.ctx[&tid].regs.rsp + 8;
    w.u64_at(tid, uc + 40 + i * 8)
}

impl World {
    /// Raise exception `vector` on `tid` at [`AT`].
    fn raise(&mut self, tid: Id, vector: u8, error: u64, cr2: u64) -> Step {
        let mut c = self.ctx.remove(&tid).expect("no such thread");
        c.regs.rip = AT;
        let step = self.fault_on(tid, &mut c, vector, error, cr2);
        if step != Step::Exit {
            self.ctx.insert(tid, c);
        }
        self.pump();
        step
    }

    /// Return from the handler `tid` is in, at `rip` (what the handler
    /// wrote into its ucontext, or as it was).
    fn handler_returns(&mut self, tid: Id, rip: Option<u64>) -> Out {
        let uc = self.ctx[&tid].regs.rsp + 8;
        if let Some(rip) = rip {
            self.poke(tid, uc + 40 + 16 * 8, &rip.to_le_bytes());
        }
        let frame = self.ctx[&tid].regs.rsp;
        self.ctx.get_mut(&tid).unwrap().regs.rsp = frame + 8;
        self.sys(tid, nr::RT_SIGRETURN, &[])
    }

    fn page(&mut self, tid: Id, prot: u64) -> u64 {
        self.pages(tid, prot, 1)
    }

    fn pages(&mut self, tid: Id, prot: u64, n: u64) -> u64 {
        let a = self.call(tid, nr::MMAP, &[0, n * 4096, prot, 0x22, u64::MAX, 0]);
        assert!(a > 0, "mmap: {a}");
        a as u64
    }

    fn sigaltstack(&mut self, tid: Id, sp: u64, size: u64) -> i64 {
        let ss = self.scratch(tid, 4096);
        self.poke(tid, ss, &[sp.to_le_bytes(), 0u64.to_le_bytes(), size.to_le_bytes()].concat());
        self.call(tid, nr::SIGALTSTACK, &[ss, 0])
    }

    fn ended_by(&mut self, pid: Id, signo: i32) {
        self.ctx.remove(&pid);
        assert_eq!(self.l.reap(pid), Some(Signal(signo)));
    }
}

#[test]
fn a_prot_none_read_is_caught_and_the_handler_resumes_past_it() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let guard = w.page(pid, 0);
    assert_eq!(w.sigaction(pid, SIGSEGV, HANDLER, SA_SIGINFO_RESTORER, 1 << 9), 0);
    let before = {
        let mut c = w.ctx[&pid].clone();
        c.regs.rip = AT;
        c
    };
    // A user-mode read of a present-less page (error 0x4) in a PROT_NONE area.
    assert_eq!(w.raise(pid, 14, 0x4, guard + 8), Step::Resume);
    let c = w.ctx[&pid].clone();
    assert_eq!((c.regs.rip, c.regs.rdi), (HANDLER, SIGSEGV));
    assert_eq!(c.regs.rsp % 16, 8);
    assert_eq!(w.u64_at(pid, c.regs.rsp), RESTORER);
    let info = w.peek(pid, c.regs.rsi, 32);
    assert_eq!((g32(&info, 0), g32(&info, 8)), (11, code::SEGV_ACCERR as u32), "SIGSEGV / SEGV_ACCERR");
    assert_eq!(g64(&info, 16), guard + 8, "si_addr = the address");
    assert_eq!((greg(&mut w, pid, 20), greg(&mut w, pid, 19), greg(&mut w, pid, 22)), (14, 0x4, guard + 8));
    assert_eq!(greg(&mut w, pid, 16), AT, "the saved RIP is the faulting instruction");
    assert_eq!(w.sigmask(pid), (1 << 10) | (1 << 9), "SIGSEGV and sa_mask (SIGUSR1)");
    assert_eq!(w.l.stats().fault_signals, 1);
    // The handler skips the 3-byte access and returns.
    assert_eq!(w.handler_returns(pid, Some(AT + 3)), Out::Val(before.regs.rax as i64));
    let mut want = before.regs;
    want.rip = AT + 3;
    assert_eq!(w.ctx[&pid].regs, want, "resumed after the access, every register as it was");
    assert_eq!(w.sigmask(pid), 0, "mask restored");
    // The same again: the handler is still installed.
    assert_eq!(w.raise(pid, 14, 0x4, guard), Step::Resume);
    assert_eq!(w.handler_returns(pid, Some(AT + 3)), Out::Val(before.regs.rax as i64));
    // A write to a read-only page, an instruction fetch from a non-
    // executable one (W^X): mapped, so SEGV_ACCERR too.
    let ro = w.page(pid, 1);
    for (err, addr) in [(0x7, ro), (0x15, ro + 16)] {
        assert_eq!(w.raise(pid, 14, err, addr), Step::Resume);
        let info = w.peek(pid, w.ctx[&pid].regs.rsi, 24);
        assert_eq!((g32(&info, 8), g64(&info, 16)), (code::SEGV_ACCERR as u32, addr));
        assert!(matches!(w.handler_returns(pid, Some(AT + 3)), Out::Val(_)));
        assert_eq!(w.ctx[&pid].regs.rip, AT + 3);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn an_unmapped_address_is_segv_maperr() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.sigaction(pid, SIGSEGV, HANDLER, SA_SIGINFO_RESTORER, 0), 0);
    let gone = w.page(pid, 3);
    assert_eq!(w.call(pid, nr::MUNMAP, &[gone, 4096]), 0);
    assert_eq!(w.raise(pid, 14, 0x6, gone + 0x10), Step::Resume);
    let info = w.peek(pid, w.ctx[&pid].regs.rsi, 24);
    assert_eq!((g32(&info, 8), g64(&info, 16)), (code::SEGV_MAPERR as u32, gone + 0x10));
    assert_eq!(w.raise(pid, 14, 0x4, 0x10), Step::Exit, "a second SIGSEGV inside the handler kills");
    w.ended_by(pid, 11);
    assert!(w.h.logs.iter().any(|l| l.contains("killed by signal 11: vector 14")));
    w.assert_no_leaks();
}

#[test]
fn every_vector_reports_linux_signal_code_and_address() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // (vector, signal, si_code, si_addr)
    let cases: [(u8, u64, i32, u64); 7] = [
        (0, 8, code::FPE_INTDIV, AT),
        (1, 5, code::TRAP_BRKPT, AT),
        (3, 5, code::SI_KERNEL, 0),
        (6, 4, code::ILL_ILLOPN, AT),
        (12, 7, code::SI_KERNEL, 0),
        (13, 11, code::SI_KERNEL, 0),
        (17, 7, code::BUS_ADRALN, 0),
    ];
    for (vector, signo, si_code, addr) in cases {
        assert_eq!(w.sigaction(pid, signo, HANDLER, SA_SIGINFO_RESTORER, 0), 0);
        assert_eq!(w.raise(pid, vector, 0, 0), Step::Resume, "vector {vector}");
        let info = w.peek(pid, w.ctx[&pid].regs.rsi, 24);
        assert_eq!((g32(&info, 0), g32(&info, 8), g64(&info, 16)), (signo as u32, si_code as u32, addr), "{vector}");
        assert_eq!((greg(&mut w, pid, 20), greg(&mut w, pid, 22)), (u64::from(vector), 0), "REG_TRAPNO, no CR2");
        assert!(matches!(w.handler_returns(pid, None), Out::Val(_)), "{vector}: back at the instruction");
        assert_eq!(w.ctx[&pid].regs.rip, AT);
    }
    // #MF / #XM: the code comes from the unmasked x87 / SSE exception.
    let fpe = |v, x87, mxcsr| classify(v, 0, AT, false, x87, mxcsr);
    assert_eq!(fpe(16, (0x037b, 0x0004), 0).code, code::FPE_FLTDIV, "ZE unmasked in FCW");
    assert_eq!(fpe(16, (0x037f, 0x0004), 0).code, code::FPE_FLTINV, "masked: spurious, reported");
    assert_eq!(fpe(19, (0, 0), 0x1f80 & !(1 << 9) | 0x4).code, code::FPE_FLTDIV, "MXCSR ZE, ZM clear");
    assert_eq!(fpe(19, (0, 0), 0x1f80 & !(1 << 7) | 0x1).code, code::FPE_FLTINV);
    assert_eq!(fpe(19, (0, 0), 0x1f80 & !(1 << 10) | 0x8).code, code::FPE_FLTOVF);
    assert_eq!(fpe(19, (0, 0), 0x1f80 & !(1 << 11) | 0x10).code, code::FPE_FLTUND);
    assert_eq!(fpe(19, (0, 0), 0x1f80 & !(1 << 12) | 0x20).code, code::FPE_FLTRES);
    assert_eq!(fpe(19, (0, 0), 0).signo, 8);
    assert_eq!(classify(14, 0x1234, AT, true, (0, 0), 0), FaultSignal { signo: 11, code: 2, addr: 0x1234 });
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn a_stack_overflow_reaches_its_handler_on_the_alternate_stack() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // The thread's stack ran into its PROT_NONE guard page.
    let guard = w.page(pid, 0);
    let alt = w.scratch(pid, 4 * 4096);
    assert_eq!(w.sigaltstack(pid, alt, 4 * 4096), 0);
    assert_eq!(w.sigaction(pid, SIGSEGV, HANDLER, SA_SIGINFO_RESTORER | SA_ONSTACK, 0), 0);
    w.ctx.get_mut(&pid).unwrap().regs.rsp = guard + 64;
    assert_eq!(w.raise(pid, 14, 0x6, guard + 56), Step::Resume);
    let rsp = w.ctx[&pid].regs.rsp;
    assert!(rsp > alt && rsp < alt + 4 * 4096, "the frame is on the alternate stack");
    assert_eq!(greg(&mut w, pid, 15), guard + 64, "the saved RSP is the overflowed one");
    // Without SA_ONSTACK there is no room for the frame: SIGSEGV.
    let p2 = w.start("/bin/prog", &["prog"], rw());
    let guard2 = w.pages(p2, 0, 2) + 4096;
    assert_eq!(w.sigaction(p2, SIGSEGV, HANDLER, SA_SIGINFO_RESTORER, 0), 0);
    w.ctx.get_mut(&p2).unwrap().regs.rsp = guard2 + 64;
    assert_eq!(w.raise(p2, 14, 0x6, guard2 + 56), Step::Exit);
    w.ended_by(p2, 11);
    assert!(w.h.logs.iter().any(|l| l.contains("no room for the signal 11 frame")), "{:?}", w.h.logs);
    // A SIGBUS handler whose frame cannot be written ends by SIGSEGV too.
    let p3 = w.start("/bin/prog", &["prog"], rw());
    let guard3 = w.pages(p3, 0, 2) + 4096;
    assert_eq!(w.sigaction(p3, 7, HANDLER, SA_SIGINFO_RESTORER, 0), 0);
    w.ctx.get_mut(&p3).unwrap().regs.rsp = guard3 + 64;
    assert_eq!(w.raise(p3, 17, 0, 0), Step::Exit);
    w.ended_by(p3, 11);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn masks_nesting_and_resethand() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let guard = w.page(pid, 0);
    // SA_NODEFER: a fault inside the handler nests a second frame below.
    assert_eq!(w.sigaction(pid, SIGSEGV, HANDLER, SA_SIGINFO_RESTORER | SA_NODEFER, 0), 0);
    assert_eq!(w.raise(pid, 14, 0x4, guard), Step::Resume);
    let first = w.ctx[&pid].regs.rsp;
    assert_eq!(w.sigmask(pid), 0, "SA_NODEFER leaves SIGSEGV unblocked");
    assert_eq!(w.raise(pid, 14, 0x4, guard), Step::Resume);
    let second = w.ctx[&pid].regs.rsp;
    assert!(second < first, "nested below the first frame");
    // Unwinding: the inner frame returns into the outer handler, which returns past the fault.
    assert!(matches!(w.handler_returns(pid, None), Out::Val(_)));
    assert_eq!(w.ctx[&pid].regs.rsp, first, "back in the outer handler's frame");
    assert!(matches!(w.handler_returns(pid, Some(AT + 3)), Out::Val(_)));
    assert_eq!(w.ctx[&pid].regs.rip, AT + 3);
    // SA_RESETHAND: the first fault runs the handler and resets the
    // action; the next one kills.
    let p2 = w.start("/bin/prog", &["prog"], rw());
    let g2 = w.page(p2, 0);
    assert_eq!(w.sigaction(p2, SIGSEGV, HANDLER, SA_SIGINFO_RESTORER | SA_RESETHAND, 0), 0);
    assert_eq!(w.raise(p2, 14, 0x4, g2), Step::Resume);
    assert!(!matches!(w.handler_returns(p2, Some(AT + 3)), Out::Exit));
    assert_eq!(w.raise(p2, 14, 0x4, g2), Step::Exit);
    w.ended_by(p2, 11);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn linux_kills_when_no_handler_can_take_the_fault() {
    let mut w = world();
    // SIG_DFL.
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.raise(pid, 6, 0, 0), Step::Exit);
    w.ended_by(pid, 4);
    // SIG_IGN: a synchronous fault cannot be ignored.
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.sigaction(pid, 8, 1, 0, 0), 0);
    assert_eq!(w.raise(pid, 0, 0, 0), Step::Exit);
    w.ended_by(pid, 8);
    // Blocked by sigprocmask.
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.sigaction(pid, SIGSEGV, HANDLER, SA_SIGINFO_RESTORER, 0), 0);
    let set = w.scratch(pid, 4096);
    w.poke(pid, set, &(1u64 << 10).to_le_bytes());
    assert_eq!(w.call(pid, nr::RT_SIGPROCMASK, &[0, set, 0, 8]), 0);
    assert_eq!(w.raise(pid, 13, 0, 0), Step::Exit);
    w.ended_by(pid, 11);
    // No SA_RESTORER: the handler cannot be entered, SIGSEGV.
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.sigaction(pid, 5, HANDLER, 0x4, 0), 0);
    assert_eq!(w.raise(pid, 3, 0, 0), Step::Exit);
    w.ended_by(pid, 11);
    // A context that cannot enter Ring 3 again (a handler pointed RIP at
    // the kernel half): SIGSEGV.
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.l.unenterable(&mut w.h, pid, 0xffff_8000_0000_0000), Step::Exit);
    w.pump();
    w.ended_by(pid, 11);
    assert_eq!(w.l.stats().fault_signals, 0);
    w.assert_no_leaks();
}

/// The top user page (`2^47 - 4096 .. 2^47`) is reserved as on Linux
/// (`TASK_SIZE_MAX`): nothing can be mapped there, so no instruction ends on
/// the canonical boundary and no `SYSCALL` returns RCX = `2^47`. A context
/// that would resume at `2^47` anyway (a handler rewrote RIP) is refused by
/// the frame and the process dies with SIGSEGV.
#[test]
fn the_top_user_page_is_reserved() {
    const TOP: u64 = (1 << 47) - 4096;
    const FIXED: u64 = 0x32; // MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED
    const NOREPLACE: u64 = 0x10_0022; // MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE
    assert_eq!(crate::elf::USER_TOP, TOP, "USER_TOP is Linux's TASK_SIZE_MAX");
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.call(pid, nr::MMAP, &[TOP, 4096, 3, FIXED, u64::MAX, 0]), -ENOMEM, "MAP_FIXED on the top page");
    assert_eq!(w.call(pid, nr::MMAP, &[TOP, 4096, 3, NOREPLACE, u64::MAX, 0]), -ENOMEM);
    assert_eq!(w.call(pid, nr::MMAP, &[TOP - 4096, 8192, 3, FIXED, u64::MAX, 0]), -ENOMEM, "crossing into it");
    // A hint there is only a hint: the mapping lands below.
    let hinted = w.call(pid, nr::MMAP, &[TOP, 4096, 3, 0x22, u64::MAX, 0]);
    assert!(hinted > 0 && (hinted as u64) + 4096 <= TOP, "hinted mapping at {hinted:#x}");
    assert_eq!(w.call(pid, nr::MUNMAP, &[hinted as u64, 4096]), 0);
    assert_eq!(w.call(pid, nr::MPROTECT, &[TOP, 4096, 1]), -ENOMEM);
    // FS base: the last page is refused, the one below it accepted.
    assert_eq!(w.call(pid, nr::ARCH_PRCTL, &[0x1002, TOP]), -EPERM);
    assert_eq!(w.call(pid, nr::ARCH_PRCTL, &[0x1002, TOP - 4096]), 0);
    // What a SYSCALL in the last byte of that page would return to (and what
    // a handler could still write into its frame): refused, SIGSEGV.
    assert_eq!(w.l.unenterable(&mut w.h, pid, 1 << 47), Step::Exit);
    w.pump();
    w.ended_by(pid, 11);
    w.assert_no_leaks();
}
