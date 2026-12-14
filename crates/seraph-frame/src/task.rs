//! Cooperative kernel execution contexts.
//!
//! A [`Task`] is a *suspended* execution context: saved RSP (callee-saved
//! GPRs and RFLAGS are on its stack), its [`KernelStack`] and its
//! [`AddressSpace`]. Only the frame creates `Task`s: [`Task::spawn`] for new
//! contexts, and the switch itself for the one being suspended.
//!
//! [`switch_to`] saves the current context, loads `next`'s CR3 (if different)
//! and stack, and resumes it. The suspended context is handed to the caller's
//! `park` function *on the next context's stack*, i.e. only once it is fully
//! saved, so safe code can never hold a `Task` for a context that is running.
//!
//! Reclaim rules (sound with respect to `Pin`'s drop guarantee):
//! * a context whose entry function **returned** has no live frames left, so
//!   its stack is unmapped and freed right after the switch away from it;
//! * a suspended `Task` that is **dropped** is never resumed and its stack is
//!   leaked, never reused, because pinned values may still live on it.
//!
//! Per CPU: each CPU has its own current context, hand-off slot and saved
//! RSP (in its `smp::PerCpu`), and TSS.RSP0 follows the running context's
//! stack. A suspended `Task` may be resumed on any CPU. Interrupts stay
//! disabled across a switch; each context keeps its own RFLAGS.IF.

use core::arch::naked_asm;
use core::fmt;
use core::mem;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::paging::{self, AddressSpace, MapError};
use crate::stack::KernelStack;
use crate::sync::SpinLock;

/// RFLAGS for a new context: reserved bit 1 set, IF clear.
const INITIAL_RFLAGS: u64 = 0x2;

enum TaskStack {
    /// The frame's static boot stack (never freed).
    Boot,
    Kernel(KernelStack),
}

struct Running {
    stack: TaskStack,
    space: AddressSpace,
    tag: u64,
}

/// A suspended execution context.
pub struct Task {
    rsp: u64,
    inner: Option<Running>,
}

impl Task {
    /// Prepare a context that will run `entry(arg)` on `stack` in `space`.
    /// When `entry` returns, `on_exit()` (still on this stack) picks the
    /// context to switch to, and this context's stack is then freed.
    /// `tag` is an opaque label for the scheduler (e.g. a thread id).
    pub fn spawn(
        stack: KernelStack,
        space: AddressSpace,
        entry: fn(usize),
        arg: usize,
        on_exit: fn() -> Task,
        tag: u64,
    ) -> Result<Task, MapError> {
        if !paging::is_active() {
            return Err(MapError::NotActive);
        }
        let top = stack.top();
        let frame = initial_frame(entry as usize as u64, arg as u64, on_exit as usize as u64);
        let rsp = top - INITIAL_FRAME_BYTES;
        for (i, word) in frame.iter().enumerate() {
            stack.write_word(rsp + i as u64 * 8, *word);
        }
        Ok(Task { rsp, inner: Some(Running { stack: TaskStack::Kernel(stack), space, tag }) })
    }

    /// The scheduler's label.
    pub fn tag(&self) -> u64 {
        self.inner.as_ref().map_or(0, |r| r.tag)
    }

    /// The address space this context runs in.
    pub fn space(&self) -> &AddressSpace {
        &self.inner.as_ref().expect("task without context").space
    }

    /// Whether this is the boot context.
    pub fn is_boot(&self) -> bool {
        matches!(self.inner.as_ref().map(|r| &r.stack), Some(TaskStack::Boot))
    }

    /// `(guard page, bottom, top)` of its kernel stack; `None` for the boot context.
    pub fn stack_bounds(&self) -> Option<(u64, u64, u64)> {
        match self.inner.as_ref().map(|r| &r.stack) {
            Some(TaskStack::Kernel(s)) => Some((s.guard(), s.bottom(), s.top())),
            _ => None,
        }
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        // Never resumed: leak the stack (pinned data may live on it). The
        // address space handle is dropped normally.
        if let Some(r) = self.inner.take() {
            mem::forget(r.stack);
        }
    }
}

impl fmt::Debug for Task {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Task").field("tag", &self.tag()).field("rsp", &format_args!("{:#x}", self.rsp)).finish()
    }
}

/// Words pushed by [`raw_switch`] (RFLAGS, r15, r14, r13, r12, rbx, rbp) plus
/// its return address, plus 16 bytes of zeroed backtrace terminator, so the
/// trampoline starts with a 16-byte aligned RSP.
const INITIAL_FRAME_WORDS: usize = 10;
const INITIAL_FRAME_BYTES: u64 = INITIAL_FRAME_WORDS as u64 * 8;

/// Initial stack contents for a new context (lowest address first).
fn initial_frame(entry: u64, arg: u64, on_exit: u64) -> [u64; INITIAL_FRAME_WORDS] {
    frame_returning_to(trampoline as *const () as u64, entry, arg, on_exit)
}

fn frame_returning_to(ret: u64, r12: u64, r13: u64, r14: u64) -> [u64; INITIAL_FRAME_WORDS] {
    [
        INITIAL_RFLAGS,
        0,   // r15
        r14, // on_exit
        r13, // arg
        r12, // entry
        0,   // rbx
        0,   // rbp (terminates frame-pointer backtraces)
        ret,
        0, // fake return address for the trampoline
        0,
    ]
}

enum Handoff {
    None,
    Suspended { running: Running, park: fn(Task) },
    Exited { running: Running },
}

/// One CPU's context-switch state (lives in its `smp::PerCpu`).
pub(crate) struct CpuTasks {
    current: Option<Running>,
    handoff: Handoff,
}

impl CpuTasks {
    pub(crate) const fn new() -> Self {
        Self { current: None, handoff: Handoff::None }
    }
}

/// Context switches performed so far (all CPUs).
static SWITCHES: AtomicU64 = AtomicU64::new(0);

fn cpu() -> &'static SpinLock<CpuTasks> {
    &crate::smp::current().tasks
}

fn saved_rsp() -> *mut u64 {
    crate::smp::current().saved_rsp.as_ptr()
}

/// RSP0 for a context: top of its kernel stack (the CPU's idle/boot stack
/// for the boot context).
fn rsp0_for(running: &Running) -> u64 {
    match &running.stack {
        TaskStack::Kernel(s) => s.top(),
        TaskStack::Boot => crate::smp::current().idle_rsp0(),
    }
}

/// Context switches performed so far (all CPUs).
pub fn switch_count() -> u64 {
    SWITCHES.load(Ordering::Relaxed)
}

/// Tag of the context running on this CPU (0 for its boot context).
pub fn current_tag() -> u64 {
    cpu().lock().current.as_ref().map_or(0, |r| r.tag)
}

fn boot_running() -> Running {
    Running { stack: TaskStack::Boot, space: AddressSpace::kernel(), tag: 0 }
}

/// Suspend the current context, resume `next`. Once the current context is
/// saved, `park` receives it (running on `next`'s stack). Returns when some
/// context switches back to this one.
pub fn switch_to(mut next: Task, park: fn(Task)) {
    let running = next.inner.take().expect("task without context");
    let (rsp, root, rsp0) = (next.rsp, running.space.root(), rsp0_for(&running));
    // Interrupts off from here until the incoming context restores its own
    // RFLAGS: this CPU's state must not change under us (or migrate).
    crate::cpu::disable_interrupts();
    let save = saved_rsp();
    {
        let mut cpu = cpu().lock();
        assert!(matches!(cpu.handoff, Handoff::None), "context switch re-entered");
        let prev = cpu.current.take().unwrap_or_else(boot_running);
        cpu.current = Some(running);
        cpu.handoff = Handoff::Suspended { running: prev, park };
    }
    SWITCHES.fetch_add(1, Ordering::Relaxed);
    crate::smp::current().set_rsp0(rsp0);
    // SAFETY: `rsp` is the saved stack pointer of a suspended context (or a
    // fresh one built by `spawn`) whose stack is mapped in the kernel half,
    // which every address space shares; `root` is a live root table (the
    // running context now holds a handle to it). The current context's
    // registers are saved on its own stack, which stays mapped and unused
    // until something switches back to it.
    unsafe { raw_switch(save, rsp, root) };
    finish_switch();
}

/// Called on the incoming context right after every switch: complete the
/// hand-off of the outgoing one.
fn finish_switch() {
    let handoff = mem::replace(&mut cpu().lock().handoff, Handoff::None);
    // This CPU's slot, written by `raw_switch` just now.
    let rsp = crate::smp::current().saved_rsp.load(Ordering::Relaxed);
    match handoff {
        Handoff::Suspended { running, park } => park(Task { rsp, inner: Some(running) }),
        // The exited context's stack holds no live frames: free it.
        Handoff::Exited { running } => drop(running),
        Handoff::None => {}
    }
}

/// Never returns: switch away from a context whose entry function returned.
fn exit_to(mut next: Task) -> ! {
    let running = next.inner.take().expect("task without context");
    let (rsp, root, rsp0) = (next.rsp, running.space.root(), rsp0_for(&running));
    crate::cpu::disable_interrupts();
    let save = saved_rsp();
    {
        let mut cpu = cpu().lock();
        let prev = cpu.current.take().expect("exiting context is not current");
        cpu.current = Some(running);
        cpu.handoff = Handoff::Exited { running: prev };
    }
    SWITCHES.fetch_add(1, Ordering::Relaxed);
    crate::smp::current().set_rsp0(rsp0);
    // SAFETY: as in `switch_to`. The outgoing context is never resumed; only
    // frame frames (`task_main`) remain on its stack, which the incoming side
    // frees in `finish_switch`.
    unsafe { raw_switch(save, rsp, root) };
    unreachable!("exited context resumed");
}

// The Rust fn pointers only travel through registers as plain addresses (the
// trampoline moves r12/r13/r14 into the first argument registers); they are
// called with the Rust ABI, never the C one.
#[allow(improper_ctypes_definitions)]
extern "C" fn task_main(entry: fn(usize), arg: usize, on_exit: fn() -> Task) -> ! {
    finish_switch();
    entry(arg);
    let next = on_exit();
    exit_to(next)
}

/// First code a new context runs (via `raw_switch`'s `ret`): r12/r13/r14
/// hold entry/arg/on_exit; RSP is 16-byte aligned.
#[unsafe(naked)]
extern "C" fn trampoline() -> ! {
    naked_asm!("mov rdi, r12", "mov rsi, r13", "mov rdx, r14", "call {main}", "ud2", main = sym task_main)
}

/// Save callee-saved registers + RFLAGS on the current stack, store RSP at
/// `*save`, load CR3 = `root` if it differs, switch to `next_rsp`, restore.
///
/// # Safety
/// `next_rsp` must be a frame saved by this function (or built by
/// `initial_frame`) on a stack mapped in `root`'s kernel half; `root` must be
/// a valid root table mapping all kernel code, data and stacks; `save` must
/// be valid for an 8-byte write.
#[unsafe(naked)]
unsafe extern "C" fn raw_switch(save: *mut u64, next_rsp: u64, root: u64) {
    naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "pushfq",
        "mov [rdi], rsp",
        "mov rax, cr3",
        "cmp rax, rdx",
        "je 2f",
        "mov cr3, rdx",
        "2:",
        "mov rsp, rsi",
        "popfq",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
    )
}

/// Self-test of [`raw_switch`] alone, with no Rust frames around it that
/// could save registers on its behalf: load `sentinel ^ salt` into every
/// callee-saved register, switch to a scratch context that immediately
/// switches back, and compare. Returns `true` if all six survived.
#[cfg(feature = "selftest")]
pub fn raw_switch_round_trip(salt: u64) -> Result<bool, MapError> {
    let stack = KernelStack::new()?;
    let frame = frame_returning_to(bounce as *const () as u64, 0, 0, 0);
    let rsp = stack.top() - INITIAL_FRAME_BYTES;
    for (i, word) in frame.iter().enumerate() {
        stack.write_word(rsp + i as u64 * 8, *word);
    }
    crate::cpu::disable_interrupts();
    // SAFETY: `rsp` is a fresh frame on a mapped kernel stack that returns
    // into `bounce`, which switches straight back to the context saved in
    // `BOUNCE_HOME` by the asm below (same CR3 throughout). The checker saves
    // and restores every callee-saved register it uses.
    let ok = unsafe { check_raw_switch(rsp, salt) } == 0;
    // The scratch context is parked inside `bounce` forever; only frame asm
    // frames live on its stack, so freeing it is fine.
    drop(stack);
    Ok(ok)
}

#[cfg(feature = "selftest")]
static BOUNCE_HOME: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "selftest")]
static BOUNCE_DISCARD: AtomicU64 = AtomicU64::new(0);

/// Scratch context: trash every callee-saved register (so nothing can leak
/// through unrestored), then switch straight back to `BOUNCE_HOME`.
#[cfg(feature = "selftest")]
#[unsafe(naked)]
extern "C" fn bounce() -> ! {
    naked_asm!(
        "mov rbx, -1", "mov rbp, -1", "mov r12, -1", "mov r13, -1", "mov r14, -1", "mov r15, -1",
        "lea rdi, [rip + {discard}]",
        "mov rsi, qword ptr [rip + {home}]",
        "mov rdx, cr3",
        "call {switch}",
        "ud2",
        discard = sym BOUNCE_DISCARD,
        home = sym BOUNCE_HOME,
        switch = sym raw_switch,
    )
}

/// # Safety
/// `next_rsp` must be a frame that switches back to `BOUNCE_HOME`.
#[cfg(feature = "selftest")]
#[unsafe(naked)]
unsafe extern "C" fn check_raw_switch(next_rsp: u64, salt: u64) -> u64 {
    use crate::selftest::sentinel;
    naked_asm!(
        "push rbp", "push rbx", "push r12", "push r13", "push r14", "push r15",
        "sub rsp, 8",
        "mov [rsp], rsi",
        "mov rbx, {s3}", "xor rbx, rsi",
        "mov rbp, {s5}", "xor rbp, rsi",
        "mov r12, {s12}", "xor r12, rsi",
        "mov r13, {s13}", "xor r13, rsi",
        "mov r14, {s14}", "xor r14, rsi",
        "mov r15, {s15}", "xor r15, rsi",
        "mov rsi, rdi",
        "lea rdi, [rip + {home}]",
        "mov rdx, cr3",
        "call {switch}",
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
        home = sym BOUNCE_HOME,
        switch = sym raw_switch,
        s3 = const sentinel(3), s5 = const sentinel(5),
        s12 = const sentinel(12), s13 = const sentinel(13), s14 = const sentinel(14), s15 = const sentinel(15),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_frame_matches_raw_switch_pop_order() {
        let f = initial_frame(0xe, 0xa, 0xd);
        assert_eq!(f[0], INITIAL_RFLAGS, "popfq first");
        assert_eq!(INITIAL_RFLAGS & (1 << 9), 0, "interrupts stay disabled");
        assert_eq!((f[4], f[3], f[2]), (0xe, 0xa, 0xd), "r12 = entry, r13 = arg, r14 = on_exit");
        assert_eq!(f[6], 0, "rbp = 0 ends backtraces");
        assert_eq!(f[7], trampoline as *const () as u64, "ret lands in the trampoline");
        // After 7 pops + ret, RSP = top - 16: aligned for the trampoline's call.
        assert_eq!((INITIAL_FRAME_BYTES - 8 * 8) % 16, 0);
        assert_eq!(&f[8..], &[0, 0]);
    }
}
