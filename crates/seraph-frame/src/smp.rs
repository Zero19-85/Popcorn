//! Symmetric multiprocessing: per-CPU state, application-processor bring-up,
//! cross-CPU calls and TLB shootdown.
//!
//! * Every CPU has a [`PerCpu`] block whose address is its GS base
//!   (`gs:[0]` holds a self pointer). It carries the CPU's own GDT and TSS
//!   (IST1..3 + an RSP0 slot updated on every context switch, ready for
//!   Ring 3), its context-switch state, counters and a call mailbox.
//! * APs are woken through Limine's MP protocol: the BSP prepares a
//!   `PerCpu` with guard-paged stacks, then writes the AP's `goto_address`.
//!   [`ap_entry`] switches the AP to Aetherion's page tables and stack, loads
//!   its GDT/TSS, the shared IDT and GS, enables its local APIC (in the BSP's
//!   mode: x2APIC or xAPIC) and idles in `hlt`.
//! * TLB shootdown: after removing a kernel translation, the frame sends a
//!   broadcast IPI and waits until every online CPU acknowledged the
//!   request. Waiters in spin loops service requests too (see
//!   `sync::relax`), and a CPU halting forever first goes offline, so a
//!   shootdown can never wait for a CPU that will not answer.

use core::cell::UnsafeCell;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::gdt::{GDT_ENTRIES, TaskStateSegment};
#[cfg(target_os = "none")]
use crate::gdt::{IST_DOUBLE_FAULT, IST_MACHINE_CHECK, IST_NMI};
use crate::stack::KernelStack;
use crate::sync::SpinLock;
use crate::task::CpuTasks;

/// Upper bound on CPUs Aetherion manages.
pub const MAX_CPUS: usize = 256;

/// A cross-CPU call: function and argument.
type Call = (fn(usize), usize);

/// One CPU's frame-owned state. Lives forever (BSP: static; APs: leaked heap).
#[repr(C)]
pub(crate) struct PerCpu {
    // ---- header read by assembly (offsets checked below) ----
    /// `gs:[0]`: this block's own address.
    self_ptr: AtomicU64,
    /// Initial RSP of the AP's idle context (`ap_entry` loads it).
    boot_stack: AtomicU64,
    /// Kernel RSP saved by `user::enter_user` while Ring 3 runs.
    pub(crate) user_krsp: AtomicU64,
    /// `*mut UserContext` of the Ring-3 context running on this CPU (0 = none).
    pub(crate) user_ctx: AtomicU64,
    /// Scratch slot for the user RSP in the SYSCALL entry.
    pub(crate) user_scratch: AtomicU64,
    // ----
    index: u32,
    apic_id: AtomicU32,
    online: AtomicBool,
    lapic: AtomicBool,
    pub(crate) gdt: [AtomicU64; GDT_ENTRIES],
    /// This CPU's LDT (what LDTR names): a copy of the entering context's
    /// process LDT, written only by this CPU with interrupts off
    /// (`user::run`), read by the CPU on segment loads.
    pub(crate) ldt: [AtomicU64; crate::seg::LDT_ENTRIES],
    /// Key of the process LDT copied into `ldt` (0: none, LDTR null) and how
    /// many leading entries may be non-zero.
    pub(crate) ldt_key: AtomicU64,
    pub(crate) ldt_len: AtomicUsize,
    tss: UnsafeCell<TaskStateSegment>,
    /// Context-switch state of this CPU (see `task`).
    pub(crate) tasks: SpinLock<CpuTasks>,
    /// Where `raw_switch` stores the outgoing RSP on this CPU.
    pub(crate) saved_rsp: AtomicU64,
    /// RSP0 for this CPU's boot/idle context.
    idle_rsp0: AtomicU64,
    ticks: AtomicU64,
    interrupts: AtomicU64,
    shoot_ack: AtomicU64,
    shoot_ipis: AtomicU64,
    call: SpinLock<Option<Call>>,
    call_posted: AtomicU64,
    call_done: AtomicU64,
    /// FS/GS base shadow (`user::run`): the context token and the values
    /// last written to IA32_FS_BASE / IA32_KERNEL_GS_BASE on this CPU
    /// (token 0: unknown, write both).
    pub(crate) seg_token: AtomicU64,
    pub(crate) seg_fs: AtomicU64,
    pub(crate) seg_gs: AtomicU64,
    /// Ring-3 entries that wrote the base MSRs / skipped them.
    pub(crate) seg_writes: AtomicU64,
    pub(crate) seg_skips: AtomicU64,
    /// Ring-3 resumes by SYSRETQ / IRETQ, and entries that found SS not
    /// holding the kernel data selector (see `user::run`).
    pub(crate) ret_sysret: AtomicU64,
    pub(crate) ret_iret: AtomicU64,
    pub(crate) ss_reloads: AtomicU64,
    /// AP stacks: idle, #DF, NMI, #MC (never freed).
    _stacks: Option<[KernelStack; 4]>,
}

/// GS-relative offsets used by assembly.
pub(crate) const GS_USER_KRSP: usize = 16;
pub(crate) const GS_USER_CTX: usize = 24;
pub(crate) const GS_USER_SCRATCH: usize = 32;
/// GS-relative offset of this CPU's TSS.RSP0.
pub(crate) const GS_TSS_RSP0: usize = core::mem::offset_of!(PerCpu, tss) + 4;

const _: () = {
    assert!(core::mem::offset_of!(PerCpu, self_ptr) == 0);
    assert!(core::mem::offset_of!(PerCpu, boot_stack) == 8);
    assert!(core::mem::offset_of!(PerCpu, user_krsp) == GS_USER_KRSP);
    assert!(core::mem::offset_of!(PerCpu, user_ctx) == GS_USER_CTX);
    assert!(core::mem::offset_of!(PerCpu, user_scratch) == GS_USER_SCRATCH);
    assert!(core::mem::offset_of!(TaskStateSegment, privilege_stacks) == 4);
};

// SAFETY: every field is an atomic, a lock, or immutable after construction,
// except `tss`, which only the frame writes (RSP0/IST words, by volatile
// stores on the owning CPU, or before the CPU is started) and the CPU
// hardware reads. No Rust reference to the TSS contents is ever created
// after the block is published.
unsafe impl Sync for PerCpu {}

impl PerCpu {
    const fn new(index: u32) -> Self {
        Self {
            self_ptr: AtomicU64::new(0),
            boot_stack: AtomicU64::new(0),
            user_krsp: AtomicU64::new(0),
            user_ctx: AtomicU64::new(0),
            user_scratch: AtomicU64::new(0),
            index,
            apic_id: AtomicU32::new(0),
            online: AtomicBool::new(false),
            lapic: AtomicBool::new(false),
            gdt: [const { AtomicU64::new(0) }; GDT_ENTRIES],
            ldt: [const { AtomicU64::new(0) }; crate::seg::LDT_ENTRIES],
            ldt_key: AtomicU64::new(0),
            ldt_len: AtomicUsize::new(0),
            tss: UnsafeCell::new(TaskStateSegment::new()),
            tasks: SpinLock::new(CpuTasks::new()),
            saved_rsp: AtomicU64::new(0),
            idle_rsp0: AtomicU64::new(0),
            ticks: AtomicU64::new(0),
            interrupts: AtomicU64::new(0),
            shoot_ack: AtomicU64::new(0),
            shoot_ipis: AtomicU64::new(0),
            call: SpinLock::new(None),
            call_posted: AtomicU64::new(0),
            call_done: AtomicU64::new(0),
            seg_token: AtomicU64::new(0),
            seg_fs: AtomicU64::new(0),
            seg_gs: AtomicU64::new(0),
            seg_writes: AtomicU64::new(0),
            seg_skips: AtomicU64::new(0),
            ret_sysret: AtomicU64::new(0),
            ret_iret: AtomicU64::new(0),
            ss_reloads: AtomicU64::new(0),
            _stacks: None,
        }
    }

    fn tss_ptr(&self) -> *mut TaskStateSegment {
        self.tss.get()
    }

    /// Set TSS.RSP0 (stack loaded on a CPL3 -> CPL0 transition).
    pub(crate) fn set_rsp0(&self, rsp0: u64) {
        let p = self.tss_ptr();
        // SAFETY: `p` points at this CPU's live TSS; the field is written with
        // an unaligned volatile store (the TSS is packed) and no Rust
        // reference to it exists. Only the owning CPU calls this (from
        // `task::switch_to`), and only its own privilege transitions read it.
        unsafe { core::ptr::write_unaligned(&raw mut (*p).privilege_stacks[0], rsp0) }
    }

    pub(crate) fn rsp0(&self) -> u64 {
        let p = self.tss_ptr();
        // SAFETY: as for `set_rsp0`; an unaligned volatile-free read of a u64.
        unsafe { core::ptr::read_unaligned(&raw const (*p).privilege_stacks[0]) }
    }

    fn set_ist(&self, ist: u8, top: u64) {
        let p = self.tss_ptr();
        // SAFETY: as for `set_rsp0`; called before the TSS is loaded.
        unsafe { core::ptr::write_unaligned(&raw mut (*p).interrupt_stacks[usize::from(ist - 1)], top) }
    }

    pub(crate) fn idle_rsp0(&self) -> u64 {
        self.idle_rsp0.load(Ordering::Relaxed)
    }
}

static BSP: PerCpu = PerCpu::new(0);
static CPUS: [AtomicPtr<PerCpu>; MAX_CPUS] = [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_CPUS];
static CPU_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Set once the BSP's GS base points at [`BSP`].
static GS_READY: AtomicBool = AtomicBool::new(false);

fn cpu(index: usize) -> Option<&'static PerCpu> {
    let p = CPUS.get(index)?.load(Ordering::Acquire);
    // SAFETY: non-null entries are published `&'static PerCpu`s (the BSP
    // static or a leaked box), never freed.
    unsafe { p.as_ref() }
}

fn registered() -> impl Iterator<Item = &'static PerCpu> {
    (0..CPU_COUNT.load(Ordering::Acquire).min(MAX_CPUS)).filter_map(cpu)
}

/// The current CPU's block.
pub(crate) fn current() -> &'static PerCpu {
    if !GS_READY.load(Ordering::Acquire) {
        return &BSP;
    }
    let p: u64;
    // SAFETY: once `GS_READY` is set, every CPU that runs Rust code has its
    // GS base pointing at its own `PerCpu` (the BSP sets it before the flag,
    // APs in `ap_entry` before any Rust code), whose first word is a self
    // pointer. Reading it has no side effects.
    unsafe { core::arch::asm!("mov {}, gs:[0]", out(reg) p, options(nostack, readonly, preserves_flags)) };
    // SAFETY: the self pointer of a live, never-freed `PerCpu`.
    unsafe { &*(p as *const PerCpu) }
}

/// Load `cpu`'s GDT + TSS and point GS at it (on the CPU itself).
#[cfg(target_os = "none")]
fn load_cpu_tables(cpu: &'static PerCpu) {
    let addr = cpu as *const PerCpu as u64;
    cpu.self_ptr.store(addr, Ordering::Relaxed);
    crate::gdt::load(&cpu.gdt, cpu.tss_ptr() as u64, cpu.ldt.as_ptr() as u64);
    // SAFETY: GS base := this CPU's own, 'static `PerCpu` (see `current`);
    // KERNEL_GS_BASE := 0 until Ring 3 uses `swapgs`. Neither write touches memory.
    unsafe {
        crate::cpu::write_msr(crate::cpu::MSR_GS_BASE, addr);
        crate::cpu::write_msr(crate::cpu::MSR_KERNEL_GS_BASE, 0);
    }
}

/// BSP: build and load its GDT/TSS (ISTs on the static guarded stacks) and
/// set its GS base. Called first thing by the frame entry.
#[cfg(target_os = "none")]
pub(crate) fn init_bsp() {
    use crate::stack;
    BSP.set_ist(IST_DOUBLE_FAULT, stack::IST_DOUBLE_FAULT.top());
    BSP.set_ist(IST_NMI, stack::IST_NMI.top());
    BSP.set_ist(IST_MACHINE_CHECK, stack::IST_MACHINE_CHECK.top());
    let boot_top = stack::BOOT_STACK.top();
    BSP.set_rsp0(boot_top);
    BSP.idle_rsp0.store(boot_top, Ordering::Relaxed);
    load_cpu_tables(&BSP);
    CPUS[0].store((&raw const BSP).cast_mut(), Ordering::Release);
    CPU_COUNT.store(1, Ordering::Release);
    BSP.online.store(true, Ordering::Release);
    GS_READY.store(true, Ordering::Release);
}

/// Mark the current CPU as no longer answering IPIs (it is about to halt).
pub(crate) fn go_offline() {
    if GS_READY.load(Ordering::Acquire) {
        current().online.store(false, Ordering::SeqCst);
    }
}

/// Record that the local APIC (x2APIC or xAPIC) is enabled on the current CPU.
pub(crate) fn set_local_apic(apic_id: u32) {
    let c = current();
    c.apic_id.store(apic_id, Ordering::Relaxed);
    c.lapic.store(true, Ordering::Release);
}

/// Whether the local APIC is enabled on the current CPU.
pub(crate) fn local_apic_enabled() -> bool {
    current().lapic.load(Ordering::Acquire)
}

pub(crate) fn count_interrupt() {
    current().interrupts.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn count_tick() -> u64 {
    current().ticks.fetch_add(1, Ordering::Relaxed) + 1
}

// ---------------------------------------------------------------------------
// Public, safe view
// ---------------------------------------------------------------------------

/// Snapshot of one CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuInfo {
    /// Logical index (0 = BSP).
    pub index: usize,
    /// APIC ID (valid once its APIC is enabled).
    pub apic_id: u32,
    /// Running Aetherion code and answering IPIs.
    pub online: bool,
    /// Local APIC timer interrupts taken.
    pub ticks: u64,
    /// External interrupts (incl. IPIs) taken.
    pub interrupts: u64,
    /// TLB shootdown requests serviced.
    pub shootdowns: u64,
    /// Current TSS.RSP0.
    pub rsp0: u64,
    /// Address of its GDT.
    pub gdt: u64,
    /// Address of its TSS.
    pub tss: u64,
    /// Its GS base (its per-CPU block).
    pub gs_base: u64,
}

fn info(c: &PerCpu) -> CpuInfo {
    CpuInfo {
        index: c.index as usize,
        apic_id: c.apic_id.load(Ordering::Relaxed),
        online: c.online.load(Ordering::Acquire),
        ticks: c.ticks.load(Ordering::Relaxed),
        interrupts: c.interrupts.load(Ordering::Relaxed),
        shootdowns: c.shoot_ipis.load(Ordering::Relaxed),
        rsp0: c.rsp0(),
        gdt: c.gdt.as_ptr() as u64,
        tss: c.tss_ptr() as u64,
        gs_base: c as *const PerCpu as u64,
    }
}

/// Logical index of the calling CPU (0 = BSP).
pub fn cpu_index() -> usize {
    current().index as usize
}

/// CPUs known to the frame (BSP + every AP Aetherion tried to start).
pub fn cpu_count() -> usize {
    CPU_COUNT.load(Ordering::Acquire)
}

/// Ring-3 entries, summed over CPUs, that wrote the FS/GS base MSRs and that
/// found them already holding the context's values (see `user::run`).
pub fn segment_base_stats() -> (u64, u64) {
    registered()
        .fold((0, 0), |(w, s), c| (w + c.seg_writes.load(Ordering::Relaxed), s + c.seg_skips.load(Ordering::Relaxed)))
}

/// How Ring 3 was entered, summed over every CPU (see `user::run`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReturnStats {
    /// Resumes after a SYSCALL whose RCX/R11 still held RIP/RFLAGS.
    pub sysret: u64,
    /// Every other entry: first entries, resumes after a trap, and contexts
    /// whose RCX, R11, RIP or RFLAGS changed since the SYSCALL.
    pub iret: u64,
    /// Entries that found SS not holding the kernel data selector (a
    /// Ring-3 trap leaves it null) and reloaded it first.
    pub ss_reloads: u64,
}

/// Ring-3 entry statistics.
pub fn return_stats() -> ReturnStats {
    registered().fold(ReturnStats::default(), |r, c| ReturnStats {
        sysret: r.sysret + c.ret_sysret.load(Ordering::Relaxed),
        iret: r.iret + c.ret_iret.load(Ordering::Relaxed),
        ss_reloads: r.ss_reloads + c.ss_reloads.load(Ordering::Relaxed),
    })
}

/// CPUs currently online.
pub fn online_count() -> usize {
    registered().filter(|c| c.online.load(Ordering::Acquire)).count()
}

/// Snapshot of CPU `index`.
pub fn cpu_info(index: usize) -> Option<CpuInfo> {
    cpu(index).map(info)
}

/// Snapshot of every known CPU.
pub fn cpus() -> impl Iterator<Item = CpuInfo> {
    registered().map(info)
}

/// GS base of the calling CPU, read back from the MSR.
pub fn read_gs_base() -> u64 {
    // SAFETY: IA32_GS_BASE exists on every x86_64 CPU.
    unsafe { crate::cpu::read_msr(crate::cpu::MSR_GS_BASE) }
}

/// SMP errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmpError {
    /// The bootloader did not provide an MP response.
    NoMpResponse,
    /// APs were already started.
    AlreadyStarted,
    /// Must be called on the BSP.
    NotBsp,
    /// Paging, heap or the local APIC not ready on the BSP.
    NotReady,
    /// No such CPU, or it is offline.
    NoSuchCpu,
    /// Out of memory for stacks.
    OutOfMemory,
    /// The CPU's call mailbox is busy.
    Busy,
}

/// What [`start_aps`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartReport {
    /// CPUs reported by the bootloader (incl. the BSP).
    pub reported: usize,
    /// APs given a `goto_address`.
    pub started: usize,
    /// The bootloader enabled x2APIC on every CPU.
    pub bootloader_x2apic: bool,
}

static STARTED: AtomicBool = AtomicBool::new(false);
/// Root table APs switch to (the kernel's).
static AP_CR3: AtomicU64 = AtomicU64::new(0);

/// Wake every application processor (BSP only, once; needs paging, the
/// heap and the BSP's local APIC). Returns immediately; poll [`online_count`].
#[cfg(target_os = "none")]
pub fn start_aps() -> Result<StartReport, SmpError> {
    use alloc::boxed::Box;

    let mp = crate::boot::limine::mp().ok_or(SmpError::NoMpResponse)?;
    if cpu_index() != 0 {
        return Err(SmpError::NotBsp);
    }
    let root = crate::paging::kernel_root().ok_or(SmpError::NotReady)?;
    if crate::heap::arena().is_none() || !local_apic_enabled() {
        return Err(SmpError::NotReady);
    }
    if STARTED.swap(true, Ordering::AcqRel) {
        return Err(SmpError::AlreadyStarted);
    }
    AP_CR3.store(root, Ordering::Release);
    let mut started = 0;
    for ap in mp.cpus().filter(|c| c.lapic_id != mp.bsp_lapic_id) {
        let index = CPU_COUNT.load(Ordering::Acquire);
        if index >= MAX_CPUS {
            break;
        }
        let stacks = [KernelStack::new(), KernelStack::new(), KernelStack::new(), KernelStack::new()];
        let [Ok(idle), Ok(df), Ok(nmi), Ok(mc)] = stacks else { return Err(SmpError::OutOfMemory) };
        let mut block = PerCpu::new(index as u32);
        block.apic_id = AtomicU32::new(ap.lapic_id);
        block.set_ist(IST_DOUBLE_FAULT, df.top());
        block.set_ist(IST_NMI, nmi.top());
        block.set_ist(IST_MACHINE_CHECK, mc.top());
        block.set_rsp0(idle.top());
        block.idle_rsp0 = AtomicU64::new(idle.top());
        block.boot_stack = AtomicU64::new(idle.top());
        block._stacks = Some([idle, df, nmi, mc]);
        let leaked: &'static PerCpu = Box::leak(Box::new(block));
        leaked.self_ptr.store(leaked as *const PerCpu as u64, Ordering::Relaxed);
        CPUS[index].store((leaked as *const PerCpu).cast_mut(), Ordering::Release);
        CPU_COUNT.store(index + 1, Ordering::Release);
        ap.start(ap_entry as *const () as u64, leaked as *const PerCpu as u64);
        started += 1;
    }
    Ok(StartReport { reported: mp.cpu_count, started, bootloader_x2apic: mp.x2apic })
}

/// AP entry from Limine (`rdi` = its `limine_mp_info`, whose
/// `extra_argument` is our `PerCpu`). Long mode, Limine's page tables and a
/// Limine stack, interrupts off. Before any Rust code: NXE, PAT and WP like
/// the BSP, GS base, Aetherion's root table (from a kernel-image static, mapped
/// in both), then the AP's own guard-paged stack.
#[cfg(target_os = "none")]
#[unsafe(naked)]
extern "C" fn ap_entry() -> ! {
    core::arch::naked_asm!(
        "mov rbx, [rdi + 24]",
        "mov ecx, {efer}",
        "rdmsr",
        "or eax, {nxe}",
        "wrmsr",
        "mov ecx, {pat}",
        "mov eax, {pat_lo}",
        "mov edx, {pat_hi}",
        "wrmsr",
        "mov rax, cr0",
        "or rax, {wp}",
        "mov cr0, rax",
        "mov ecx, {gs}",
        "mov rax, rbx",
        "mov rdx, rbx",
        "shr rdx, 32",
        "wrmsr",
        "mov rax, qword ptr [rip + {cr3}]",
        "mov cr3, rax",
        "mov rsp, [rbx + 8]",
        "xor ebp, ebp",
        "mov rdi, rbx",
        "call {main}",
        "ud2",
        efer = const crate::cpu::MSR_EFER,
        nxe = const crate::cpu::EFER_NXE,
        pat = const crate::cpu::MSR_PAT,
        pat_lo = const (crate::pte::PAT_VALUE & 0xffff_ffff) as u32,
        pat_hi = const (crate::pte::PAT_VALUE >> 32) as u32,
        wp = const crate::cpu::CR0_WP,
        gs = const crate::cpu::MSR_GS_BASE,
        cr3 = sym AP_CR3,
        main = sym ap_main,
    )
}

#[cfg(target_os = "none")]
extern "C" fn ap_main(cpu: &'static PerCpu) -> ! {
    load_cpu_tables(cpu);
    crate::idt::load();
    crate::user::init_cpu();
    // Join shootdowns: take the current generation as acknowledged, go
    // online, then drop anything cached before (covers a request whose
    // initiator did not see us online yet).
    cpu.shoot_ack.store(SHOOT_GEN.load(Ordering::Acquire), Ordering::Release);
    cpu.online.store(true, Ordering::SeqCst);
    crate::cpu::flush_tlb_all();
    if crate::apic::init_local().is_err() {
        crate::serial::write_str("seraph-frame: AP without a usable local APIC (mode or base differs); parking it\n");
        crate::cpu::halt_forever();
    }
    idle()
}

/// AP idle loop: run posted calls (interrupts enabled), then the idle hook
/// (the scheduler), otherwise `hlt`.
#[cfg(target_os = "none")]
fn idle() -> ! {
    let me = current();
    loop {
        crate::cpu::disable_interrupts();
        let job = me.call.lock().take();
        match job {
            Some((f, arg)) => {
                crate::cpu::enable_interrupts();
                f(arg);
                me.call_done.fetch_add(1, Ordering::AcqRel);
            }
            None => {
                // Interrupts are still off: anything the hook found nothing to
                // do about and that is signalled later comes with a wake-up
                // IPI, held pending until `sti` and ending the `hlt`.
                if !idle_hook().is_some_and(|f| f()) {
                    crate::cpu::wait_for_interrupt();
                }
            }
        }
    }
}

/// Idle hook: called by idle APs with interrupts disabled; returns whether
/// it did any work (then the loop polls again instead of halting).
pub type IdleHook = fn() -> bool;

static IDLE_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

fn idle_hook() -> Option<IdleHook> {
    let p = IDLE_HOOK.load(Ordering::Acquire);
    // SAFETY: only `set_idle_hook` stores into IDLE_HOOK, and only values
    // cast from an `IdleHook` (a non-null fn pointer, pointer-sized).
    (!p.is_null()).then(|| unsafe { core::mem::transmute::<*mut (), IdleHook>(p) })
}

/// Install the function idle APs call before halting (the kernel's
/// scheduler: it may switch to a ready context and return later). It runs
/// with interrupts disabled; anything that makes work for an idle CPU must
/// [`kick`] it.
pub fn set_idle_hook(hook: IdleHook) {
    IDLE_HOOK.store(hook as *mut (), Ordering::Release);
}

/// Send CPU `index` a wake-up IPI: ends its `hlt`, or makes Ring-3 code
/// running there exit `user::run` with `Exit::Interrupted` (a reschedule
/// request). Returns `false` for the calling CPU or an offline one.
pub fn kick(index: usize) -> bool {
    let Some(c) = cpu(index).filter(|c| c.online.load(Ordering::Acquire)) else { return false };
    if index == cpu_index() {
        return false;
    }
    crate::apic::send_frame_ipi(c.apic_id.load(Ordering::Relaxed), crate::irq::WAKE_VECTOR);
    true
}

// ---------------------------------------------------------------------------
// Cross-CPU calls
// ---------------------------------------------------------------------------

/// A call posted with [`post`]; wait for it with [`wait`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct Ticket {
    cpu: usize,
    seq: u64,
}

/// Queue `f(arg)` to run on AP `index` (in its idle loop, interrupts
/// enabled). Fails if the CPU is offline, is the caller, or already has a
/// call queued.
pub fn post(index: usize, f: fn(usize), arg: usize) -> Result<Ticket, SmpError> {
    let c = cpu(index).filter(|c| c.online.load(Ordering::Acquire)).ok_or(SmpError::NoSuchCpu)?;
    if index == cpu_index() || index == 0 {
        return Err(SmpError::NoSuchCpu); // the BSP has no idle loop
    }
    {
        let mut slot = c.call.lock();
        if slot.is_some() {
            return Err(SmpError::Busy);
        }
        *slot = Some((f, arg));
    }
    let seq = c.call_posted.fetch_add(1, Ordering::AcqRel) + 1;
    crate::apic::send_frame_ipi(c.apic_id.load(Ordering::Relaxed), crate::irq::WAKE_VECTOR);
    Ok(Ticket { cpu: index, seq })
}

/// Whether a posted call has finished.
pub fn is_done(t: Ticket) -> bool {
    cpu(t.cpu).is_some_and(|c| c.call_done.load(Ordering::Acquire) >= t.seq)
}

/// Wait for a posted call (spinning; the CPU going offline also ends it).
pub fn wait(t: Ticket) -> bool {
    let Some(c) = cpu(t.cpu) else { return false };
    while c.call_done.load(Ordering::Acquire) < t.seq {
        if !c.online.load(Ordering::Acquire) {
            return false;
        }
        crate::sync::relax();
    }
    true
}

/// Run `f(arg)` on CPU `index` and wait for it (directly if it is the caller).
pub fn run_on(index: usize, f: fn(usize), arg: usize) -> Result<(), SmpError> {
    if index == cpu_index() {
        f(arg);
        return Ok(());
    }
    let t = post(index, f, arg)?;
    if wait(t) { Ok(()) } else { Err(SmpError::NoSuchCpu) }
}

// ---------------------------------------------------------------------------
// TLB shootdown
// ---------------------------------------------------------------------------

/// `SHOOT_VA` value meaning "flush everything".
const FLUSH_ALL: u64 = u64::MAX;
/// `SHOOT_VA` value meaning "no translation: a memory barrier only" (not
/// canonical, so never a page address).
const BARRIER_ONLY: u64 = u64::MAX - 1;

static SHOOT_LOCK: SpinLock<()> = SpinLock::new(());
static SHOOT_VA: AtomicU64 = AtomicU64::new(0);
static SHOOT_GEN: AtomicU64 = AtomicU64::new(0);
static SHOOTDOWNS: AtomicU64 = AtomicU64::new(0);
static BARRIERS: AtomicU64 = AtomicU64::new(0);

/// Shootdowns issued so far (cumulative).
pub fn shootdowns_issued() -> u64 {
    SHOOTDOWNS.load(Ordering::Relaxed)
}

/// Make every other online CPU drop its translation of `va` (or all
/// translations for `None`), and wait until all of them did. The caller
/// has already invalidated its own TLB.
pub(crate) fn shootdown(va: Option<u64>) {
    request(va.unwrap_or(FLUSH_ALL));
}

/// Barriers issued with [`barrier_all`] so far (cumulative).
pub fn barriers_issued() -> u64 {
    BARRIERS.load(Ordering::Relaxed)
}

/// A full memory barrier on every online CPU (`membarrier`): returns once
/// every other online CPU took the shootdown IPI, fenced and acknowledged
/// it. Whatever it was running (Ring 3 included) was interrupted, so it
/// also resumes through a serializing return. Spins like a shootdown (and
/// services shootdowns while it waits for the lock), so call it with no
/// spinlock held.
pub fn barrier_all() {
    core::sync::atomic::fence(Ordering::SeqCst);
    request(BARRIER_ONLY);
}

/// Post `word` (a page, [`FLUSH_ALL`] or [`BARRIER_ONLY`]) to every other
/// online CPU and wait until all of them acknowledged it.
fn request(word: u64) {
    let me = current();
    if registered().all(|c| core::ptr::eq(c, me) || !c.online.load(Ordering::Acquire)) {
        return;
    }
    let _serial = SHOOT_LOCK.lock();
    SHOOT_VA.store(word, Ordering::Relaxed);
    let generation = SHOOT_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    if word == BARRIER_ONLY {
        BARRIERS.fetch_add(1, Ordering::Relaxed);
    } else {
        SHOOTDOWNS.fetch_add(1, Ordering::Relaxed);
    }
    me.shoot_ack.store(generation, Ordering::Release);
    crate::apic::broadcast_frame_ipi(crate::irq::SHOOTDOWN_VECTOR);
    for c in registered() {
        while c.online.load(Ordering::Acquire) && c.shoot_ack.load(Ordering::Acquire) < generation {
            core::hint::spin_loop();
        }
    }
}

/// Perform a pending shootdown request for the current CPU, if any.
pub(crate) fn service_shootdown() {
    let generation = SHOOT_GEN.load(Ordering::Acquire);
    if generation == 0 || !GS_READY.load(Ordering::Relaxed) {
        return;
    }
    let me = current();
    if me.shoot_ack.load(Ordering::Acquire) >= generation {
        return;
    }
    // Requests are serialised and each waits for every acknowledgement, so
    // `SHOOT_VA` belongs to generation `generation` here.
    match SHOOT_VA.load(Ordering::Relaxed) {
        BARRIER_ONLY => core::sync::atomic::fence(Ordering::SeqCst),
        word => {
            if word == FLUSH_ALL {
                crate::cpu::flush_tlb_all();
            } else {
                crate::cpu::invlpg(word);
            }
            me.shoot_ipis.fetch_add(1, Ordering::Relaxed);
        }
    }
    me.shoot_ack.store(generation, Ordering::Release);
}

impl fmt::Debug for PerCpu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&info(self), f)
    }
}
