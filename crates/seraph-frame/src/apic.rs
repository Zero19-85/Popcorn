//! Local APIC: **x2APIC** (MSR interface) when CPUID offers it, otherwise the
//! **xAPIC** MMIO page named by `IA32_APIC_BASE`.
//!
//! The mode is chosen once, by the BSP's [`enable`], and every CPU uses it:
//! an AP whose APIC is in another mode, or whose xAPIC page is not the
//! BSP's, is parked (`smp::ap_main`). Consumer AM5 boards can ship with the
//! CPUID x2APIC bit cleared (AGESA "xAPIC mode"); the xAPIC fallback keeps
//! timers, IPIs and SMP working there.
//!
//! * x2APIC: register `off` of the xAPIC layout is MSR `0x800 + off / 16`;
//!   the ICR is one 64-bit write (destination in bits 63:32).
//! * xAPIC: the 4 KiB register page is claimed by the frame
//!   (`MmioRegion::claim_local_apic`: it lies in the MSI doorbell window
//!   that driver claims are refused) and mapped uncached, rw-, NX, once;
//!   every CPU reaches its *own* APIC through the same physical page. The
//!   ICR is two 32-bit writes (destination in ICR_HIGH bits 31:24 first,
//!   then ICR_LOW, which sends) with interrupts off on the sending CPU, and
//!   the sender waits for the delivery-status bit to clear (bounded) before
//!   and after, so two IPIs never overlap in one ICR.
//!
//! The legacy 8259 PIC stays masked (see `port`); external interrupts reach
//! Aetherion only as MSI/MSI-X messages or IPIs. Each CPU enables its own
//! APIC ([`enable`] on the BSP, automatically on APs): spurious vector 0xFF,
//! LINT0 (ExtINT) masked, LINT1 = NMI, error vector 0xFE, timer masked.
//! INIT/SIPI start-up stays with the bootloader (Limine MP), which needs no
//! real-mode trampoline in Aetherion; the frame only sends fixed IPIs.

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::cpu;
use crate::irq::{self, ERROR_VECTOR, SPURIOUS_VECTOR, TIMER_VECTOR};
use crate::mmio::{MmioError, MmioRegion};
use crate::smp;

const MSR_APIC_BASE: u32 = 0x1B;
const APIC_BASE_BSP: u64 = 1 << 8;
const APIC_BASE_EXTD: u64 = 1 << 10;
const APIC_BASE_EN: u64 = 1 << 11;
/// Bits 12..51 of `IA32_APIC_BASE`: the xAPIC page.
const APIC_BASE_ADDR: u64 = 0x000f_ffff_ffff_f000;

// Register offsets in the xAPIC page (x2APIC MSR = 0x800 + offset / 16).
const REG_ID: u32 = 0x020;
const REG_VERSION: u32 = 0x030;
const REG_TPR: u32 = 0x080;
const REG_EOI: u32 = 0x0B0;
const REG_SVR: u32 = 0x0F0;
const REG_ESR: u32 = 0x280;
const REG_ICR_LOW: u32 = 0x300;
const REG_ICR_HIGH: u32 = 0x310;
const REG_LVT_TIMER: u32 = 0x320;
const REG_LVT_THERMAL: u32 = 0x330;
const REG_LVT_PMI: u32 = 0x340;
const REG_LVT_LINT0: u32 = 0x350;
const REG_LVT_LINT1: u32 = 0x360;
const REG_LVT_ERROR: u32 = 0x370;
const REG_TIMER_INITIAL: u32 = 0x380;
const REG_TIMER_CURRENT: u32 = 0x390;
const REG_TIMER_DIVIDE: u32 = 0x3E0;
/// The x2APIC ICR (one 64-bit MSR).
const MSR_X2APIC_ICR: u32 = 0x830;

const LVT_MASKED: u32 = 1 << 16;
const LVT_NMI: u32 = 0b100 << 8;
const LVT_PERIODIC: u32 = 0b01 << 17;
const SVR_ENABLE: u32 = 1 << 8;
const ICR_ASSERT: u32 = 1 << 14;
const ICR_PENDING: u32 = 1 << 12;
const ICR_ALL_BUT_SELF: u32 = 0b11 << 18;
/// Bounded wait for the xAPIC delivery-status bit (reads of a UC register).
const ICR_SPINS: u32 = 1 << 20;

const MODE_NONE: u8 = 0;
const MODE_X2APIC: u8 = 1;
const MODE_XAPIC: u8 = 2;

/// Chosen by the BSP's `enable`, then fixed.
static MODE: AtomicU8 = AtomicU8::new(MODE_NONE);
/// xAPIC: virtual address of the mapped register page (0 in x2APIC mode).
static XAPIC_VA: AtomicU64 = AtomicU64::new(0);
/// xAPIC: its physical address.
static XAPIC_PA: AtomicU64 = AtomicU64::new(0);
static ICR_TIMEOUTS: AtomicU64 = AtomicU64::new(0);

/// How the local APICs are driven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// x2APIC: MSR interface, 32-bit APIC IDs.
    X2Apic,
    /// xAPIC: the MMIO page at `base` (uncached), 8-bit APIC IDs.
    XApic {
        /// Physical address of the register page.
        base: u64,
    },
}

impl Mode {
    /// "x2APIC" / "xAPIC".
    pub const fn name(self) -> &'static str {
        match self {
            Self::X2Apic => "x2APIC",
            Self::XApic { .. } => "xAPIC",
        }
    }
}

/// Local APIC bring-up failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApicError {
    /// CPUID reports no local APIC at all.
    NoApic,
    /// The xAPIC register page could not be claimed or mapped.
    Mmio(MmioError),
    /// This CPU's APIC is not in the BSP's mode, or its xAPIC page differs.
    ModeMismatch,
    /// The APIC is not enabled on this CPU yet.
    NotEnabled,
    /// Vector not allowed for this use.
    BadVector,
    /// No CPU with that index is online.
    NoSuchCpu,
}

/// What [`enable`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApicInfo {
    /// APIC ID (x2APIC: 32 bits; xAPIC: bits 31:24 of the ID register).
    pub id: u32,
    /// Version register (bits 7:0 version, 23:16 max LVT entry).
    pub version: u32,
    /// The firmware/bootloader had already switched this CPU to x2APIC.
    pub was_x2apic: bool,
    /// IA32_APIC_BASE.BSP.
    pub bsp: bool,
    /// The mode every CPU uses.
    pub mode: Mode,
}

/// The mode, once the BSP chose it.
pub fn mode() -> Option<Mode> {
    match MODE.load(Ordering::Acquire) {
        MODE_X2APIC => Some(Mode::X2Apic),
        MODE_XAPIC => Some(Mode::XApic { base: XAPIC_PA.load(Ordering::Acquire) }),
        _ => None,
    }
}

/// xAPIC sends whose delivery-status bit did not clear in time (diagnostics).
pub fn icr_timeouts() -> u64 {
    ICR_TIMEOUTS.load(Ordering::Relaxed)
}

/// Read APIC register `off` (an offset of the xAPIC layout).
///
/// # Safety
/// The local APIC must be enabled on this CPU in the chosen mode and `off`
/// a readable register.
unsafe fn read(off: u32) -> u32 {
    match XAPIC_VA.load(Ordering::Relaxed) {
        // SAFETY: forwarded; x2APIC registers are MSRs 0x800 + off / 16.
        0 => unsafe { cpu::read_msr(0x800 + (off >> 4)) as u32 },
        // SAFETY: `va` is the frame's permanent UC mapping of the APIC page
        // (never unmapped, see `choose_mode`); `off` < 0x400 and 16-aligned.
        va => unsafe { core::ptr::read_volatile((va + u64::from(off)) as *const u32) },
    }
}

/// Write APIC register `off`.
///
/// # Safety
/// As for [`read`]; `value` must not deliver an interrupt to a vector
/// without a gate (all 256 are present) or send INIT/SIPI/SMI (never done).
unsafe fn write(off: u32, value: u32) {
    match XAPIC_VA.load(Ordering::Relaxed) {
        // SAFETY: forwarded.
        0 => unsafe { cpu::write_msr(0x800 + (off >> 4), u64::from(value)) },
        // SAFETY: as for `read`; a store to an APIC register touches no RAM.
        va => unsafe { core::ptr::write_volatile((va + u64::from(off)) as *mut u32, value) },
    }
}

/// BSP only, once: pick x2APIC or xAPIC and, for xAPIC, map the page.
fn choose_mode() -> Result<u8, ApicError> {
    if cpu::has_x2apic() {
        MODE.store(MODE_X2APIC, Ordering::Release);
        return Ok(MODE_X2APIC);
    }
    if cpu::cpuid(1, 0).edx & (1 << 9) == 0 {
        return Err(ApicError::NoApic);
    }
    // SAFETY: IA32_APIC_BASE exists on every CPU with an APIC; reading it
    // has no side effects.
    let base = unsafe { cpu::read_msr(MSR_APIC_BASE) };
    if base & APIC_BASE_EXTD != 0 {
        // Already in x2APIC mode although CPUID hides it: keep the MSRs.
        MODE.store(MODE_X2APIC, Ordering::Release);
        return Ok(MODE_X2APIC);
    }
    let pa = base & APIC_BASE_ADDR & ((1u64 << cpu::phys_addr_bits()) - 1);
    let region = MmioRegion::claim_local_apic(pa).map_err(ApicError::Mmio)?;
    XAPIC_PA.store(pa, Ordering::Release);
    XAPIC_VA.store(region.va(), Ordering::Release);
    // The claim and the UC mapping stay for the life of the system: every
    // CPU's APIC accesses go through them, interrupt paths included.
    core::mem::forget(region);
    MODE.store(MODE_XAPIC, Ordering::Release);
    Ok(MODE_XAPIC)
}

/// Enable the current CPU's local APIC in the chosen mode and program it.
/// Idempotent. Used by the BSP via [`enable`] and by every AP at start.
pub(crate) fn init_local() -> Result<ApicInfo, ApicError> {
    let chosen = match MODE.load(Ordering::Acquire) {
        MODE_NONE if smp::cpu_index() == 0 => choose_mode()?,
        MODE_NONE => return Err(ApicError::NotEnabled),
        m => m,
    };
    // SAFETY: IA32_APIC_BASE exists on every CPU with an APIC.
    let base = unsafe { cpu::read_msr(MSR_APIC_BASE) };
    let was_x2apic = base & (APIC_BASE_EN | APIC_BASE_EXTD) == APIC_BASE_EN | APIC_BASE_EXTD;
    if chosen == MODE_X2APIC {
        if !was_x2apic {
            // SAFETY: going disabled -> xAPIC -> x2APIC (never x2APIC ->
            // xAPIC) is the legal order; it changes the APIC's mode only.
            unsafe {
                if base & APIC_BASE_EN == 0 {
                    cpu::write_msr(MSR_APIC_BASE, base | APIC_BASE_EN);
                }
                cpu::write_msr(MSR_APIC_BASE, base | APIC_BASE_EN | APIC_BASE_EXTD);
            }
        }
    } else {
        // xAPIC: this CPU must decode the BSP's page and not be in x2APIC
        // mode (x2APIC -> xAPIC would need a disable step and a reset of
        // the APIC state; a mixed system is refused instead).
        let pa = base & APIC_BASE_ADDR & ((1u64 << cpu::phys_addr_bits()) - 1);
        if base & APIC_BASE_EXTD != 0 || pa != XAPIC_PA.load(Ordering::Acquire) {
            return Err(ApicError::ModeMismatch);
        }
        if base & APIC_BASE_EN == 0 {
            // SAFETY: disabled -> xAPIC enabled at the same base: a mode
            // change of this CPU's APIC only.
            unsafe { cpu::write_msr(MSR_APIC_BASE, base | APIC_BASE_EN) };
        }
    }
    // SAFETY: the APIC is now enabled in the chosen mode; every vector
    // programmed below has a gate and an `irq` route; LINT0 (ExtINT from the
    // masked 8259) stays masked.
    let (id, version) = unsafe {
        write(REG_TPR, 0);
        write(REG_LVT_TIMER, LVT_MASKED | u32::from(TIMER_VECTOR));
        write(REG_LVT_LINT0, LVT_MASKED);
        write(REG_LVT_LINT1, LVT_NMI);
        write(REG_LVT_ERROR, u32::from(ERROR_VECTOR));
        let version = read(REG_VERSION);
        if (version >> 16) & 0xff >= 4 {
            write(REG_LVT_THERMAL, LVT_MASKED);
        }
        if (version >> 16) & 0xff >= 5 {
            write(REG_LVT_PMI, LVT_MASKED);
        }
        write(REG_ESR, 0);
        write(REG_SVR, SVR_ENABLE | u32::from(SPURIOUS_VECTOR));
        (read_id(), version)
    };
    smp::set_local_apic(id);
    let mode = mode().ok_or(ApicError::NotEnabled)?;
    Ok(ApicInfo { id, version, was_x2apic, bsp: base & APIC_BASE_BSP != 0, mode })
}

/// # Safety
/// The APIC must be enabled on this CPU.
unsafe fn read_id() -> u32 {
    // SAFETY: forwarded; the ID register is read-only.
    let raw = unsafe { read(REG_ID) };
    if XAPIC_VA.load(Ordering::Relaxed) == 0 { raw } else { raw >> 24 }
}

/// Enable the local APIC on the calling CPU (the BSP; APs do it themselves).
/// The BSP's call chooses the mode.
pub fn enable() -> Result<ApicInfo, ApicError> {
    init_local()
}

fn check() -> Result<(), ApicError> {
    if smp::local_apic_enabled() { Ok(()) } else { Err(ApicError::NotEnabled) }
}

/// APIC ID of the calling CPU, once enabled.
pub fn id() -> Option<u32> {
    check().ok()?;
    // SAFETY: the APIC is enabled on this CPU.
    Some(unsafe { read_id() })
}

/// Signal end-of-interrupt (frame interrupt path only).
pub(crate) fn eoi() {
    if smp::local_apic_enabled() {
        // SAFETY: APIC enabled; writing 0 to EOI retires the in-service vector.
        unsafe { write(REG_EOI, 0) }
    }
}

/// Read and clear the error status register.
pub(crate) fn take_error() -> u32 {
    if check().is_err() {
        return 0;
    }
    // SAFETY: APIC enabled; ESR is latched by a write, then read.
    unsafe {
        write(REG_ESR, 0);
        read(REG_ESR)
    }
}

/// LAPIC timer input divider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Divide {
    /// Divide by 1.
    By1,
    /// Divide by 16.
    By16,
    /// Divide by 128.
    By128,
}

impl Divide {
    const fn bits(self) -> u32 {
        match self {
            Self::By1 => 0b1011,
            Self::By16 => 0b0011,
            Self::By128 => 0b1010,
        }
    }

    /// Divisor value.
    pub const fn value(self) -> u64 {
        match self {
            Self::By1 => 1,
            Self::By16 => 16,
            Self::By128 => 128,
        }
    }
}

/// Start the calling CPU's LAPIC timer counting down from `initial`
/// (interrupting on [`TIMER_VECTOR`] at zero; reloading if `periodic`).
pub fn timer_start(initial: u32, divide: Divide, periodic: bool) -> Result<(), ApicError> {
    check()?;
    let mode = if periodic { LVT_PERIODIC } else { 0 };
    // SAFETY: APIC enabled; the timer vector has a gate and an irq route.
    unsafe {
        write(REG_TIMER_DIVIDE, divide.bits());
        write(REG_LVT_TIMER, mode | u32::from(TIMER_VECTOR));
        write(REG_TIMER_INITIAL, initial);
    }
    Ok(())
}

/// Start the timer counting with its interrupt masked (for calibration).
pub fn timer_start_masked(initial: u32, divide: Divide) -> Result<(), ApicError> {
    check()?;
    // SAFETY: APIC enabled; masked, so no interrupt is delivered.
    unsafe {
        write(REG_TIMER_DIVIDE, divide.bits());
        write(REG_LVT_TIMER, LVT_MASKED | u32::from(TIMER_VECTOR));
        write(REG_TIMER_INITIAL, initial);
    }
    Ok(())
}

/// Stop and mask the calling CPU's LAPIC timer.
pub fn timer_stop() -> Result<(), ApicError> {
    check()?;
    // SAFETY: APIC enabled; masking and zeroing the timer stops it.
    unsafe {
        write(REG_LVT_TIMER, LVT_MASKED | u32::from(TIMER_VECTOR));
        write(REG_TIMER_INITIAL, 0);
    }
    Ok(())
}

/// Current count of the calling CPU's LAPIC timer.
pub fn timer_current() -> Result<u32, ApicError> {
    check()?;
    // SAFETY: APIC enabled; the current-count register is read-only.
    Ok(unsafe { read(REG_TIMER_CURRENT) })
}

static IPIS_SENT: AtomicU64 = AtomicU64::new(0);

/// IPIs sent so far (all CPUs).
pub fn ipis_sent() -> u64 {
    IPIS_SENT.load(Ordering::Relaxed)
}

/// xAPIC: wait (bounded) until the ICR's delivery-status bit is clear.
///
/// # Safety
/// xAPIC mode, enabled on this CPU.
unsafe fn wait_icr_idle() {
    for _ in 0..ICR_SPINS {
        // SAFETY: forwarded; reading ICR_LOW has no side effects.
        if unsafe { read(REG_ICR_LOW) } & ICR_PENDING == 0 {
            return;
        }
        core::hint::spin_loop();
    }
    ICR_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
}

/// Send `low` (fixed delivery, an allocated or frame-owned vector) to
/// `dest` (ignored with a shorthand).
fn send_raw(dest: u32, low: u32) {
    // Make earlier stores (e.g. a shootdown request) globally visible before
    // the IPI can be observed: WRMSR to the x2APIC ICR is not serializing.
    cpu::store_fence_before_wrmsr();
    if XAPIC_VA.load(Ordering::Relaxed) == 0 {
        // SAFETY: callers pass fixed-delivery ICR values whose vector has a gate.
        unsafe { cpu::write_msr(MSR_X2APIC_ICR, (u64::from(dest) << 32) | u64::from(low)) };
    } else {
        // Two writes form one command: no interrupt on this CPU may send
        // between them (an IRQ-context IPI would retarget ours).
        let were_on = cpu::interrupts_enabled();
        cpu::disable_interrupts();
        // SAFETY: xAPIC enabled (callers checked); the destination is an
        // 8-bit APIC ID; `low` is a fixed delivery to a gated vector.
        unsafe {
            wait_icr_idle();
            write(REG_ICR_HIGH, (dest & 0xff) << 24);
            write(REG_ICR_LOW, low);
            wait_icr_idle();
        }
        if were_on {
            cpu::enable_interrupts();
        }
    }
    IPIS_SENT.fetch_add(1, Ordering::Relaxed);
}

/// Send a fixed IPI with a frame-owned vector to one APIC ID.
pub(crate) fn send_frame_ipi(apic_id: u32, vector: u8) {
    if check().is_ok() {
        send_raw(apic_id, ICR_ASSERT | u32::from(vector));
    }
}

/// Send a fixed IPI with a frame-owned vector to every other CPU.
pub(crate) fn broadcast_frame_ipi(vector: u8) {
    if check().is_ok() {
        send_raw(0, ICR_ALL_BUT_SELF | ICR_ASSERT | u32::from(vector));
    }
}

/// Send a fixed IPI to CPU `cpu` (logical index) on an allocated device
/// vector (see [`irq::alloc_vector`]) or the timer vector.
pub fn send_ipi(cpu: usize, vector: u8) -> Result<(), ApicError> {
    check()?;
    if !(irq::is_allocated(vector) || vector == TIMER_VECTOR) {
        return Err(ApicError::BadVector);
    }
    let target = smp::cpu_info(cpu).filter(|c| c.online).ok_or(ApicError::NoSuchCpu)?;
    send_raw(target.apic_id, ICR_ASSERT | u32::from(vector));
    Ok(())
}
