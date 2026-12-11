//! Local APIC in **x2APIC mode only** (MSR interface, no xAPIC MMIO page).
//!
//! The legacy 8259 PIC stays masked (see `port`); external interrupts reach
//! Popcorn only as MSI/MSI-X messages or IPIs. Each CPU enables its own
//! x2APIC ([`enable`] on the BSP, automatically on APs): spurious vector
//! 0xFF, LINT0 (ExtINT) masked, LINT1 = NMI, error vector 0xFE, timer masked.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::cpu;
use crate::irq::{self, ERROR_VECTOR, SPURIOUS_VECTOR, TIMER_VECTOR};
use crate::smp;

const MSR_APIC_BASE: u32 = 0x1B;
const APIC_BASE_BSP: u64 = 1 << 8;
const APIC_BASE_EXTD: u64 = 1 << 10;
const APIC_BASE_EN: u64 = 1 << 11;

// x2APIC register MSRs (0x800 + xAPIC offset / 16).
const REG_ID: u32 = 0x802;
const REG_VERSION: u32 = 0x803;
const REG_TPR: u32 = 0x808;
const REG_EOI: u32 = 0x80B;
const REG_SVR: u32 = 0x80F;
const REG_ESR: u32 = 0x828;
const REG_ICR: u32 = 0x830;
const REG_LVT_TIMER: u32 = 0x832;
const REG_LVT_THERMAL: u32 = 0x833;
const REG_LVT_PMI: u32 = 0x834;
const REG_LVT_LINT0: u32 = 0x835;
const REG_LVT_LINT1: u32 = 0x836;
const REG_LVT_ERROR: u32 = 0x837;
const REG_TIMER_INITIAL: u32 = 0x838;
const REG_TIMER_CURRENT: u32 = 0x839;
const REG_TIMER_DIVIDE: u32 = 0x83E;

const LVT_MASKED: u64 = 1 << 16;
const LVT_NMI: u64 = 0b100 << 8;
const LVT_PERIODIC: u64 = 0b01 << 17;
const SVR_ENABLE: u64 = 1 << 8;
const ICR_ASSERT: u64 = 1 << 14;
const ICR_ALL_BUT_SELF: u64 = 0b11 << 18;

/// x2APIC bring-up failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApicError {
    /// CPUID reports no x2APIC: Popcorn does not drive xAPIC MMIO.
    NoX2Apic,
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
    /// x2APIC ID.
    pub id: u32,
    /// Version register (bits 7:0 version, 23:16 max LVT entry).
    pub version: u32,
    /// The firmware/bootloader had already switched this CPU to x2APIC.
    pub was_x2apic: bool,
    /// IA32_APIC_BASE.BSP.
    pub bsp: bool,
}

/// # Safety
/// x2APIC mode must be enabled on this CPU and `reg` an x2APIC MSR that
/// can be read.
unsafe fn read(reg: u32) -> u64 {
    // SAFETY: forwarded.
    unsafe { cpu::read_msr(reg) }
}

/// # Safety
/// x2APIC mode must be enabled on this CPU; `value` must not deliver an
/// interrupt to a vector without a matching gate (all 256 are present) or
/// send INIT/SIPI/SMI (never done here).
unsafe fn write(reg: u32, value: u64) {
    // SAFETY: forwarded.
    unsafe { cpu::write_msr(reg, value) }
}

/// Switch the current CPU's local APIC to x2APIC mode and program it.
/// Idempotent. Used by the BSP via [`enable`] and by every AP at start.
pub(crate) fn init_local() -> Result<ApicInfo, ApicError> {
    if !cpu::has_x2apic() {
        return Err(ApicError::NoX2Apic);
    }
    // SAFETY: IA32_APIC_BASE exists on every CPU with an APIC. Going
    // disabled -> xAPIC -> x2APIC (never x2APIC -> xAPIC) is the legal order,
    // and only touches the APIC's mode, not memory.
    let base = unsafe { cpu::read_msr(MSR_APIC_BASE) };
    let was_x2apic = base & (APIC_BASE_EN | APIC_BASE_EXTD) == APIC_BASE_EN | APIC_BASE_EXTD;
    if !was_x2apic {
        // SAFETY: see above.
        unsafe {
            if base & APIC_BASE_EN == 0 {
                cpu::write_msr(MSR_APIC_BASE, base | APIC_BASE_EN);
            }
            cpu::write_msr(MSR_APIC_BASE, base | APIC_BASE_EN | APIC_BASE_EXTD);
        }
    }
    // SAFETY: x2APIC is now enabled; every vector programmed below has a gate
    // and an `irq` route; LINT0 (ExtINT from the masked 8259) stays masked.
    let (id, version) = unsafe {
        write(REG_TPR, 0);
        write(REG_LVT_TIMER, LVT_MASKED | u64::from(TIMER_VECTOR));
        write(REG_LVT_LINT0, LVT_MASKED);
        write(REG_LVT_LINT1, LVT_NMI);
        write(REG_LVT_ERROR, u64::from(ERROR_VECTOR));
        let version = read(REG_VERSION) as u32;
        if (version >> 16) & 0xff >= 4 {
            write(REG_LVT_THERMAL, LVT_MASKED);
        }
        if (version >> 16) & 0xff >= 5 {
            write(REG_LVT_PMI, LVT_MASKED);
        }
        write(REG_ESR, 0);
        write(REG_SVR, SVR_ENABLE | u64::from(SPURIOUS_VECTOR));
        (read(REG_ID) as u32, version)
    };
    smp::set_local_apic(id);
    Ok(ApicInfo { id, version, was_x2apic, bsp: base & APIC_BASE_BSP != 0 })
}

/// Enable x2APIC on the calling CPU (the BSP; APs do it themselves).
pub fn enable() -> Result<ApicInfo, ApicError> {
    init_local()
}

fn check() -> Result<(), ApicError> {
    if smp::local_apic_enabled() { Ok(()) } else { Err(ApicError::NotEnabled) }
}

/// x2APIC ID of the calling CPU, once enabled.
pub fn id() -> Option<u32> {
    check().ok()?;
    // SAFETY: x2APIC is enabled on this CPU; the ID register is read-only.
    Some(unsafe { read(REG_ID) } as u32)
}

/// Signal end-of-interrupt (frame interrupt path only).
pub(crate) fn eoi() {
    if smp::local_apic_enabled() {
        // SAFETY: x2APIC enabled; writing 0 to EOI retires the in-service vector.
        unsafe { write(REG_EOI, 0) }
    }
}

/// Read and clear the error status register.
pub(crate) fn take_error() -> u32 {
    if check().is_err() {
        return 0;
    }
    // SAFETY: x2APIC enabled; ESR is latched by a write, then read.
    unsafe {
        write(REG_ESR, 0);
        read(REG_ESR) as u32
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
    const fn bits(self) -> u64 {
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
    // SAFETY: x2APIC enabled; the timer vector has a gate and an irq route.
    unsafe {
        write(REG_TIMER_DIVIDE, divide.bits());
        write(REG_LVT_TIMER, mode | u64::from(TIMER_VECTOR));
        write(REG_TIMER_INITIAL, u64::from(initial));
    }
    Ok(())
}

/// Start the timer counting with its interrupt masked (for calibration).
pub fn timer_start_masked(initial: u32, divide: Divide) -> Result<(), ApicError> {
    check()?;
    // SAFETY: x2APIC enabled; masked, so no interrupt is delivered.
    unsafe {
        write(REG_TIMER_DIVIDE, divide.bits());
        write(REG_LVT_TIMER, LVT_MASKED | u64::from(TIMER_VECTOR));
        write(REG_TIMER_INITIAL, u64::from(initial));
    }
    Ok(())
}

/// Stop and mask the calling CPU's LAPIC timer.
pub fn timer_stop() -> Result<(), ApicError> {
    check()?;
    // SAFETY: x2APIC enabled; masking and zeroing the timer stops it.
    unsafe {
        write(REG_LVT_TIMER, LVT_MASKED | u64::from(TIMER_VECTOR));
        write(REG_TIMER_INITIAL, 0);
    }
    Ok(())
}

/// Current count of the calling CPU's LAPIC timer.
pub fn timer_current() -> Result<u32, ApicError> {
    check()?;
    // SAFETY: x2APIC enabled; the current-count register is read-only.
    Ok(unsafe { read(REG_TIMER_CURRENT) } as u32)
}

static IPIS_SENT: AtomicU64 = AtomicU64::new(0);

/// IPIs sent so far (all CPUs).
pub fn ipis_sent() -> u64 {
    IPIS_SENT.load(Ordering::Relaxed)
}

fn send_raw(icr: u64) {
    // WRMSR to the ICR is not serializing: make earlier stores (e.g. a
    // shootdown request) globally visible before the IPI can be observed.
    cpu::store_fence_before_wrmsr();
    // SAFETY: callers pass fixed-delivery ICR values whose vector has a gate.
    unsafe { write(REG_ICR, icr) };
    IPIS_SENT.fetch_add(1, Ordering::Relaxed);
}

/// Send a fixed IPI with a frame-owned vector to one x2APIC ID.
pub(crate) fn send_frame_ipi(apic_id: u32, vector: u8) {
    if check().is_ok() {
        send_raw((u64::from(apic_id) << 32) | ICR_ASSERT | u64::from(vector));
    }
}

/// Send a fixed IPI with a frame-owned vector to every other CPU.
pub(crate) fn broadcast_frame_ipi(vector: u8) {
    if check().is_ok() {
        send_raw(ICR_ALL_BUT_SELF | ICR_ASSERT | u64::from(vector));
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
    send_raw((u64::from(target.apic_id) << 32) | ICR_ASSERT | u64::from(vector));
    Ok(())
}
