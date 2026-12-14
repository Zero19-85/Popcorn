//! Machine power (mechanism only): reset, ACPI soft-off (S5), stop every CPU.
//!
//! Every register this module writes is chosen here, from the frame's own copy
//! of the FADT, or is one of the fixed legacy reset ports (0xCF9 reset control,
//! 0x64 8042 command): safe code can only pick *which* transition happens and
//! the S5 sleep type, never a port or an address. Each entry point first stops
//! the other CPUs (they leave the online set and halt with interrupts off), so
//! nothing else touches a device while the machine goes down, and never
//! returns: if a transition does not take, the caller's CPU halts.
//!
//! Policy (committing the volume first, reading `\_S5_` from the DSDT, who may
//! ask) lives in the safe crates.

use core::sync::atomic::{AtomicBool, Ordering};

/// The machine is going down: CPUs that take an interrupt halt.
static STOPPING: AtomicBool = AtomicBool::new(false);

/// How long [`stop_others`] waits for the other CPUs (pause iterations).
const STOP_SPINS: u64 = 50_000_000;
/// How long a transition gets before the next fallback (pause iterations).
const SETTLE_SPINS: u64 = 20_000_000;

/// FADT flag RESET_REG_SUP.
const RESET_REG_SUP: u32 = 1 << 10;
/// FADT flag HW_REDUCED_ACPI.
const HW_REDUCED: u32 = 1 << 20;
/// IAPC_BOOT_ARCH: 8042 present.
const BOOT_ARCH_8042: u16 = 1 << 1;
/// PM1 control: SLP_TYP field shift and mask, SLP_EN.
const SLP_TYP_SHIFT: u16 = 10;
const SLP_TYP_MASK: u16 = 0b111 << SLP_TYP_SHIFT;
const SLP_EN: u16 = 1 << 13;
/// PM1 status: WAK_STS (write 1 to clear).
const WAK_STS: u16 = 1 << 15;

/// Why soft-off is unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerError {
    /// No FADT copy (ACPI walk failed or no `FACP`).
    NoFadt,
    /// The FADT names no PM1a control block in system I/O space (or the
    /// platform is HW-reduced, which needs the sleep control register).
    NoPm1Control,
}

/// Where a FADT generic address points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reg {
    Io(u16),
    Memory(u64),
}

/// The registers the FADT names for a power transition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Plan {
    /// RESET_REG + RESET_VALUE, when RESET_REG_SUP.
    reset: Option<(Reg, u8)>,
    /// PM1a / PM1b control blocks (system I/O only).
    pm1a_cnt: Option<u16>,
    pm1b_cnt: Option<u16>,
    /// PM1a / PM1b status registers (the first half of the event blocks).
    pm1a_sts: Option<u16>,
    pm1b_sts: Option<u16>,
    /// The 8042 keyboard controller is present (or the flag is not given).
    has_8042: bool,
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// A generic address structure at `off` (space, width, offset, access, address).
fn gas(b: &[u8], off: usize) -> Option<Reg> {
    let space = *b.get(off)?;
    let addr = u64_at(b, off + 4)?;
    if addr == 0 {
        return None;
    }
    match space {
        0 => Some(Reg::Memory(addr)),
        1 => u16::try_from(addr).ok().map(Reg::Io),
        _ => None,
    }
}

/// An I/O block: the 64-bit generic address (`x_off`) wins when it is in
/// system I/O space, else the 32-bit port (`off`).
fn io_block(b: &[u8], x_off: usize, off: usize) -> Option<u16> {
    match gas(b, x_off) {
        Some(Reg::Io(p)) => Some(p),
        _ => u32_at(b, off).filter(|&p| p != 0).and_then(|p| u16::try_from(p).ok()),
    }
}

/// Read what a transition needs from a FADT (`FACP`, header included).
fn plan(fadt: &[u8]) -> Plan {
    if fadt.get(..4) != Some(b"FACP") {
        return Plan::default();
    }
    let flags = u32_at(fadt, 112).unwrap_or(0);
    let reset = (flags & RESET_REG_SUP != 0).then(|| Some((gas(fadt, 116)?, *fadt.get(128)?))).flatten();
    let hw_reduced = flags & HW_REDUCED != 0;
    let evt_len = fadt.get(88).copied().unwrap_or(0);
    let pm1a_cnt = (!hw_reduced).then(|| io_block(fadt, 172, 64)).flatten();
    let pm1b_cnt = (!hw_reduced).then(|| io_block(fadt, 184, 68)).flatten();
    let sts = |x_off, off| (!hw_reduced && evt_len >= 4).then(|| io_block(fadt, x_off, off)).flatten();
    // IAPC_BOOT_ARCH exists from revision 3 (length >= 116 with the field at 109).
    let boot_arch = u16_at(fadt, 109).unwrap_or(0);
    let revision = fadt.get(8).copied().unwrap_or(0);
    Plan {
        reset,
        pm1a_cnt,
        pm1b_cnt,
        pm1a_sts: sts(148, 56),
        pm1b_sts: sts(160, 60),
        has_8042: revision < 3 || boot_arch & BOOT_ARCH_8042 != 0,
    }
}

#[cfg(target_os = "none")]
fn current_plan() -> Option<Plan> {
    let tables = crate::acpi::tables().ok()?;
    Some(plan(tables.find(b"FACP")?.bytes()))
}

#[cfg(not(target_os = "none"))]
fn current_plan() -> Option<Plan> {
    None
}

/// Whether the machine is going down (an interrupted CPU then halts).
pub(crate) fn stopping() -> bool {
    STOPPING.load(Ordering::Acquire)
}

/// Halt this CPU for good (it leaves the online set first).
pub(crate) fn stop_this_cpu() -> ! {
    crate::cpu::halt_forever()
}

fn spin(n: u64) {
    for _ in 0..n {
        crate::sync::relax();
    }
}

/// Stop every other online CPU: they halt on their next interrupt (the wake
/// IPI is sent now). Bounded: a CPU spinning with interrupts off is left
/// spinning, which is as good as stopped for what follows.
fn stop_others() {
    crate::cpu::disable_interrupts();
    STOPPING.store(true, Ordering::SeqCst);
    #[cfg(target_os = "none")]
    {
        let me = crate::smp::cpu_index();
        for i in 0..crate::smp::cpu_count() {
            if i != me {
                crate::smp::kick(i);
            }
        }
        let mut left = STOP_SPINS;
        while crate::smp::online_count() > 1 && left > 0 {
            crate::sync::relax();
            left -= 1;
        }
    }
}

/// Write `value` to a reset register.
fn write_reg(reg: Reg, value: u8) {
    match reg {
        // SAFETY: the port is the FADT's RESET_REG (RESET_REG_SUP set); its
        // only effect is the platform reset the caller asked for, which
        // touches no Rust-visible memory before the machine restarts.
        Reg::Io(port) => unsafe { crate::port::outb(port, value) },
        Reg::Memory(pa) => {
            #[cfg(target_os = "none")]
            if let Ok(va) = crate::paging::map_mmio(pa, 1) {
                // SAFETY: `va` maps the FADT's RESET_REG (uncached, just mapped
                // through the MMIO path, which refuses RAM); one byte store.
                unsafe { core::ptr::write_volatile(va as *mut u8, value) };
                crate::paging::unmap_mmio(va, pa, 1);
            }
            #[cfg(not(target_os = "none"))]
            let _ = (pa, value);
        }
    }
}

/// Load an empty IDT and raise an exception: with no gate for it (or for #DF)
/// the CPU shuts down, which resets the machine.
fn triple_fault() -> ! {
    #[cfg(target_os = "none")]
    {
        #[repr(C, packed)]
        struct Idtr {
            limit: u16,
            base: u64,
        }
        let empty = Idtr { limit: 0, base: 0 };
        // SAFETY: interrupts are off; loading a zero-limit IDT and executing
        // `int3` makes the CPU shut down (triple fault). Nothing after it runs
        // and no Rust-visible memory is touched.
        unsafe { core::arch::asm!("lidt [{}]", "int3", in(reg) &raw const empty, options(nostack)) }
    }
    crate::cpu::halt_forever()
}

/// Reset the machine: the FADT reset register (when supported), then the
/// 0xCF9 reset control register (hard reset), then the 8042's reset line,
/// then a triple fault. Never returns.
pub fn reset() -> ! {
    stop_others();
    let plan = current_plan().unwrap_or_default();
    if let Some((reg, value)) = plan.reset {
        write_reg(reg, value);
        spin(SETTLE_SPINS);
    }
    // SAFETY: 0xCF9 is the chipset reset control register (Intel ICH/PCH,
    // AMD FCH): 0x02 selects a hard reset, 0x06 triggers it. Its only effect
    // is the reset; on a platform without it the writes go nowhere.
    unsafe {
        crate::port::outb(0xCF9, 0x02);
        spin(1000);
        crate::port::outb(0xCF9, 0x06);
    }
    spin(SETTLE_SPINS);
    if plan.has_8042 {
        // SAFETY: 0x64 is the 8042 command port; command 0xFE pulses the CPU
        // reset line. Nothing else owns the 8042 in Aetherion.
        unsafe { crate::port::outb(0x64, 0xFE) };
        spin(SETTLE_SPINS);
    }
    triple_fault()
}

/// Whether ACPI soft-off is possible (a PM1a control block in I/O space).
pub fn can_power_off() -> Result<(), PowerError> {
    let plan = current_plan().ok_or(PowerError::NoFadt)?;
    plan.pm1a_cnt.map(|_| ()).ok_or(PowerError::NoPm1Control)
}

/// Enter ACPI S5 (soft-off) with the `\_S5_` sleep types for PM1a and PM1b
/// (3 bits each; higher bits are ignored). Refused, before anything is
/// stopped, when there is no PM1a control block; otherwise never returns (a
/// machine that stays on is halted).
pub fn power_off(slp_typ_a: u8, slp_typ_b: u8) -> Result<core::convert::Infallible, PowerError> {
    can_power_off()?;
    stop_others();
    let plan = current_plan().unwrap_or_default();
    let typ = |t: u8| (u16::from(t) << SLP_TYP_SHIFT) & SLP_TYP_MASK;
    for sts in [plan.pm1a_sts, plan.pm1b_sts].into_iter().flatten() {
        // SAFETY: PM1x_STS from the FADT; writing WAK_STS only clears that
        // status bit (write-1-to-clear).
        unsafe { crate::port::outw(sts, WAK_STS) };
    }
    let blocks = [(plan.pm1a_cnt, typ(slp_typ_a)), (plan.pm1b_cnt, typ(slp_typ_b))];
    for (port, bits) in blocks {
        if let Some(port) = port {
            // SAFETY: PM1x_CNT from the FADT. Setting SLP_TYP alone changes
            // nothing; the read keeps the other control bits (SCI_EN, ...).
            unsafe {
                let v = crate::port::inw(port);
                crate::port::outw(port, (v & !(SLP_TYP_MASK | SLP_EN)) | bits);
            }
        }
    }
    for (port, bits) in blocks {
        if let Some(port) = port {
            // SAFETY: as above; SLP_EN starts the transition into the sleep
            // state the caller asked for (S5: the machine turns off).
            unsafe {
                let v = crate::port::inw(port);
                crate::port::outw(port, (v & !(SLP_TYP_MASK | SLP_EN)) | bits | SLP_EN);
            }
        }
    }
    spin(SETTLE_SPINS);
    crate::cpu::halt_forever()
}

/// Stop every CPU, this one last. Never returns.
pub fn halt_all() -> ! {
    stop_others();
    crate::cpu::halt_forever()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fadt(len: usize, revision: u8) -> alloc::vec::Vec<u8> {
        let mut b = alloc::vec![0u8; len];
        b[..4].copy_from_slice(b"FACP");
        b[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        b[8] = revision;
        b
    }

    #[test]
    fn q35_style_fadt_names_the_reset_register_and_pm1_blocks() {
        let mut b = fadt(276, 6);
        b[56..60].copy_from_slice(&0x600u32.to_le_bytes()); // PM1a_EVT
        b[64..68].copy_from_slice(&0x604u32.to_le_bytes()); // PM1a_CNT
        b[88] = 4; // PM1_EVT_LEN
        b[109..111].copy_from_slice(&(BOOT_ARCH_8042).to_le_bytes());
        b[112..116].copy_from_slice(&RESET_REG_SUP.to_le_bytes());
        b[116] = 1; // I/O
        b[117] = 8;
        b[120..128].copy_from_slice(&0xCF9u64.to_le_bytes());
        b[128] = 0x0F;
        let p = plan(&b);
        assert_eq!(p.reset, Some((Reg::Io(0xCF9), 0x0F)));
        assert_eq!((p.pm1a_cnt, p.pm1b_cnt, p.pm1a_sts), (Some(0x604), None, Some(0x600)));
        assert!(p.has_8042);
        // The 64-bit block wins when it is in I/O space.
        b[172] = 1;
        b[176..184].copy_from_slice(&0xB004u64.to_le_bytes());
        assert_eq!(plan(&b).pm1a_cnt, Some(0xB004));
        // A memory-space X_ block falls back to the 32-bit port.
        b[172] = 0;
        assert_eq!(plan(&b).pm1a_cnt, Some(0x604));
    }

    #[test]
    fn missing_support_and_hw_reduced_platforms_name_nothing() {
        let mut b = fadt(276, 6);
        b[64..68].copy_from_slice(&0x604u32.to_le_bytes());
        b[116] = 1;
        b[120..128].copy_from_slice(&0xCF9u64.to_le_bytes());
        assert_eq!(plan(&b).reset, None, "RESET_REG_SUP clear");
        assert!(!plan(&b).has_8042, "revision 6 without the 8042 flag");
        b[112..116].copy_from_slice(&(RESET_REG_SUP | HW_REDUCED).to_le_bytes());
        let p = plan(&b);
        assert!(p.reset.is_some());
        assert_eq!(p.pm1a_cnt, None);
        // A truncated table or another signature gives an empty plan.
        assert_eq!(plan(&b[..100]).reset, None);
        assert_eq!(plan(b"APIC"), Plan::default());
        // Revision 1 tables have no boot-arch flags: assume an 8042.
        assert!(plan(&fadt(116, 1)).has_8042);
    }
}
