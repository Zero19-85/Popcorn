//! Clock calibration policy: LAPIC timer and TSC frequencies.
//!
//! Sources, best first:
//! 1. CPUID leaf 0x15 core-crystal clock (Intel: the LAPIC timer runs at
//!    the crystal frequency; TSC = crystal * EBX / EAX);
//! 2. the hypervisor timing leaf 0x4000_0010 (TSC and APIC bus kHz);
//! 3. a known TSC frequency (leaf 0x15 ratio or 0x16 base MHz): count LAPIC
//!    ticks over a TSC interval;
//! 4. the ACPI PM timer (3.579545 MHz): count LAPIC and TSC ticks over a
//!    fixed PM-timer interval.

use core::fmt;

use crate::topology::Regs;

/// How a frequency was obtained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// CPUID leaf 0x15 crystal clock.
    CpuidCrystal,
    /// Hypervisor CPUID timing leaf.
    Hypervisor,
    /// Measured against a TSC of known frequency.
    Tsc,
    /// Measured against the ACPI PM timer.
    PmTimer,
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CpuidCrystal => "CPUID 0x15 crystal clock",
            Self::Hypervisor => "hypervisor timing leaf",
            Self::Tsc => "TSC (known frequency)",
            Self::PmTimer => "ACPI PM timer",
        })
    }
}

/// Frequencies CPUID reports directly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuidClocks {
    /// Core crystal clock (leaf 0x15 ECX), Hz.
    pub crystal_hz: Option<u64>,
    /// TSC frequency, Hz (0x15 ratio, hypervisor leaf, or 0x16 base MHz).
    pub tsc_hz: Option<u64>,
    /// LAPIC timer input clock from the hypervisor leaf, Hz.
    pub hypervisor_apic_hz: Option<u64>,
    /// Invariant TSC (0x8000_0007 EDX[8]).
    pub invariant_tsc: bool,
    /// TSC-deadline timer mode (leaf 1 ECX[24]).
    pub tsc_deadline: bool,
}

/// Read the CPUID clock leaves.
pub fn cpuid_clocks(cpuid: impl Fn(u32, u32) -> Regs) -> CpuidClocks {
    let max = cpuid(0, 0).eax;
    let max_ext = cpuid(0x8000_0000, 0).eax;
    let mut c = CpuidClocks {
        invariant_tsc: max_ext >= 0x8000_0007 && cpuid(0x8000_0007, 0).edx & (1 << 8) != 0,
        tsc_deadline: cpuid(1, 0).ecx & (1 << 24) != 0,
        ..CpuidClocks::default()
    };
    if max >= 0x15 {
        let r = cpuid(0x15, 0);
        if r.ecx != 0 {
            c.crystal_hz = Some(u64::from(r.ecx));
            if r.eax != 0 && r.ebx != 0 {
                c.tsc_hz = Some(u64::from(r.ecx) * u64::from(r.ebx) / u64::from(r.eax));
            }
        }
    }
    let hypervisor = cpuid(1, 0).ecx & (1 << 31) != 0;
    if hypervisor && cpuid(0x4000_0000, 0).eax >= 0x4000_0010 {
        let r = cpuid(0x4000_0010, 0);
        if r.eax != 0 {
            c.tsc_hz = c.tsc_hz.or(Some(u64::from(r.eax) * 1000));
        }
        if r.ebx != 0 {
            c.hypervisor_apic_hz = Some(u64::from(r.ebx) * 1000);
        }
    }
    if c.tsc_hz.is_none() && max >= 0x16 {
        let mhz = cpuid(0x16, 0).eax & 0xffff;
        if mhz != 0 {
            c.tsc_hz = Some(u64::from(mhz) * 1_000_000);
        }
    }
    c
}

/// `ticks` of a clock observed over `ref_ticks` of a reference at `ref_hz`.
pub fn rate(ticks: u64, ref_ticks: u64, ref_hz: u64) -> Option<u64> {
    (ref_ticks != 0).then(|| (u128::from(ticks) * u128::from(ref_hz) / u128::from(ref_ticks)) as u64)
}

/// Median of three.
pub fn median3(mut v: [u64; 3]) -> u64 {
    v.sort_unstable();
    v[1]
}

/// Result of calibration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Calibration {
    /// LAPIC timer input clock (before the divider), Hz.
    pub lapic_hz: u64,
    /// TSC frequency, Hz.
    pub tsc_hz: u64,
    /// How the LAPIC frequency was found.
    pub method: Method,
}

/// Initial count for a periodic LAPIC timer at `hz` interrupts per second.
pub fn periodic_count(lapic_hz: u64, divide: u64, hz: u64) -> Option<u32> {
    let count = lapic_hz.checked_div(divide)?.checked_div(hz)?;
    u32::try_from(count).ok().filter(|&c| c > 0)
}

#[cfg(target_os = "none")]
mod measure {
    use popcorn_frame::apic::{self, Divide};
    use popcorn_frame::cpu;
    use popcorn_frame::pmtimer::{self, PmTimer};

    use super::*;

    const DIVIDE: Divide = Divide::By16;
    /// 10 ms of PM timer.
    const PM_WINDOW: u64 = pmtimer::HZ / 100;

    fn frame_cpuid(leaf: u32, sub: u32) -> Regs {
        let r = cpu::cpuid(leaf, sub);
        Regs { eax: r.eax, ebx: r.ebx, ecx: r.ecx, edx: r.edx }
    }

    /// One window against the PM timer: (lapic ticks, tsc ticks, pm ticks).
    fn pm_window(pm: &PmTimer) -> Option<(u64, u64, u64)> {
        apic::timer_start_masked(u32::MAX, DIVIDE).ok()?;
        let (p0, l0, t0) = (pm.read(), apic::timer_current().ok()?, cpu::rdtsc());
        let mut p1 = p0;
        while pm.delta(p0, p1) < PM_WINDOW {
            p1 = pm.read();
        }
        let (l1, t1) = (apic::timer_current().ok()?, cpu::rdtsc());
        apic::timer_stop().ok()?;
        Some((u64::from(l0 - l1) * DIVIDE.value(), t1 - t0, pm.delta(p0, p1)))
    }

    /// One window against a TSC of known frequency (10 ms).
    fn tsc_window(tsc_hz: u64) -> Option<(u64, u64)> {
        apic::timer_start_masked(u32::MAX, DIVIDE).ok()?;
        let (l0, t0) = (apic::timer_current().ok()?, cpu::rdtsc());
        let mut t1 = t0;
        while t1 - t0 < tsc_hz / 100 {
            t1 = cpu::rdtsc();
        }
        let l1 = apic::timer_current().ok()?;
        apic::timer_stop().ok()?;
        Some((u64::from(l0 - l1) * DIVIDE.value(), t1 - t0))
    }

    /// Calibrate on the calling CPU (x2APIC must be enabled; run with
    /// interrupts off for stable windows).
    pub fn calibrate(pm: Option<&PmTimer>) -> Option<Calibration> {
        let clocks = cpuid_clocks(frame_cpuid);
        // Always measure the TSC against the PM timer when we have one.
        let pm_runs = pm.and_then(|pm| Some([pm_window(pm)?, pm_window(pm)?, pm_window(pm)?]));
        let pm_rate = |sel: fn(&(u64, u64, u64)) -> u64| {
            pm_runs.map(|r| median3(r.map(|w| rate(sel(&w), w.2, pmtimer::HZ).unwrap_or(0))))
        };
        let tsc_hz = clocks.tsc_hz.or_else(|| pm_rate(|w| w.1))?;
        if let Some(hz) = clocks.crystal_hz {
            return Some(Calibration { lapic_hz: hz, tsc_hz, method: Method::CpuidCrystal });
        }
        if let Some(hz) = clocks.hypervisor_apic_hz {
            return Some(Calibration { lapic_hz: hz, tsc_hz, method: Method::Hypervisor });
        }
        if let Some(known) = clocks.tsc_hz {
            let runs = [tsc_window(known)?, tsc_window(known)?, tsc_window(known)?];
            let lapic_hz = median3(runs.map(|(l, t)| rate(l, t, known).unwrap_or(0)));
            return Some(Calibration { lapic_hz, tsc_hz, method: Method::Tsc });
        }
        Some(Calibration { lapic_hz: pm_rate(|w| w.0)?, tsc_hz, method: Method::PmTimer })
    }
}

#[cfg(target_os = "none")]
pub use measure::calibrate;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    fn fake(leaves: &[((u32, u32), Regs)]) -> impl Fn(u32, u32) -> Regs + '_ {
        let m: BTreeMap<_, _> = leaves.iter().copied().collect();
        move |l, s| m.get(&(l, s)).copied().unwrap_or_default()
    }

    fn r(eax: u32, ebx: u32, ecx: u32, edx: u32) -> Regs {
        Regs { eax, ebx, ecx, edx }
    }

    #[test]
    fn crystal_clock_and_tsc_ratio() {
        // Intel client: 38.4 MHz crystal, TSC = crystal * 125 / 2 = 2.4 GHz.
        let leaves = [((0, 0), r(0x16, 0, 0, 0)), ((0x15, 0), r(2, 125, 38_400_000, 0)), ((1, 0), r(0, 0, 1 << 24, 0))];
        let c = cpuid_clocks(fake(&leaves));
        assert_eq!(c.crystal_hz, Some(38_400_000));
        assert_eq!(c.tsc_hz, Some(2_400_000_000));
        assert!(c.tsc_deadline && !c.invariant_tsc);
    }

    #[test]
    fn hypervisor_leaf_and_base_mhz_fallback() {
        let leaves = [
            ((0, 0), r(0x16, 0, 0, 0)),
            ((1, 0), r(0, 0, 1 << 31, 0)),
            ((0x4000_0000, 0), r(0x4000_0010, 0, 0, 0)),
            ((0x4000_0010, 0), r(2_994_000, 1_000_000, 0, 0)),
            ((0x16, 0), r(3000, 0, 0, 0)),
        ];
        let c = cpuid_clocks(fake(&leaves));
        assert_eq!(c.tsc_hz, Some(2_994_000_000), "hypervisor leaf beats 0x16");
        assert_eq!(c.hypervisor_apic_hz, Some(1_000_000_000));
        let leaves = [((0, 0), r(0x16, 0, 0, 0)), ((0x16, 0), r(3000, 0, 0, 0))];
        assert_eq!(cpuid_clocks(fake(&leaves)).tsc_hz, Some(3_000_000_000));
        assert_eq!(cpuid_clocks(fake(&[((0, 0), r(0xd, 0, 0, 0))])), CpuidClocks::default());
    }

    #[test]
    fn rates_and_counts() {
        // One full second of PM timer during which the LAPIC counted 1e9.
        assert_eq!(rate(1_000_000_000, 3_579_545, 3_579_545), Some(1_000_000_000));
        // 35795 PM ticks is 10.0000035 ms, so 10M LAPIC ticks is a hair over 1 GHz.
        assert_eq!(rate(10_000_000, 35_795, 3_579_545), Some(1_000_012_571));
        assert_eq!(rate(1, 0, 1), None);
        assert_eq!(median3([5, 1, 9]), 5);
        assert_eq!(periodic_count(1_000_000_000, 16, 100), Some(625_000));
        assert_eq!(periodic_count(1_000_000_000, 16, 0), None);
        assert_eq!(periodic_count(u64::MAX, 1, 1), None, "does not fit the 32-bit counter");
    }
}
