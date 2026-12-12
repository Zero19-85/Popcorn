//! HPET main counter as a calibration reference clock.
//!
//! The ACPI PM timer is the usual reference for LAPIC/TSC calibration, but
//! hardware-reduced ACPI platforms and some current boards have none; the
//! HPET (ACPI `HPET` table) is the fallback. The register block is reached
//! only through the frame's [`MmioRegion`] (uncached, bounds-checked): the
//! HPET performs no DMA, so reading its counter and setting its global
//! enable bit cannot touch memory. Comparator interrupts are left alone (their
//! I/O APIC pins are masked) and legacy replacement routing is never set.
//! The frame finds and claims the block (`frame::hpet::probe`).

use popcorn_frame::hpet::{self as fhpet, HpetProbeError};
use popcorn_frame::mmio::MmioRegion;

/// General capabilities and ID (period in femtoseconds in bits 63:32).
const CAPABILITIES: u64 = 0x000;
/// General configuration (bit 0: ENABLE_CNF).
const CONFIG: u64 = 0x010;
/// Main counter.
const COUNTER: u64 = 0x0F0;
const ENABLE_CNF: u64 = 1;
/// The spec's largest legal period: 100 ns.
const MAX_PERIOD_FS: u64 = 100_000_000;
/// Smallest believable period (faster than 1 GHz is not an HPET).
const MIN_PERIOD_FS: u64 = 1_000_000;

/// Why the HPET cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HpetError {
    /// No HPET described, or its block could not be claimed.
    Probe(HpetProbeError),
    /// The capabilities register reads as floating bus or a period outside
    /// the spec.
    BadPeriod(u64),
    /// The main counter does not advance.
    Stopped,
}

/// Counter frequency from the capabilities register, if the period is legal.
pub fn frequency(capabilities: u64) -> Option<u64> {
    let period = capabilities >> 32;
    (MIN_PERIOD_FS..=MAX_PERIOD_FS).contains(&period).then(|| 1_000_000_000_000_000 / period)
}

/// Counter width from the capabilities register (bit 13: 64-bit counter).
pub fn is_64bit(capabilities: u64) -> bool {
    capabilities & (1 << 13) != 0
}

/// An HPET with a running main counter.
#[derive(Debug)]
pub struct Hpet {
    regs: MmioRegion,
    hz: u64,
    mask: u64,
}

impl Hpet {
    /// Claim the ACPI-described HPET, check the period, start the main
    /// counter if firmware left it stopped, and check that it advances.
    pub fn open() -> Result<Self, HpetError> {
        Self::from_region(fhpet::probe().map_err(HpetError::Probe)?)
    }

    /// [`open`](Self::open) over an already claimed register block.
    pub fn from_region(regs: MmioRegion) -> Result<Self, HpetError> {
        let caps = regs.read64(CAPABILITIES).unwrap_or(u64::MAX);
        let hz = frequency(caps).ok_or(HpetError::BadPeriod(caps >> 32))?;
        let mask = if is_64bit(caps) { u64::MAX } else { u64::from(u32::MAX) };
        let config = regs.read64(CONFIG).unwrap_or(0);
        if config & ENABLE_CNF == 0 {
            regs.write64(CONFIG, config | ENABLE_CNF);
        }
        let t = Self { regs, hz, mask };
        let first = t.read();
        if !(0..1_000_000).any(|_| t.read() != first) {
            return Err(HpetError::Stopped);
        }
        Ok(t)
    }

    /// Main counter value.
    pub fn read(&self) -> u64 {
        self.regs.read64(COUNTER).unwrap_or(0) & self.mask
    }

    /// Counter frequency in Hz.
    pub fn hz(&self) -> u64 {
        self.hz
    }

    /// Ticks from `earlier` to `later`, allowing one wrap.
    pub fn delta(&self, earlier: u64, later: u64) -> u64 {
        later.wrapping_sub(earlier) & self.mask
    }

    /// 64-bit main counter.
    pub fn is_64bit(&self) -> bool {
        self.mask == u64::MAX
    }

    /// Physical base of the register block.
    pub fn base(&self) -> u64 {
        self.regs.pa()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periods() {
        // Classic 14.31818 MHz HPET (period 69841279 fs): Intel ICH reports
        // a 64-bit counter (0x8086a201), older AMD southbridges a 32-bit one.
        let ich = (69_841_279u64 << 32) | 0x8086_a201;
        assert_eq!(frequency(ich), Some(14_318_179));
        assert!(is_64bit(ich));
        assert!(!is_64bit((69_841_279u64 << 32) | 0x1022_8201));
        // 24 MHz (41666666 fs) and the 10 MHz spec limit.
        assert_eq!(frequency(41_666_666u64 << 32), Some(24_000_000));
        assert_eq!(frequency(100_000_000u64 << 32), Some(10_000_000));
        // Floating bus, zero, or beyond the spec: refused.
        assert_eq!(frequency(u64::MAX), None);
        assert_eq!(frequency(0), None);
        assert_eq!(frequency(100_000_001u64 << 32), None);
        assert_eq!(frequency(999_999u64 << 32), None);
    }
}
