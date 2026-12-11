//! ACPI power-management timer: a free-running 3.579545 MHz counter in I/O
//! space, used to calibrate the LAPIC timer and the TSC.
//!
//! The port comes from the FADT (parsed by `popcorn-hal`). The frame only
//! reads it, and only after checking it is outside the legacy ISA/PCI
//! configuration ports and actually behaves like a counter.

use core::fmt;

use crate::port;

/// Counter frequency in Hz.
pub const HZ: u64 = 3_579_545;

/// A validated PM timer.
#[derive(Clone, Copy)]
pub struct PmTimer {
    port: u16,
    width32: bool,
}

impl PmTimer {
    /// Accept `port` if it is a plausible PM timer: not a legacy ISA port
    /// (< 0x400, which includes COM, PIC, PIT, PS/2, CF8/CFC), dword-aligned,
    /// and its value advances.
    pub fn probe(port: u16, width32: bool) -> Option<Self> {
        if port < 0x400 || port % 4 != 0 || port > 0xfffc {
            return None;
        }
        let t = Self { port, width32 };
        let first = t.read();
        (0..1_000_000).map(|_| t.read()).any(|v| v != first).then_some(t)
    }

    /// Current counter value (24 or 32 bits).
    pub fn read(&self) -> u32 {
        // SAFETY: `port` was validated by `probe` to be outside the legacy
        // ports and is the firmware-described PM timer; reading it has no
        // side effects.
        unsafe { port::inl(self.port) & self.mask() }
    }

    /// Counter mask (0xFFFFFF or 0xFFFFFFFF).
    pub fn mask(&self) -> u32 {
        if self.width32 { u32::MAX } else { 0x00ff_ffff }
    }

    /// Ticks from `earlier` to `later`, allowing one wrap.
    pub fn delta(&self, earlier: u32, later: u32) -> u64 {
        u64::from(later.wrapping_sub(earlier) & self.mask())
    }

    /// I/O port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// 32-bit counter?
    pub fn is_32bit(&self) -> bool {
        self.width32
    }
}

impl fmt::Debug for PmTimer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PmTimer(port {:#x}, {}-bit)", self.port, if self.width32 { 32 } else { 24 })
    }
}
