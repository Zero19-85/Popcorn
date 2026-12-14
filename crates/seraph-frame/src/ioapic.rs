//! I/O APIC: Aetherion delivers no legacy (pin-based) interrupts at all, so
//! the only operation is masking every redirection entry.

use crate::mmio::{MmioError, MmioRegion, Owner};

/// Result of masking one I/O APIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoApicReport {
    /// Version register bits 7:0.
    pub version: u8,
    /// Number of redirection entries.
    pub pins: u32,
    /// Entries that were unmasked before.
    pub were_unmasked: u32,
}

/// Mask every pin of the I/O APIC at `base` (from the MADT). The register
/// page stays claimed by the frame.
pub fn mask_all(base: u64) -> Result<IoApicReport, MmioError> {
    let regs = MmioRegion::claim(base, 0x20, Owner::IoApic)?;
    let read = |index: u32| -> u32 {
        regs.write32(0x00, index);
        regs.read32(0x10).unwrap_or(0)
    };
    let version = read(1);
    let pins = ((version >> 16) & 0xff) + 1;
    if version == u32::MAX || pins > 240 {
        return Err(MmioError::BadRange); // nothing that behaves like an I/O APIC
    }
    let mut were_unmasked = 0;
    for pin in 0..pins {
        let low = read(0x10 + 2 * pin);
        if low & (1 << 16) == 0 {
            were_unmasked += 1;
        }
        regs.write32(0x00, 0x10 + 2 * pin);
        regs.write32(0x10, (low & !0xff) | (1 << 16));
    }
    core::mem::forget(regs); // keep the claim (and mapping) forever
    Ok(IoApicReport { version: version as u8, pins, were_unmasked })
}
