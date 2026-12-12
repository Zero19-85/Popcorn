//! HPET register block discovery (mechanism only).
//!
//! [`probe`] finds the HPET through the frame's own copy of the ACPI `HPET`
//! table (base in system memory space) and claims exactly its 1 KiB
//! register block as an uncached [`MmioRegion`] (`Owner::Hpet`). The HPET
//! does no DMA, so the bounds-checked accessors cannot reach RAM; using the
//! counter (as a calibration reference) is `popcorn-hal::hpet`'s policy.

use crate::mmio::{MmioError, MmioRegion, Owner};

/// Size of the HPET register block.
pub const BLOCK: u64 = 0x400;

/// Why no HPET block was claimed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HpetProbeError {
    /// No ACPI `HPET` table.
    NoTable,
    /// Malformed table, or the block is not in system memory space.
    BadTable,
    /// The block could not be claimed.
    Mmio(MmioError),
}

/// Base address of the register block from an `HPET` table, if it is in
/// system memory space (GAS address space 0).
pub fn parse_base(b: &[u8]) -> Option<u64> {
    if b.len() < 56 || &b[..4] != b"HPET" || b[40] != 0 {
        return None;
    }
    let base = u64::from_le_bytes(b[44..52].try_into().ok()?);
    (base != 0 && base.is_multiple_of(BLOCK)).then_some(base)
}

/// Claim the HPET register block described by ACPI.
pub fn probe() -> Result<MmioRegion, HpetProbeError> {
    let tables = crate::acpi::tables().map_err(|_| HpetProbeError::NoTable)?;
    let t = tables.find(b"HPET").ok_or(HpetProbeError::NoTable)?;
    let base = parse_base(t.bytes()).ok_or(HpetProbeError::BadTable)?;
    MmioRegion::claim(base, BLOCK, Owner::Hpet).map_err(HpetProbeError::Mmio)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_base() {
        let mut b = [0u8; 56];
        b[..4].copy_from_slice(b"HPET");
        b[44..52].copy_from_slice(&0xfed0_0000u64.to_le_bytes());
        assert_eq!(parse_base(&b), Some(0xfed0_0000));
        b[40] = 1; // system I/O space: refused
        assert_eq!(parse_base(&b), None);
        b[40] = 0;
        b[44..52].copy_from_slice(&0xfed0_0010u64.to_le_bytes()); // misaligned
        assert_eq!(parse_base(&b), None);
        assert_eq!(parse_base(&b[..50]), None);
    }
}
