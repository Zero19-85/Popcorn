//! TPM 2.0 discovery: the ACPI `TPM2` table names the interface (start
//! method) and, for CRB, the control area; the frame maps **only** the
//! locality-0 register window of a PC-client TPM (`0xFED40000`, 4 KiB,
//! uncached, through an [`MmioRegion`] claim) and reads its interface id.
//! The command protocol (CRB / FIFO) is safe code in `ophanim-attest`.
//!
//! No `TPM2` table (QEMU without a vTPM): [`probe`] reports
//! [`TpmProbeError::NoTable`] and the kernel uses a software PCR bank.

use crate::mmio::{MmioError, MmioRegion, Owner};

/// PC-client TPM locality-0 base (TCG PC Client Platform TPM Profile).
pub const LOCALITY0: u64 = 0xFED4_0000;
/// Bytes mapped (locality 0 only).
pub const WINDOW: u64 = 0x1000;

/// The fields of an ACPI `TPM2` table Aetherion uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tpm2Table {
    /// Platform class (0 client, 1 server).
    pub platform_class: u16,
    /// CRB control area address (0 for FIFO).
    pub control_area: u64,
    /// Start method (6 = FIFO/TIS MMIO, 7 = CRB; others need firmware help).
    pub start_method: u32,
}

/// Parse a `TPM2` table (header + 16 bytes at least; checksum already
/// checked by the ACPI walker).
pub fn parse_tpm2(b: &[u8]) -> Option<Tpm2Table> {
    if b.len() < 52 || &b[..4] != b"TPM2" {
        return None;
    }
    let len = u32::from_le_bytes(b[4..8].try_into().ok()?) as usize;
    if len < 52 || len > b.len() {
        return None;
    }
    Some(Tpm2Table {
        platform_class: u16::from_le_bytes(b[36..38].try_into().ok()?),
        control_area: u64::from_le_bytes(b[40..48].try_into().ok()?),
        start_method: u32::from_le_bytes(b[48..52].try_into().ok()?),
    })
}

/// The register interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TpmInterface {
    /// Command Response Buffer.
    Crb,
    /// FIFO (TIS).
    Fifo,
}

/// A discovered TPM: its table and locality-0 window.
#[derive(Debug)]
pub struct TpmWindow {
    /// The ACPI table.
    pub table: Tpm2Table,
    /// The interface the registers report.
    pub interface: TpmInterface,
    /// Locality-0 registers (uncached, bounds-checked accessors).
    pub regs: MmioRegion,
}

/// Why no TPM is usable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TpmProbeError {
    /// No ACPI `TPM2` table (no TPM, or QEMU without a vTPM).
    NoTable,
    /// Malformed table.
    BadTable,
    /// A start method that needs ACPI methods or another bus (value).
    Unsupported(u32),
    /// The CRB control area is not in the PC-client locality-0 window.
    NotPcClient(u64),
    /// The window could not be claimed.
    Mmio(MmioError),
    /// The registers do not answer like a TPM.
    NoDevice,
}

/// Find the TPM through the ACPI `TPM2` table and map its locality-0 window.
pub fn probe() -> Result<TpmWindow, TpmProbeError> {
    let tables = crate::acpi::tables().map_err(|_| TpmProbeError::NoTable)?;
    let t = tables.find(b"TPM2").ok_or(TpmProbeError::NoTable)?;
    let table = parse_tpm2(t.bytes()).ok_or(TpmProbeError::BadTable)?;
    let expect = match table.start_method {
        6 => TpmInterface::Fifo,
        7 => {
            if table.control_area != LOCALITY0 + 0x40 {
                return Err(TpmProbeError::NotPcClient(table.control_area));
            }
            TpmInterface::Crb
        }
        m => return Err(TpmProbeError::Unsupported(m)),
    };
    let regs = MmioRegion::claim(LOCALITY0, WINDOW, Owner::Tpm).map_err(TpmProbeError::Mmio)?;
    // TPM_INTERFACE_ID (PTP): InterfaceType 1 = CRB, 0 = FIFO, 0xF = TIS 1.3.
    let id = regs.read32(0x30).ok_or(TpmProbeError::NoDevice)?;
    let interface = match (id & 0xf, expect) {
        _ if id == 0xffff_ffff => return Err(TpmProbeError::NoDevice),
        (1, TpmInterface::Crb) => TpmInterface::Crb,
        (0 | 0xf, TpmInterface::Fifo) => TpmInterface::Fifo,
        _ => return Err(TpmProbeError::NoDevice),
    };
    Ok(TpmWindow { table, interface, regs })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(start: u32, ca: u64) -> [u8; 76] {
        let mut b = [0u8; 76];
        b[..4].copy_from_slice(b"TPM2");
        b[4..8].copy_from_slice(&76u32.to_le_bytes());
        b[40..48].copy_from_slice(&ca.to_le_bytes());
        b[48..52].copy_from_slice(&start.to_le_bytes());
        b
    }

    #[test]
    fn parses_qemu_tables() {
        // QEMU tpm-crb: start method 7, control area 0xFED40040.
        let t = parse_tpm2(&table(7, 0xFED4_0040)).unwrap();
        assert_eq!((t.start_method, t.control_area), (7, 0xFED4_0040));
        // tpm-tis: start method 6.
        assert_eq!(parse_tpm2(&table(6, 0)).unwrap().start_method, 6);
        assert!(parse_tpm2(&table(7, 0)[..40]).is_none());
        let mut bad = table(7, 0);
        bad[4..8].copy_from_slice(&200u32.to_le_bytes());
        assert!(parse_tpm2(&bad).is_none());
    }
}
