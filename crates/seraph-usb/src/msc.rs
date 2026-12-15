//! USB mass storage, Bulk-Only Transport (BOT 1.0) with the SCSI
//! transparent command set: the pure encodings. The driver side (bulk
//! transfers, stall handling) is in [`crate::xhci`].
//!
//! A command is a 31-byte Command Block Wrapper on the bulk-OUT endpoint,
//! an optional data stage, and a 13-byte Command Status Wrapper on bulk-IN.
//! [`parse_csw`] refuses anything but a 13-byte wrapper with the CSW
//! signature; the driver also checks its tag and residue.
//!
//! Commands used: TEST UNIT READY, REQUEST SENSE, INQUIRY, READ
//! CAPACITY(10) and (16), READ(10) and READ(16); WRITE(10), WRITE(16) and
//! SYNCHRONIZE CACHE(10) for the one write path, which the driver opens only
//! inside a [`crate::xhci::WriteWindow`] (block ranges of one disk).

/// Bytes of a Command Block Wrapper.
pub const CBW_LEN: usize = 31;
/// Bytes of a Command Status Wrapper.
pub const CSW_LEN: usize = 13;
/// `USBC`.
pub const CBW_SIGNATURE: u32 = 0x4342_5355;
/// `USBS`.
pub const CSW_SIGNATURE: u32 = 0x5342_5355;
/// Interface class / subclass / protocol of a BOT SCSI disk.
pub const CLASS: u8 = 0x08;
/// SCSI transparent command set.
pub const SUBCLASS_SCSI: u8 = 0x06;
/// Bulk-Only Transport.
pub const PROTOCOL_BOT: u8 = 0x50;
/// Class request: Get Max LUN (device to host, interface).
pub const GET_MAX_LUN: u8 = 0xFE;

/// A Command Block Wrapper for `cdb` (1..=16 bytes) on LUN `lun`,
/// expecting `data_len` bytes in direction `inbound`.
pub fn cbw(tag: u32, data_len: u32, inbound: bool, lun: u8, cdb: &[u8]) -> [u8; CBW_LEN] {
    let mut b = [0u8; CBW_LEN];
    b[0..4].copy_from_slice(&CBW_SIGNATURE.to_le_bytes());
    b[4..8].copy_from_slice(&tag.to_le_bytes());
    b[8..12].copy_from_slice(&data_len.to_le_bytes());
    b[12] = if inbound && data_len > 0 { 0x80 } else { 0 };
    b[13] = lun & 0x0f;
    let n = cdb.len().min(16);
    b[14] = n as u8;
    b[15..15 + n].copy_from_slice(&cdb[..n]);
    b
}

/// Command status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Passed.
    Passed,
    /// Failed: REQUEST SENSE says why.
    Failed,
    /// Phase error: the device needs a reset recovery.
    Phase,
}

/// A Command Status Wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Csw {
    /// Tag of the command it answers.
    pub tag: u32,
    /// Bytes of the data stage not transferred.
    pub residue: u32,
    /// Outcome.
    pub status: Status,
}

/// Parse a CSW: exactly 13 bytes, signature, status 0..=2.
pub fn parse_csw(b: &[u8]) -> Option<Csw> {
    if b.len() != CSW_LEN || u32::from_le_bytes([b[0], b[1], b[2], b[3]]) != CSW_SIGNATURE {
        return None;
    }
    let status = match b[12] {
        0 => Status::Passed,
        1 => Status::Failed,
        2 => Status::Phase,
        _ => return None,
    };
    Some(Csw {
        tag: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        residue: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        status,
    })
}

/// SCSI commands (SPC-4 / SBC-3).
pub mod scsi {
    /// TEST UNIT READY.
    pub const TEST_UNIT_READY: u8 = 0x00;
    /// REQUEST SENSE.
    pub const REQUEST_SENSE: u8 = 0x03;
    /// INQUIRY.
    pub const INQUIRY: u8 = 0x12;
    /// READ CAPACITY(10).
    pub const READ_CAPACITY_10: u8 = 0x25;
    /// READ(10).
    pub const READ_10: u8 = 0x28;
    /// READ(16).
    pub const READ_16: u8 = 0x88;
    /// SERVICE ACTION IN(16) (READ CAPACITY(16) is service action 0x10).
    pub const SERVICE_ACTION_IN_16: u8 = 0x9E;
    /// READ CAPACITY(16)'s service action.
    pub const SA_READ_CAPACITY_16: u8 = 0x10;
    /// WRITE(10).
    pub const WRITE_10: u8 = 0x2A;
    /// WRITE(16).
    pub const WRITE_16: u8 = 0x8A;
    /// SYNCHRONIZE CACHE(10).
    pub const SYNCHRONIZE_CACHE_10: u8 = 0x35;
    /// Bytes of standard INQUIRY data read.
    pub const INQUIRY_LEN: u8 = 36;
    /// Bytes of fixed-format sense data read.
    pub const SENSE_LEN: u8 = 18;
    /// Bytes of READ CAPACITY(16) data read.
    pub const CAPACITY_16_LEN: u8 = 32;

    /// TEST UNIT READY.
    pub const fn test_unit_ready() -> [u8; 6] {
        [TEST_UNIT_READY, 0, 0, 0, 0, 0]
    }

    /// REQUEST SENSE (fixed format).
    pub const fn request_sense() -> [u8; 6] {
        [REQUEST_SENSE, 0, 0, 0, SENSE_LEN, 0]
    }

    /// Standard INQUIRY.
    pub const fn inquiry() -> [u8; 6] {
        [INQUIRY, 0, 0, 0, INQUIRY_LEN, 0]
    }

    /// READ CAPACITY(10).
    pub const fn read_capacity_10() -> [u8; 10] {
        [READ_CAPACITY_10, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }

    /// READ CAPACITY(16).
    pub const fn read_capacity_16() -> [u8; 16] {
        let mut c = [0u8; 16];
        c[0] = SERVICE_ACTION_IN_16;
        c[1] = SA_READ_CAPACITY_16;
        c[13] = CAPACITY_16_LEN;
        c
    }

    /// READ(10) of `count` blocks at `lba`.
    pub fn read_10(lba: u32, count: u16) -> [u8; 10] {
        let mut c = [0u8; 10];
        c[0] = READ_10;
        c[2..6].copy_from_slice(&lba.to_be_bytes());
        c[7..9].copy_from_slice(&count.to_be_bytes());
        c
    }

    /// READ(16) of `count` blocks at `lba`.
    pub fn read_16(lba: u64, count: u32) -> [u8; 16] {
        let mut c = [0u8; 16];
        c[0] = READ_16;
        c[2..10].copy_from_slice(&lba.to_be_bytes());
        c[10..14].copy_from_slice(&count.to_be_bytes());
        c
    }

    /// The READ command for `count` blocks at `lba`: READ(10) while the
    /// whole range fits 32-bit LBAs and a 16-bit count, else READ(16).
    pub fn read(lba: u64, count: u32) -> ([u8; 16], usize) {
        rw(READ_10, READ_16, lba, count)
    }

    /// The WRITE command for `count` blocks at `lba` (no FUA: the writer
    /// follows a batch with SYNCHRONIZE CACHE), WRITE(10) or WRITE(16) as
    /// [`read`] chooses.
    pub fn write(lba: u64, count: u32) -> ([u8; 16], usize) {
        rw(WRITE_10, WRITE_16, lba, count)
    }

    fn rw(op10: u8, op16: u8, lba: u64, count: u32) -> ([u8; 16], usize) {
        let mut c = [0u8; 16];
        let end = lba.saturating_add(u64::from(count));
        if end <= 1 << 32 && count <= u32::from(u16::MAX) {
            c[0] = op10;
            c[2..6].copy_from_slice(&(lba as u32).to_be_bytes());
            c[7..9].copy_from_slice(&(count as u16).to_be_bytes());
            (c, 10)
        } else {
            c[0] = op16;
            c[2..10].copy_from_slice(&lba.to_be_bytes());
            c[10..14].copy_from_slice(&count.to_be_bytes());
            (c, 16)
        }
    }

    /// SYNCHRONIZE CACHE(10) of the whole medium (LBA 0, 0 blocks = to the
    /// end): the disk's volatile cache reaches the medium.
    pub const fn synchronize_cache() -> [u8; 10] {
        let mut c = [0u8; 10];
        c[0] = SYNCHRONIZE_CACHE_10;
        c
    }
}

/// What a disk said about itself (standard INQUIRY data).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Inquiry {
    /// Peripheral device type (0 = direct-access block device).
    pub device_type: u8,
    /// Removable medium.
    pub removable: bool,
    /// T10 vendor (ASCII, space-padded; anything else as `?`).
    pub vendor: [u8; 8],
    /// Product.
    pub product: [u8; 16],
    /// Revision.
    pub revision: [u8; 4],
}

fn printable(dst: &mut [u8], src: &[u8]) {
    for (d, &s) in dst.iter_mut().zip(src) {
        *d = if (0x20..0x7f).contains(&s) { s } else { b'?' };
    }
}

/// Standard INQUIRY data (at least the first 36 bytes; peripheral
/// qualifier 0: a device is connected).
pub fn parse_inquiry(b: &[u8]) -> Option<Inquiry> {
    if b.len() < 36 || b[0] >> 5 != 0 {
        return None;
    }
    let mut q = Inquiry { device_type: b[0] & 0x1f, removable: b[1] & 0x80 != 0, ..Default::default() };
    printable(&mut q.vendor, &b[8..16]);
    printable(&mut q.product, &b[16..32]);
    printable(&mut q.revision, &b[32..36]);
    Some(q)
}

/// Sense data: key, additional sense code and qualifier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sense {
    /// Sense key.
    pub key: u8,
    /// ASC.
    pub asc: u8,
    /// ASCQ.
    pub ascq: u8,
}

impl Sense {
    /// NOT READY.
    pub const NOT_READY: u8 = 0x02;
    /// UNIT ATTENTION.
    pub const UNIT_ATTENTION: u8 = 0x06;
    /// ILLEGAL REQUEST.
    pub const ILLEGAL_REQUEST: u8 = 0x05;
    /// DATA PROTECT (a write-protected medium).
    pub const DATA_PROTECT: u8 = 0x07;
}

/// Fixed (0x70/0x71) or descriptor (0x72/0x73) format sense data.
pub fn parse_sense(b: &[u8]) -> Option<Sense> {
    match b.first()? & 0x7f {
        0x70 | 0x71 if b.len() >= 14 => Some(Sense { key: b[2] & 0x0f, asc: b[12], ascq: b[13] }),
        0x72 | 0x73 if b.len() >= 4 => Some(Sense { key: b[1] & 0x0f, asc: b[2], ascq: b[3] }),
        _ => None,
    }
}

/// Whether a block size is one this driver reads (512..=4096, a power of
/// two).
pub fn block_size_ok(bs: u32) -> bool {
    bs.is_power_of_two() && (512..=4096).contains(&bs)
}

/// READ CAPACITY(10): (last LBA, block size). A last LBA of `u32::MAX`
/// means "ask READ CAPACITY(16)".
pub fn parse_capacity_10(b: &[u8]) -> Option<(u64, u32)> {
    if b.len() < 8 {
        return None;
    }
    Some((u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])), u32::from_be_bytes([b[4], b[5], b[6], b[7]])))
}

/// READ CAPACITY(16): (last LBA, block size).
pub fn parse_capacity_16(b: &[u8]) -> Option<(u64, u32)> {
    if b.len() < 12 {
        return None;
    }
    let mut l = [0u8; 8];
    l.copy_from_slice(&b[0..8]);
    Some((u64::from_be_bytes(l), u32::from_be_bytes([b[8], b[9], b[10], b[11]])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrappers() {
        let c = cbw(7, 512, true, 0, &scsi::read_10(0x0102_0304, 1));
        assert_eq!(&c[0..4], b"USBC");
        assert_eq!(u32::from_le_bytes([c[4], c[5], c[6], c[7]]), 7);
        assert_eq!(u32::from_le_bytes([c[8], c[9], c[10], c[11]]), 512);
        assert_eq!((c[12], c[13], c[14]), (0x80, 0, 10));
        assert_eq!(&c[15..25], &[0x28, 0, 1, 2, 3, 4, 0, 0, 1, 0]);
        assert!(c[25..].iter().all(|&b| b == 0));
        // No data: no direction bit, whatever was asked.
        assert_eq!(cbw(1, 0, true, 3, &scsi::test_unit_ready())[12..15], [0, 3, 6]);

        let mut s = [0u8; 13];
        s[0..4].copy_from_slice(b"USBS");
        s[4..8].copy_from_slice(&7u32.to_le_bytes());
        s[8..12].copy_from_slice(&5u32.to_le_bytes());
        assert_eq!(parse_csw(&s), Some(Csw { tag: 7, residue: 5, status: Status::Passed }));
        s[12] = 2;
        assert_eq!(parse_csw(&s).map(|c| c.status), Some(Status::Phase));
        s[12] = 3;
        assert_eq!(parse_csw(&s), None, "status 3");
        s[12] = 1;
        assert_eq!(parse_csw(&s).map(|c| c.status), Some(Status::Failed));
        assert_eq!(parse_csw(&s[..12]), None, "short");
        let mut long = [0u8; 14];
        long[..13].copy_from_slice(&s);
        assert_eq!(parse_csw(&long), None, "long");
        s[0] = b'X';
        assert_eq!(parse_csw(&s), None, "signature");
    }

    #[test]
    fn commands_and_answers() {
        assert_eq!(
            scsi::read(10, 8),
            (
                {
                    let mut c = [0u8; 16];
                    c[..10].copy_from_slice(&scsi::read_10(10, 8));
                    c
                },
                10
            )
        );
        assert_eq!(scsi::read((1 << 32) - 8, 8).1, 10, "ends exactly at 2^32");
        assert_eq!(scsi::read((1 << 32) - 8, 9), (scsi::read_16((1 << 32) - 8, 9), 16));
        assert_eq!(scsi::read(0, 70_000).1, 16, "count past 16 bits");
        let r16 = scsi::read_16(0x0102_0304_0506_0708, 0x0a0b_0c0d);
        assert_eq!(&r16[..14], &[0x88, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0x0a, 0x0b, 0x0c, 0x0d]);
        assert_eq!(scsi::read_capacity_16()[..2], [0x9e, 0x10]);
        let (w, n) = scsi::write(0x0102_0304, 0x0506);
        assert_eq!((n, &w[..10]), (10, &[0x2a, 0, 1, 2, 3, 4, 0, 5, 6, 0][..]));
        let (w, n) = scsi::write(1 << 32, 1);
        assert_eq!((n, &w[..14]), (16, &[0x8a, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1][..]));
        assert_eq!(scsi::synchronize_cache(), [0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(scsi::read_capacity_16()[13], 32);

        let mut q = [0u8; 36];
        q[1] = 0x80;
        q[8..16].copy_from_slice(b"QEMU    ");
        q[16..32].copy_from_slice(b"QEMU HARDDISK   ");
        q[32..36].copy_from_slice(b"2.5\x01");
        let i = parse_inquiry(&q).expect("inquiry");
        assert_eq!((i.device_type, i.removable, &i.vendor, &i.revision), (0, true, b"QEMU    ", b"2.5?"));
        q[0] = 0x05; // CD-ROM
        assert_eq!(parse_inquiry(&q).map(|i| i.device_type), Some(5));
        q[0] = 0x7f; // qualifier 3: no device
        assert_eq!(parse_inquiry(&q), None);
        assert_eq!(parse_inquiry(&q[..35]), None);

        let mut f = [0u8; 18];
        f[0] = 0xf0; // valid bit + fixed, current
        f[2] = 0x06;
        f[12] = 0x28;
        assert_eq!(parse_sense(&f), Some(Sense { key: Sense::UNIT_ATTENTION, asc: 0x28, ascq: 0 }));
        assert_eq!(parse_sense(&[0x72, 0x02, 0x3a, 0x00]), Some(Sense { key: Sense::NOT_READY, asc: 0x3a, ascq: 0 }));
        assert_eq!(parse_sense(&[0x70, 0, 5]), None, "too short");
        assert_eq!(parse_sense(&[0x00; 18]), None, "unknown format");
        assert_eq!(parse_sense(&[]), None);

        assert_eq!(parse_capacity_10(&[0, 1, 0xff, 0xff, 0, 0, 2, 0]), Some((0x1ffff, 512)));
        assert_eq!(parse_capacity_10(&[0; 7]), None);
        let mut c16 = [0u8; 32];
        c16[..8].copy_from_slice(&(5u64 << 32).to_be_bytes());
        c16[8..12].copy_from_slice(&4096u32.to_be_bytes());
        assert_eq!(parse_capacity_16(&c16), Some((5 << 32, 4096)));
        assert_eq!(parse_capacity_16(&c16[..11]), None);
        assert!(block_size_ok(512) && block_size_ok(4096) && block_size_ok(2048));
        assert!(!block_size_ok(0) && !block_size_ok(520) && !block_size_ok(8192) && !block_size_ok(256));
    }
}
