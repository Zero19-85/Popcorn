//! NVM Express 1.4 / 2.0 base-specification encodings: controller
//! registers, submission/completion queue entries, admin and NVM opcodes,
//! and the Identify data structures the driver reads.

use alloc::string::String;
use alloc::vec::Vec;

/// Controller Capabilities (64-bit).
pub const REG_CAP: u64 = 0x00;
/// Version.
pub const REG_VS: u64 = 0x08;
/// Controller Configuration.
pub const REG_CC: u64 = 0x14;
/// Controller Status.
pub const REG_CSTS: u64 = 0x1c;
/// Admin Queue Attributes.
pub const REG_AQA: u64 = 0x24;
/// Admin Submission Queue base (64-bit).
pub const REG_ASQ: u64 = 0x28;
/// Admin Completion Queue base (64-bit).
pub const REG_ACQ: u64 = 0x30;
/// First doorbell.
pub const DOORBELL_BASE: u64 = 0x1000;

/// CC.EN.
pub const CC_EN: u32 = 1;
/// CC.SHN = normal shutdown.
pub const CC_SHN_NORMAL: u32 = 1 << 14;
/// CC.IOSQES = 6 (64-byte SQEs), CC.IOCQES = 4 (16-byte CQEs).
pub const CC_ENTRY_SIZES: u32 = (6 << 16) | (4 << 20);
/// CSTS.RDY.
pub const CSTS_RDY: u32 = 1;
/// CSTS.CFS.
pub const CSTS_CFS: u32 = 1 << 1;
/// CSTS.SHST mask and "shutdown complete".
pub const CSTS_SHST_MASK: u32 = 3 << 2;
/// Shutdown processing complete.
pub const CSTS_SHST_DONE: u32 = 2 << 2;

/// Admin opcodes.
pub mod admin {
    /// Delete I/O Submission Queue.
    pub const DELETE_SQ: u8 = 0x00;
    /// Create I/O Submission Queue.
    pub const CREATE_SQ: u8 = 0x01;
    /// Delete I/O Completion Queue.
    pub const DELETE_CQ: u8 = 0x04;
    /// Create I/O Completion Queue.
    pub const CREATE_CQ: u8 = 0x05;
    /// Identify.
    pub const IDENTIFY: u8 = 0x06;
    /// Set Features.
    pub const SET_FEATURES: u8 = 0x09;
    /// Identify CNS: namespace.
    pub const CNS_NAMESPACE: u32 = 0x00;
    /// Identify CNS: controller.
    pub const CNS_CONTROLLER: u32 = 0x01;
    /// Identify CNS: active namespace ID list.
    pub const CNS_ACTIVE_NAMESPACES: u32 = 0x02;
    /// Feature: number of queues.
    pub const FEATURE_NUM_QUEUES: u32 = 0x07;
}

/// NVM command-set opcodes.
pub mod nvm {
    /// Flush.
    pub const FLUSH: u8 = 0x00;
    /// Write.
    pub const WRITE: u8 = 0x01;
    /// Read.
    pub const READ: u8 = 0x02;
}

/// Decoded CAP register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    /// Maximum queue entries supported (1-based).
    pub max_queue_entries: u32,
    /// Physically contiguous queues required.
    pub contiguous_queues: bool,
    /// Worst-case ready/shutdown time in milliseconds.
    pub timeout_ms: u64,
    /// Doorbell stride in bytes (`4 << DSTRD`).
    pub doorbell_stride: u64,
    /// NVM command set supported.
    pub nvm_command_set: bool,
    /// Minimum memory page size in bytes.
    pub min_page: u64,
    /// Maximum memory page size in bytes.
    pub max_page: u64,
}

impl Capabilities {
    /// Decode CAP.
    pub fn decode(cap: u64) -> Self {
        Self {
            max_queue_entries: (cap & 0xffff) as u32 + 1,
            contiguous_queues: cap & (1 << 16) != 0,
            timeout_ms: ((cap >> 24) & 0xff).max(1) * 500,
            doorbell_stride: 4 << ((cap >> 32) & 0xf),
            nvm_command_set: (cap >> 37) & 1 != 0,
            min_page: 1 << (12 + ((cap >> 48) & 0xf)),
            max_page: 1 << (12 + ((cap >> 52) & 0xf)),
        }
    }
}

/// Offset of queue `qid`'s submission tail doorbell.
pub fn sq_doorbell(qid: u16, stride: u64) -> u64 {
    DOORBELL_BASE + 2 * u64::from(qid) * stride
}

/// Offset of queue `qid`'s completion head doorbell.
pub fn cq_doorbell(qid: u16, stride: u64) -> u64 {
    DOORBELL_BASE + (2 * u64::from(qid) + 1) * stride
}

/// A 64-byte submission queue entry (16 dwords).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Command {
    /// Opcode.
    pub opcode: u8,
    /// Command identifier (set by the queue).
    pub cid: u16,
    /// Namespace.
    pub nsid: u32,
    /// PRP entry 1.
    pub prp1: u64,
    /// PRP entry 2 (second page, or PRP list).
    pub prp2: u64,
    /// Command dwords 10..=15.
    pub cdw: [u32; 6],
}

impl Command {
    /// Identify with `cns` (and `nsid`), data into `page`.
    pub fn identify(cns: u32, nsid: u32, page: u64) -> Self {
        Self { opcode: admin::IDENTIFY, nsid, prp1: page, cdw: [cns, 0, 0, 0, 0, 0], ..Self::default() }
    }

    /// Set Features Number of Queues: ask for `n` submission and `n`
    /// completion queues.
    pub fn set_num_queues(n: u16) -> Self {
        let v = u32::from(n.max(1) - 1);
        Self {
            opcode: admin::SET_FEATURES,
            cdw: [admin::FEATURE_NUM_QUEUES, (v << 16) | v, 0, 0, 0, 0],
            ..Self::default()
        }
    }

    /// Create I/O completion queue `qid` of `depth` entries at `base`,
    /// interrupting on MSI-X `vector` (or polled if `None`).
    pub fn create_cq(qid: u16, depth: u16, base: u64, vector: Option<u16>) -> Self {
        let irq = match vector {
            Some(v) => (u32::from(v) << 16) | 2, // IV, IEN
            None => 0,
        };
        Self {
            opcode: admin::CREATE_CQ,
            prp1: base,
            cdw: [(u32::from(depth - 1) << 16) | u32::from(qid), irq | 1, 0, 0, 0, 0], // PC = 1
            ..Self::default()
        }
    }

    /// Create I/O submission queue `qid` of `depth` entries at `base`,
    /// completing into `cqid`.
    pub fn create_sq(qid: u16, depth: u16, base: u64, cqid: u16) -> Self {
        Self {
            opcode: admin::CREATE_SQ,
            prp1: base,
            cdw: [(u32::from(depth - 1) << 16) | u32::from(qid), (u32::from(cqid) << 16) | 1, 0, 0, 0, 0],
            ..Self::default()
        }
    }

    /// Delete I/O submission queue `qid`.
    pub fn delete_sq(qid: u16) -> Self {
        Self { opcode: admin::DELETE_SQ, cdw: [u32::from(qid), 0, 0, 0, 0, 0], ..Self::default() }
    }

    /// Delete I/O completion queue `qid`.
    pub fn delete_cq(qid: u16) -> Self {
        Self { opcode: admin::DELETE_CQ, cdw: [u32::from(qid), 0, 0, 0, 0, 0], ..Self::default() }
    }

    /// Read or write `blocks` logical blocks at `lba` of `nsid`.
    pub fn rw(opcode: u8, nsid: u32, lba: u64, blocks: u32, prp1: u64, prp2: u64) -> Self {
        Self {
            opcode,
            nsid,
            prp1,
            prp2,
            cdw: [lba as u32, (lba >> 32) as u32, (blocks - 1) & 0xffff, 0, 0, 0],
            ..Self::default()
        }
    }

    /// Flush the volatile write cache of `nsid`.
    pub fn flush(nsid: u32) -> Self {
        Self { opcode: nvm::FLUSH, nsid, ..Self::default() }
    }

    /// The entry as eight little-endian words.
    pub fn encode(&self) -> [u64; 8] {
        let dw0 = u64::from(self.opcode) | (u64::from(self.cid) << 16); // FUSE = 0, PSDT = 0 (PRPs)
        let c = |i: usize| u64::from(self.cdw[i]);
        [
            dw0 | (u64::from(self.nsid) << 32),
            0, // CDW2-3
            0, // MPTR
            self.prp1,
            self.prp2,
            c(0) | (c(1) << 32),
            c(2) | (c(3) << 32),
            c(4) | (c(5) << 32),
        ]
    }

    /// Decode an entry (the simulator's view).
    pub fn decode(w: &[u64; 8]) -> Self {
        let lo = |x: u64| x as u32;
        let hi = |x: u64| (x >> 32) as u32;
        Self {
            opcode: w[0] as u8,
            cid: (w[0] >> 16) as u16,
            nsid: hi(w[0]),
            prp1: w[3],
            prp2: w[4],
            cdw: [lo(w[5]), hi(w[5]), lo(w[6]), hi(w[6]), lo(w[7]), hi(w[7])],
        }
    }
}

/// A 16-byte completion queue entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    /// Command-specific result (DW0).
    pub result: u32,
    /// Submission queue head pointer.
    pub sq_head: u16,
    /// Submission queue the command came from.
    pub sq_id: u16,
    /// Command identifier.
    pub cid: u16,
    /// Phase tag.
    pub phase: bool,
    /// Status code type.
    pub sct: u8,
    /// Status code.
    pub sc: u8,
}

impl Completion {
    /// Decode the two words of an entry.
    pub fn decode(w0: u64, w1: u64) -> Self {
        let status = (w1 >> 49) & 0x7fff;
        Self {
            result: w0 as u32,
            sq_head: w1 as u16,
            sq_id: (w1 >> 16) as u16,
            cid: (w1 >> 32) as u16,
            phase: (w1 >> 48) & 1 != 0,
            sc: (status & 0xff) as u8,
            sct: ((status >> 8) & 7) as u8,
        }
    }

    /// Encode (the simulator's view).
    pub fn encode(&self) -> [u64; 2] {
        let status = u64::from(self.sc) | (u64::from(self.sct & 7) << 8);
        [
            u64::from(self.result),
            u64::from(self.sq_head)
                | (u64::from(self.sq_id) << 16)
                | (u64::from(self.cid) << 32)
                | (u64::from(self.phase) << 48)
                | (status << 49),
        ]
    }

    /// Whether the command succeeded.
    pub fn ok(&self) -> bool {
        self.sct == 0 && self.sc == 0
    }
}

fn ascii(b: &[u8]) -> String {
    // Space padded per spec; some devices pad (or terminate) with NULs.
    let b = b.split(|&c| c == 0).next().unwrap_or(&[]);
    let s: String = b.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '?' }).collect();
    String::from(s.trim_end())
}

fn le32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |x| u32::from_le_bytes(x.try_into().expect("4 bytes")))
}

fn le64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map_or(0, |x| u64::from_le_bytes(x.try_into().expect("8 bytes")))
}

/// Fields of the Identify Controller structure the driver uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentifyController {
    /// PCI vendor ID.
    pub vendor: u16,
    /// Serial number.
    pub serial: String,
    /// Model number.
    pub model: String,
    /// Firmware revision.
    pub firmware: String,
    /// Maximum data transfer size as a power of two of the minimum page (0 = no limit).
    pub mdts: u8,
    /// Minimum/maximum SQ entry size (log2).
    pub sqes: u8,
    /// Minimum/maximum CQ entry size (log2).
    pub cqes: u8,
    /// Number of namespaces.
    pub namespaces: u32,
    /// A volatile write cache is present (Flush matters).
    pub volatile_cache: bool,
}

impl IdentifyController {
    /// Parse the 4096-byte structure.
    pub fn parse(b: &[u8]) -> Self {
        Self {
            vendor: u16::from_le_bytes([b[0], b[1]]),
            serial: ascii(&b[4..24]),
            model: ascii(&b[24..64]),
            firmware: ascii(&b[64..72]),
            mdts: b[77],
            sqes: b[512],
            cqes: b[513],
            namespaces: le32(b, 516),
            volatile_cache: b[525] & 1 != 0,
        }
    }
}

/// Fields of the Identify Namespace structure the driver uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentifyNamespace {
    /// Size in logical blocks.
    pub size: u64,
    /// Capacity in logical blocks.
    pub capacity: u64,
    /// Logical block size in bytes.
    pub lba_size: u32,
    /// Metadata bytes per block (the driver needs 0).
    pub metadata: u16,
}

impl IdentifyNamespace {
    /// Parse the 4096-byte structure (`None` if inactive or the LBA format is bogus).
    pub fn parse(b: &[u8]) -> Option<Self> {
        let size = le64(b, 0);
        let flbas = usize::from(b[26] & 0xf);
        if size == 0 || flbas > usize::from(b[25]) {
            return None;
        }
        let lbaf = le32(b, 128 + 4 * flbas);
        let lbads = (lbaf >> 16) & 0xff;
        if !(9..=16).contains(&lbads) {
            return None;
        }
        Some(Self { size, capacity: le64(b, 8), lba_size: 1 << lbads, metadata: lbaf as u16 })
    }
}

/// Parse an active namespace ID list (zero-terminated).
pub fn parse_namespace_list(b: &[u8]) -> Vec<u32> {
    b.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).take_while(|&n| n != 0).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_decode() {
        // QEMU nvme: MQES 2047, CQR, TO 15 (7.5 s), DSTRD 0, CSS NVM, MPSMIN 0, MPSMAX 4.
        let cap = 2047 | (1 << 16) | (15 << 24) | (1u64 << 37) | (4u64 << 52);
        let c = Capabilities::decode(cap);
        assert_eq!(c.max_queue_entries, 2048);
        assert!(c.contiguous_queues && c.nvm_command_set);
        assert_eq!((c.timeout_ms, c.doorbell_stride, c.min_page, c.max_page), (7500, 4, 4096, 65536));
        assert_eq!(Capabilities::decode(3u64 << 32).doorbell_stride, 32);
        assert_eq!(
            (sq_doorbell(0, 4), cq_doorbell(0, 4), sq_doorbell(3, 4), cq_doorbell(3, 32)),
            (0x1000, 0x1004, 0x1018, 0x10e0)
        );
    }

    #[test]
    fn command_round_trip_and_layout() {
        let mut c = Command::rw(nvm::WRITE, 1, 0x1_2345_6789, 8, 0xa000, 0xb000);
        c.cid = 0x2a;
        let w = c.encode();
        assert_eq!(w[0], 0x01 | (0x2a << 16) | (1 << 32), "opcode, CID, NSID");
        assert_eq!((w[3], w[4]), (0xa000, 0xb000), "PRP1, PRP2 at dwords 6-9");
        assert_eq!(w[5], 0x1_2345_6789, "SLBA in CDW10-11");
        assert_eq!(w[6] as u32, 7, "NLB is zero-based");
        assert_eq!(Command::decode(&w), c);
        let q = Command::create_cq(3, 64, 0x4000, Some(3));
        assert_eq!(q.cdw[0], (63 << 16) | 3);
        assert_eq!(q.cdw[1], (3 << 16) | 3, "IV 3, IEN, PC");
        assert_eq!(Command::create_cq(3, 64, 0x4000, None).cdw[1], 1);
        assert_eq!(Command::create_sq(2, 32, 0x5000, 2).cdw[1], (2 << 16) | 1);
        assert_eq!(Command::set_num_queues(4).cdw[1], (3 << 16) | 3);
    }

    #[test]
    fn completion_round_trip() {
        let c = Completion { result: 7, sq_head: 5, sq_id: 1, cid: 9, phase: true, sct: 1, sc: 0x02 };
        let [a, b] = c.encode();
        assert_eq!(Completion::decode(a, b), c);
        assert!(!c.ok());
        assert_eq!(crate::NvmeError::Status { sct: 1, sc: 2 }.describe(), "invalid queue size");
        assert_eq!((b >> 48) & 1, 1, "phase tag is bit 16 of DW3");
    }

    #[test]
    fn identify_parsing() {
        let mut b = alloc::vec![0u8; 4096];
        b[0..2].copy_from_slice(&0x1b36u16.to_le_bytes());
        b[4..24].copy_from_slice(b"aetherion0          ");
        b[24..64].copy_from_slice(b"QEMU NVMe Ctrl                          ");
        b[64..72].copy_from_slice(b"9.0.0   ");
        b[77] = 7;
        b[516..520].copy_from_slice(&256u32.to_le_bytes());
        b[525] = 1;
        let c = IdentifyController::parse(&b);
        assert_eq!(
            (c.vendor, c.serial.as_str(), c.model.as_str(), c.firmware.as_str()),
            (0x1b36, "aetherion0", "QEMU NVMe Ctrl", "9.0.0")
        );
        assert_eq!((c.mdts, c.namespaces, c.volatile_cache), (7, 256, true));

        let mut n = alloc::vec![0u8; 4096];
        n[0..8].copy_from_slice(&131072u64.to_le_bytes());
        n[8..16].copy_from_slice(&131072u64.to_le_bytes());
        n[25] = 1; // two formats
        n[26] = 1; // using format 1
        n[128..132].copy_from_slice(&(9u32 << 16).to_le_bytes());
        n[132..136].copy_from_slice(&(12u32 << 16).to_le_bytes());
        let ns = IdentifyNamespace::parse(&n).unwrap();
        assert_eq!((ns.size, ns.lba_size, ns.metadata), (131072, 4096, 0));
        n[26] = 5;
        assert_eq!(IdentifyNamespace::parse(&n), None, "format index beyond NLBAF");
        assert_eq!(IdentifyNamespace::parse(&[0u8; 4096]), None, "inactive namespace");

        let mut l = alloc::vec![0u8; 4096];
        l[0..4].copy_from_slice(&1u32.to_le_bytes());
        l[4..8].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(parse_namespace_list(&l), [1, 3]);
    }
}
