//! AMD-Vi remapping unit: a 2 MiB device table covering all 65 536 device
//! IDs, a command buffer for invalidations, and an event log for faults.

use alloc::vec::Vec;

use super::vtd::wait;
use super::{Fault, IommuError, alloc_zeroed};
use crate::addr::PageSize;
use crate::mem::PhysFrame;
use crate::mmio::{MmioRegion, Owner};

const DEVTAB_BASE: u64 = 0x00;
const CMD_BASE: u64 = 0x08;
const EVT_BASE: u64 = 0x10;
const CONTROL: u64 = 0x18;
const EFR: u64 = 0x30;
const CMD_HEAD: u64 = 0x2000;
const CMD_TAIL: u64 = 0x2008;
const EVT_HEAD: u64 = 0x2010;
const EVT_TAIL: u64 = 0x2018;
const STATUS: u64 = 0x2020;
const REG_BYTES: u64 = 0x4000;

const CTRL_EN: u64 = 1 << 0;
const CTRL_EVTLOG: u64 = 1 << 2;
const CTRL_CMDBUF: u64 = 1 << 12;

/// 256 entries of 16 bytes (length exponent 8).
const RING_BYTES: u64 = 4096;
const RING_LEN: u64 = 8 << 56;
const RING_OFFSET_MASK: u64 = 0x7fff0;

const DTE_V: u64 = 1 << 0;
const DTE_TV: u64 = 1 << 1;
const DTE_IR: u64 = 1 << 61;
const DTE_IW: u64 = 1 << 62;
const DEVICES: u64 = 65536;

const OP_COMPLETION_WAIT: u64 = 1 << 60;
const OP_INVAL_DEVTAB: u64 = 2 << 60;
const OP_INVAL_PAGES: u64 = 3 << 60;
const OP_INVAL_ALL: u64 = 8 << 60;

pub(super) struct Unit {
    regs: MmioRegion,
    efr: u64,
    devtab: PhysFrame,
    deny_root: PhysFrame,
    cmd: PhysFrame,
    evt: PhysFrame,
    sem: PhysFrame,
    cmd_tail: u64,
    seq: u64,
}

impl Unit {
    pub(super) fn enable(base: u64) -> Result<Self, IommuError> {
        let regs = MmioRegion::claim(base, REG_BYTES, Owner::Iommu).map_err(IommuError::Mmio)?;
        let efr = regs.read64(EFR).unwrap_or(0);
        if efr == u64::MAX {
            return Err(IommuError::Unsupported("no registers"));
        }
        regs.write64(CONTROL, 0);
        let deny_root = alloc_zeroed(PageSize::Size4K)?;
        let devtab = alloc_zeroed(PageSize::Size2M)?;
        let unit = Self {
            efr,
            deny_root,
            devtab,
            cmd: alloc_zeroed(PageSize::Size4K)?,
            evt: alloc_zeroed(PageSize::Size4K)?,
            sem: alloc_zeroed(PageSize::Size4K)?,
            regs,
            cmd_tail: 0,
            seq: 0,
        };
        let mut unit = unit;
        for id in 0..DEVICES {
            unit.devtab.write_u64(id * 32, unit.deny_entry());
        }
        unit.regs.write64(DEVTAB_BASE, unit.devtab.start() | 0x1ff); // 512 pages
        unit.regs.write64(CMD_BASE, unit.cmd.start() | RING_LEN);
        unit.regs.write64(EVT_BASE, unit.evt.start() | RING_LEN);
        for r in [CMD_HEAD, CMD_TAIL, EVT_HEAD, EVT_TAIL] {
            unit.regs.write64(r, 0);
        }
        unit.regs.write64(CONTROL, CTRL_EN | CTRL_EVTLOG | CTRL_CMDBUF);
        // Make the unit (re)load every device table entry: a per-entry
        // invalidation is what switches each device onto the new table
        // (INVALIDATE_ALL is only an extra, optional sweep of the caches).
        for id in 0..DEVICES {
            unit.push(OP_INVAL_DEVTAB | id, 0)?;
        }
        if efr & (1 << 6) != 0 {
            unit.push(OP_INVAL_ALL, 0)?;
        }
        unit.completion_wait()?;
        Ok(unit)
    }

    pub(super) fn efr(&self) -> u64 {
        self.efr
    }

    /// Valid, translating, 3-level, pointing at an empty table: every access
    /// faults into the event log.
    fn deny_entry(&self) -> u64 {
        self.deny_root.start() | DTE_V | DTE_TV | (3 << 9) | DTE_IR | DTE_IW
    }

    fn push(&mut self, c0: u64, c1: u64) -> Result<(), IommuError> {
        let next = (self.cmd_tail + 16) % RING_BYTES;
        if !wait(|| self.regs.read64(CMD_HEAD).is_some_and(|h| h & RING_OFFSET_MASK != next)) {
            return Err(IommuError::Timeout);
        }
        self.cmd.write_u64(self.cmd_tail, c0);
        self.cmd.write_u64(self.cmd_tail + 8, c1);
        self.cmd_tail = next;
        self.regs.write64(CMD_TAIL, next);
        Ok(())
    }

    /// Wait until every queued command has completed.
    fn completion_wait(&mut self) -> Result<(), IommuError> {
        self.seq += 1;
        let seq = self.seq;
        self.sem.write_u64(0, 0);
        self.push(OP_COMPLETION_WAIT | (self.sem.start() & 0x000f_ffff_ffff_fff8) | 1, seq)?;
        wait(|| self.sem.read_u64(0) == Some(seq)).then_some(()).ok_or(IommuError::Timeout)
    }

    pub(super) fn invalidate_domain(&mut self, id: u16) -> Result<(), IommuError> {
        // All pages (S=1, address all-ones), including directory entries.
        self.push(OP_INVAL_PAGES | (u64::from(id) << 32), 0x7fff_ffff_ffff_f000 | 0b11)?;
        self.completion_wait()
    }

    pub(super) fn attach(&mut self, bdf: u16, root: u64, levels: u32, id: u16) -> Result<(), IommuError> {
        let off = u64::from(bdf) * 32;
        self.devtab.write_u64(off + 8, u64::from(id));
        self.devtab.write_u64(off, root | DTE_V | DTE_TV | (u64::from(levels) << 9) | DTE_IR | DTE_IW);
        self.push(OP_INVAL_DEVTAB | u64::from(bdf), 0)?;
        self.invalidate_domain(id)
    }

    pub(super) fn detach(&mut self, bdf: u16, id: u16) -> Result<(), IommuError> {
        let off = u64::from(bdf) * 32;
        self.devtab.write_u64(off, self.deny_entry());
        self.devtab.write_u64(off + 8, 0);
        self.push(OP_INVAL_DEVTAB | u64::from(bdf), 0)?;
        self.invalidate_domain(id)
    }

    /// Read and consume the event log.
    pub(super) fn drain(&mut self, unit: usize, segment: u16, out: &mut Vec<Fault>) {
        let mut head = self.regs.read64(EVT_HEAD).unwrap_or(0) & RING_OFFSET_MASK;
        let tail = self.regs.read64(EVT_TAIL).unwrap_or(0) & RING_OFFSET_MASK;
        while head != tail && head < RING_BYTES {
            let q0 = self.evt.read_u64(head).unwrap_or(0);
            let q1 = self.evt.read_u64(head + 8).unwrap_or(0);
            out.push(Fault {
                unit,
                segment,
                source: q0 as u16,
                address: q1,
                write: q0 & (1 << 53) != 0,
                reason: (q0 >> 60) as u8,
            });
            head = (head + 16) % RING_BYTES;
        }
        self.regs.write64(EVT_HEAD, head);
        self.regs.write64(STATUS, 0b111); // overflow / event / completion: RW1C
    }
}
