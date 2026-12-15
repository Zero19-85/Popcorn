//! AMD-Vi remapping unit: a 2 MiB device table covering all 65 536 device
//! IDs, a command buffer for invalidations, and an event log for faults.
//!
//! **Interrupt remapping** (when firmware says it works, see
//! [`Unit::enable`]): every device table entry starts with its interrupt map
//! valid and `IntCtl` = abort, so an MSI (or a DMA write into the MSI window,
//! which is the same thing on the wire) from any device is target-aborted.
//! A device whose MSI / MSI-X the frame programs gets its own 4 KiB
//! remapping table (512 legacy 32-bit entries: `IntTabLen` 9, so the MSI
//! data's index never sets the delivery-mode bits 10:9, as on Linux) and
//! `IntCtl` = remapped; its entries use the **32-bit xAPIC destination
//! format** (`GAEn`/`XTEn` stay off: the target board's unit reports no
//! x2APIC support, EFR.XTSup = 0). The table goes away again, back to abort,
//! when its last entry is cleared. Table and entry writes are followed by
//! INVALIDATE_DEVTAB_ENTRY / INVALIDATE_INTERRUPT_TABLE and a completion
//! wait before the caller programs the device.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::vtd::wait;
use super::{Fault, IommuError, alloc_zeroed, free};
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
const OP_INVAL_INTR_TABLE: u64 = 5 << 60;
const OP_INVAL_ALL: u64 = 8 << 60;

// Device table entry, quadword 2 (DTE bits 128..191): interrupts.
/// Interrupt map valid.
const DTE_INT_V: u64 = 1 << 0;
/// IntTabLen: log2 of the entries (9 = 512).
const DTE_INT_TAB_LEN: u64 = (IRTE_COUNT.trailing_zeros() as u64) << 1;
/// IntTablePtr: physical address bits 51:6.
const DTE_INT_TAB_PTR: u64 = 0x000f_ffff_ffff_ffc0;
/// IntCtl = 10b: fixed / arbitrated interrupts are remapped through the
/// table. (00b, all other bits clear: target-abort them; the INIT / ExtInt /
/// NMI / LINT pass bits stay clear, so those are blocked too.)
const DTE_INT_CTL_REMAP: u64 = 2 << 60;
/// Abort every interrupt of the device (the default).
const DTE_INT_ABORT: u64 = DTE_INT_V;

/// Entries per remapping table (4 bytes each: 2 KiB of a 4 KiB frame).
pub(super) const IRTE_COUNT: u16 = 512;
// Every index leaves MSI data bits 10:9 clear (delivery mode fixed or lowest
// priority, the two kinds the unit remaps), and IntTabLen is a power of two.
const _: () = assert!(IRTE_COUNT <= 512 && IRTE_COUNT.is_power_of_two());
/// Legacy IRTE: RemapEn; IntType 0 (fixed), DM 0 (physical), SupIOPF 0
/// (faults are logged), destination APIC ID in 15:8, vector in 23:16.
const IRTE_REMAP_EN: u32 = 1 << 0;

/// The legacy 32-bit remapping entry for `vector` on xAPIC ID `apic_id`.
pub(super) const fn irte(apic_id: u8, vector: u8) -> u32 {
    IRTE_REMAP_EN | ((apic_id as u32) << 8) | ((vector as u32) << 16)
}

/// One device's interrupt remapping table.
struct IrTable {
    frame: PhysFrame,
    /// The device whose entries these are (its DMA alias may share the
    /// requester ID, never another device).
    owner: u16,
    /// Device table entries pointing at the table: the requester ID and,
    /// with a DMA alias, the device's own ID too.
    ids: Vec<u16>,
    /// Valid entries.
    live: [u64; IRTE_COUNT as usize / 64],
}

impl IrTable {
    fn any_live(&self) -> bool {
        self.live.iter().any(|w| *w != 0)
    }

    fn set_live(&mut self, index: u16, on: bool) {
        let (w, b) = (usize::from(index / 64), index % 64);
        if on {
            self.live[w] |= 1 << b;
        } else {
            self.live[w] &= !(1 << b);
        }
    }
}

/// Interrupt-remapping counters of one unit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct IrCounts {
    pub(super) tables: usize,
    pub(super) entries: usize,
    pub(super) invalidations: u64,
}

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
    /// Interrupt remapping is on (every DTE's interrupt map is valid).
    ir: bool,
    /// Remapping tables by requester ID.
    tables: BTreeMap<u16, IrTable>,
    ir_invalidations: u64,
}

impl Unit {
    /// Bring the unit up in default deny. With `remap_interrupts` (firmware
    /// lists an I/O APIC for this unit in the IVRS, the condition Linux sets
    /// for AMD-Vi interrupt remapping), every device's interrupts are
    /// target-aborted too until [`set_irte`](Self::set_irte) gives the device
    /// a table. Without it the interrupt map stays invalid (MSIs pass
    /// untranslated): an emulated unit without remapping support blocks every
    /// MSI of a valid map.
    pub(super) fn enable(base: u64, remap_interrupts: bool) -> Result<Self, IommuError> {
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
            ir: remap_interrupts,
            tables: BTreeMap::new(),
            ir_invalidations: 0,
        };
        let mut unit = unit;
        let int = if remap_interrupts { DTE_INT_ABORT } else { 0 };
        for id in 0..DEVICES {
            unit.devtab.write_u64(id * 32, unit.deny_entry());
            unit.devtab.write_u64(id * 32 + 16, int);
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

    /// Interrupt remapping is on.
    pub(super) fn remaps_interrupts(&self) -> bool {
        self.ir
    }

    pub(super) fn ir_counts(&self) -> IrCounts {
        IrCounts {
            tables: self.tables.len(),
            entries: self.tables.values().map(|t| t.live.iter().map(|w| w.count_ones() as usize).sum::<usize>()).sum(),
            invalidations: self.ir_invalidations,
        }
    }

    /// Live entries of `owner`'s table (0 without one).
    pub(super) fn ir_entries_of(&self, owner: u16) -> usize {
        self.tables
            .values()
            .filter(|t| t.owner == owner)
            .map(|t| t.live.iter().map(|w| w.count_ones() as usize).sum::<usize>())
            .sum()
    }

    fn set_dte_int(&mut self, id: u16, value: u64) -> Result<(), IommuError> {
        self.devtab.write_u64(u64::from(id) * 32 + 16, value);
        self.push(OP_INVAL_DEVTAB | u64::from(id), 0)
    }

    fn invalidate_intr(&mut self, ids: &[u16]) -> Result<(), IommuError> {
        for &id in ids {
            self.push(OP_INVAL_INTR_TABLE | u64::from(id), 0)?;
        }
        self.ir_invalidations += 1;
        self.completion_wait()
    }

    /// Program entry `index` of `owner`'s table (requests carrying
    /// `requester`, plus `owner` itself when that is an alias) to `entry`,
    /// creating the table and switching its device table entries to
    /// remapped first. Returns once the unit has dropped every cached copy.
    pub(super) fn set_irte(&mut self, owner: u16, requester: u16, index: u16, entry: u32) -> Result<(), IommuError> {
        if !self.ir {
            return Err(IommuError::Unsupported("interrupt remapping"));
        }
        if index >= IRTE_COUNT {
            return Err(IommuError::BadIrqIndex);
        }
        let ids: Vec<u16> = if requester == owner { alloc::vec![owner] } else { alloc::vec![requester, owner] };
        if let Some(t) = self.tables.get(&requester) {
            if t.owner != owner {
                return Err(IommuError::AliasInUse);
            }
        } else {
            if self.tables.values().any(|t| t.ids.contains(&owner) || t.ids.contains(&requester)) {
                return Err(IommuError::AliasInUse);
            }
            let frame = alloc_zeroed(PageSize::Size4K)?;
            let pa = frame.start();
            self.tables
                .insert(requester, IrTable { frame, owner, ids: ids.clone(), live: [0; IRTE_COUNT as usize / 64] });
            let remap = DTE_INT_V | DTE_INT_TAB_LEN | (pa & DTE_INT_TAB_PTR) | DTE_INT_CTL_REMAP;
            for &id in &ids {
                self.set_dte_int(id, remap)?;
            }
        }
        let t = self.tables.get_mut(&requester).ok_or(IommuError::NotAttached)?;
        t.frame.write_u32(u64::from(index) * 4, entry);
        t.set_live(index, entry & IRTE_REMAP_EN != 0);
        self.invalidate_intr(&ids)
    }

    /// Clear entry `index` of `owner`'s table; the last one takes the table
    /// away (its device table entries back to abort, invalidated, and only
    /// then the frame freed). A failed invalidation keeps (leaks) the frame.
    pub(super) fn clear_irte(&mut self, owner: u16, requester: u16, index: u16) -> Result<(), IommuError> {
        let Some(t) = self.tables.get_mut(&requester) else { return Ok(()) };
        if t.owner != owner {
            return Err(IommuError::AliasInUse);
        }
        if index >= IRTE_COUNT {
            return Err(IommuError::BadIrqIndex);
        }
        t.frame.write_u32(u64::from(index) * 4, 0);
        t.set_live(index, false);
        let ids = t.ids.clone();
        let empty = !t.any_live();
        self.invalidate_intr(&ids)?;
        if empty {
            for &id in &ids {
                self.set_dte_int(id, DTE_INT_ABORT)?;
            }
            self.invalidate_intr(&ids)?;
            if let Some(t) = self.tables.remove(&requester) {
                free(t.frame);
            }
        }
        Ok(())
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
