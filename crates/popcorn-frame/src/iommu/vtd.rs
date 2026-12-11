//! Intel VT-d remapping unit: legacy root/context tables, second-level page
//! tables, register-based invalidation, primary fault recording.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::{Fault, IommuError, alloc_zeroed, flush_lines};
use crate::addr::PageSize;
use crate::mem::PhysFrame;
use crate::mmio::{MmioRegion, Owner};

const VER: u64 = 0x00;
const CAP: u64 = 0x08;
const ECAP: u64 = 0x10;
const GCMD: u64 = 0x18;
const GSTS: u64 = 0x1c;
const RTADDR: u64 = 0x20;
const CCMD: u64 = 0x28;
const FSTS: u64 = 0x34;

const TES: u32 = 1 << 31;
const RTPS: u32 = 1 << 30;
const WBFS: u32 = 1 << 27;
const QIES: u32 = 1 << 26;
const IRES: u32 = 1 << 25;
const CFIS: u32 = 1 << 23;
/// GSTS bits that mirror persistent GCMD enables.
const PERSISTENT: u32 = TES | QIES | IRES | CFIS;

const REG_BYTES: u64 = 0x1000;

/// Poll `f` for a few seconds of TSC time.
pub(super) fn wait(mut f: impl FnMut() -> bool) -> bool {
    let start = crate::cpu::rdtsc();
    loop {
        if f() {
            return true;
        }
        if crate::cpu::rdtsc().wrapping_sub(start) > 20_000_000_000 {
            return false;
        }
        core::hint::spin_loop();
    }
}

pub(super) struct Unit {
    regs: MmioRegion,
    version: u32,
    cap: u64,
    ecap: u64,
    root: PhysFrame,
    contexts: BTreeMap<u8, PhysFrame>,
    flush: bool,
    iotlb: u64,
    fro: u64,
    nfr: u64,
}

impl Unit {
    pub(super) fn enable(base: u64) -> Result<Self, IommuError> {
        let regs = MmioRegion::claim(base, REG_BYTES, Owner::Iommu).map_err(IommuError::Mmio)?;
        let version = regs.read32(VER).unwrap_or(0);
        let cap = regs.read64(CAP).unwrap_or(0);
        let ecap = regs.read64(ECAP).unwrap_or(0);
        let fro = ((cap >> 24) & 0x3ff) * 16;
        let nfr = ((cap >> 40) & 0xff) + 1;
        let iro = ((ecap >> 8) & 0x3ff) * 16;
        if version == u32::MAX || fro == 0 || fro + nfr * 16 > REG_BYTES || iro + 16 > REG_BYTES {
            return Err(IommuError::Unsupported("register layout"));
        }
        if (cap >> 8) & 0b110 == 0 {
            return Err(IommuError::Unsupported("no 39/48-bit guest address width"));
        }
        let root = alloc_zeroed(PageSize::Size4K)?;
        let mut unit = Self {
            regs,
            version,
            cap,
            ecap,
            root,
            contexts: BTreeMap::new(),
            flush: ecap & 1 == 0,
            iotlb: iro + 8,
            fro,
            nfr,
        };
        // Firmware may have left translation / queued invalidation on: turn
        // both off (register invalidation needs QI off).
        for bit in [TES, QIES] {
            if unit.gsts() & bit != 0 {
                unit.command(0, bit);
                if !wait(|| unit.gsts() & bit == 0) {
                    return Err(IommuError::Timeout);
                }
            }
        }
        if unit.flush {
            flush_lines(&unit.root, 0, 4096);
        }
        unit.regs.write64(RTADDR, unit.root.start());
        unit.command(RTPS, 0);
        if !wait(|| unit.gsts() & RTPS != 0) {
            return Err(IommuError::Timeout);
        }
        unit.flush_write_buffer()?;
        unit.invalidate_context()?;
        unit.invalidate_iotlb()?;
        let mut stale = Vec::new();
        unit.drain(0, 0, &mut stale);
        unit.command(TES, 0);
        if !wait(|| unit.gsts() & TES != 0) {
            return Err(IommuError::Timeout);
        }
        Ok(unit)
    }

    pub(super) fn version(&self) -> u32 {
        self.version
    }

    pub(super) fn cap(&self) -> u64 {
        self.cap
    }

    pub(super) fn ecap(&self) -> u64 {
        self.ecap
    }

    pub(super) fn coherent(&self) -> bool {
        !self.flush
    }

    fn gsts(&self) -> u32 {
        self.regs.read32(GSTS).unwrap_or(0)
    }

    /// Write GCMD keeping the persistent enables, plus `set`, minus `clear`.
    /// (SRTP/WBF share bit positions with their RTPS/WBFS status bits.)
    fn command(&self, set: u32, clear: u32) {
        let keep = self.gsts() & PERSISTENT & !clear;
        self.regs.write32(GCMD, keep | set);
    }

    fn flush_write_buffer(&self) -> Result<(), IommuError> {
        if self.cap & (1 << 4) == 0 {
            return Ok(());
        }
        self.command(WBFS, 0);
        wait(|| self.gsts() & WBFS == 0).then_some(()).ok_or(IommuError::Timeout)
    }

    fn invalidate_context(&self) -> Result<(), IommuError> {
        // ICC | global invalidation request.
        self.regs.write64(CCMD, (1 << 63) | (1 << 61));
        wait(|| self.regs.read64(CCMD).is_some_and(|v| v & (1 << 63) == 0)).then_some(()).ok_or(IommuError::Timeout)
    }

    /// Global IOTLB invalidation (drain reads and writes), synchronous.
    pub(super) fn invalidate_iotlb(&mut self) -> Result<(), IommuError> {
        self.flush_write_buffer()?;
        self.regs.write64(self.iotlb, (1 << 63) | (1 << 60) | (1 << 49) | (1 << 48));
        wait(|| self.regs.read64(self.iotlb).is_some_and(|v| v & (1 << 63) == 0))
            .then_some(())
            .ok_or(IommuError::Timeout)
    }

    fn write_entry(&self, frame: &PhysFrame, off: u64, lo: u64, hi: u64) {
        // High half first: the present bit (lo bit 0) goes live last.
        frame.write_u64(off + 8, hi);
        frame.write_u64(off, lo);
        if self.flush {
            flush_lines(frame, off, 16);
        }
    }

    pub(super) fn attach(&mut self, bdf: u16, root: u64, levels: u32, id: u16) -> Result<(), IommuError> {
        let (bus, devfn) = ((bdf >> 8) as u8, u64::from(bdf & 0xff));
        if !self.contexts.contains_key(&bus) {
            let table = alloc_zeroed(PageSize::Size4K)?;
            if self.flush {
                flush_lines(&table, 0, 4096);
            }
            self.write_entry(&self.root, u64::from(bus) * 16, table.start() | 1, 0);
            self.contexts.insert(bus, table);
        }
        let aw = if levels == 4 { 2 } else { 1 };
        let ctx = &self.contexts[&bus];
        // TT = 00: untranslated requests walk the second-level tables.
        self.write_entry(ctx, devfn * 16, root | 1, aw | (u64::from(id) << 8));
        self.flush_write_buffer()?;
        self.invalidate_context()?;
        self.invalidate_iotlb()
    }

    pub(super) fn detach(&mut self, bdf: u16) -> Result<(), IommuError> {
        let (bus, devfn) = ((bdf >> 8) as u8, u64::from(bdf & 0xff));
        if let Some(ctx) = self.contexts.get(&bus) {
            ctx.write_u64(devfn * 16, 0);
            ctx.write_u64(devfn * 16 + 8, 0);
            if self.flush {
                flush_lines(ctx, devfn * 16, 16);
            }
        }
        self.flush_write_buffer()?;
        self.invalidate_context()?;
        self.invalidate_iotlb()
    }

    /// Read and clear every primary fault record.
    pub(super) fn drain(&mut self, unit: usize, segment: u16, out: &mut Vec<Fault>) {
        for i in 0..self.nfr {
            let rec = self.fro + i * 16;
            let Some(hi) = self.regs.read64(rec + 8) else { continue };
            if hi & (1 << 63) == 0 {
                continue;
            }
            let lo = self.regs.read64(rec).unwrap_or(0);
            out.push(Fault {
                unit,
                segment,
                source: hi as u16,
                address: lo & !0xfff,
                write: hi & (1 << 62) == 0,
                reason: (hi >> 32) as u8,
            });
            self.regs.write32(rec + 12, 1 << 31); // F is RW1C
        }
        self.regs.write32(FSTS, 1); // PFO is RW1C
    }
}
