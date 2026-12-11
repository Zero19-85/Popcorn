//! Zero-copy, batched block I/O into caller-provided DMA regions (bypass
//! lanes, DirectStorage-style).
//!
//! The ordinary [`Controller::read`](crate::Controller::read) /
//! [`write`](crate::Controller::write) path copies through the queue's
//! bounce pages and runs one command per doorbell. A [`DirectRegion`] is
//! memory the *caller* made device-visible (in the kernel: a shared region
//! that is also mapped into a Ring-3 process, mapped into the controller's
//! IOMMU domain at contiguous IOVAs) plus a read-only *PRP table* page whose
//! entry *i* is the IOVA of the region's page *i*. A transfer then needs no
//! copy and no per-command PRP list: PRP1 is the first page, PRP2 the
//! second page or a pointer into the table. [`Controller::submit_direct`]
//! writes a whole batch of commands and rings the doorbell once per batch
//! (at most queue depth - 1 commands), then reaps every completion.
//!
//! Safety of the device's view rests on the IOMMU, not on this module: the
//! controller can only reach pages of its domain. What this module adds is
//! that every PRP it builds lies inside the region (checked offsets and
//! lengths), so a lane can never aim the device at the kernel's own queue or
//! bounce pages that share the domain.

use alloc::vec::Vec;

use crate::spec::{self, Command};
use crate::{Controller, DmaMemory, NvmeError, PAGE, Registers};

/// Most pages a region may span: its PRP table is one page of 8-byte
/// entries, and a list that starts inside it must never need a chain entry.
pub const MAX_REGION_PAGES: u64 = 512;

/// A device-visible buffer at contiguous IOVAs with its PRP table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectRegion {
    /// IOVA of page 0.
    pub iova: u64,
    /// Pages (1..=[`MAX_REGION_PAGES`]).
    pub pages: u64,
    /// IOVA of the PRP table page (entry *i* = `iova + i * 4096`).
    pub table: u64,
}

impl DirectRegion {
    /// A region of `pages` pages at `iova` with its table at `table`.
    pub fn new(iova: u64, pages: u64, table: u64) -> Result<Self, NvmeError> {
        let aligned = iova.is_multiple_of(PAGE as u64) && table.is_multiple_of(PAGE as u64);
        if !aligned || pages == 0 || pages > MAX_REGION_PAGES {
            return Err(NvmeError::BadLength);
        }
        Ok(Self { iova, pages, table })
    }

    /// The PRP table's contents: entry *i* (to be written at byte `8 * i`).
    pub fn table_entry(&self, i: u64) -> u64 {
        self.iova + i * PAGE as u64
    }

    /// PRP1/PRP2 for `len` bytes at byte `offset` of the region (`offset`
    /// page-aligned). Everything named lies inside the region.
    pub fn prps(&self, offset: u64, len: u64) -> Result<(u64, u64), NvmeError> {
        let page = PAGE as u64;
        if len == 0 || !offset.is_multiple_of(page) {
            return Err(NvmeError::BadLength);
        }
        let first = offset / page;
        let n = len.div_ceil(page);
        if first.checked_add(n).is_none_or(|end| end > self.pages) {
            return Err(NvmeError::BadLength);
        }
        let prp1 = self.table_entry(first);
        let prp2 = match n {
            1 => 0,
            2 => self.table_entry(first + 1),
            // Entries first+1 ..= first+n-1 < pages <= 512: inside the table page.
            _ => self.table + (first + 1) * 8,
        };
        Ok((prp1, prp2))
    }
}

/// What a direct command does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectOp {
    /// Device -> region.
    Read,
    /// Region -> device.
    Write,
    /// Make completed writes durable (no data).
    Flush,
}

/// One command of a batch: `bytes` (whole logical blocks) between `lba`
/// and byte `offset` of the region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectIo {
    /// Operation.
    pub op: DirectOp,
    /// First logical block.
    pub lba: u64,
    /// Region byte offset (page-aligned).
    pub offset: u64,
    /// Bytes (whole blocks, at most the controller's transfer limit).
    pub bytes: u64,
}

impl<R: Registers, D: DmaMemory> Controller<R, D> {
    /// Build the command for `io`, refusing anything outside the namespace,
    /// the transfer limit or the region.
    fn direct_command(&self, nsid: u32, region: &DirectRegion, io: &DirectIo) -> Result<Command, NvmeError> {
        let ns = self.namespace(nsid)?;
        if io.op == DirectOp::Flush {
            return Ok(Command::flush(nsid));
        }
        let lba = u64::from(ns.lba_size);
        if io.bytes == 0 || !io.bytes.is_multiple_of(lba) || io.bytes > self.info().max_transfer as u64 {
            return Err(NvmeError::BadLength);
        }
        let blocks = io.bytes / lba;
        if io.lba.checked_add(blocks).is_none_or(|end| end > ns.blocks) {
            return Err(NvmeError::Status { sct: 0, sc: 0x80 });
        }
        let (prp1, prp2) = region.prps(io.offset, io.bytes)?;
        let opcode = if io.op == DirectOp::Read { spec::nvm::READ } else { spec::nvm::WRITE };
        Ok(Command::rw(opcode, nsid, io.lba, blocks as u32, prp1, prp2))
    }

    /// Run `ios` against namespace `nsid` through I/O queue `queue`, zero
    /// copy into `region`: invalid commands fail on their own, the rest go
    /// to the controller in batches of up to depth - 1 with one doorbell
    /// each. Returns one result per command, in order; `Err` only for a
    /// failure of the queue itself (timeout, fatal status, register or DMA
    /// error), after which the queue is unusable like after any timeout.
    pub fn submit_direct(
        &self,
        queue: usize,
        nsid: u32,
        region: &DirectRegion,
        ios: &[DirectIo],
    ) -> Result<Vec<Result<(), NvmeError>>, NvmeError> {
        let mut results: Vec<Result<(), NvmeError>> = alloc::vec![Ok(()); ios.len()];
        let mut cmds = Vec::with_capacity(ios.len());
        let mut index = Vec::with_capacity(ios.len());
        for (i, io) in ios.iter().enumerate() {
            match self.direct_command(nsid, region, io) {
                Ok(c) => {
                    cmds.push(c);
                    index.push(i);
                }
                Err(e) => results[i] = Err(e),
            }
        }
        if cmds.is_empty() {
            return Ok(results);
        }
        let mut q = self.io_queue(queue)?.lock();
        let done = q.execute_batch(self.regs(), self.dma(), self.stride(), self.clock(), &mut cmds)?;
        for (i, r) in index.into_iter().zip(done) {
            results[i] = r.map(|_| ());
        }
        Ok(results)
    }
}
