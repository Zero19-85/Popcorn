//! One submission/completion queue pair, its bounce buffers and PRP list.
//!
//! Every page here belongs to the controller's DMA space: the SQ (64-byte
//! entries), the CQ (16-byte entries), a PRP-list page and up to
//! [`MAX_TRANSFER_PAGES`] bounce pages. The caller holds the pair's lock for
//! the whole submit -> complete cycle, so one command is in flight per queue
//! and CIDs never collide; parallelism comes from one queue pair per CPU.

use alloc::vec::Vec;

use crate::spec::{CSTS_CFS, Command, Completion, REG_CSTS, cq_doorbell, sq_doorbell};
use crate::{DmaMemory, MAX_TRANSFER_PAGES, NvmeError, PAGE, Registers};

/// Timing context for waits.
#[derive(Clone, Copy)]
pub(crate) struct Clock {
    pub now_ns: fn() -> u64,
    pub timeout_ns: u64,
}

pub(crate) struct QueuePair {
    pub id: u16,
    pub depth: u16,
    pub sq: u64,
    pub cq: u64,
    sq_tail: u16,
    /// SQ head as last reported by the controller.
    sq_head: u16,
    cq_head: u16,
    phase: bool,
    next_cid: u16,
    pub buffers: Vec<u64>,
    prp_list: Option<u64>,
    pub vector: Option<u8>,
    pub cpu: usize,
    pub submitted: u64,
    pub completed: u64,
}

impl QueuePair {
    /// Allocate a pair with `buffers` bounce pages (and a PRP list page if
    /// more than two). On failure every page taken so far is returned.
    pub fn new(dma: &mut impl DmaMemory, id: u16, depth: u16, buffers: usize, cpu: usize) -> Result<Self, NvmeError> {
        let mut pages = Vec::new();
        let want = 2 + buffers + usize::from(buffers > 2);
        for _ in 0..want {
            match dma.alloc_page() {
                Some(p) => pages.push(p),
                None => {
                    for p in pages {
                        dma.free_page(p);
                    }
                    return Err(NvmeError::Dma);
                }
            }
        }
        let (sq, cq) = (pages[0], pages[1]);
        let prp_list = (buffers > 2).then(|| pages[2]);
        let first_buffer = if prp_list.is_some() { 3 } else { 2 };
        Ok(Self {
            id,
            depth,
            sq,
            cq,
            sq_tail: 0,
            sq_head: 0,
            cq_head: 0,
            phase: true,
            next_cid: 0,
            buffers: pages[first_buffer..].to_vec(),
            prp_list,
            vector: None,
            cpu,
            submitted: 0,
            completed: 0,
        })
    }

    /// Every page of the pair (to free after the controller stopped).
    pub fn pages(&self) -> impl Iterator<Item = u64> + '_ {
        [self.sq, self.cq].into_iter().chain(self.prp_list).chain(self.buffers.iter().copied())
    }

    /// PRP1/PRP2 for a transfer through the first `pages` bounce buffers.
    pub fn prps(&self, dma: &impl DmaMemory, pages: usize) -> Result<(u64, u64), NvmeError> {
        match pages {
            0 => Err(NvmeError::BadLength),
            1 => Ok((self.buffers[0], 0)),
            2 => Ok((self.buffers[0], self.buffers[1])),
            n if n <= self.buffers.len() && n <= MAX_TRANSFER_PAGES => {
                let list = self.prp_list.ok_or(NvmeError::BadLength)?;
                for (i, &b) in self.buffers[1..n].iter().enumerate() {
                    if !dma.write_u64(list, i as u64 * 8, b) {
                        return Err(NvmeError::Dma);
                    }
                }
                Ok((self.buffers[0], list))
            }
            _ => Err(NvmeError::BadLength),
        }
    }

    /// Copy `data` into the bounce buffers.
    pub fn fill(&self, dma: &impl DmaMemory, data: &[u8]) -> Result<(), NvmeError> {
        for (chunk, &page) in data.chunks(PAGE).zip(&self.buffers) {
            if !dma.write_bytes(page, 0, chunk) {
                return Err(NvmeError::Dma);
            }
        }
        Ok(())
    }

    /// Copy the bounce buffers out into `out`.
    pub fn drain(&self, dma: &impl DmaMemory, out: &mut [u8]) -> Result<(), NvmeError> {
        for (chunk, &page) in out.chunks_mut(PAGE).zip(&self.buffers) {
            if !dma.read_bytes(page, 0, chunk) {
                return Err(NvmeError::Dma);
            }
        }
        Ok(())
    }

    /// Submit `cmd` and wait for its completion. Returns DW0 of a successful
    /// completion.
    pub fn execute(
        &mut self,
        regs: &impl Registers,
        dma: &impl DmaMemory,
        stride: u64,
        clock: Clock,
        mut cmd: Command,
    ) -> Result<u32, NvmeError> {
        if (self.sq_tail + 1) % self.depth == self.sq_head {
            return Err(NvmeError::Timeout("submission queue full"));
        }
        cmd.cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1);
        let base = u64::from(self.sq_tail) * 64;
        for (i, w) in cmd.encode().into_iter().enumerate() {
            if !dma.write_u64(self.sq, base + i as u64 * 8, w) {
                return Err(NvmeError::Dma);
            }
        }
        self.sq_tail = (self.sq_tail + 1) % self.depth;
        // The SQE stores above are volatile and the doorbell is an uncached
        // MMIO store: they reach the device in program order.
        if !regs.write32(sq_doorbell(self.id, stride), u32::from(self.sq_tail)) {
            return Err(NvmeError::Mmio);
        }
        self.submitted += 1;
        let c = self.wait(regs, dma, stride, clock)?;
        if c.cid != cmd.cid || c.sq_id != self.id {
            return Err(NvmeError::BadCompletion);
        }
        if !c.ok() {
            return Err(NvmeError::Status { sct: c.sct, sc: c.sc });
        }
        Ok(c.result)
    }

    /// Submit every command of `cmds` (CIDs assigned here) in batches of at
    /// most depth - 1, one doorbell per batch, and reap all completions of a
    /// batch before the next. Returns DW0 or the status of each command, in
    /// order; `Err` if the queue itself failed.
    pub fn execute_batch(
        &mut self,
        regs: &impl Registers,
        dma: &impl DmaMemory,
        stride: u64,
        clock: Clock,
        cmds: &mut [Command],
    ) -> Result<Vec<Result<u32, NvmeError>>, NvmeError> {
        let mut out: Vec<Result<u32, NvmeError>> = Vec::with_capacity(cmds.len());
        let room = usize::from(self.depth - 1);
        for batch in cmds.chunks_mut(room) {
            if self.sq_tail != self.sq_head {
                // Commands from an earlier failure are still queued.
                return Err(NvmeError::Timeout("submission queue busy"));
            }
            let first = self.next_cid;
            for cmd in batch.iter_mut() {
                cmd.cid = self.next_cid;
                self.next_cid = self.next_cid.wrapping_add(1);
                let base = u64::from(self.sq_tail) * 64;
                for (i, w) in cmd.encode().into_iter().enumerate() {
                    if !dma.write_u64(self.sq, base + i as u64 * 8, w) {
                        return Err(NvmeError::Dma);
                    }
                }
                self.sq_tail = (self.sq_tail + 1) % self.depth;
            }
            // One doorbell for the whole batch (SQEs are volatile stores,
            // the doorbell an uncached MMIO store: program order holds).
            if !regs.write32(sq_doorbell(self.id, stride), u32::from(self.sq_tail)) {
                return Err(NvmeError::Mmio);
            }
            self.submitted += batch.len() as u64;
            let mut got: Vec<Option<Result<u32, NvmeError>>> = alloc::vec![None; batch.len()];
            for _ in 0..batch.len() {
                let c = self.wait(regs, dma, stride, clock)?;
                let i = usize::from(c.cid.wrapping_sub(first));
                if c.sq_id != self.id || i >= batch.len() || got[i].is_some() {
                    return Err(NvmeError::BadCompletion);
                }
                got[i] = Some(if c.ok() { Ok(c.result) } else { Err(NvmeError::Status { sct: c.sct, sc: c.sc }) });
            }
            out.extend(got.into_iter().map(|r| r.unwrap_or(Err(NvmeError::BadCompletion))));
        }
        Ok(out)
    }

    fn wait(
        &mut self,
        regs: &impl Registers,
        dma: &impl DmaMemory,
        stride: u64,
        clock: Clock,
    ) -> Result<Completion, NvmeError> {
        let entry = u64::from(self.cq_head) * 16;
        let start = (clock.now_ns)();
        let mut spins = 0u32;
        loop {
            let w1 = dma.read_u64(self.cq, entry + 8).ok_or(NvmeError::Dma)?;
            if (w1 >> 48) & 1 == u64::from(self.phase) {
                let w0 = dma.read_u64(self.cq, entry).ok_or(NvmeError::Dma)?;
                let c = Completion::decode(w0, w1);
                self.cq_head += 1;
                if self.cq_head == self.depth {
                    self.cq_head = 0;
                    self.phase = !self.phase;
                }
                self.sq_head = c.sq_head % self.depth;
                if !regs.write32(cq_doorbell(self.id, stride), u32::from(self.cq_head)) {
                    return Err(NvmeError::Mmio);
                }
                self.completed += 1;
                return Ok(c);
            }
            spins = spins.wrapping_add(1);
            if spins.is_multiple_of(4096) && regs.read32(REG_CSTS).is_some_and(|s| s & CSTS_CFS != 0) {
                return Err(NvmeError::Fatal);
            }
            if (clock.now_ns)().saturating_sub(start) > clock.timeout_ns {
                return Err(NvmeError::Timeout("command completion"));
            }
            core::hint::spin_loop();
        }
    }
}
