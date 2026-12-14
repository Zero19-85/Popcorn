//! Block devices: the trait AetherionFS runs on, and an in-memory disk for
//! host tests that models a volatile write cache and power loss.

use alloc::vec::Vec;

/// Filesystem block size (bytes).
pub const BLOCK_SIZE: usize = 4096;

/// Device failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoError {
    /// Block range beyond the end of the device, or a buffer that is not
    /// whole blocks.
    OutOfRange,
    /// The device reported an error (driver-specific code).
    Device(u32),
    /// The (simulated) machine lost power: nothing more reaches the medium.
    PowerLoss,
}

/// A device of `block_count()` 4 KiB blocks.
pub trait BlockDevice {
    /// Number of 4 KiB blocks.
    fn block_count(&self) -> u64;
    /// Read whole blocks starting at `start` into `buf`.
    fn read_blocks(&mut self, start: u64, buf: &mut [u8]) -> Result<(), IoError>;
    /// Write whole blocks starting at `start`. May sit in a volatile cache
    /// until [`flush`](Self::flush).
    fn write_blocks(&mut self, start: u64, data: &[u8]) -> Result<(), IoError>;
    /// Make every completed write durable (a write barrier).
    fn flush(&mut self) -> Result<(), IoError>;
}

fn check(start: u64, len: usize, count: u64) -> Result<u64, IoError> {
    if len == 0 || !len.is_multiple_of(BLOCK_SIZE) {
        return Err(IoError::OutOfRange);
    }
    let n = (len / BLOCK_SIZE) as u64;
    match start.checked_add(n) {
        Some(end) if end <= count => Ok(n),
        _ => Err(IoError::OutOfRange),
    }
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskStats {
    /// Blocks read.
    pub blocks_read: u64,
    /// Blocks written.
    pub blocks_written: u64,
    /// Flushes.
    pub flushes: u64,
}

/// A RAM disk. With the write cache on, writes are kept pending (readable,
/// but not durable) until `flush`; [`MemDisk::power_loss`] then produces the
/// image a reboot would see: durable data plus any subset of the pending
/// writes. A write budget cuts power in the middle of a multi-block write.
#[derive(Clone, Debug)]
pub struct MemDisk {
    durable: Vec<u8>,
    pending: Vec<(u64, Vec<u8>)>,
    write_cache: bool,
    budget: Option<u64>,
    off: bool,
    /// Every block written, in order (for tests that check copy-on-write).
    pub log: Vec<u64>,
    /// Counters.
    pub stats: DiskStats,
}

impl MemDisk {
    /// A zeroed disk of `blocks` blocks, write-through.
    pub fn new(blocks: u64) -> Self {
        Self {
            durable: alloc::vec![0; blocks as usize * BLOCK_SIZE],
            pending: Vec::new(),
            write_cache: false,
            budget: None,
            off: false,
            log: Vec::new(),
            stats: DiskStats::default(),
        }
    }

    /// Keep writes in a volatile cache until flushed.
    pub fn with_write_cache(mut self) -> Self {
        self.write_cache = true;
        self
    }

    /// Lose power after `blocks` more block writes: the next write after
    /// those fails, and so does everything after it.
    pub fn cut_power_after(&mut self, blocks: u64) {
        self.budget = Some(blocks);
        self.off = false;
    }

    /// Whether power was cut.
    pub fn powered_off(&self) -> bool {
        self.off
    }

    /// Writes not yet flushed.
    pub fn pending_writes(&self) -> usize {
        self.pending.len()
    }

    /// The disk a reboot sees: durable contents plus the pending writes for
    /// which `keep(index)` holds (applied in order), with power restored.
    pub fn power_loss(&self, keep: impl Fn(usize) -> bool) -> Self {
        let mut d = Self::new(self.block_count());
        d.durable.copy_from_slice(&self.durable);
        d.write_cache = self.write_cache;
        for (i, (block, data)) in self.pending.iter().enumerate() {
            if keep(i) {
                let at = *block as usize * BLOCK_SIZE;
                d.durable[at..at + BLOCK_SIZE].copy_from_slice(data);
            }
        }
        d
    }

    /// XOR `mask` into byte `offset` of `block` (bit rot / tampering).
    pub fn corrupt(&mut self, block: u64, offset: usize, mask: u8) {
        let at = block as usize * BLOCK_SIZE + offset;
        self.durable[at] ^= mask;
        for (b, data) in &mut self.pending {
            if *b == block {
                data[offset] ^= mask;
            }
        }
    }

    /// Raw block contents as the device would return them.
    pub fn block(&self, block: u64) -> Vec<u8> {
        let mut out = alloc::vec![0; BLOCK_SIZE];
        let mut copy = self.clone();
        let _ = copy.read_blocks(block, &mut out);
        out
    }
}

impl BlockDevice for MemDisk {
    fn block_count(&self) -> u64 {
        (self.durable.len() / BLOCK_SIZE) as u64
    }

    fn read_blocks(&mut self, start: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let n = check(start, buf.len(), self.block_count())?;
        for i in 0..n {
            let b = start + i;
            let out = &mut buf[i as usize * BLOCK_SIZE..(i as usize + 1) * BLOCK_SIZE];
            match self.pending.iter().rev().find(|(pb, _)| *pb == b) {
                Some((_, data)) => out.copy_from_slice(data),
                None => out.copy_from_slice(&self.durable[b as usize * BLOCK_SIZE..(b as usize + 1) * BLOCK_SIZE]),
            }
        }
        self.stats.blocks_read += n;
        Ok(())
    }

    fn write_blocks(&mut self, start: u64, data: &[u8]) -> Result<(), IoError> {
        let n = check(start, data.len(), self.block_count())?;
        for i in 0..n {
            if let Some(b) = &mut self.budget {
                if *b == 0 {
                    self.off = true;
                }
                if self.off {
                    return Err(IoError::PowerLoss);
                }
                *b -= 1;
            }
            let block = start + i;
            let chunk = &data[i as usize * BLOCK_SIZE..(i as usize + 1) * BLOCK_SIZE];
            if self.write_cache {
                self.pending.push((block, chunk.to_vec()));
            } else {
                self.durable[block as usize * BLOCK_SIZE..(block as usize + 1) * BLOCK_SIZE].copy_from_slice(chunk);
            }
            self.log.push(block);
            self.stats.blocks_written += 1;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), IoError> {
        if self.powered_off() {
            return Err(IoError::PowerLoss);
        }
        for (block, data) in core::mem::take(&mut self.pending) {
            let at = block as usize * BLOCK_SIZE;
            self.durable[at..at + BLOCK_SIZE].copy_from_slice(&data);
        }
        self.stats.flushes += 1;
        Ok(())
    }
}
