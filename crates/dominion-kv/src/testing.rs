//! Test support: page memory with live-handle counting and in-memory tiers.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::PAGE;
use crate::pool::{KvMemory, TierError, Tiers};

pub(crate) struct Inner {
    words: Vec<AtomicU64>,
    pages: usize,
    live: Arc<AtomicUsize>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub(crate) struct Mem(Arc<Inner>);

impl KvMemory for Mem {
    fn pages(&self) -> usize {
        self.0.pages
    }
    fn words(&self) -> &[AtomicU64] {
        &self.0.words
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ev {
    Map,
    Unmap,
    Write(u64),
    Read(u64),
}

/// In-memory tiers: a cold store of bytes, a window map, an event log.
pub(crate) struct Soft {
    pub(crate) cold: Vec<u8>,
    pub(crate) mapped: BTreeMap<u64, usize>,
    pub(crate) next_window: u64,
    pub(crate) log: Vec<Ev>,
    pub(crate) live: Arc<AtomicUsize>,
    pub(crate) fail_write: bool,
    pub(crate) fail_map: bool,
    pub(crate) now: u64,
}

impl Soft {
    pub(crate) fn new(cold_bytes: u64) -> Self {
        Self {
            cold: alloc::vec![0; cold_bytes as usize],
            mapped: BTreeMap::new(),
            next_window: 0x1_0000_0000,
            log: Vec::new(),
            live: Arc::new(AtomicUsize::new(0)),
            fail_write: false,
            fail_map: false,
            now: 0,
        }
    }
    pub(crate) fn live(&self) -> usize {
        self.live.load(Ordering::Relaxed)
    }
}

impl Tiers for Soft {
    type Mem = Mem;
    fn alloc(&mut self, pages: usize) -> Result<Mem, TierError> {
        self.live.fetch_add(1, Ordering::Relaxed);
        let words = (0..pages * 512).map(|_| AtomicU64::new(0)).collect();
        Ok(Mem(Arc::new(Inner { words, pages, live: self.live.clone() })))
    }
    fn map_hot(&mut self, mem: &Mem) -> Result<u64, TierError> {
        if self.fail_map {
            return Err(TierError::NoMemory);
        }
        let w = self.next_window;
        self.next_window += mem.pages() as u64 * PAGE;
        self.mapped.insert(w, mem.pages());
        self.log.push(Ev::Map);
        Ok(w)
    }
    fn unmap_hot(&mut self, window: u64, _mem: &Mem) -> Result<(), TierError> {
        self.mapped.remove(&window).ok_or(TierError::Device)?;
        self.log.push(Ev::Unmap);
        Ok(())
    }
    fn cold_write(&mut self, at: u64, mem: &Mem) -> Result<(), TierError> {
        if self.fail_write {
            return Err(TierError::Io);
        }
        for (i, w) in mem.words().iter().enumerate() {
            let o = at as usize + i * 8;
            self.cold[o..o + 8].copy_from_slice(&w.load(Ordering::Relaxed).to_le_bytes());
        }
        self.log.push(Ev::Write(at));
        Ok(())
    }
    fn cold_read(&mut self, at: u64, mem: &Mem) -> Result<(), TierError> {
        for (i, w) in mem.words().iter().enumerate() {
            let o = at as usize + i * 8;
            w.store(u64::from_le_bytes(self.cold[o..o + 8].try_into().unwrap()), Ordering::Relaxed);
        }
        self.log.push(Ev::Read(at));
        Ok(())
    }
    fn now_ns(&self) -> u64 {
        self.now
    }
}
