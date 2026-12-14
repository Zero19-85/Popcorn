//! The tier engine: pools, allocations, moves, integrity and pressure.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use cherub_fs::blake3::Hasher;
use ophanim_agent::{AgentId, Registry, Resource};

use crate::{MAX_ALLOC_PAGES, PAGE};

/// Where an allocation's data is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Device-visible (GPU VRAM / pinned window).
    Hot,
    /// RAM.
    Warm,
    /// NVMe.
    Cold,
}

impl Tier {
    /// Short name.
    pub const fn name(self) -> &'static str {
        match self {
            Tier::Hot => "vram",
            Tier::Warm => "ddr",
            Tier::Cold => "nvme",
        }
    }

    /// From a wire code (0 hot, 1 warm, 2 cold).
    pub const fn from_code(c: u64) -> Option<Tier> {
        match c {
            0 => Some(Tier::Hot),
            1 => Some(Tier::Warm),
            2 => Some(Tier::Cold),
            _ => None,
        }
    }
}

/// Pool identity (the `Object::KvPool` id).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PoolId(pub u64);

/// Allocation identity (never reused).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AllocId(pub u64);

/// Page memory of the warm and hot tiers (kernel: `SharedMemory`).
pub trait KvMemory: Clone + Send + Sync + 'static {
    /// Pages.
    fn pages(&self) -> usize;
    /// The memory as words (`pages * 512`).
    fn words(&self) -> &[AtomicU64];
}

/// A tier operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TierError {
    /// No memory for pages or mappings.
    NoMemory,
    /// The device refused or failed.
    Device,
    /// Cold-store I/O failed.
    Io,
}

/// The mechanisms behind the tiers (kernel: GPU domain mapping under `GPU`,
/// NVMe direct I/O under `STORAGE`; tests: in memory). Each call may take
/// its own lock; the engine never asks for two at once.
pub trait Tiers {
    /// Page memory.
    type Mem: KvMemory;
    /// Fresh zeroed RAM of `pages` pages.
    fn alloc(&mut self, pages: usize) -> Result<Self::Mem, TierError>;
    /// Make `mem` device-visible (rw-); returns its window address.
    fn map_hot(&mut self, mem: &Self::Mem) -> Result<u64, TierError>;
    /// Undo [`map_hot`](Self::map_hot); `Ok` once the device can no longer
    /// reach the pages.
    fn unmap_hot(&mut self, window: u64, mem: &Self::Mem) -> Result<(), TierError>;
    /// Write all of `mem` to the cold store at byte offset `at`.
    fn cold_write(&mut self, at: u64, mem: &Self::Mem) -> Result<(), TierError>;
    /// Read `mem.pages()` pages from the cold store at `at` into `mem`.
    fn cold_read(&mut self, at: u64, mem: &Self::Mem) -> Result<(), TierError>;
    /// Monotonic nanoseconds (move timing).
    fn now_ns(&self) -> u64;
}

/// Where tier residency is charged.
pub trait Accounting {
    /// Charge `bytes` of `tier` to `owner`, or change nothing and fail.
    fn charge(&mut self, owner: AgentId, tier: Tier, bytes: u64) -> bool;
    /// Give them back.
    fn refund(&mut self, owner: AgentId, tier: Tier, bytes: u64);
}

fn resource(tier: Tier) -> Option<Resource> {
    match tier {
        Tier::Hot => Some(Resource::VramBytes),
        Tier::Warm => Some(Resource::MemoryBytes),
        Tier::Cold => None,
    }
}

impl Accounting for Registry {
    fn charge(&mut self, owner: AgentId, tier: Tier, bytes: u64) -> bool {
        resource(tier).is_none_or(|r| Registry::charge(self, owner, r, bytes).is_ok())
    }
    fn refund(&mut self, owner: AgentId, tier: Tier, bytes: u64) {
        if let Some(r) = resource(tier) {
            let _ = Registry::refund(self, owner, r, bytes);
        }
    }
}

/// KV failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvError {
    /// No such pool.
    NoSuchPool,
    /// No such allocation (in that pool).
    NoSuchAlloc,
    /// Zero or more than [`MAX_ALLOC_PAGES`] pages.
    BadSize,
    /// Offset / length outside the allocation.
    OutOfRange,
    /// The tier is full.
    NoSpace(Tier),
    /// The owner's budget for the tier is exhausted.
    Budget(Tier),
    /// The data is not resident (it is in the given tier): restore it first.
    NotResident(Tier),
    /// In use by an accelerator job.
    Pinned,
    /// The data was lost (a failed integrity check).
    Lost,
    /// A cold restore failed its integrity check at `page`: the allocation
    /// is lost.
    Corrupt {
        /// The allocation.
        alloc: AllocId,
        /// First bad page.
        page: usize,
    },
    /// A tier mechanism failed (nothing moved).
    Tier(TierError),
}

impl KvError {
    /// Linux-style errno for replies and audit records.
    pub const fn errno(self) -> i64 {
        match self {
            KvError::NoSuchPool | KvError::NoSuchAlloc => 2, // ENOENT
            KvError::BadSize | KvError::OutOfRange => 22,    // EINVAL
            KvError::NoSpace(_) => 28,                       // ENOSPC
            KvError::Budget(_) => 122,                       // EDQUOT
            KvError::NotResident(_) => 11,                   // EAGAIN
            KvError::Pinned => 16,                           // EBUSY
            KvError::Lost => 77,                             // EBADFD
            KvError::Corrupt { .. } => 74,                   // EBADMSG
            KvError::Tier(_) => 5,                           // EIO
        }
    }
}

impl From<TierError> for KvError {
    fn from(e: TierError) -> Self {
        KvError::Tier(e)
    }
}

/// Engine configuration.
#[derive(Clone, Copy, Debug)]
pub struct KvConfig {
    /// Hot-tier capacity (bytes of device window available to KV caches).
    pub hot_bytes: u64,
    /// Warm-tier capacity.
    pub warm_bytes: u64,
    /// Cold-store size (bytes from offset 0 of the store).
    pub cold_bytes: u64,
    /// Integrity key (BLAKE3 keyed hash).
    pub key: [u8; 32],
}

/// One tier move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MoveRecord {
    /// The allocation.
    pub alloc: AllocId,
    /// Its pool.
    pub pool: PoolId,
    /// From.
    pub from: Tier,
    /// To.
    pub to: Tier,
    /// Bytes.
    pub bytes: u64,
    /// Nanoseconds it took.
    pub ns: u64,
}

/// What a [`KvManager::rebalance`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rebalance {
    /// Moves, in order.
    pub moves: Vec<MoveRecord>,
    /// Allocations that could not move (pinned, or a failure).
    pub failed: Vec<(AllocId, KvError)>,
    /// Allocations lost to failed integrity checks.
    pub lost: Vec<AllocId>,
}

impl Rebalance {
    /// Bytes moved from `from` to `to`.
    pub fn bytes(&self, from: Tier, to: Tier) -> u64 {
        self.moves.iter().filter(|m| m.from == from && m.to == to).map(|m| m.bytes).sum()
    }
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KvStats {
    /// Allocations made / freed.
    pub allocated: u64,
    /// See `allocated`.
    pub freed: u64,
    /// Moves to a colder tier.
    pub evictions: u64,
    /// Moves to a warmer tier.
    pub restores: u64,
    /// Bytes written to / read from the cold store.
    pub cold_written: u64,
    /// See `cold_written`.
    pub cold_read: u64,
    /// Pages verified on cold restores.
    pub verified_pages: u64,
    /// Integrity failures (allocations lost).
    pub corrupt: u64,
}

/// Public view of an allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocInfo {
    /// Pool.
    pub pool: PoolId,
    /// Owner.
    pub owner: AgentId,
    /// Pages.
    pub pages: usize,
    /// Current tier (`None`: lost).
    pub tier: Option<Tier>,
    /// Tier it wants.
    pub want: Tier,
    /// Accelerator pins.
    pub pins: u32,
}

enum State<M> {
    Hot { mem: M, window: u64 },
    Warm { mem: M },
    Cold { at: u64, epoch: u64, digests: Vec<[u8; 32]> },
    Lost,
}

impl<M> State<M> {
    fn tier(&self) -> Option<Tier> {
        match self {
            State::Hot { .. } => Some(Tier::Hot),
            State::Warm { .. } => Some(Tier::Warm),
            State::Cold { .. } => Some(Tier::Cold),
            State::Lost => None,
        }
    }
}

struct Alloc<M> {
    pool: PoolId,
    owner: AgentId,
    pages: usize,
    want: Tier,
    state: State<M>,
    last_use: u64,
    pins: u32,
    /// Evicted on request (`kv.evict`): pressure never restores it.
    parked: bool,
}

impl<M> Alloc<M> {
    fn bytes(&self) -> u64 {
        self.pages as u64 * PAGE
    }
}

struct Pool {
    owner: AgentId,
    allocs: BTreeSet<AllocId>,
}

/// First-fit extent allocator over the cold store (in pages).
#[derive(Debug, Default)]
struct Extents {
    free: BTreeMap<u64, u64>,
    total: u64,
}

impl Extents {
    fn new(pages: u64) -> Self {
        let mut free = BTreeMap::new();
        if pages > 0 {
            free.insert(0, pages);
        }
        Self { free, total: pages }
    }
    fn alloc(&mut self, n: u64) -> Option<u64> {
        let (&start, &len) = self.free.iter().find(|(_, l)| **l >= n)?;
        self.free.remove(&start);
        if len > n {
            self.free.insert(start + n, len - n);
        }
        Some(start)
    }
    fn release(&mut self, start: u64, n: u64) {
        let (mut s, mut l) = (start, n);
        if let Some((&ps, &pl)) = self.free.range(..start).next_back()
            && ps + pl == start
        {
            self.free.remove(&ps);
            s = ps;
            l += pl;
        }
        if let Some(&nl) = self.free.get(&(start + n)) {
            self.free.remove(&(start + n));
            l += nl;
        }
        self.free.insert(s, l);
    }
    fn used(&self) -> u64 {
        self.total - self.free.values().sum::<u64>()
    }
}

/// The KV-cache pool engine (see the crate docs).
pub struct KvManager<M: KvMemory> {
    pools: BTreeMap<PoolId, Pool>,
    allocs: BTreeMap<AllocId, Alloc<M>>,
    hot_cap: u64,
    warm_cap: u64,
    hot_used: u64,
    warm_used: u64,
    cold: Extents,
    clock: u64,
    epoch: u64,
    next_pool: u64,
    next_alloc: u64,
    key: [u8; 32],
    stats: KvStats,
}

impl<M: KvMemory> fmt::Debug for KvManager<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (h, w, c) = self.usage();
        write!(
            f,
            "KvManager({} pools, {} allocs, hot {}/{} warm {}/{} cold {})",
            self.pools.len(),
            self.allocs.len(),
            h,
            self.hot_cap,
            w,
            self.warm_cap,
            c
        )
    }
}

/// Keyed BLAKE3 of one page, bound to where it belongs.
fn page_digest(key: &[u8; 32], alloc: AllocId, epoch: u64, at: u64, page: usize, data: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new_keyed(key);
    h.update(b"dominion-kv page v1");
    h.update(&alloc.0.to_le_bytes());
    h.update(&epoch.to_le_bytes());
    h.update(&at.to_le_bytes());
    h.update(&(page as u64).to_le_bytes());
    h.update(data);
    h.finalize().0
}

/// Page `page` of `mem` as bytes.
fn page_bytes<M: KvMemory>(mem: &M, page: usize, buf: &mut [u8]) {
    let words = mem.words().get(page * 512..(page + 1) * 512).unwrap_or(&[]);
    for (w, out) in words.iter().zip(buf.as_chunks_mut::<8>().0) {
        out.copy_from_slice(&w.load(Ordering::Relaxed).to_le_bytes());
    }
}

impl<M: KvMemory> KvManager<M> {
    /// An empty engine.
    pub fn new(cfg: KvConfig) -> Self {
        Self {
            pools: BTreeMap::new(),
            allocs: BTreeMap::new(),
            hot_cap: cfg.hot_bytes,
            warm_cap: cfg.warm_bytes,
            hot_used: 0,
            warm_used: 0,
            cold: Extents::new(cfg.cold_bytes / PAGE),
            clock: 0,
            epoch: 0,
            next_pool: 1,
            next_alloc: 1,
            key: cfg.key,
            stats: KvStats::default(),
        }
    }

    /// Counters.
    pub fn stats(&self) -> KvStats {
        self.stats
    }

    /// Bytes resident: (hot, warm, cold).
    pub fn usage(&self) -> (u64, u64, u64) {
        (self.hot_used, self.warm_used, self.cold.used() * PAGE)
    }

    /// Capacities: (hot, warm, cold).
    pub fn capacity(&self) -> (u64, u64, u64) {
        (self.hot_cap, self.warm_cap, self.cold.total * PAGE)
    }

    /// Pools and allocations alive.
    pub fn counts(&self) -> (usize, usize) {
        (self.pools.len(), self.allocs.len())
    }

    /// Set the hot and warm capacities (the pressure policy's knob); call
    /// [`rebalance`](Self::rebalance) to act on them.
    pub fn set_capacity(&mut self, hot: u64, warm: u64) {
        self.hot_cap = hot;
        self.warm_cap = warm;
    }

    /// A new empty pool for `owner`.
    pub fn create_pool(&mut self, owner: AgentId) -> PoolId {
        let id = PoolId(self.next_pool);
        self.next_pool += 1;
        self.pools.insert(id, Pool { owner, allocs: BTreeSet::new() });
        id
    }

    /// Owner of `pool`.
    pub fn pool_owner(&self, pool: PoolId) -> Option<AgentId> {
        self.pools.get(&pool).map(|p| p.owner)
    }

    /// Allocations of `pool`.
    pub fn pool_allocs(&self, pool: PoolId) -> Vec<AllocId> {
        self.pools.get(&pool).map(|p| p.allocs.iter().copied().collect()).unwrap_or_default()
    }

    /// Bytes of `pool` (or only allocation `alloc` of it) in `tier` (`None`: lost).
    pub fn pool_bytes(&self, pool: PoolId, alloc: Option<AllocId>, tier: Option<Tier>) -> Result<u64, KvError> {
        let p = self.pools.get(&pool).ok_or(KvError::NoSuchPool)?;
        if let Some(a) = alloc
            && !p.allocs.contains(&a)
        {
            return Err(KvError::NoSuchAlloc);
        }
        Ok(p.allocs
            .iter()
            .filter(|id| alloc.is_none_or(|a| a == **id))
            .filter_map(|id| self.allocs.get(id))
            .filter(|a| a.state.tier() == tier)
            .map(|a| a.bytes())
            .sum())
    }

    /// Public view of `id`.
    pub fn info(&self, id: AllocId) -> Option<AllocInfo> {
        self.allocs.get(&id).map(|a| AllocInfo {
            pool: a.pool,
            owner: a.owner,
            pages: a.pages,
            tier: a.state.tier(),
            want: a.want,
            pins: a.pins,
        })
    }

    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    fn get(&mut self, pool: PoolId, id: AllocId) -> Result<&mut Alloc<M>, KvError> {
        match self.allocs.get_mut(&id) {
            Some(a) if a.pool == pool => Ok(a),
            _ => Err(KvError::NoSuchAlloc),
        }
    }

    /// Allocate `pages` zeroed pages in `pool`, wanting `want` (hot or warm):
    /// placed hot if it wants it and there is room and budget, else warm.
    pub fn alloc(
        &mut self,
        t: &mut impl Tiers<Mem = M>,
        acct: &mut dyn Accounting,
        pool: PoolId,
        pages: usize,
        want: Tier,
    ) -> Result<AllocId, KvError> {
        let owner = self.pool_owner(pool).ok_or(KvError::NoSuchPool)?;
        if pages == 0 || pages > MAX_ALLOC_PAGES || want == Tier::Cold {
            return Err(KvError::BadSize);
        }
        let bytes = pages as u64 * PAGE;
        let hot = want == Tier::Hot && self.hot_used + bytes <= self.hot_cap && acct.charge(owner, Tier::Hot, bytes);
        if !hot {
            if self.warm_used + bytes > self.warm_cap {
                return Err(KvError::NoSpace(Tier::Warm));
            }
            if !acct.charge(owner, Tier::Warm, bytes) {
                return Err(KvError::Budget(Tier::Warm));
            }
        }
        let tier = if hot { Tier::Hot } else { Tier::Warm };
        let fail = |acct: &mut dyn Accounting, e: TierError| {
            acct.refund(owner, tier, bytes);
            KvError::Tier(e)
        };
        let mem = t.alloc(pages).map_err(|e| fail(acct, e))?;
        let state = if hot {
            let window = t.map_hot(&mem).map_err(|e| fail(acct, e))?;
            self.hot_used += bytes;
            State::Hot { mem, window }
        } else {
            self.warm_used += bytes;
            State::Warm { mem }
        };
        let id = AllocId(self.next_alloc);
        self.next_alloc += 1;
        let last_use = self.tick();
        self.allocs.insert(id, Alloc { pool, owner, pages, want, state, last_use, pins: 0, parked: false });
        if let Some(p) = self.pools.get_mut(&pool) {
            p.allocs.insert(id);
        }
        self.stats.allocated += 1;
        Ok(id)
    }

    /// Change the tier `id` wants (hot or warm); acted on by `rebalance`.
    pub fn set_want(&mut self, pool: PoolId, id: AllocId, want: Tier) -> Result<(), KvError> {
        if want == Tier::Cold {
            return Err(KvError::BadSize);
        }
        self.get(pool, id)?.want = want;
        Ok(())
    }

    /// Copy `data` into resident allocation `id` at byte `off`.
    pub fn write(&mut self, pool: PoolId, id: AllocId, off: u64, data: &[u8]) -> Result<(), KvError> {
        let now = self.tick();
        let a = self.get(pool, id)?;
        let mem = Self::resident(a)?;
        Self::range(a, off, data.len())?;
        let words = mem.words();
        for (i, &b) in data.iter().enumerate() {
            let at = off as usize + i;
            let shift = 8 * (at % 8);
            words[at / 8].fetch_and(!(0xFF << shift), Ordering::Relaxed);
            words[at / 8].fetch_or(u64::from(b) << shift, Ordering::Relaxed);
        }
        a.last_use = now;
        Ok(())
    }

    /// Copy out of resident allocation `id` at byte `off`.
    pub fn read(&mut self, pool: PoolId, id: AllocId, off: u64, out: &mut [u8]) -> Result<(), KvError> {
        let now = self.tick();
        let a = self.get(pool, id)?;
        let mem = Self::resident(a)?;
        Self::range(a, off, out.len())?;
        let words = mem.words();
        for (i, o) in out.iter_mut().enumerate() {
            let at = off as usize + i;
            *o = (words[at / 8].load(Ordering::Relaxed) >> (8 * (at % 8))) as u8;
        }
        a.last_use = now;
        Ok(())
    }

    /// Store `data` as 64-bit words into resident `id` from word `word`.
    pub fn write_words(&mut self, pool: PoolId, id: AllocId, word: usize, data: &[u64]) -> Result<(), KvError> {
        let now = self.tick();
        let a = self.get(pool, id)?;
        Self::range(a, word as u64 * 8, data.len() * 8)?;
        let mem = Self::resident(a)?;
        for (w, &v) in mem.words()[word..word + data.len()].iter().zip(data) {
            w.store(v, Ordering::Relaxed);
        }
        a.last_use = now;
        Ok(())
    }

    /// Load 64-bit words of resident `id` from word `word`.
    pub fn read_words(&mut self, pool: PoolId, id: AllocId, word: usize, out: &mut [u64]) -> Result<(), KvError> {
        let now = self.tick();
        let a = self.get(pool, id)?;
        Self::range(a, word as u64 * 8, out.len() * 8)?;
        let mem = Self::resident(a)?;
        let n = out.len();
        for (o, w) in out.iter_mut().zip(&mem.words()[word..word + n]) {
            *o = w.load(Ordering::Relaxed);
        }
        a.last_use = now;
        Ok(())
    }

    /// Where a cold allocation's data is: (byte offset, bytes). For
    /// integrity self-tests and diagnostics.
    pub fn cold_extent(&self, id: AllocId) -> Option<(u64, u64)> {
        match self.allocs.get(&id) {
            Some(a @ Alloc { state: State::Cold { at, .. }, .. }) => Some((*at, a.bytes())),
            _ => None,
        }
    }

    fn resident(a: &Alloc<M>) -> Result<&M, KvError> {
        match &a.state {
            State::Hot { mem, .. } | State::Warm { mem } => Ok(mem),
            State::Cold { .. } => Err(KvError::NotResident(Tier::Cold)),
            State::Lost => Err(KvError::Lost),
        }
    }

    fn range(a: &Alloc<M>, off: u64, len: usize) -> Result<(), KvError> {
        if off.checked_add(len as u64).is_some_and(|e| e <= a.bytes()) { Ok(()) } else { Err(KvError::OutOfRange) }
    }

    /// Pin resident `id` for an accelerator job: it will not move until
    /// [`unpin`](Self::unpin). Returns its memory.
    pub fn pin(&mut self, pool: PoolId, id: AllocId) -> Result<M, KvError> {
        let now = self.tick();
        let a = self.get(pool, id)?;
        let mem = Self::resident(a)?.clone();
        a.pins += 1;
        a.last_use = now;
        Ok(mem)
    }

    /// Drop one pin.
    pub fn unpin(&mut self, pool: PoolId, id: AllocId) -> Result<(), KvError> {
        let a = self.get(pool, id)?;
        a.pins = a.pins.saturating_sub(1);
        Ok(())
    }

    /// Free `id` (not while pinned).
    pub fn free(
        &mut self,
        t: &mut impl Tiers<Mem = M>,
        acct: &mut dyn Accounting,
        pool: PoolId,
        id: AllocId,
    ) -> Result<(), KvError> {
        if self.get(pool, id)?.pins > 0 {
            return Err(KvError::Pinned);
        }
        let a = self.allocs.remove(&id).ok_or(KvError::NoSuchAlloc)?;
        if let Some(p) = self.pools.get_mut(&pool) {
            p.allocs.remove(&id);
        }
        self.release(t, acct, a);
        self.stats.freed += 1;
        Ok(())
    }

    /// Give everything an allocation holds back.
    fn release(&mut self, t: &mut impl Tiers<Mem = M>, acct: &mut dyn Accounting, a: Alloc<M>) {
        let bytes = a.bytes();
        match a.state {
            State::Hot { mem, window } => {
                // On an unmap failure the pages stay mapped: keep them
                // (leak the handle) rather than free memory the device reaches.
                if t.unmap_hot(window, &mem).is_err() {
                    core::mem::forget(mem);
                }
                self.hot_used -= bytes;
                acct.refund(a.owner, Tier::Hot, bytes);
            }
            State::Warm { mem } => {
                drop(mem);
                self.warm_used -= bytes;
                acct.refund(a.owner, Tier::Warm, bytes);
            }
            State::Cold { at, .. } => self.cold.release(at / PAGE, a.pages as u64),
            State::Lost => {}
        }
    }

    /// Free every allocation of `pool` (pinned ones too: the pool is going
    /// away with its owner) and the pool. Returns the allocations freed.
    pub fn destroy_pool(&mut self, t: &mut impl Tiers<Mem = M>, acct: &mut dyn Accounting, pool: PoolId) -> usize {
        let Some(p) = self.pools.remove(&pool) else { return 0 };
        let mut n = 0;
        for id in p.allocs {
            if let Some(a) = self.allocs.remove(&id) {
                self.release(t, acct, a);
                self.stats.freed += 1;
                n += 1;
            }
        }
        n
    }

    /// Move `id` to `to` (any direction; colder moves pass the data through
    /// RAM, warmer ones verify it). Returns the move.
    pub fn move_to(
        &mut self,
        t: &mut impl Tiers<Mem = M>,
        acct: &mut dyn Accounting,
        pool: PoolId,
        id: AllocId,
        to: Tier,
    ) -> Result<Option<MoveRecord>, KvError> {
        self.get(pool, id)?;
        self.transition(t, acct, id, to)
    }

    /// One transition of `id` to `to`, all or nothing (except a failed
    /// integrity check, which loses the allocation).
    fn transition(
        &mut self,
        t: &mut impl Tiers<Mem = M>,
        acct: &mut dyn Accounting,
        id: AllocId,
        to: Tier,
    ) -> Result<Option<MoveRecord>, KvError> {
        let start = t.now_ns();
        let a = self.allocs.get(&id).ok_or(KvError::NoSuchAlloc)?;
        let from = a.state.tier().ok_or(KvError::Lost)?;
        if from == to {
            return Ok(None);
        }
        if a.pins > 0 {
            return Err(KvError::Pinned);
        }
        let (owner, pool, bytes, pages) = (a.owner, a.pool, a.bytes(), a.pages);
        // Capacity and budget of the destination first (nothing changes on failure).
        match to {
            Tier::Hot if self.hot_used + bytes > self.hot_cap => return Err(KvError::NoSpace(Tier::Hot)),
            Tier::Warm if self.warm_used + bytes > self.warm_cap && from == Tier::Cold => {
                return Err(KvError::NoSpace(Tier::Warm));
            }
            _ => {}
        }
        if !acct.charge(owner, to, bytes) {
            return Err(KvError::Budget(to));
        }
        let undo = |acct: &mut dyn Accounting, e: KvError| {
            acct.refund(owner, to, bytes);
            e
        };
        let state = match (
            core::mem::replace(&mut self.allocs.get_mut(&id).ok_or(KvError::NoSuchAlloc)?.state, State::Lost),
            to,
        ) {
            // Warmer moves out of the cold tier: read, verify, then expose.
            (State::Cold { at, epoch, digests }, _) => {
                match self.restore_cold(t, id, at, epoch, &digests, pages) {
                    Ok(mem) => {
                        self.cold.release(at / PAGE, pages as u64);
                        if to == Tier::Hot {
                            match t.map_hot(&mem) {
                                Ok(window) => State::Hot { mem, window },
                                Err(e) => {
                                    self.put(id, State::Cold { at, epoch, digests });
                                    self.cold.reserve(at / PAGE, pages as u64);
                                    return Err(undo(acct, e.into()));
                                }
                            }
                        } else {
                            State::Warm { mem }
                        }
                    }
                    Err(KvError::Corrupt { alloc, page }) => {
                        self.cold.release(at / PAGE, pages as u64);
                        acct.refund(owner, to, bytes);
                        self.stats.corrupt += 1;
                        // State stays Lost.
                        return Err(KvError::Corrupt { alloc, page });
                    }
                    Err(e) => {
                        self.put(id, State::Cold { at, epoch, digests });
                        return Err(undo(acct, e));
                    }
                }
            }
            (State::Warm { mem }, Tier::Hot) => match t.map_hot(&mem) {
                Ok(window) => State::Hot { mem, window },
                Err(e) => {
                    self.put(id, State::Warm { mem });
                    return Err(undo(acct, e.into()));
                }
            },
            (State::Hot { mem, window }, Tier::Warm) => match t.unmap_hot(window, &mem) {
                Ok(()) => State::Warm { mem },
                Err(e) => {
                    self.put(id, State::Hot { mem, window });
                    return Err(undo(acct, e.into()));
                }
            },
            (State::Hot { mem, window }, Tier::Cold) => {
                if let Err(e) = t.unmap_hot(window, &mem) {
                    self.put(id, State::Hot { mem, window });
                    return Err(undo(acct, e.into()));
                }
                match self.write_cold(t, id, &mem, pages) {
                    Ok(s) => s,
                    Err(e) => {
                        // Back to the hot tier if possible, else keep it warm (over capacity).
                        let st = match t.map_hot(&mem) {
                            Ok(window) => State::Hot { mem, window },
                            Err(_) => {
                                self.hot_used -= bytes;
                                self.warm_used += bytes;
                                acct.refund(owner, Tier::Hot, bytes);
                                let _ = acct.charge(owner, Tier::Warm, bytes);
                                State::Warm { mem }
                            }
                        };
                        self.put(id, st);
                        return Err(undo(acct, e));
                    }
                }
            }
            (State::Warm { mem }, Tier::Cold) => match self.write_cold(t, id, &mem, pages) {
                Ok(s) => s,
                Err(e) => {
                    self.put(id, State::Warm { mem });
                    return Err(undo(acct, e));
                }
            },
            (s, _) => {
                // Same tier or lost: put it back.
                self.put(id, s);
                return Err(undo(acct, KvError::Lost));
            }
        };
        // Committed: account the source's release.
        match from {
            Tier::Hot => self.hot_used -= bytes,
            Tier::Warm => self.warm_used -= bytes,
            Tier::Cold => {}
        }
        match to {
            Tier::Hot => self.hot_used += bytes,
            Tier::Warm => self.warm_used += bytes,
            Tier::Cold => {}
        }
        acct.refund(owner, from, bytes);
        if to > from {
            self.stats.evictions += 1;
        } else {
            self.stats.restores += 1;
        }
        let a = self.allocs.get_mut(&id).ok_or(KvError::NoSuchAlloc)?;
        a.state = state;
        Ok(Some(MoveRecord { alloc: id, pool, from, to, bytes, ns: t.now_ns().saturating_sub(start) }))
    }

    /// Hash and write `mem` to a fresh cold extent.
    fn write_cold(
        &mut self,
        t: &mut impl Tiers<Mem = M>,
        id: AllocId,
        mem: &M,
        pages: usize,
    ) -> Result<State<M>, KvError> {
        let start = self.cold.alloc(pages as u64).ok_or(KvError::NoSpace(Tier::Cold))?;
        let at = start * PAGE;
        self.epoch += 1;
        let epoch = self.epoch;
        let mut buf = vec![0u8; PAGE as usize];
        let digests = (0..pages)
            .map(|p| {
                page_bytes(mem, p, &mut buf);
                page_digest(&self.key, id, epoch, at, p, &buf)
            })
            .collect();
        if let Err(e) = t.cold_write(at, mem) {
            self.cold.release(start, pages as u64);
            return Err(e.into());
        }
        self.stats.cold_written += pages as u64 * PAGE;
        Ok(State::Cold { at, epoch, digests })
    }

    /// Read a cold extent into fresh pages and verify every digest.
    fn restore_cold(
        &mut self,
        t: &mut impl Tiers<Mem = M>,
        id: AllocId,
        at: u64,
        epoch: u64,
        digests: &[[u8; 32]],
        pages: usize,
    ) -> Result<M, KvError> {
        let mem = t.alloc(pages)?;
        t.cold_read(at, &mem)?;
        self.stats.cold_read += pages as u64 * PAGE;
        let mut buf = vec![0u8; PAGE as usize];
        for (p, want) in digests.iter().enumerate() {
            page_bytes(&mem, p, &mut buf);
            if page_digest(&self.key, id, epoch, at, p, &buf) != *want {
                return Err(KvError::Corrupt { alloc: id, page: p });
            }
            self.stats.verified_pages += 1;
        }
        Ok(mem)
    }

    fn put(&mut self, id: AllocId, state: State<M>) {
        if let Some(a) = self.allocs.get_mut(&id) {
            a.state = state;
        }
    }

    /// The least recently used unpinned allocation in `tier`, not in `skip`.
    fn lru(&self, tier: Tier, skip: &BTreeSet<AllocId>) -> Option<AllocId> {
        self.allocs
            .iter()
            .filter(|(id, a)| a.state.tier() == Some(tier) && a.pins == 0 && !skip.contains(id))
            .min_by_key(|(_, a)| a.last_use)
            .map(|(&id, _)| id)
    }

    /// The allocations a request names: one of `pool`, or all of it.
    fn named(&self, pool: PoolId, alloc: Option<AllocId>) -> Result<Vec<AllocId>, KvError> {
        let p = self.pools.get(&pool).ok_or(KvError::NoSuchPool)?;
        match alloc {
            Some(a) if p.allocs.contains(&a) => Ok(alloc::vec![a]),
            Some(_) => Err(KvError::NoSuchAlloc),
            None => Ok(p.allocs.iter().copied().collect()),
        }
    }

    /// `kv.evict`: move the named allocations that are warmer than `to`
    /// (warm or cold) there, and park them (pressure will not restore them).
    /// Returns the bytes moved.
    pub fn evict(
        &mut self,
        t: &mut impl Tiers<Mem = M>,
        acct: &mut dyn Accounting,
        pool: PoolId,
        alloc: Option<AllocId>,
        to: Tier,
    ) -> Result<u64, KvError> {
        if to == Tier::Hot {
            return Err(KvError::BadSize);
        }
        let mut moved = 0;
        for id in self.named(pool, alloc)? {
            let Some(a) = self.allocs.get_mut(&id) else { continue };
            a.parked = true;
            if a.state.tier().is_some_and(|tier| tier < to) {
                moved += self.transition(t, acct, id, to)?.map_or(0, |m| m.bytes);
            }
        }
        Ok(moved)
    }

    /// `kv.restore`: unpark the named allocations, make `to` (hot or warm)
    /// the tier they want and move the colder ones there now (verifying
    /// cold data). Returns the bytes moved.
    pub fn restore(
        &mut self,
        t: &mut impl Tiers<Mem = M>,
        acct: &mut dyn Accounting,
        pool: PoolId,
        alloc: Option<AllocId>,
        to: Tier,
    ) -> Result<u64, KvError> {
        if to == Tier::Cold {
            return Err(KvError::BadSize);
        }
        let mut moved = 0;
        for id in self.named(pool, alloc)? {
            let Some(a) = self.allocs.get_mut(&id) else { continue };
            a.parked = false;
            a.want = to;
            if a.state.tier().is_some_and(|tier| tier > to) {
                moved += self.transition(t, acct, id, to)?.map_or(0, |m| m.bytes);
            }
        }
        Ok(moved)
    }

    /// Act on the capacities (see the crate docs): vacate the hot tier, flush
    /// the warm tier's overflow to NVMe, then restore towards each
    /// allocation's wanted tier, most recently used first.
    pub fn rebalance(&mut self, t: &mut impl Tiers<Mem = M>, acct: &mut dyn Accounting) -> Rebalance {
        let mut r = Rebalance::default();
        let mut skip: BTreeSet<AllocId> = BTreeSet::new();
        // 1. Vacate the hot tier.
        while self.hot_used > self.hot_cap {
            let Some(id) = self.lru(Tier::Hot, &skip) else { break };
            let res = match self.transition(t, acct, id, Tier::Warm) {
                Err(KvError::Budget(Tier::Warm)) => self.transition(t, acct, id, Tier::Cold),
                other => other,
            };
            self.record(&mut r, &mut skip, id, res);
        }
        // 2. Flush the warm overflow.
        skip.clear();
        while self.warm_used > self.warm_cap {
            let Some(id) = self.lru(Tier::Warm, &skip) else { break };
            let res = self.transition(t, acct, id, Tier::Cold);
            self.record(&mut r, &mut skip, id, res);
        }
        if self.hot_used > self.hot_cap || self.warm_used > self.warm_cap {
            for (&id, a) in &self.allocs {
                if a.pins > 0 && a.state.tier().is_some_and(|tier| tier != Tier::Cold) {
                    r.failed.push((id, KvError::Pinned));
                }
            }
            return r;
        }
        // 3. Restore, most recently used first: warm -> hot, then cold -> hot / warm.
        let mut order: Vec<(u64, AllocId)> =
            self.allocs.iter().filter(|(_, a)| a.pins == 0 && !a.parked).map(|(&id, a)| (a.last_use, id)).collect();
        order.sort_unstable_by(|a, b| b.cmp(a));
        for &(_, id) in &order {
            let Some(a) = self.allocs.get(&id) else { continue };
            if a.state.tier() == Some(Tier::Warm) && a.want == Tier::Hot && self.hot_used + a.bytes() <= self.hot_cap {
                let res = self.transition(t, acct, id, Tier::Hot);
                self.record(&mut r, &mut skip, id, res);
            }
        }
        for &(_, id) in &order {
            let Some(a) = self.allocs.get(&id) else { continue };
            if a.state.tier() != Some(Tier::Cold) {
                continue;
            }
            let bytes = a.bytes();
            let to = if a.want == Tier::Hot && self.hot_used + bytes <= self.hot_cap {
                Tier::Hot
            } else if self.warm_used + bytes <= self.warm_cap {
                Tier::Warm
            } else {
                continue;
            };
            let res = match self.transition(t, acct, id, to) {
                Err(KvError::Budget(Tier::Hot)) if self.warm_used + bytes <= self.warm_cap => {
                    self.transition(t, acct, id, Tier::Warm)
                }
                other => other,
            };
            self.record(&mut r, &mut skip, id, res);
        }
        r
    }

    fn record(
        &mut self,
        r: &mut Rebalance,
        skip: &mut BTreeSet<AllocId>,
        id: AllocId,
        res: Result<Option<MoveRecord>, KvError>,
    ) {
        match res {
            Ok(Some(m)) => r.moves.push(m),
            Ok(None) => {
                skip.insert(id);
            }
            Err(KvError::Corrupt { .. }) => {
                r.lost.push(id);
                skip.insert(id);
            }
            Err(e) => {
                r.failed.push((id, e));
                skip.insert(id);
            }
        }
    }
}

impl Extents {
    /// Mark `n` pages at `start` used again (undo of a release).
    fn reserve(&mut self, start: u64, n: u64) {
        let Some((&fs, &fl)) = self.free.range(..=start).next_back() else { return };
        if fs + fl < start + n {
            return;
        }
        self.free.remove(&fs);
        if start > fs {
            self.free.insert(fs, start - fs);
        }
        if fs + fl > start + n {
            self.free.insert(start + n, fs + fl - start - n);
        }
    }
}

#[cfg(test)]
mod tests;
