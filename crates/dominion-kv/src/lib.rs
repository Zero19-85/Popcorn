//! Aetherion KV-cache page pool (safe Rust only, host-tested).
//!
//! A dedicated memory class for LLM weights and attention KV caches:
//! [`KvManager`] keeps **pools** (one per capability, `Object::KvPool`) of
//! **allocations** (1..=512 pages each), and moves allocations between three
//! tiers without their owner noticing anything but latency:
//!
//! | tier | where | charged to |
//! |------|-------|------------|
//! | [`Tier::Hot`]  | device-visible memory: VRAM, or (here) RAM pages mapped into the GPU's IOMMU domain as a pinned window | the agent's `VramBytes` |
//! | [`Tier::Warm`] | RAM (DDR5), not device-visible | the agent's `MemoryBytes` |
//! | [`Tier::Cold`] | an extent of an NVMe namespace, written and read zero-copy | nothing (pool capacity) |
//!
//! Hot and warm data live in the same pages, so `Hot -> Warm` is an unmap
//! (IOTLB invalidated) and `Warm -> Hot` a map: no copy. `Warm -> Cold`
//! hashes every page with keyed BLAKE3 (bound to the allocation, page,
//! write epoch and disk offset), writes the pages to the cold extent and
//! frees them; `Cold -> Warm/Hot` reads them into fresh pages and verifies
//! every digest before anything can see the data. A mismatch loses the
//! allocation ([`KvError::Corrupt`]; its pages are freed, its owner keeps
//! running and is told).
//!
//! **Pressure** ([`KvManager::rebalance`], driven by the kernel's gaming
//! governor): capacities per tier change at run time (a foreground game
//! claiming VRAM shrinks the hot tier to what is left; RAM pressure shrinks
//! the warm tier). Rebalancing first vacates the hot tier (least recently
//! used first, to RAM if the agent's budget allows, else straight to NVMe),
//! then flushes the warm tier's overflow to NVMe (least recently used
//! first), then, once nothing is over capacity, restores (most recently
//! used first) towards each allocation's wanted tier. Pinned allocations
//! (in use by an accelerator job) are never moved.
//!
//! [`service`] serves the `kv.status`, `kv.evict` and `kv.restore` intents.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod pool;
pub mod service;
#[cfg(test)]
mod testing;

pub use pool::{
    Accounting, AllocId, AllocInfo, KvConfig, KvError, KvManager, KvMemory, KvStats, MoveRecord, PoolId, Rebalance,
    Tier, TierError, Tiers,
};

/// Bytes per page.
pub const PAGE: u64 = 4096;
/// Largest allocation in pages (one shared-memory chunk).
pub const MAX_ALLOC_PAGES: usize = 512;
