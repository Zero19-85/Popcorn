use alloc::vec::Vec;

use popcorn_agent::{AgentId, Budget, Registry, Resource};
use popcorn_cap::Rights;

use super::*;
use crate::testing::{Ev, Mem, Soft};

const PAGES: usize = 8;
const BYTES: u64 = PAGES as u64 * PAGE;

struct World {
    reg: Registry,
    llm: AgentId,
    t: Soft,
    kv: KvManager<Mem>,
    pool: PoolId,
}

fn world(hot: u64, warm: u64, ram_budget: u64) -> World {
    let mut reg = Registry::new();
    let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
    let auth = reg.agent(init).unwrap().self_cap();
    let budget = Budget::new(0, 0, ram_budget, 0).with(Resource::VramBytes, 1 << 20);
    let (llm, _) = reg.spawn(init, auth, "llm", budget, Rights::READ).unwrap();
    let mut kv = KvManager::new(KvConfig { hot_bytes: hot, warm_bytes: warm, cold_bytes: 1 << 20, key: [9; 32] });
    let pool = kv.create_pool(llm);
    World { reg, llm, t: Soft::new(1 << 20), kv, pool }
}

fn pattern(seed: u8) -> Vec<u8> {
    (0..BYTES as usize).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

fn fill(w: &mut World, id: AllocId, seed: u8) {
    w.kv.write(w.pool, id, 0, &pattern(seed)).unwrap();
}

fn check(w: &mut World, id: AllocId, seed: u8) {
    let mut out = alloc::vec![0; BYTES as usize];
    w.kv.read(w.pool, id, 0, &mut out).unwrap();
    assert!(out == pattern(seed), "allocation {:?} lost data", id);
}

fn used(w: &World, r: Resource) -> u64 {
    w.reg.agent(w.llm).unwrap().budget().used(r)
}

fn moves(r: &Rebalance) -> Vec<(AllocId, Tier, Tier)> {
    r.moves.iter().map(|m| (m.alloc, m.from, m.to)).collect()
}

#[test]
fn vram_to_ddr_to_nvme_and_back_in_lru_order() {
    let mut w = world(4 * BYTES, 2 * BYTES, 1 << 20);
    let ids: Vec<AllocId> =
        (0..4).map(|_| w.kv.alloc(&mut w.t, &mut w.reg, w.pool, PAGES, Tier::Hot).unwrap()).collect();
    let [a, b, c, d] = [ids[0], ids[1], ids[2], ids[3]];
    for (i, &id) in ids.iter().enumerate() {
        fill(&mut w, id, i as u8);
    }
    check(&mut w, b, 1); // B is now the most recently used: A < C < D < B
    assert_eq!(w.kv.usage(), (4 * BYTES, 0, 0));
    assert_eq!(used(&w, Resource::VramBytes), 4 * BYTES);

    // A game takes the whole VRAM window.
    w.kv.set_capacity(0, 2 * BYTES);
    let r = w.kv.rebalance(&mut w.t, &mut w.reg);
    use Tier::*;
    assert_eq!(
        moves(&r),
        [(a, Hot, Warm), (c, Hot, Warm), (d, Hot, Warm), (b, Hot, Warm), (a, Warm, Cold), (c, Warm, Cold)],
        "VRAM vacated LRU first, then the DDR overflow flushed to NVMe LRU first"
    );
    assert!(r.failed.is_empty() && r.lost.is_empty());
    assert_eq!(w.kv.usage(), (0, 2 * BYTES, 2 * BYTES));
    assert_eq!((used(&w, Resource::VramBytes), used(&w, Resource::MemoryBytes)), (0, 2 * BYTES));
    assert!(w.t.mapped.is_empty(), "nothing left in the device window");
    assert_eq!(w.t.live(), 2, "the NVMe-resident allocations' pages were freed");
    let mut probe = [0u8; 8];
    assert_eq!(w.kv.read(w.pool, a, 0, &mut probe), Err(KvError::NotResident(Cold)));
    check(&mut w, d, 3);
    check(&mut w, b, 1);

    // The game exits: VRAM is back.
    w.kv.set_capacity(4 * BYTES, 2 * BYTES);
    let r = w.kv.rebalance(&mut w.t, &mut w.reg);
    assert_eq!(moves(&r), [(b, Warm, Hot), (d, Warm, Hot), (c, Cold, Hot), (a, Cold, Hot)], "MRU first");
    assert_eq!(w.kv.stats().verified_pages, 2 * PAGES as u64, "every restored page verified");
    for (i, &id) in ids.iter().enumerate() {
        check(&mut w, id, i as u8);
        assert_eq!(w.kv.info(id).unwrap().tier, Some(Hot));
    }
    assert_eq!(w.kv.usage(), (4 * BYTES, 0, 0));
    assert_eq!((used(&w, Resource::VramBytes), used(&w, Resource::MemoryBytes)), (4 * BYTES, 0));
    // The cold writes happened only after the pages left the device window.
    let first_write = w.t.log.iter().position(|e| matches!(e, Ev::Write(_))).unwrap();
    assert_eq!(w.t.log[..first_write].iter().filter(|e| **e == Ev::Unmap).count(), 4);
    assert_eq!(w.kv.destroy_pool(&mut w.t, &mut w.reg, w.pool), 4);
    assert_eq!((w.kv.usage(), w.t.live(), w.t.mapped.len()), ((0, 0, 0), 0, 0));
    assert_eq!((used(&w, Resource::VramBytes), used(&w, Resource::MemoryBytes)), (0, 0));
}

#[test]
fn blake3_catches_flipped_and_swapped_cold_pages() {
    let mut w = world(0, 4 * BYTES, 1 << 20);
    let ids: Vec<AllocId> =
        (0..3).map(|_| w.kv.alloc(&mut w.t, &mut w.reg, w.pool, PAGES, Tier::Warm).unwrap()).collect();
    for (i, &id) in ids.iter().enumerate() {
        fill(&mut w, id, 10 + i as u8);
        w.kv.move_to(&mut w.t, &mut w.reg, w.pool, id, Tier::Cold).unwrap();
    }
    assert_eq!(w.t.live(), 0);
    let at = |w: &World, n: usize| match w
        .t
        .log
        .iter()
        .filter_map(|e| if let Ev::Write(a) = e { Some(*a) } else { None })
        .nth(n)
    {
        Some(a) => a as usize,
        None => panic!("no write {}", n),
    };
    // Flip one bit in page 5 of the first allocation.
    let o = at(&w, 0) + 5 * PAGE as usize + 77;
    w.t.cold[o] ^= 0x10;
    // Swap page 0 of the second and third (well-formed data, wrong place).
    let (p, q) = (at(&w, 1), at(&w, 2));
    for i in 0..PAGE as usize {
        w.t.cold.swap(p + i, q + i);
    }
    let r = w.kv.move_to(&mut w.t, &mut w.reg, w.pool, ids[0], Tier::Warm);
    assert_eq!(r, Err(KvError::Corrupt { alloc: ids[0], page: 5 }));
    for &id in &ids[1..] {
        assert_eq!(
            w.kv.move_to(&mut w.t, &mut w.reg, w.pool, id, Tier::Warm),
            Err(KvError::Corrupt { alloc: id, page: 0 })
        );
    }
    assert_eq!(w.kv.stats().corrupt, 3);
    for &id in &ids {
        assert_eq!(w.kv.info(id).unwrap().tier, None, "lost, never exposed");
        assert_eq!(w.kv.read(w.pool, id, 0, &mut [0u8; 1]), Err(KvError::Lost));
    }
    assert_eq!((w.kv.usage(), w.t.live(), used(&w, Resource::MemoryBytes)), ((0, 0, 0), 0, 0), "nothing held");
    // The owner is still alive and can carry on.
    let fresh = w.kv.alloc(&mut w.t, &mut w.reg, w.pool, PAGES, Tier::Warm).unwrap();
    fill(&mut w, fresh, 42);
    w.kv.move_to(&mut w.t, &mut w.reg, w.pool, fresh, Tier::Cold).unwrap();
    w.kv.move_to(&mut w.t, &mut w.reg, w.pool, fresh, Tier::Warm).unwrap();
    check(&mut w, fresh, 42);
    for id in ids.into_iter().chain([fresh]) {
        w.kv.free(&mut w.t, &mut w.reg, w.pool, id).unwrap();
    }
    assert_eq!(w.kv.counts(), (1, 0));
}

#[test]
fn without_ram_budget_hot_data_goes_straight_to_nvme_and_back() {
    let mut w = world(2 * BYTES, 1 << 20, 0);
    let a = w.kv.alloc(&mut w.t, &mut w.reg, w.pool, PAGES, Tier::Hot).unwrap();
    fill(&mut w, a, 7);
    w.kv.set_capacity(0, 1 << 20);
    let r = w.kv.rebalance(&mut w.t, &mut w.reg);
    assert_eq!(moves(&r), [(a, Tier::Hot, Tier::Cold)]);
    w.kv.set_capacity(2 * BYTES, 1 << 20);
    let r = w.kv.rebalance(&mut w.t, &mut w.reg);
    assert_eq!(moves(&r), [(a, Tier::Cold, Tier::Hot)]);
    check(&mut w, a, 7);
    assert_eq!(used(&w, Resource::MemoryBytes), 0);
}

#[test]
fn pinned_allocations_stay_and_failures_change_nothing() {
    let mut w = world(2 * BYTES, 2 * BYTES, 1 << 20);
    let a = w.kv.alloc(&mut w.t, &mut w.reg, w.pool, PAGES, Tier::Hot).unwrap();
    let b = w.kv.alloc(&mut w.t, &mut w.reg, w.pool, PAGES, Tier::Hot).unwrap();
    fill(&mut w, a, 1);
    fill(&mut w, b, 2);
    let mem = w.kv.pin(w.pool, a).unwrap();
    assert_eq!(mem.pages(), PAGES);
    w.kv.set_capacity(0, 0);
    let r = w.kv.rebalance(&mut w.t, &mut w.reg);
    assert_eq!(moves(&r), [(b, Tier::Hot, Tier::Warm), (b, Tier::Warm, Tier::Cold)]);
    assert_eq!(r.failed, [(a, KvError::Pinned)], "a pinned allocation is reported, not moved");
    assert_eq!(w.kv.free(&mut w.t, &mut w.reg, w.pool, a), Err(KvError::Pinned));
    w.kv.unpin(w.pool, a).unwrap();
    drop(mem);
    // A failing cold write leaves the data where it was, nothing reserved.
    w.t.fail_write = true;
    let r = w.kv.rebalance(&mut w.t, &mut w.reg);
    assert_eq!(moves(&r), [(a, Tier::Hot, Tier::Warm)]);
    assert_eq!(r.failed, [(a, KvError::Tier(TierError::Io))]);
    check(&mut w, a, 1);
    assert_eq!(w.kv.usage(), (0, BYTES, BYTES), "only b is on NVMe");
    w.t.fail_write = false;
    // A failing map on restore keeps the data cold and verified later.
    w.kv.set_capacity(2 * BYTES, 2 * BYTES);
    w.t.fail_map = true;
    let r = w.kv.rebalance(&mut w.t, &mut w.reg);
    assert!(r.moves.iter().all(|m| m.to != Tier::Hot));
    w.t.fail_map = false;
    let r = w.kv.rebalance(&mut w.t, &mut w.reg);
    assert!(r.failed.is_empty() && r.lost.is_empty(), "{:?}", r);
    check(&mut w, a, 1);
    check(&mut w, b, 2);
    assert_eq!(w.kv.usage(), (2 * BYTES, 0, 0));
    assert_eq!(w.kv.destroy_pool(&mut w.t, &mut w.reg, w.pool), 2);
    assert_eq!((w.t.live(), w.t.mapped.len()), (0, 0));
}

#[test]
fn placement_limits_and_extents() {
    let mut w = world(BYTES, BYTES, 1 << 20);
    let a = w.kv.alloc(&mut w.t, &mut w.reg, w.pool, PAGES, Tier::Hot).unwrap();
    let b = w.kv.alloc(&mut w.t, &mut w.reg, w.pool, PAGES, Tier::Hot).unwrap();
    assert_eq!(
        (w.kv.info(a).unwrap().tier, w.kv.info(b).unwrap().tier),
        (Some(Tier::Hot), Some(Tier::Warm)),
        "hot full -> warm"
    );
    assert_eq!(w.kv.alloc(&mut w.t, &mut w.reg, w.pool, PAGES, Tier::Hot), Err(KvError::NoSpace(Tier::Warm)));
    assert_eq!(w.kv.alloc(&mut w.t, &mut w.reg, w.pool, 0, Tier::Hot), Err(KvError::BadSize));
    assert_eq!(w.kv.alloc(&mut w.t, &mut w.reg, w.pool, 513, Tier::Warm), Err(KvError::BadSize));
    assert_eq!(w.kv.alloc(&mut w.t, &mut w.reg, PoolId(99), 1, Tier::Warm), Err(KvError::NoSuchPool));
    assert_eq!(w.kv.write(w.pool, a, BYTES - 1, &[1, 2]), Err(KvError::OutOfRange));
    let other = w.kv.create_pool(w.llm);
    assert_eq!(w.kv.read(other, a, 0, &mut [0]), Err(KvError::NoSuchAlloc), "allocations belong to their pool");
    assert_eq!(w.kv.pool_bytes(w.pool, None, Some(Tier::Hot)), Ok(BYTES));
    assert_eq!(w.kv.pool_bytes(w.pool, Some(b), Some(Tier::Warm)), Ok(BYTES));

    let mut e = Extents::new(10);
    let x = e.alloc(4).unwrap();
    let y = e.alloc(4).unwrap();
    assert_eq!(e.alloc(4), None);
    e.release(x, 4);
    e.release(y, 4);
    assert_eq!((e.used(), e.alloc(10)), (0, Some(0)), "freed extents coalesce");
}
