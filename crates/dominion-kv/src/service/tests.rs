use alloc::sync::Arc;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use dominion_bus::{Bus, Connection, Inbound, MessageWriter};
use dominion_ring::{Backing, zeroed};
use ophanim_agent::{AuditKind, Budget, Resource};

use super::*;
use crate::PAGE;
use crate::testing::Soft;

struct World {
    reg: Registry,
    bus: Bus,
    llm: AgentId,
    ops: AgentId,
    kv: KvManager<crate::testing::Mem>,
    t: Soft,
    pool: PoolId,
    /// The llm agent's (READ|EXECUTE) and the ops agent's (READ) pool capabilities.
    llm_cap: CapId,
    ops_cap: CapId,
    /// [status, evict, restore] for each client: (connection, inbound).
    llm_conns: Vec<(Connection, Inbound)>,
    ops_conns: Vec<(Connection, Inbound)>,
}

fn world() -> World {
    let mut reg = Registry::new();
    let mut bus = Bus::new();
    let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
    let auth = reg.agent(init).unwrap().self_cap();
    let budget = Budget::new(0, 0, 1 << 20, 0).with(Resource::VramBytes, 1 << 20);
    let (llm, to_llm) = reg.spawn(init, auth, "llm", budget, Rights::READ).unwrap();
    let (ops, to_ops) = reg.spawn(init, auth, "ops", Budget::ZERO, Rights::READ).unwrap();
    let mut kv =
        KvManager::new(crate::KvConfig { hot_bytes: 1 << 20, warm_bytes: 1 << 20, cold_bytes: 1 << 20, key: [3; 32] });
    let pool = kv.create_pool(llm);
    let orig = reg.grant_original(init, Object::KvPool(pool.0), Rights::ALL).unwrap();
    let llm_cap = reg.delegate(init, orig, to_llm, Rights::READ | Rights::WRITE | Rights::EXECUTE).unwrap();
    let ops_cap = reg.delegate(init, orig, to_ops, Rights::READ).unwrap();
    let root = bus.create_root(&mut reg, init).unwrap();
    let ns = bus.create_namespace(&mut reg, init, root, "kv").unwrap();
    let intents: Vec<CapId> = schemas().into_iter().map(|s| bus.register(&mut reg, init, ns, s).unwrap().1).collect();
    let conns = |reg: &mut Registry, bus: &mut Bus, who: AgentId, to: CapId| -> Vec<(Connection, Inbound)> {
        intents
            .iter()
            .map(|&i| {
                let c = reg.delegate(init, i, to, Rights::EXECUTE).unwrap();
                let mem: Arc<dyn Backing> = Arc::new(zeroed(1024));
                let conn = bus.connect(reg, who, c, mem, 4).unwrap();
                (conn, bus.listen(reg, init, i).unwrap().accept().unwrap())
            })
            .collect()
    };
    let llm_conns = conns(&mut reg, &mut bus, llm, to_llm);
    let ops_conns = conns(&mut reg, &mut bus, ops, to_ops);
    World { reg, bus, llm, ops, kv, t: Soft::new(1 << 20), pool, llm_cap, ops_cap, llm_conns, ops_conns }
}

const STATUS: usize = 0;
const EVICT: usize = 1;
const RESTORE: usize = 2;

fn call(w: &mut World, ops: bool, k: usize, build: &dyn Fn(MessageWriter<'_>) -> MessageWriter<'_>) -> i64 {
    let (conn, inbound) = if ops { &mut w.ops_conns[k] } else { &mut w.llm_conns[k] };
    let n = build(conn.writer(0)).finish().unwrap();
    w.bus.invoke(&mut w.reg, conn, 0, n, 5).unwrap();
    let (kv, t, reg) = (&mut w.kv, &mut w.t, &mut w.reg);
    inbound.serve(1, |d| handle(kv, t, reg, d)).unwrap();
    conn.reap().unwrap().unwrap().result
}

#[test]
fn status_evict_restore_over_the_bus_are_capability_gated_and_audited() {
    let mut w = world();
    let a = w.kv.alloc(&mut w.t, &mut w.reg, w.pool, 4, Tier::Hot).unwrap();
    let b = w.kv.alloc(&mut w.t, &mut w.reg, w.pool, 2, Tier::Warm).unwrap();
    w.kv.write(w.pool, a, 100, b"attention").unwrap();
    let (h, oh) = (w.llm_cap.handle(), w.ops_cap.handle());
    let status = |w: &mut World, ops: bool, handle: u64, alloc: u64, tier: u64| {
        call(w, ops, STATUS, &|m| m.u64("pool", handle).u64("alloc", alloc).u64("tier", tier))
    };
    assert_eq!(status(&mut w, false, h, 0, 0), 4 * PAGE as i64, "hot bytes");
    assert_eq!(status(&mut w, true, oh, 0, 1), 2 * PAGE as i64, "READ may look");
    assert_eq!(status(&mut w, true, oh, b.0, 0), 0);
    // EXECUTE is needed to move anything.
    let evict = |w: &mut World, ops: bool, handle: u64, alloc: u64, tier: u64| {
        call(w, ops, EVICT, &|m| m.u64("pool", handle).u64("alloc", alloc).u64("tier", tier))
    };
    assert_eq!(evict(&mut w, true, oh, 0, 2), -13);
    assert_eq!(w.reg.agent(w.ops).unwrap().audit().count(AuditKind::KvDenied), 1);
    assert_eq!(evict(&mut w, false, 0xdead << 32, 0, 2), -13, "a forged handle");
    // The whole pool to NVMe.
    assert_eq!(evict(&mut w, false, h, 0, 2), 6 * PAGE as i64);
    assert_eq!(status(&mut w, false, h, 0, 2), 6 * PAGE as i64);
    assert_eq!(w.kv.usage(), (0, 0, 6 * PAGE));
    assert_eq!(evict(&mut w, false, h, 0, 0), -22, "evict to VRAM makes no sense");
    // Parked: pressure changes do not bring it back.
    let r = w.kv.rebalance(&mut w.t, &mut w.reg);
    assert!(r.moves.is_empty());
    // Restore one allocation to VRAM, verified.
    let restore = |w: &mut World, alloc: u64, tier: u64| {
        call(w, false, RESTORE, &|m| m.u64("pool", h).u64("alloc", alloc).u64("tier", tier))
    };
    assert_eq!(restore(&mut w, a.0, 0), 4 * PAGE as i64);
    let mut buf = [0u8; 9];
    w.kv.read(w.pool, a, 100, &mut buf).unwrap();
    assert_eq!(&buf, b"attention");
    // Corrupt the other one on NVMe: restore reports EBADMSG, audited.
    let at =
        w.t.log
            .iter()
            .rev()
            .find_map(|e| if let crate::testing::Ev::Write(at) = e { Some(*at) } else { None })
            .unwrap();
    w.t.cold[at as usize + 3] ^= 1;
    assert_eq!(restore(&mut w, b.0, 1), -74);
    let audit = w.reg.agent(w.llm).unwrap().audit();
    assert_eq!(
        (audit.count(AuditKind::KvEvicted), audit.count(AuditKind::KvRestored), audit.count(AuditKind::KvCorrupt)),
        (1, 1, 1)
    );
    assert_eq!(status(&mut w, false, h, 0, 3), 2 * PAGE as i64, "lost bytes are reported");
    assert_eq!(restore(&mut w, 999, 0), -2, "no such allocation");
    assert_eq!(w.kv.destroy_pool(&mut w.t, &mut w.reg, w.pool), 2);
    assert_eq!((w.t.live(), w.t.mapped.len()), (0, 0));
}
