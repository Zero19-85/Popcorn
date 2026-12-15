use alloc::sync::Arc;
use alloc::vec::Vec;

use cherub_cap::CapId;
use dominion_bus::{Bus, Connection, Inbound, MessageWriter};
use dominion_ring::{Backing, zeroed};
use ophanim_agent::Budget;

use super::*;
use crate::attestor::AttestConfig;
use crate::hid::{Device, HidEvent, Kind};

struct World {
    reg: Registry,
    bus: Bus,
    att: Attestor,
    out: Outbox,
    game: AgentId,
    rogue: AgentId,
    game_cap: CapId,
    rogue_cap: CapId,
    /// [quote, verify, hid_batch] for the game (READ) and the rogue (an
    /// attestation capability without READ).
    game_conns: Vec<(Connection, Inbound)>,
    rogue_conns: Vec<(Connection, Inbound)>,
}

fn world() -> World {
    let mut reg = Registry::new();
    let mut bus = Bus::new();
    let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
    let auth = reg.agent(init).unwrap().self_cap();
    let (game, to_game) = reg.spawn(init, auth, "game", Budget::ZERO, Rights::READ).unwrap();
    let (rogue, to_rogue) = reg.spawn(init, auth, "rogue", Budget::ZERO, Rights::READ).unwrap();
    let orig = reg.grant_original(init, Object::Attest(1), Rights::ALL).unwrap();
    let game_cap = reg.delegate(init, orig, to_game, Rights::READ | Rights::EXECUTE).unwrap();
    let rogue_cap = reg.delegate(init, orig, to_rogue, Rights::EXECUTE).unwrap();
    let root = bus.create_root(&mut reg, init).unwrap();
    let ns = bus.create_namespace(&mut reg, init, root, "attest").unwrap();
    let intents: Vec<CapId> = schemas().into_iter().map(|s| bus.register(&mut reg, init, ns, s).unwrap().1).collect();
    let conns = |reg: &mut Registry, bus: &mut Bus, who: AgentId, to: CapId| -> Vec<(Connection, Inbound)> {
        intents
            .iter()
            .map(|&i| {
                let c = reg.delegate(init, i, to, Rights::EXECUTE).unwrap();
                let mem: Arc<dyn Backing> = Arc::new(zeroed(2048));
                let conn = bus.connect(reg, who, c, mem, 4).unwrap();
                (conn, bus.listen(reg, init, i).unwrap().accept().unwrap())
            })
            .collect()
    };
    let game_conns = conns(&mut reg, &mut bus, game, to_game);
    let rogue_conns = conns(&mut reg, &mut bus, rogue, to_rogue);
    let att = Attestor::new(AttestConfig {
        seed: [1; 32].into(),
        ak_seed: [2; 32].into(),
        boot_id: [3; 16],
        tsc_hz: 0,
        tpm: None,
    });
    World { reg, bus, att, out: Outbox::default(), game, rogue, game_cap, rogue_cap, game_conns, rogue_conns }
}

const QUOTE: usize = 0;
const VERIFY: usize = 1;
const HID: usize = 2;

fn call(w: &mut World, rogue: bool, k: usize, build: &dyn Fn(MessageWriter<'_>) -> MessageWriter<'_>) -> i64 {
    let (conn, inbound) = if rogue { &mut w.rogue_conns[k] } else { &mut w.game_conns[k] };
    let n = build(conn.writer(0)).finish().unwrap();
    w.bus.invoke(&mut w.reg, conn, 0, n, 5).unwrap();
    let (att, out, reg) = (&mut w.att, &mut w.out, &mut w.reg);
    inbound.serve(1, |d| handle(att, out, reg, d)).unwrap();
    conn.reap().unwrap().unwrap().result
}

fn audits(w: &World, who: AgentId, kind: AuditKind) -> usize {
    w.reg.agent(who).unwrap().audit().iter().filter(|e| e.kind() == kind).count()
}

#[test]
fn quote_verify_and_hid_over_the_bus() {
    let mut w = world();
    let gcap = w.game_cap.handle();
    let nonce = [0x42u8; 32];
    let serial = call(&mut w, false, QUOTE, &|m| m.u64("cap", gcap).bytes("nonce", &nonce));
    assert_eq!(serial, 1);
    let q = w.out.take(w.game, 1).expect("quote in the outbox");
    assert!(w.out.take(w.game, 1).is_none(), "handed out once");
    crate::quote::verify(&q.quote, &q.sig[..], w.att.ak_public(), &nonce).unwrap();
    let verify = |w: &mut World, n: &[u8; 32], quote: &[u8], sig: &[u8]| {
        call(w, false, VERIFY, &|m| m.u64("cap", gcap).bytes("nonce", n).bytes("quote", quote).bytes("sig", sig))
    };
    assert_eq!(verify(&mut w, &nonce, &q.quote, &q.sig[..]), 0);
    let mut tampered = q.quote.clone();
    tampered[200] ^= 1;
    assert_eq!(verify(&mut w, &nonce, &tampered, &q.sig[..]), -74, "tampered quote: EBADMSG");
    assert_eq!(verify(&mut w, &[0x43; 32], &q.quote, &q.sig[..]), -116, "wrong nonce: ESTALE");
    assert_eq!(audits(&w, w.game, AuditKind::AttestQuoted), 1);
    assert_eq!(audits(&w, w.game, AuditKind::AttestVerified), 3);

    // HID batch verification for a sealed session.
    let (sid, _) = w.att.seal(w.game.get(), 9, [1; 32]).unwrap();
    for i in 0..4 {
        w.att.hid_input(HidEvent { tsc: 10 + i, device: Device::Gamepad, kind: Kind::Abs, code: 0, value: 100 });
    }
    let (b, s) = w.att.hid_batch(sid, w.game.get(), 16).unwrap();
    let hid = |w: &mut World, b: &[u8], s: &[u8]| {
        call(w, false, HID, &|m| m.u64("cap", gcap).u64("session", sid).bytes("batch", b).bytes("sig", s))
    };
    assert_eq!(hid(&mut w, &b, &s[..]), 4);
    let mut spoofed = b.clone();
    let at = spoofed.len() - 4;
    spoofed[at] ^= 0x7f; // a macro rewrote the last event's value
    assert_eq!(hid(&mut w, &spoofed, &s[..]), -74);

    // A capability without READ is refused and audited; nothing is signed.
    let rcap = w.rogue_cap.handle();
    assert_eq!(call(&mut w, true, QUOTE, &|m| m.u64("cap", rcap).bytes("nonce", &nonce)), -13);
    assert_eq!(call(&mut w, true, QUOTE, &|m| m.u64("cap", 999).bytes("nonce", &nonce)), -13);
    assert_eq!(audits(&w, w.rogue, AuditKind::AttestDenied), 2);
    assert_eq!(w.att.stats().quotes, 1);
    // Malformed: a short nonce.
    assert_eq!(call(&mut w, false, QUOTE, &|m| m.u64("cap", gcap).bytes("nonce", &[1; 8])), -22);
    // The outbox keeps a bounded number of quotes per agent.
    for _ in 0..6 {
        assert!(call(&mut w, false, QUOTE, &|m| m.u64("cap", gcap).bytes("nonce", &nonce)) > 0);
    }
    assert_eq!(w.out.len(), OUTBOX_PER_AGENT);
    w.out.forget(w.game);
    assert!(w.out.is_empty());
}
