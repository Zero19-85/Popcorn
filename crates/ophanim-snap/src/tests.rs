use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::image::{
    Checkpoint, FsScope, Handle, Meta, PAGE, PageStore, Region, Section, SnapError, ThreadImage, VecStore,
};

const KEY: [u8; 32] = [7; 32];

fn page(seed: u8) -> [u8; PAGE] {
    let mut p = [0u8; PAGE];
    for (i, b) in p.iter_mut().enumerate() {
        *b = seed.wrapping_mul(31).wrapping_add(i as u8);
    }
    p
}

fn sample(store: &mut VecStore) -> Checkpoint<Box<[u8; PAGE]>> {
    let mut cp = Checkpoint::new(Meta { id: 42, pid: 7, comm: "game".into(), created_ns: 1000, generation: 0 });
    cp.threads.push(ThreadImage { tid: 7, context: vec![0xaa; 664], restart: None, state: vec![1, 2, 3] });
    cp.threads.push(ThreadImage { tid: 9, context: vec![0xbb; 664], restart: Some(202), state: vec![] });
    cp.regions.push(Region { start: 0x40_0000, end: 0x40_3000, prot: 5, kind: 0 });
    cp.regions.push(Region { start: 0x7fff_0000_0000, end: 0x7fff_0001_0000, prot: 3, kind: 2 });
    cp.add_page(store, &KEY, 0x40_0000, 5, &page(1)).unwrap();
    cp.add_page(store, &KEY, 0x40_2000, 5, &page(2)).unwrap();
    cp.add_page(store, &KEY, 0x7fff_0000_f000, 3, &page(3)).unwrap();
    cp.handles.push(Handle { fd: 0, file: 1, kind: 2, flags: 2, cloexec: false, offset: 0, path: String::new() });
    cp.handles.push(Handle {
        fd: 3,
        file: 8,
        kind: 1,
        flags: 0o102,
        cloexec: true,
        offset: 4096,
        path: "/var/save/slot1".into(),
    });
    cp.process = b"cwd=/var".to_vec();
    cp.fs = Some(FsScope { volume: 1, snapshot: "ckpt-42".into(), path: "/var/save".into(), digest: [9; 32] });
    cp.seal(&KEY).unwrap();
    cp
}

#[test]
fn sealed_image_verifies_and_every_field_is_bound() {
    let mut s = VecStore::default();
    let cp = sample(&mut s);
    assert!(cp.is_sealed());
    assert_eq!(cp.verify(&s, &KEY), Ok(()));
    assert_eq!(cp.verify(&s, &[8; 32]), Err(SnapError::Tampered(Section::Mac)), "another key");
    assert_eq!(cp.page_bytes(), 3 * PAGE as u64);
    // Change one thing at a time behind the seal's back: each is caught.
    type Cp = Checkpoint<Box<[u8; PAGE]>>;
    type Edit = (&'static str, fn(&mut Cp));
    let edits: Vec<Edit> = vec![
        ("a register byte", |c| c.threads[0].context[100] ^= 1),
        ("restart nr", |c| c.threads[1].restart = Some(203)),
        ("thread state", |c| c.threads[0].state.push(0)),
        ("tid", |c| c.threads[1].tid = 10),
        ("a region's protection", |c| c.regions[0].prot = 7),
        ("a page's protection", |c| c.pages[0].prot = 7),
        ("a handle offset", |c| c.handles[1].offset = 0),
        ("a handle's file", |c| c.handles[1].file = 9),
        ("cloexec", |c| c.handles[1].cloexec = false),
        ("process state", |c| c.process[0] = b'C'),
        ("fs digest", |c| c.fs.as_mut().unwrap().digest[0] ^= 1),
        ("fs scope", |c| c.fs.as_mut().unwrap().path.push('x')),
        ("no fs", |c| c.fs = None),
        ("pid", |c| c.meta.pid = 8),
        ("generation", |c| c.meta.generation = 1),
    ];
    for (what, f) in edits {
        let mut c = sample(&mut s);
        f(&mut c);
        assert_eq!(c.verify(&s, &KEY), Err(SnapError::Tampered(Section::Mac)), "{what}");
        c.release(&mut s);
    }
    // A page's contents changed in the store.
    let mut c = sample(&mut s);
    c.pages[1].page[17] ^= 0x80;
    assert_eq!(c.verify(&s, &KEY), Err(SnapError::PageTampered { va: 0x40_2000 }));
    // Two pages swapped: digests are bound to their addresses.
    let mut c2 = sample(&mut s);
    let (a, b) = c2.pages.split_at_mut(1);
    core::mem::swap(&mut a[0].page, &mut b[0].page);
    assert_eq!(c2.verify(&s, &KEY), Err(SnapError::PageTampered { va: 0x40_0000 }));
    c.release(&mut s);
    c2.release(&mut s);
    cp.release(&mut s);
    assert_eq!(s.live, 0, "every page given back");
}

#[test]
fn structure_is_checked_before_sealing() {
    let mut s = VecStore::default();
    let mut cp: Checkpoint<Box<[u8; PAGE]>> = Checkpoint::new(Meta::default());
    assert_eq!(cp.seal(&KEY), Err(SnapError::Malformed(Section::Threads)), "no thread");
    cp.threads.push(ThreadImage { tid: 1, context: vec![], restart: None, state: vec![] });
    cp.regions.push(Region { start: 0x2000, end: 0x1000, prot: 3, kind: 0 });
    assert_eq!(cp.seal(&KEY), Err(SnapError::Malformed(Section::Regions)));
    cp.regions[0] = Region { start: 0x1000, end: 0x3000, prot: 3, kind: 0 };
    cp.add_page(&mut s, &KEY, 0x5000, 3, &page(0)).unwrap();
    assert_eq!(cp.seal(&KEY), Err(SnapError::Malformed(Section::Pages)), "page outside every region");
    assert_eq!(cp.add_page(&mut s, &KEY, 0x1000, 3, &page(0)), Err(SnapError::Malformed(Section::Pages)), "order");
    assert_eq!(cp.add_page(&mut s, &KEY, 0x6001, 3, &page(0)), Err(SnapError::Malformed(Section::Pages)), "align");
    assert_eq!(cp.verify(&s, &KEY), Err(SnapError::Unsealed));
    assert_eq!(cp.to_bytes(&s).unwrap_err(), SnapError::Unsealed);
    cp.release(&mut s);
    assert_eq!(s.live, 0);
}

#[test]
fn serialized_images_round_trip_and_reject_any_tampering() {
    let mut s = VecStore::default();
    let cp = sample(&mut s);
    let bytes = cp.to_bytes(&s).unwrap();
    let mut s2 = VecStore::default();
    let back = Checkpoint::from_bytes(&bytes, &mut s2, &KEY).unwrap();
    assert_eq!(back.verify(&s2, &KEY), Ok(()));
    assert_eq!((back.meta.clone(), back.threads.clone()), (cp.meta.clone(), cp.threads.clone()));
    assert_eq!((back.regions.clone(), back.handles.clone()), (cp.regions.clone(), cp.handles.clone()));
    assert_eq!((back.process.clone(), back.fs.clone()), (cp.process.clone(), cp.fs.clone()));
    let mut a = [0u8; PAGE];
    for (p, q) in cp.pages.iter().zip(&back.pages) {
        s2.load(&q.page, &mut a);
        assert_eq!((p.va, p.prot, &p.page[..]), (q.va, q.prot, &a[..]));
    }
    assert_eq!(back.to_bytes(&s2).unwrap(), bytes, "canonical");
    back.release(&mut s2);
    // Flip one bit at every offset of the header, manifest and MAC, and in
    // a sample of page bytes: every image is refused and nothing leaks.
    let pages_at = bytes.len() - 3 * PAGE;
    let offsets = (0..pages_at).chain((pages_at..bytes.len()).step_by(97));
    for i in offsets {
        let mut b = bytes.clone();
        b[i] ^= 1 << (i % 8);
        let r = Checkpoint::<Box<[u8; PAGE]>>::from_bytes(&b, &mut s2, &KEY);
        let e = r.err().unwrap_or_else(|| panic!("flip at {i} accepted"));
        if i >= pages_at {
            assert!(matches!(e, SnapError::PageTampered { .. }), "page byte {i}: {e:?}");
        }
        assert_eq!(e.errno(), 74);
        assert_eq!(s2.live, 0, "flip at {i} leaked pages");
    }
    // Truncation, trailing bytes, another key, garbage.
    for n in [0, 7, 12, 100, pages_at, bytes.len() - 1] {
        assert!(Checkpoint::<Box<[u8; PAGE]>>::from_bytes(&bytes[..n], &mut s2, &KEY).is_err(), "{n} bytes");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(
        Checkpoint::<Box<[u8; PAGE]>>::from_bytes(&longer, &mut s2, &KEY).unwrap_err(),
        SnapError::Malformed(Section::Header)
    );
    assert_eq!(
        Checkpoint::<Box<[u8; PAGE]>>::from_bytes(&bytes, &mut s2, &[1; 32]).unwrap_err(),
        SnapError::Tampered(Section::Mac)
    );
    assert_eq!(s2.live, 0);
    cp.release(&mut s);
}

#[test]
fn forged_manifests_with_a_valid_mac_still_decode_safely() {
    // Someone holding the key (e.g. a kernel bug) cannot make the decoder
    // allocate or panic with absurd counts: every count is bounded by the
    // bytes that follow.
    use cherub_crypto::blake3;
    let mac_key = blake3::derive_key("ophanim-snap v1 manifest mac", &KEY);
    let forge = |manifest: &[u8]| {
        let mut out = Vec::from(&crate::image::MAGIC[..]);
        out.extend_from_slice(&(manifest.len() as u32).to_le_bytes());
        out.extend_from_slice(manifest);
        out.extend_from_slice(blake3::keyed_hash(&mac_key, manifest).as_bytes());
        out
    };
    let mut m = Vec::new();
    m.extend_from_slice(&1u64.to_le_bytes()); // id
    m.extend_from_slice(&1u32.to_le_bytes()); // pid
    m.extend_from_slice(&0u32.to_le_bytes()); // comm ""
    m.extend_from_slice(&[0; 16]); // created, generation
    m.extend_from_slice(&u32::MAX.to_le_bytes()); // threads: absurd
    let mut s = VecStore::default();
    assert_eq!(
        Checkpoint::<Box<[u8; PAGE]>>::from_bytes(&forge(&m), &mut s, &KEY).unwrap_err(),
        SnapError::Malformed(Section::Threads)
    );
}

mod intents {
    use super::*;
    use crate::service::{self, Entry, Failure, Op, Table};
    use cherub_cap::{CapId, Rights};
    use dominion_bus::{Bus, Connection, Inbound, MessageWriter};
    use dominion_ring::{Backing, zeroed};
    use ophanim_agent::{AgentId, AuditKind, Budget, Object, Registry};

    struct World {
        reg: Registry,
        bus: Bus,
        init: AgentId,
        dbg: AgentId,
        rogue: AgentId,
        dbg_snap: CapId,
        dbg_vol: CapId,
        dbg_ro: CapId,
        snap_orig: CapId,
        conns: Vec<(Connection, Inbound)>,
        rogue_conns: Vec<(Connection, Inbound)>,
        table: Table<Box<[u8; PAGE]>>,
        store: VecStore,
    }

    fn world() -> World {
        let mut reg = Registry::new();
        let mut bus = Bus::new();
        let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
        let auth = reg.agent(init).unwrap().self_cap();
        let (dbg, to_dbg) = reg.spawn(init, auth, "debugger", Budget::ZERO, Rights::READ).unwrap();
        let (rogue, to_rogue) = reg.spawn(init, auth, "rogue", Budget::ZERO, Rights::READ).unwrap();
        let snap_orig = reg.grant_original(init, Object::Snap(1), Rights::ALL).unwrap();
        let vol = reg.grant_original(init, Object::Volume(1), Rights::ALL).unwrap();
        let dbg_snap = reg.delegate(init, snap_orig, to_dbg, Rights::READ | Rights::WRITE | Rights::EXECUTE).unwrap();
        let dbg_vol = reg.delegate(init, vol, to_dbg, Rights::READ | Rights::WRITE | Rights::EXECUTE).unwrap();
        let dbg_ro = reg.delegate(init, vol, to_dbg, Rights::READ).unwrap();
        let root = bus.create_root(&mut reg, init).unwrap();
        let ns = bus.create_namespace(&mut reg, init, root, "snap").unwrap();
        let intents: Vec<CapId> =
            service::schemas().into_iter().map(|s| bus.register(&mut reg, init, ns, s).unwrap().1).collect();
        let conns = |reg: &mut Registry, bus: &mut Bus, who: AgentId, to: CapId| -> Vec<(Connection, Inbound)> {
            intents
                .iter()
                .map(|&i| {
                    let c = reg.delegate(init, i, to, Rights::EXECUTE).unwrap();
                    let mem: Arc<dyn Backing> = Arc::new(zeroed(512));
                    let conn = bus.connect(reg, who, c, mem, 4).unwrap();
                    (conn, bus.listen(reg, init, i).unwrap().accept().unwrap())
                })
                .collect()
        };
        let conns_d = conns(&mut reg, &mut bus, dbg, to_dbg);
        let conns_r = conns(&mut reg, &mut bus, rogue, to_rogue);
        World {
            reg,
            bus,
            init,
            dbg,
            rogue,
            dbg_snap,
            dbg_vol,
            dbg_ro,
            snap_orig,
            conns: conns_d,
            rogue_conns: conns_r,
            table: Table::default(),
            store: VecStore::default(),
        }
    }

    /// A stand-in for the kernel: decode, authorize, act on the table, audit.
    fn call(w: &mut World, rogue: bool, k: usize, build: &dyn Fn(MessageWriter<'_>) -> MessageWriter<'_>) -> i64 {
        let (conn, inbound) = if rogue { &mut w.rogue_conns[k] } else { &mut w.conns[k] };
        let n = build(conn.writer(0)).finish().unwrap();
        w.bus.invoke(&mut w.reg, conn, 0, n, 5).unwrap();
        let (reg, table, store) = (&mut w.reg, &mut w.table, &mut w.store);
        inbound
            .serve(1, |d| {
                let req = match service::decode(d) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                let auth = match service::authorize(reg, &req) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                match (req.op, auth) {
                    (Op::Create, service::Auth::Create { parent, volume }) => {
                        let id = table.next_id();
                        let mut cp = Checkpoint::new(Meta { id, pid: req.pid, ..Meta::default() });
                        cp.threads.push(ThreadImage {
                            tid: req.pid,
                            context: vec![1; 8],
                            restart: None,
                            state: vec![],
                        });
                        cp.regions.push(Region { start: 0x1000, end: 0x2000, prot: 3, kind: 0 });
                        cp.add_page(store, &KEY, 0x1000, 3, &page(5)).unwrap();
                        if let (Some(v), Some(p)) = (volume, req.scope.clone()) {
                            cp.fs = Some(FsScope { volume: v, snapshot: "s".into(), path: p, digest: [0; 32] });
                        }
                        cp.seal(&KEY).unwrap();
                        match service::finish_create(reg, req.client, parent, id, req.pid) {
                            Ok(h) => {
                                let cap = reg.resolve_handle(req.client, h as u64).unwrap();
                                table.insert(Entry { cp, owner: req.client, cap, charged: 0 });
                                h
                            }
                            Err(e) => {
                                cp.release(store);
                                e
                            }
                        }
                    }
                    (_, service::Auth::Checkpoint { id, cap, volume }) => {
                        let Some(e) = table.get(id) else { return -2 };
                        let r = match e.cp.verify(store, &KEY) {
                            Err(err) => Err(Failure { errno: err.errno(), tampered: Some(err.section()) }),
                            Ok(())
                                if req.op == Op::Restore
                                    && e.cp.fs.as_ref().is_some_and(|f| Some(f.volume) != volume) =>
                            {
                                Err(Failure::errno(13))
                            }
                            Ok(()) => Ok(e.cp.meta.pid),
                        };
                        if req.op == Op::Drop && r.is_ok() {
                            table.remove(id).unwrap().cp.release(store);
                            let _ = reg.delete(req.client, cap);
                        }
                        service::audit(reg, &req, id, r)
                    }
                    _ => -22,
                }
            })
            .unwrap();
        conn.reap().unwrap().unwrap().result
    }

    const CREATE: usize = 0;
    const RESTORE: usize = 1;
    const FORK: usize = 2;
    const DROP: usize = 3;

    fn audits(w: &World, who: AgentId, k: AuditKind) -> usize {
        w.reg.agent(who).unwrap().audit().count(k)
    }

    #[test]
    fn create_restore_fork_drop_are_capability_gated_and_audited() {
        let mut w = world();
        let (snap, vol, ro) = (w.dbg_snap.handle(), w.dbg_vol.handle(), w.dbg_ro.handle());
        // The rogue holds nothing.
        assert_eq!(call(&mut w, true, CREATE, &|m| m.u64("snap", snap).u64("pid", 3)), -13);
        assert_eq!(audits(&w, w.rogue, AuditKind::SnapDenied), 1);
        // A scope needs a volume capability that may snapshot.
        assert_eq!(call(&mut w, false, CREATE, &|m| m.u64("snap", snap).u64("pid", 3).str("scope", "/var")), -13);
        assert_eq!(
            call(&mut w, false, CREATE, &|m| m.u64("snap", snap).u64("pid", 3).u64("vol", ro).str("scope", "/var")),
            -13
        );
        assert_eq!(call(&mut w, false, CREATE, &|m| m.u64("snap", snap).u64("pid", 3).str("scope", "var")), -22);
        let h =
            call(&mut w, false, CREATE, &|m| m.u64("snap", snap).u64("pid", 3).u64("vol", vol).str("scope", "/var"));
        assert!(h > 0, "create -> {h}");
        assert_eq!(audits(&w, w.dbg, AuditKind::SnapCreated), 1);
        let cap = w.reg.resolve_handle(w.dbg, h as u64).unwrap();
        assert!(matches!(w.reg.lookup(w.dbg, cap, Rights::EXECUTE), Ok(Object::Checkpoint(_))));
        // Restoring a scoped checkpoint needs the volume rollback right too.
        assert_eq!(call(&mut w, false, RESTORE, &|m| m.u64("ckpt", h as u64)), -13);
        assert_eq!(call(&mut w, false, RESTORE, &|m| m.u64("ckpt", h as u64).u64("vol", ro)), -13);
        assert_eq!(call(&mut w, false, RESTORE, &|m| m.u64("ckpt", h as u64).u64("vol", vol)), 0);
        assert_eq!(audits(&w, w.dbg, AuditKind::SnapRestored), 1);
        assert_eq!(call(&mut w, false, FORK, &|m| m.u64("ckpt", h as u64)), 3);
        assert_eq!(audits(&w, w.dbg, AuditKind::SnapForked), 1);
        // The rogue cannot use the debugger's handle.
        assert_eq!(call(&mut w, true, FORK, &|m| m.u64("ckpt", h as u64)), -13);
        // A tampered image: EBADMSG, audited with the section.
        let id = match w.reg.lookup(w.dbg, cap, Rights::NONE) {
            Ok(Object::Checkpoint(id)) => id,
            _ => unreachable!(),
        };
        w.table.get_mut(id).unwrap().cp.pages[0].page[0] ^= 1;
        assert_eq!(call(&mut w, false, FORK, &|m| m.u64("ckpt", h as u64)), -74);
        let audit = w.reg.agent(w.dbg).unwrap().audit();
        let last = audit.iter().rfind(|e| e.kind() == AuditKind::SnapTampered).unwrap();
        assert_eq!(last.args(), (id, Section::Pages.code()));
        w.table.get_mut(id).unwrap().cp.pages[0].page[0] ^= 1;
        // Drop: the capability goes with it.
        assert_eq!(call(&mut w, false, DROP, &|m| m.u64("ckpt", h as u64)), 0);
        assert_eq!(call(&mut w, false, FORK, &|m| m.u64("ckpt", h as u64)), -13);
        assert!(w.table.is_empty());
        assert_eq!(w.store.live, 0);
    }

    #[test]
    fn revoking_the_service_capability_sweeps_checkpoints() {
        let mut w = world();
        let snap = w.dbg_snap.handle();
        for pid in 1..=3 {
            assert!(call(&mut w, false, CREATE, &|m| m.u64("snap", snap).u64("pid", pid)) > 0);
        }
        assert_eq!(w.table.len(), 3);
        assert!(w.table.sweep(&w.reg).is_empty());
        let n = w.reg.revoke(w.init, w.snap_orig).unwrap();
        assert_eq!(n, 4, "the debugger's copy and its three checkpoints");
        let dead = w.table.sweep(&w.reg);
        assert_eq!(dead.len(), 3);
        for e in dead {
            e.cp.release(&mut w.store);
        }
        assert_eq!((w.table.len(), w.store.live), (0, 0));
        assert_eq!(call(&mut w, false, CREATE, &|m| m.u64("snap", snap).u64("pid", 1)), -13);
    }
}
