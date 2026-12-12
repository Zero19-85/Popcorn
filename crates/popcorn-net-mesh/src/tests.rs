//! Host tests: the driver against the simulated device, the mesh end to end
//! over a simulated hub (lanes, sessions, blackholing, the filter hook) and
//! the `net.*` intents.

use std::sync::Arc;
use std::vec::Vec;

use popcorn_agent::{AgentId, Budget, Registry};
use popcorn_cap::Rights;
use popcorn_ring::{Backing, Cqe, Reaper, Rings, Sqe, Submitter, zeroed};

use crate::lane::{self, OP_RECYCLE, OP_SEND};
use crate::mesh::{Event, Mesh, Nic, StreamSpec};
use crate::policy::{Action, Direction, PolicyTable, RuleSpec};
use crate::proto::{self, Endpoint};
use crate::sim::{self, Behaviour, SimArea, SimDma, SimHandle, SimNet, SimRouter};
use crate::stream::{self, Auth, Header};
use crate::virtio_net::{self, Config, F_ACCESS_PLATFORM, F_MAC, F_VERSION_1, VirtioNet};
use crate::{Area, Dma, NetError, read_area, write_area};

type Drv = VirtioNet<SimNet, SimDma>;

fn up(b: Behaviour, router: &mut SimRouter) -> (Result<Drv, NetError>, SimHandle, SimDma) {
    let (dev, h, dma) = sim::device(b);
    let r = VirtioNet::init(dev, dma.clone(), router, Config::default()).map_err(|(e, _, _)| e);
    (r, h, dma)
}

mod driver {
    use super::*;

    #[test]
    fn bring_up_requires_access_platform_and_routes_msix() {
        let mut router = SimRouter::default();
        let (n, h, dma) = up(Behaviour::default(), &mut router);
        let n = n.unwrap();
        assert_eq!(n.features(), F_VERSION_1 | F_ACCESS_PLATFORM | F_MAC);
        assert_eq!(h.driver_features(), n.features());
        assert_eq!(n.mac(), Behaviour::default().mac);
        assert_eq!(n.msix_vectors(), [Some(0x40), Some(0x41)]);
        assert_eq!(router.routed, [0, 1]);
        assert_eq!(n.rx_capacity(), 64);
        // Two ring pages + 32 transmit pages (two buffers each).
        assert_eq!(dma.pages(), 2 + 32);
        let (_t, dma) = n.shutdown();
        assert_eq!(dma.pages(), 0);

        // A device that would bypass the IOMMU is refused and reset.
        let mut router = SimRouter::default();
        let b = Behaviour { features: F_VERSION_1 | F_MAC, ..Behaviour::default() };
        let (n, h, dma) = up(b, &mut router);
        assert!(matches!(n, Err(NetError::MissingFeature(_))));
        assert!(h.resets() >= 2);
        assert_eq!(dma.pages(), 0);
        let (n, _, _) = up(Behaviour { features: F_ACCESS_PLATFORM, ..Behaviour::default() }, &mut router);
        assert!(matches!(n, Err(NetError::MissingFeature("VIRTIO_F_VERSION_1"))));

        // No MAC offered: the fallback; no MSI-X: polling.
        let mut router = SimRouter { refuse: true, ..SimRouter::default() };
        let (n, _, _) =
            up(Behaviour { features: F_VERSION_1 | F_ACCESS_PLATFORM, ..Behaviour::default() }, &mut router);
        let n = n.unwrap();
        assert_eq!(n.mac(), Config::default().fallback_mac);
        assert_eq!(n.msix_vectors(), [None, None]);
    }

    #[test]
    fn frames_cross_the_hub_into_posted_buffers() {
        let mut router = SimRouter::default();
        let (a, ha, mut dma_a) = up(Behaviour::default(), &mut router);
        let (b, hb, _) = up(Behaviour { mac: [2, 0, 0, 0, 0, 2], ..Behaviour::default() }, &mut router);
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        let area = dma_a.alloc_area(2).unwrap();
        let iova = a.dma_mut().map_area(&area, true).unwrap();
        assert_eq!(a.post_rx(iova, 100, 0), Err(NetError::Invalid), "too small for a full frame");
        for slot in 0..4u64 {
            a.post_rx(iova + slot * 2048, 2048, slot).unwrap();
        }
        assert_eq!(a.rx_posted(), 4);
        let src = Endpoint::new([10, 0, 0, 2], 9);
        let dst = Endpoint::new([10, 0, 0, 1], 9);
        for i in 0..200u16 {
            // Far more frames than transmit buffers: completions reclaim them.
            let f = proto::build_udp(b.mac(), a.mac(), src, dst, i, &i.to_le_bytes()).unwrap();
            b.send(&f).unwrap();
            if i < 3 {
                assert_eq!(sim::pump(&[ha.clone(), hb.clone()]), 1);
            } else {
                sim::pump(&[ha.clone(), hb.clone()]);
            }
        }
        assert_eq!(b.stats().tx_frames, 200);
        let got = a.poll_rx();
        assert_eq!(got.len(), 4, "only the posted buffers were filled");
        for (k, d) in got.iter().enumerate() {
            assert_eq!(d.token, k as u64);
            let mut f = std::vec![0u8; d.len];
            assert!(read_area(area.words(), k * 2048 + virtio_net::HDR_LEN, &mut f));
            assert_eq!(f, hb.wire()[k], "the device wrote the frame where the client reads it");
        }
        assert!(ha.interrupts() >= 4, "receive completions raised MSI-X");
        // A buffer at an IOVA nothing is mapped at: the IOMMU model blocks the
        // device's write, the completion is a runt (reported with length 0).
        a.post_rx(0x7000_0000, 2048, 99).unwrap();
        ha.inject(hb.wire()[0].clone());
        assert_eq!(a.poll_rx(), [crate::virtio_net::RxDone { token: 99, len: 0 }]);
        assert!(dma_a.faults() > 0);
        assert_eq!(a.stats().bad, 1);
        assert_eq!(b.send(&[0; 10]), Err(NetError::TooLarge));
        assert_eq!(b.send(&[0; 1515]), Err(NetError::TooLarge));
        let (_t, mut dma) = a.shutdown();
        assert!(dma.unmap_area(iova, 2));
        assert_eq!((dma.pages(), dma.mapped()), (0, 0));
    }
}

/// The filter hook stand-in: drops events whose payload mentions `hook-drop`.
fn hook(event: &[u8]) -> bool {
    !event.get(16..).is_some_and(|p| p.windows(9).any(|w| w == b"hook-drop"))
}

struct World {
    reg: Registry,
    rings: Rings,
    svc: AgentId,
    client: AgentId,
    mesh: Mesh<Drv>,
    hub: Vec<SimHandle>,
    dmas: Vec<SimDma>,
    tsc: u64,
    ctr: u64,
    events: Vec<Event>,
}

const IP: [[u8; 4]; 2] = [[10, 77, 0, 1], [10, 77, 0, 2]];

fn world() -> World {
    let mut reg = Registry::new();
    let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
    let auth = reg.agent(init).unwrap().self_cap();
    let (svc, _) = reg.spawn(init, auth, "net", Budget::ZERO, Rights::READ).unwrap();
    let (client, _) = reg.spawn(init, auth, "streamer", Budget::ZERO, Rights::READ).unwrap();
    let mut nics = Vec::new();
    let mut hub = Vec::new();
    let mut dmas = Vec::new();
    for (i, ip) in IP.iter().enumerate() {
        let mut router = SimRouter::default();
        let b = Behaviour { mac: [2, 0x50, 0x43, 0, 0, i as u8 + 1], ..Behaviour::default() };
        let (n, h, dma) = up(b, &mut router);
        nics.push(Nic::new(n.unwrap(), *ip).unwrap());
        hub.push(h);
        dmas.push(dma);
    }
    let mesh = Mesh::new(nics, PolicyTable::with_defaults());
    World { reg, rings: Rings::new(), svc, client, mesh, hub, dmas, tsc: 1_000_000, ctr: 0, events: Vec::new() }
}

struct Lane {
    sub: Submitter,
    reap: Reaper,
    tx: SimArea,
    rx: Option<SimArea>,
}

impl World {
    fn rng(&mut self) -> impl FnMut(&mut [u8]) + use<> {
        self.ctr += 1000;
        let mut c = self.ctr;
        move |b: &mut [u8]| {
            for chunk in b.chunks_mut(32) {
                c += 1;
                let d = popcorn_crypto::blake3::hash(&c.to_le_bytes());
                chunk.copy_from_slice(&d.0[..chunk.len()]);
            }
        }
    }

    fn open(&mut self, id: u64, spec: StreamSpec) -> Result<Lane, NetError> {
        let backing: Arc<dyn Backing> = Arc::new(zeroed(lane::ring_config().words()));
        let (_, cap) = self.rings.create(&mut self.reg, self.svc, lane::ring_config(), backing).unwrap();
        let server = self.rings.server(&mut self.reg, self.svc, cap).unwrap();
        let sub = self.rings.submitter(&mut self.reg, self.svc, cap).unwrap();
        let reap = self.rings.reaper(&mut self.reg, self.svc, cap).unwrap();
        let tx = SimArea::new(lane::TX_PAGES);
        let mut rng = self.rng();
        self.tsc += 10;
        self.mesh.open(id, self.client, spec, tx.clone(), server, &mut rng, self.tsc)?;
        let rx = self.mesh.areas(id).unwrap().1;
        Ok(Lane { sub, reap, tx, rx })
    }

    /// One round: collect, the hook, settle, then the wire.
    fn round(&mut self) -> usize {
        self.tsc += 1000;
        let mut rng = self.rng();
        let (pending, events) = self.mesh.collect(self.tsc, &mut rng);
        self.events.extend(events);
        let n = pending.len();
        for p in pending {
            let pass = hook(p.event());
            if let Some(e) = self.mesh.settle(p, pass) {
                self.events.push(e);
            }
        }
        sim::pump(&self.hub);
        n
    }

    fn rounds(&mut self, n: usize) {
        for _ in 0..n {
            self.round();
        }
    }

    fn take_events(&mut self) -> Vec<Event> {
        core::mem::take(&mut self.events)
    }
}

fn send(l: &mut Lane, slot: u64, kind: u8, payload: &[u8], user_data: u64) {
    assert!(write_area(l.tx.words(), slot as usize * lane::SLOT, payload));
    let sqe = Sqe { opcode: OP_SEND, flags: u16::from(kind), len: payload.len() as u32, user_data, addr: slot, arg: 0 };
    l.sub.submit(&sqe).unwrap();
}

fn reap_all(l: &mut Lane) -> Vec<Cqe> {
    let mut v = Vec::new();
    while let Some(c) = l.reap.reap().unwrap() {
        v.push(c);
    }
    v
}

fn spec(nic: usize, local: u16, remote: Endpoint, auth: Auth, receive: bool) -> StreamSpec {
    StreamSpec { nic, local_port: local, remote, auth, receive }
}

const PSK: [u8; 32] = [0x5a; 32];

/// Streams A (nic 0, initiator) and B (nic 1, responder), established.
fn pair(w: &mut World) -> (Lane, Lane) {
    let b = w.open(2, spec(1, 6001, Endpoint::new(IP[0], 6000), Auth::Respond(Some(PSK)), true)).unwrap();
    let a = w.open(1, spec(0, 6000, Endpoint::new(IP[1], 6001), Auth::Initiate(Some(PSK)), true)).unwrap();
    for _ in 0..6 {
        w.round();
        if w.mesh.stream_info(1).unwrap().keyed && w.mesh.stream_info(2).unwrap().keyed {
            break;
        }
    }
    assert!(w.mesh.stream_info(1).unwrap().keyed && w.mesh.stream_info(2).unwrap().keyed, "handshake completed");
    (a, b)
}

mod mesh {
    use super::*;

    #[test]
    fn authenticated_zero_copy_streaming_over_lanes() {
        let mut w = world();
        let (mut a, mut b) = pair(&mut w);
        let wire0 = w.hub[0].wire().len();
        for i in 0..10u64 {
            send(&mut a, i, stream::KIND_VIDEO, format!("frame-{i:04}-payload").as_bytes(), 100 + i);
        }
        w.rounds(3);
        let sent = reap_all(&mut a);
        assert_eq!(sent.len(), 10);
        let mut seqs: Vec<i64> = sent.iter().map(|c| c.result).collect();
        assert!(seqs.iter().all(|&s| s >= 0), "{sent:?}");
        seqs.dedup();
        assert_eq!(seqs.len(), 10);
        // Ciphertext on the wire.
        let wire = w.hub[0].wire();
        assert_eq!(wire.len(), wire0 + 10);
        assert!(!wire.iter().any(|f| f.windows(6).any(|x| x == b"frame-")));
        // Received in place, decrypted, TSC-stamped, in order.
        let got = reap_all(&mut b);
        assert_eq!(got.len(), 10);
        let rx = b.rx.clone().unwrap();
        let (mut last_seq, mut last_tsc) = (None, 0);
        let mut slots = Vec::new();
        for (i, c) in got.iter().enumerate() {
            let (slot, kind, len) = lane::parse_recv(c).unwrap();
            assert_eq!(kind, stream::KIND_VIDEO);
            let mut p = std::vec![0u8; len];
            assert!(read_area(rx.words(), slot * lane::SLOT + lane::RX_PAYLOAD, &mut p));
            assert_eq!(p, format!("frame-{i:04}-payload").as_bytes());
            let mut h = [0u8; stream::HEADER];
            assert!(read_area(rx.words(), slot * lane::SLOT + lane::RX_HEADER, &mut h));
            let h = Header::decode(&h).unwrap();
            assert_eq!(h.flags, stream::FLAG_ENCRYPTED | stream::FLAG_KEYED);
            assert!(last_seq.is_none_or(|s| h.seq > s) && h.tsc >= last_tsc);
            (last_seq, last_tsc) = (Some(h.seq), h.tsc);
            slots.push(slot);
        }
        let info = w.mesh.stream_info(2).unwrap();
        assert_eq!(info.stats.received, 10);
        assert!(info.stats.latency_max >= info.stats.latency_min);
        assert_eq!(w.mesh.nic_info(1).unwrap().held, 10);
        // Recycle the slots: posted again.
        for s in slots {
            b.sub.submit(&Sqe { opcode: OP_RECYCLE, addr: s as u64, ..Sqe::default() }).unwrap();
        }
        w.round();
        let n1 = w.mesh.nic_info(1).unwrap();
        assert_eq!((n1.held, n1.posted), (0, lane::RX_SLOTS));
        // A slot not held is refused.
        b.sub.submit(&Sqe { opcode: OP_RECYCLE, addr: 3, user_data: 9, ..Sqe::default() }).unwrap();
        w.round();
        assert_eq!(reap_all(&mut b), [Cqe { user_data: 9, result: -lane::EINVAL }]);
        // The other direction (input events).
        send(&mut b, 0, stream::KIND_INPUT, b"key-down W", 1);
        w.rounds(2);
        assert_eq!(reap_all(&mut b).len(), 1);
        let got = reap_all(&mut a);
        let (slot, kind, len) = lane::parse_recv(&got[0]).unwrap();
        let mut p = std::vec![0u8; len];
        read_area(a.rx.as_ref().unwrap().words(), slot * lane::SLOT + lane::RX_PAYLOAD, &mut p);
        assert_eq!((kind, p.as_slice()), (stream::KIND_INPUT, &b"key-down W"[..]));
        assert!(w.take_events().is_empty());
    }

    #[test]
    fn telemetry_is_blackholed_in_both_directions_and_audited() {
        let mut w = world();
        let (mut a, mut b) = pair(&mut w);
        let wire0 = w.hub[0].wire().len();
        // Outbound pattern (built-in rule 4) and the filter hook.
        send(&mut a, 0, stream::KIND_DATA, b"{\"event\":\"telemetry\",\"hw\":\"...\"}", 1);
        send(&mut a, 1, stream::KIND_DATA, b"please hook-drop me", 2);
        send(&mut a, 2, stream::KIND_DATA, b"fine", 3);
        w.rounds(2);
        let r = reap_all(&mut a);
        assert_eq!(
            r.iter().map(|c| (c.user_data, c.result < 0)).collect::<Vec<_>>(),
            [(1, true), (2, true), (3, false)]
        );
        assert_eq!(r[0].result, -lane::EPERM);
        assert_eq!(w.hub[0].wire().len(), wire0 + 1, "blocked frames never reached the device");
        let ev = w.take_events();
        let remote = Endpoint::new(IP[1], 6001);
        assert_eq!(
            ev,
            [
                Event::Blocked { owner: Some(w.client), stream: 1, dir: Direction::Out, rule: Some(4), remote },
                Event::Blocked { owner: Some(w.client), stream: 1, dir: Direction::Out, rule: None, remote },
            ]
        );
        assert_eq!(reap_all(&mut b).len(), 1, "only the allowed frame arrived");
        // A stream to an OTLP collector: every frame blackholed (rule 1).
        let mut c = w.open(3, spec(0, 7000, Endpoint::new(IP[1], 4317), Auth::None, false)).unwrap();
        send(&mut c, 0, stream::KIND_DATA, b"spans", 7);
        w.rounds(1);
        assert_eq!(reap_all(&mut c), [Cqe { user_data: 7, result: -lane::EPERM }]);
        assert!(matches!(w.take_events()[..], [Event::Blocked { rule: Some(1), stream: 3, .. }]));
        // An authorized collector is opened in front of the blackhole.
        let allow = RuleSpec {
            dir: Direction::Out,
            remote: IP[1],
            prefix: 32,
            ports: (4317, 4317),
            proto: 17,
            pattern: Vec::new(),
            action: Action::Allow,
        };
        w.mesh.policy.add(allow, true).unwrap();
        send(&mut c, 1, stream::KIND_DATA, b"spans", 8);
        w.rounds(1);
        assert!(reap_all(&mut c)[0].result >= 0);
        // Inbound: a rule blocks a beacon pattern arriving at nic 0.
        let beacon = RuleSpec {
            dir: Direction::In,
            remote: [0; 4],
            prefix: 0,
            ports: (0, u16::MAX),
            proto: 0,
            pattern: b"covert-beacon".to_vec(),
            action: Action::Block,
        };
        let id = w.mesh.policy.add(beacon, false).unwrap();
        send(&mut b, 0, stream::KIND_DATA, b"..covert-beacon..", 4);
        w.rounds(2);
        assert!(reap_all(&mut b)[0].result >= 0, "allowed out of nic 1");
        assert!(reap_all(&mut a).is_empty(), "never delivered to A");
        let ev = w.take_events();
        assert_eq!(
            ev,
            [Event::Blocked {
                owner: Some(w.client),
                stream: 1,
                dir: Direction::In,
                rule: Some(id),
                remote: Endpoint::new(IP[1], 6001)
            }]
        );
        assert_eq!(w.mesh.stream_info(1).unwrap().stats.blocked_in, 1);
        // The slot was scrubbed before it went back to the device.
        let rx = a.rx.clone().unwrap();
        let mut all = std::vec![0u8; lane::RX_PAGES * 4096];
        read_area(rx.words(), 0, &mut all);
        assert!(!all.windows(13).any(|x| x == b"covert-beacon"));
        assert_eq!(w.mesh.nic_info(0).unwrap().posted, lane::RX_SLOTS);
    }

    #[test]
    fn replays_and_forgeries_are_rejected() {
        let mut w = world();
        let (mut a, mut b) = pair(&mut w);
        send(&mut b, 0, stream::KIND_VIDEO, b"genuine", 1);
        w.rounds(2);
        assert_eq!(reap_all(&mut a).len(), 1);
        // Replay the genuine frame from the wire.
        let genuine = w.hub[1].wire().last().unwrap().clone();
        w.hub[0].inject(genuine.clone());
        // Forge one: flip a ciphertext bit (the UDP checksum fixed up by rebuilding).
        let Some(proto::Parsed::Udp(u)) = Some(proto::parse(&genuine)) else { panic!() };
        let mut body = genuine[u.payload..u.payload + u.len].to_vec();
        body[stream::HEADER] ^= 1;
        body[16] = body[16].wrapping_add(1); // a fresh sequence number
        let forged = proto::build_udp(u.src_mac, u.dst_mac, u.src, u.dst, 1, &body).unwrap();
        w.hub[0].inject(forged);
        // A frame from the wrong port is not this stream's.
        let stray = proto::build_udp(u.src_mac, u.dst_mac, Endpoint::new(IP[1], 9999), u.dst, 2, &body).unwrap();
        w.hub[0].inject(stray);
        w.rounds(1);
        assert!(reap_all(&mut a).is_empty());
        let ev = w.take_events();
        assert_eq!(
            ev,
            [
                Event::Rejected { owner: w.client, stream: 1, error: stream::StreamError::Replay },
                Event::Rejected { owner: w.client, stream: 1, error: stream::StreamError::BadTag },
            ]
        );
        assert_eq!(w.mesh.nic_info(0).unwrap().stats.unclaimed, 1);
        assert_eq!(w.mesh.stream_info(1).unwrap().stats.rejected, 2);
        // Mismatched pre-shared keys never establish.
        let mut w = world();
        w.open(2, spec(1, 6001, Endpoint::new(IP[0], 6000), Auth::Respond(Some([1; 32])), true)).unwrap();
        let mut x = w.open(1, spec(0, 6000, Endpoint::new(IP[1], 6001), Auth::Initiate(Some([2; 32])), true)).unwrap();
        w.rounds(4);
        w.mesh.retransmit(w.tsc);
        w.rounds(2);
        assert!(!w.mesh.stream_info(1).unwrap().established && !w.mesh.stream_info(2).unwrap().established);
        assert!(
            w.take_events()
                .iter()
                .all(|e| matches!(e, Event::Rejected { stream: 2, error: stream::StreamError::BadTag, .. }))
        );
        send(&mut x, 0, stream::KIND_VIDEO, b"too early", 5);
        w.rounds(1);
        assert_eq!(reap_all(&mut x), [Cqe { user_data: 5, result: -lane::EAGAIN }]);
    }

    #[test]
    fn closing_returns_every_slot_and_shutdown_releases_all_memory() {
        let mut w = world();
        let (mut a, mut b) = pair(&mut w);
        for i in 0..5 {
            send(&mut a, i, stream::KIND_VIDEO, b"held by the client", i);
        }
        w.rounds(2);
        assert_eq!(reap_all(&mut b).len(), 5);
        assert_eq!(w.mesh.nic_info(1).unwrap().held, 5);
        // Busy: a second receiver on nic 1, or the same port.
        assert_eq!(w.open(9, spec(1, 6005, Endpoint::new(IP[0], 1), Auth::None, true)).err(), Some(NetError::Busy));
        assert_eq!(w.open(9, spec(1, 6001, Endpoint::new(IP[0], 1), Auth::None, false)).err(), Some(NetError::Busy));
        assert_eq!(w.open(9, spec(5, 1, Endpoint::new(IP[0], 1), Auth::None, false)).err(), Some(NetError::NotFound));
        assert_eq!(
            w.open(9, spec(0, 1, Endpoint::new(IP[0], 1), Auth::Initiate(None), false)).err(),
            Some(NetError::Invalid)
        );
        let (server, tx, stats) = w.mesh.close(2).unwrap();
        assert!(server.is_some() && stats.received == 5);
        drop((server, tx));
        let n1 = w.mesh.nic_info(1).unwrap();
        assert_eq!((n1.held, n1.posted, n1.receiver), (0, lane::RX_SLOTS, None));
        // Frames for the closed stream are dropped, not delivered.
        send(&mut a, 0, stream::KIND_VIDEO, b"nobody listens", 50);
        w.rounds(2);
        assert_eq!(w.mesh.nic_info(1).unwrap().stats.unclaimed, 1);
        assert!(w.mesh.close(1).is_some());
        assert_eq!(w.mesh.streams(), 0);
        // A revoked lane is reported.
        let mut w2 = world();
        let backing: Arc<dyn Backing> = Arc::new(zeroed(lane::ring_config().words()));
        let (_, cap) = w2.rings.create(&mut w2.reg, w2.svc, lane::ring_config(), backing).unwrap();
        let server = w2.rings.server(&mut w2.reg, w2.svc, cap).unwrap();
        let mut rng = w2.rng();
        w2.mesh
            .open(
                4,
                w2.client,
                spec(0, 1, Endpoint::new(IP[1], 2), Auth::None, false),
                SimArea::new(16),
                server,
                &mut rng,
                1,
            )
            .unwrap();
        w2.rings.destroy(&mut w2.reg, w2.svc, cap).unwrap();
        w2.round();
        assert_eq!(w2.take_events(), [Event::LaneLost { stream: 4 }]);
        // Shutdown: devices reset, every page and mapping gone.
        let dmas = w.dmas.clone();
        let rx_areas: Vec<SimArea> = (0..2).map(|i| w.mesh.nic(i).unwrap().area().clone()).collect();
        drop((a, b));
        for d in w.mesh.shutdown() {
            drop(d.shutdown());
        }
        for d in &dmas {
            assert_eq!((d.pages(), d.mapped()), (0, 0));
        }
        assert!(rx_areas.iter().all(|r| r.handles() == 1), "the domain dropped its handles");
    }
}

mod service {
    use super::*;
    use crate::service::{self, Entry, Grant, Request, Table};
    use popcorn_agent::{AuditKind, Object, Resource};
    use popcorn_bus::{Bus, Connection, Inbound, MessageWriter};
    use popcorn_cap::CapId;

    struct Svc {
        reg: Registry,
        bus: Bus,
        init: AgentId,
        user: AgentId,
        rogue: AgentId,
        net_orig: CapId,
        net: CapId,
        net_ro: CapId,
        policy: CapId,
        conns: Vec<(Connection, Inbound)>,
        rogue_conns: Vec<(Connection, Inbound)>,
        table: Table,
        rules: PolicyTable,
    }

    fn svc() -> Svc {
        let mut reg = Registry::new();
        let mut bus = Bus::new();
        let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
        let auth = reg.agent(init).unwrap().self_cap();
        let (user, to_user) = reg.spawn(init, auth, "streamer", Budget::new(0, 0, 0, 0), Rights::READ).unwrap();
        let (rogue, to_rogue) = reg.spawn(init, auth, "rogue", Budget::ZERO, Rights::READ).unwrap();
        reg.transfer(init, to_user, Resource::MemoryBytes, 1 << 20).unwrap();
        let net_orig = reg.grant_original(init, Object::Net(1), Rights::ALL).unwrap();
        let pol_orig = reg.grant_original(init, Object::NetPolicy(1), Rights::ALL).unwrap();
        let net = reg.delegate(init, net_orig, to_user, Rights::READ | Rights::WRITE | Rights::EXECUTE).unwrap();
        let net_ro = reg.delegate(init, net_orig, to_user, Rights::READ).unwrap();
        let policy = reg.delegate(init, pol_orig, to_user, Rights::READ | Rights::WRITE).unwrap();
        let root = bus.create_root(&mut reg, init).unwrap();
        let ns = bus.create_namespace(&mut reg, init, root, "net").unwrap();
        let intents: Vec<CapId> =
            service::schemas().into_iter().map(|s| bus.register(&mut reg, init, ns, s).unwrap().1).collect();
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
        let conns_u = conns(&mut reg, &mut bus, user, to_user);
        let conns_r = conns(&mut reg, &mut bus, rogue, to_rogue);
        Svc {
            reg,
            bus,
            init,
            user,
            rogue,
            net_orig,
            net,
            net_ro,
            policy,
            conns: conns_u,
            rogue_conns: conns_r,
            table: Table::default(),
            rules: PolicyTable::with_defaults(),
        }
    }

    const STATUS: usize = 0;
    const POLICY: usize = 1;
    const STREAM: usize = 2;
    const LANE_BYTES: u64 = 4096 * 20;

    /// A stand-in for the kernel (no data plane: the mesh tests cover it).
    fn call(s: &mut Svc, rogue: bool, k: usize, build: &dyn Fn(MessageWriter<'_>) -> MessageWriter<'_>) -> i64 {
        let (conn, inbound) = if rogue { &mut s.rogue_conns[k] } else { &mut s.conns[k] };
        let n = build(conn.writer(0)).finish().unwrap();
        s.bus.invoke(&mut s.reg, conn, 0, n, 5).unwrap();
        let (reg, table, rules) = (&mut s.reg, &mut s.table, &mut s.rules);
        inbound
            .serve(1, |d| {
                let req = match service::decode(d) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                let grant = match service::authorize(reg, &req) {
                    Ok(g) => g,
                    Err(e) => return e,
                };
                match (req, grant) {
                    (Request::Status { lane: false, .. }, Grant::Net(_)) => service::net_status(2, table.len(), 7),
                    (Request::Status { lane: false, .. }, Grant::Policy(_)) => rules.rules().len() as i64,
                    (Request::Status { lane, .. }, Grant::Stream { id, .. }) => match table.get(id) {
                        Some(e) if lane => e.lane.handle() as i64,
                        Some(_) => service::stream_status(true, true, 0),
                        None => -service::ENOENT,
                    },
                    (Request::AddRule { client, spec, first, .. }, Grant::Policy(_)) => match rules.add(spec, first) {
                        Ok(id) => {
                            service::audit_policy(reg, client, id, 0);
                            i64::from(id)
                        }
                        Err(_) => service::denied(reg, client, 0, service::EINVAL),
                    },
                    (Request::RemoveRule { client, rule, .. }, Grant::Policy(_)) => match rules.remove(rule) {
                        Ok(()) => {
                            service::audit_policy(reg, client, rule, 1);
                            0
                        }
                        Err(_) => service::denied(reg, client, 0, service::ENOENT),
                    },
                    (Request::Open { client, spec, .. }, Grant::Net(parent)) => {
                        if let Err(e) = service::charge(reg, client, LANE_BYTES) {
                            return e;
                        }
                        let id = table.next_id();
                        match service::finish_open(reg, client, parent, id, 100 + id, spec.auth != Auth::None) {
                            Ok((cap, lane)) => {
                                let ring = (100 + id, cap);
                                table.insert(id, Entry { owner: client, cap, lane, ring, charged: LANE_BYTES });
                                cap.handle() as i64
                            }
                            Err(e) => {
                                let _ = reg.refund(client, Resource::MemoryBytes, LANE_BYTES);
                                e
                            }
                        }
                    }
                    (Request::Close { client, .. }, Grant::Stream { id, cap }) => {
                        let Some(e) = table.remove(id) else { return -service::ENOENT };
                        let _ = reg.refund(e.owner, Resource::MemoryBytes, e.charged);
                        let _ = reg.delete(client, cap);
                        service::audit_close(reg, client, id, 0);
                        0
                    }
                    _ => -service::EINVAL,
                }
            })
            .unwrap();
        conn.reap().unwrap().unwrap().result
    }

    fn audits(s: &Svc, who: AgentId, k: AuditKind) -> usize {
        s.reg.agent(who).unwrap().audit().count(k)
    }

    fn add(m: MessageWriter<'_>, net: u64) -> MessageWriter<'_> {
        m.u64("net", net)
            .u64("op", 0)
            .bool("first", true)
            .u64("dir", 0)
            .u64("remote", 0x0a00_0000)
            .u64("prefix", 8)
            .u64("port_lo", 4317)
            .u64("port_hi", 4317)
            .u64("proto", 17)
            .u64("action", 0)
    }

    fn open(s: &mut Svc, net: u64, auth: u64, psk: Option<[u8; 32]>) -> i64 {
        call(s, false, STREAM, &|m| {
            let m = m
                .u64("net", net)
                .u64("op", 0)
                .u64("nic", 0)
                .u64("local_port", 6000)
                .u64("remote_ip", 0x0a4d_0002)
                .u64("remote_port", 6001)
                .u64("auth", auth);
            let m = match psk {
                Some(k) => m.bytes("psk", &k),
                None => m,
            };
            m.bool("receive", true)
        })
    }

    #[test]
    fn intents_are_capability_gated_and_audited() {
        let mut s = svc();
        let (net, net_ro, policy) = (s.net.handle(), s.net_ro.handle(), s.policy.handle());
        // The rogue holds nothing.
        assert_eq!(call(&mut s, true, STATUS, &|m| m.u64("net", net)), -13);
        assert_eq!(audits(&s, s.rogue, AuditKind::NetDenied), 1);
        // Status.
        assert_eq!(call(&mut s, false, STATUS, &|m| m.u64("net", net_ro)), 2 << 48 | 7);
        assert_eq!(call(&mut s, false, STATUS, &|m| m.u64("net", policy)), 5);
        // Policy edits need WRITE on the policy object (Net WRITE is not enough).
        assert_eq!(call(&mut s, false, POLICY, &|m| add(m, net)), -13);
        let id = call(&mut s, false, POLICY, &|m| add(m, policy));
        assert_eq!(id, 6);
        assert_eq!(s.rules.rules()[0].id, 6);
        assert_eq!(audits(&s, s.user, AuditKind::NetPolicy), 1);
        assert_eq!(call(&mut s, false, POLICY, &|m| m.u64("net", policy).u64("op", 1).u64("rule", 1)), -2, "built in");
        assert_eq!(call(&mut s, false, POLICY, &|m| m.u64("net", policy).u64("op", 1).u64("rule", 6)), 0);
        assert_eq!(call(&mut s, false, POLICY, &|m| m.u64("net", policy).u64("op", 0).u64("dir", 7)), -22);
        // Opening needs READ | WRITE | EXECUTE on the Net object.
        assert_eq!(open(&mut s, net_ro, 0, None), -13);
        assert_eq!(open(&mut s, net, 0, Some([0; 32])), -22, "a PSK without a handshake");
        let h = open(&mut s, net, 1, Some(PSK));
        assert!(h > 0);
        assert_eq!(audits(&s, s.user, AuditKind::StreamOpened), 1);
        let lane = call(&mut s, false, STATUS, &|m| m.u64("net", h as u64).bool("lane", true));
        let lane_cap = s.reg.resolve_handle(s.user, lane as u64).unwrap();
        assert_eq!(s.reg.lookup(s.user, lane_cap, Rights::READ | Rights::WRITE), Ok(Object::Ring(101)));
        assert!(s.reg.lookup(s.user, lane_cap, Rights::EXECUTE).is_err(), "the client cannot serve its own lane");
        assert_eq!(call(&mut s, false, STATUS, &|m| m.u64("net", h as u64)), 3);
        // Budget charged; close refunds and deletes the capabilities.
        let used = |s: &Svc| s.reg.agent(s.user).unwrap().budget().used(Resource::MemoryBytes);
        assert_eq!(used(&s), LANE_BYTES);
        assert_eq!(call(&mut s, false, STREAM, &|m| m.u64("net", 0).u64("op", 1).u64("stream", h as u64)), 0);
        assert_eq!(used(&s), 0);
        assert!(s.reg.lookup(s.user, lane_cap, Rights::NONE).is_err());
        assert_eq!(audits(&s, s.user, AuditKind::StreamClosed), 1);
        // Revoking the Net capability sweeps every stream opened through it.
        let h2 = open(&mut s, net, 0, None);
        assert!(h2 > 0);
        assert_eq!(s.table.sweep(&s.reg).len(), 0);
        s.reg.revoke(s.init, s.net_orig).unwrap();
        let dead = s.table.sweep(&s.reg);
        assert_eq!(dead.len(), 1);
        assert_eq!(open(&mut s, net, 0, None), -13);
    }
}
