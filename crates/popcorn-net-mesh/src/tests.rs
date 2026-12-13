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
        let (server, tx, stats, _) = w.mesh.close(2).unwrap();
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

/// Raw lanes: whole Ethernet frames for a user-space TCP/IP stack.
mod raw {
    use super::*;

    fn mac(nic: usize) -> [u8; 6] {
        [2, 0x50, 0x43, 0, 0, nic as u8 + 1]
    }

    impl World {
        fn open_raw(&mut self, id: u64, nic: usize) -> Result<Lane, NetError> {
            let backing: Arc<dyn Backing> = Arc::new(zeroed(lane::ring_config().words()));
            let (_, cap) = self.rings.create(&mut self.reg, self.svc, lane::ring_config(), backing).unwrap();
            let server = self.rings.server(&mut self.reg, self.svc, cap).unwrap();
            let sub = self.rings.submitter(&mut self.reg, self.svc, cap).unwrap();
            let reap = self.rings.reaper(&mut self.reg, self.svc, cap).unwrap();
            let tx = SimArea::new(lane::TX_PAGES);
            self.mesh.open_raw(id, self.client, nic, tx.clone(), SimArea::new(lane::RX_PAGES), server)?;
            let rx = self.mesh.areas(id).unwrap().1;
            Ok(Lane { sub, reap, tx, rx })
        }
    }

    fn send_raw(l: &mut Lane, slot: u64, frame: &[u8], user_data: u64) {
        assert!(write_area(l.tx.words(), slot as usize * lane::SLOT, frame));
        let sqe = Sqe { opcode: OP_SEND, flags: 0, len: frame.len() as u32, user_data, addr: slot, arg: 0 };
        l.sub.submit(&sqe).unwrap();
    }

    /// Received frames (copied out of the lane's own area, slots recycled)
    /// and the other completions.
    fn take(l: &mut Lane) -> (Vec<Vec<u8>>, Vec<Cqe>) {
        let (mut frames, mut other) = (Vec::new(), Vec::new());
        for c in reap_all(l) {
            match lane::parse_recv(&c) {
                Some((slot, kind, len)) => {
                    assert_eq!(kind, 0, "raw completions carry no kind");
                    let mut f = vec![0u8; len];
                    assert!(read_area(l.rx.as_ref().unwrap().words(), slot * lane::SLOT + lane::RX_FRAME, &mut f));
                    frames.push(f);
                    let rec = Sqe { opcode: OP_RECYCLE, flags: 0, len: 0, user_data: 0, addr: slot as u64, arg: 0 };
                    l.sub.submit(&rec).unwrap();
                }
                None => other.push(c),
            }
        }
        (frames, other)
    }

    fn arp(
        op: u16,
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        sender: [u8; 4],
        target_mac: [u8; 6],
        target: [u8; 4],
    ) -> Vec<u8> {
        let mut f = dst_mac.to_vec();
        f.extend_from_slice(&src_mac);
        f.extend_from_slice(&proto::ETHERTYPE_ARP.to_be_bytes());
        f.extend_from_slice(&[0, 1, 8, 0, 6, 4]);
        f.extend_from_slice(&op.to_be_bytes());
        f.extend_from_slice(&src_mac);
        f.extend_from_slice(&sender);
        f.extend_from_slice(&target_mac);
        f.extend_from_slice(&target);
        f
    }

    /// A TCP segment (`flags`, `payload`) as a user-space stack builds it.
    fn tcp(src_mac: [u8; 6], dst_mac: [u8; 6], src: Endpoint, dst: Endpoint, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut f =
            proto::build_udp(src_mac, dst_mac, src, dst, 9, &[]).unwrap()[..proto::ETH_LEN + proto::IP_LEN].to_vec();
        let ip_len = (proto::IP_LEN + 20 + payload.len()) as u16;
        f[proto::ETH_LEN + 2..proto::ETH_LEN + 4].copy_from_slice(&ip_len.to_be_bytes());
        f[proto::ETH_LEN + 9] = proto::PROTO_TCP;
        f[proto::ETH_LEN + 10..proto::ETH_LEN + 12].copy_from_slice(&[0, 0]);
        let c = proto::checksum(0, &f[proto::ETH_LEN..proto::ETH_LEN + proto::IP_LEN]);
        f[proto::ETH_LEN + 10..proto::ETH_LEN + 12].copy_from_slice(&c.to_be_bytes());
        let mut seg = [0u8; 20];
        seg[0..2].copy_from_slice(&src.port.to_be_bytes());
        seg[2..4].copy_from_slice(&dst.port.to_be_bytes());
        seg[4..8].copy_from_slice(&1000u32.to_be_bytes());
        seg[12] = 5 << 4;
        seg[13] = flags;
        seg[14..16].copy_from_slice(&8192u16.to_be_bytes());
        f.extend_from_slice(&seg);
        f.extend_from_slice(payload);
        f
    }

    const A_IP: [u8; 4] = [10, 0, 2, 15];
    const B_IP: [u8; 4] = [10, 0, 2, 2];

    #[test]
    fn raw_lanes_carry_arp_udp_and_tcp_between_two_nics() {
        let mut w = world();
        let mut a = w.open_raw(1, 0).unwrap();
        let mut b = w.open_raw(2, 1).unwrap();
        assert!(w.mesh.stream_info(1).unwrap().raw && w.mesh.nic_info(0).unwrap().raw == Some(1));
        // ARP: a broadcast request from A, B answers unicast.
        let who_has = arp(1, mac(0), proto::BROADCAST, A_IP, [0; 6], B_IP);
        send_raw(&mut a, 0, &who_has, 10);
        w.rounds(2);
        let (got, _) = take(&mut b);
        assert_eq!(got, core::slice::from_ref(&who_has), "the request arrived byte for byte");
        let is_at = arp(2, mac(1), mac(0), B_IP, mac(0), A_IP);
        send_raw(&mut b, 0, &is_at, 20);
        w.rounds(2);
        let (got, done) = take(&mut a);
        assert_eq!(got, [is_at]);
        assert_eq!(done, [Cqe { user_data: 10, result: 0 }], "sequence 0");
        // UDP and TCP both ways (TCP with a payload).
        let (ea, eb) = (Endpoint::new(A_IP, 40000), Endpoint::new(B_IP, 53));
        let udp = proto::build_udp(mac(0), mac(1), ea, eb, 7, b"dns query").unwrap();
        let syn = tcp(mac(0), mac(1), Endpoint::new(A_IP, 40001), Endpoint::new(B_IP, 7), 0x02, &[]);
        let data = tcp(mac(0), mac(1), Endpoint::new(A_IP, 40001), Endpoint::new(B_IP, 7), 0x18, b"hello tcp");
        send_raw(&mut a, 1, &udp, 11);
        send_raw(&mut a, 2, &syn, 12);
        send_raw(&mut a, 3, &data, 13);
        w.rounds(2);
        let (got, _) = take(&mut b);
        assert_eq!(got, [udp, syn, data.clone()]);
        let synack = tcp(mac(1), mac(0), Endpoint::new(B_IP, 7), Endpoint::new(A_IP, 40001), 0x12, &[]);
        send_raw(&mut b, 1, &synack, 21);
        w.rounds(2);
        assert_eq!(take(&mut a).0, [synack]);
        let (_, done) = take(&mut a);
        assert!(done.is_empty());
        let (_, done) = take(&mut b);
        assert_eq!(
            done.iter().map(|c| (c.user_data, c.result)).collect::<Vec<_>>(),
            [(21, 1)],
            "20 was reaped with the UDP frames"
        );
        // A frame for another MAC never reaches B's lane; a multicast does.
        let elsewhere = proto::build_udp(mac(0), [2, 0, 0, 0, 0, 0x99], ea, eb, 8, b"not for b").unwrap();
        let mdns =
            proto::build_udp(mac(0), [1, 0, 0x5e, 0, 0, 0xfb], ea, Endpoint::new([224, 0, 0, 251], 5353), 9, b"m")
                .unwrap();
        send_raw(&mut a, 4, &elsewhere, 14);
        send_raw(&mut a, 5, &mdns, 15);
        w.rounds(2);
        assert_eq!(take(&mut b).0, [mdns]);
        assert_eq!(w.mesh.nic_info(1).unwrap().stats.raw_refused, 1);
        // Slots recycled: nothing held, the NICs' own slots all posted.
        w.rounds(1);
        for (id, nic) in [(1u64, 0usize), (2, 1)] {
            assert_eq!(w.mesh.stream_info(id).unwrap().raw_held, 0);
            let n = w.mesh.nic_info(nic).unwrap();
            assert_eq!((n.posted, n.held), (lane::RX_SLOTS, 0));
        }
        // Closing hands back the lane's own receive area; the NIC is free again.
        let (server, tx, stats, rx) = w.mesh.close(2).unwrap();
        assert!(server.is_some() && rx.is_some() && stats.received == 5 && stats.sent == 2);
        drop((server, tx, rx));
        assert_eq!(w.mesh.nic_info(1).unwrap().raw, None);
        assert!(w.open_raw(5, 1).is_ok());
    }

    #[test]
    fn raw_lane_refusals_blackhole_and_user_rules() {
        let mut w = world();
        let mut a = w.open_raw(1, 0).unwrap();
        let mut b = w.open_raw(2, 1).unwrap();
        assert_eq!(w.open_raw(3, 0).err(), Some(NetError::Busy), "one raw lane per NIC");
        let wired = |w: &World| w.mesh.nic_info(0).unwrap().driver.tx_frames;
        let before = wired(&w);
        let otlp = tcp(mac(0), mac(1), Endpoint::new(A_IP, 40002), Endpoint::new(B_IP, 4317), 0x02, &[]);
        let spoofed =
            proto::build_udp(mac(1), mac(1), Endpoint::new(A_IP, 1), Endpoint::new(B_IP, 2), 1, b"x").unwrap();
        let mut v6 = proto::build_udp(mac(0), mac(1), Endpoint::new(A_IP, 1), Endpoint::new(B_IP, 2), 1, b"x").unwrap();
        v6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let mut bad = otlp.clone();
        bad[proto::ETH_LEN + 2..proto::ETH_LEN + 4].copy_from_slice(&1400u16.to_be_bytes());
        send_raw(&mut a, 0, &otlp, 1);
        send_raw(&mut a, 1, &spoofed, 2);
        send_raw(&mut a, 2, &v6, 3);
        send_raw(&mut a, 3, &bad, 4);
        w.rounds(2);
        let (_, done) = take(&mut a);
        assert_eq!(
            done.iter().map(|c| (c.user_data, c.result)).collect::<Vec<_>>(),
            [(2, -lane::EINVAL), (3, -lane::EPERM), (4, -lane::EINVAL), (1, -lane::EPERM)]
        );
        assert_eq!(wired(&w), before, "nothing refused was DMA'd");
        assert!(take(&mut b).0.is_empty());
        let blocked: Vec<(Option<u32>, Direction)> = w
            .take_events()
            .into_iter()
            .filter_map(|e| match e {
                Event::Blocked { owner, stream: 1, dir, rule, .. } if owner == Some(w.client) => Some((rule, dir)),
                _ => None,
            })
            .collect();
        assert_eq!(blocked, [(Some(crate::mesh::RULE_REFUSED), Direction::Out), (Some(1), Direction::Out)]);
        // A Ring-3 block rule stops the next matching frame; removing it lets it through.
        let rule = RuleSpec {
            dir: Direction::Out,
            remote: B_IP,
            prefix: 32,
            ports: (9, 9),
            proto: proto::PROTO_UDP,
            pattern: Vec::new(),
            action: Action::Block,
        };
        let id = w.mesh.policy.add_user(rule, true).unwrap();
        let discard =
            proto::build_udp(mac(0), mac(1), Endpoint::new(A_IP, 1), Endpoint::new(B_IP, 9), 1, b"y").unwrap();
        send_raw(&mut a, 4, &discard, 5);
        w.rounds(2);
        assert_eq!(take(&mut a).1, [Cqe { user_data: 5, result: -lane::EPERM }]);
        assert!(take(&mut b).0.is_empty());
        w.mesh.policy.remove_user(id).unwrap();
        send_raw(&mut a, 4, &discard, 6);
        w.rounds(2);
        let done = take(&mut a).1;
        assert!(done.len() == 1 && done[0].user_data == 6 && done[0].result >= 0, "{done:?}");
        assert_eq!(take(&mut b).0, [discard]);
        // An inbound rule drops frames before the lane sees them.
        let beacon = RuleSpec {
            dir: Direction::In,
            remote: [0; 4],
            prefix: 0,
            ports: (0, u16::MAX),
            proto: 0,
            pattern: b"beacon".to_vec(),
            action: Action::Block,
        };
        w.mesh.policy.add_user(beacon, false).unwrap();
        let f =
            proto::build_udp(mac(0), mac(1), Endpoint::new(A_IP, 1), Endpoint::new(B_IP, 2), 1, b"beacon!").unwrap();
        send_raw(&mut a, 5, &f, 7);
        // The filter hook drops what it was told to.
        let h =
            proto::build_udp(mac(0), mac(1), Endpoint::new(A_IP, 1), Endpoint::new(B_IP, 2), 1, b"hook-drop").unwrap();
        send_raw(&mut a, 6, &h, 8);
        w.rounds(2);
        let done: Vec<(u64, bool)> = take(&mut a).1.iter().map(|c| (c.user_data, c.result >= 0)).collect();
        assert_eq!(done, [(7, true), (8, false)], "sent (dropped inbound at B), hook-dropped");
        assert!(take(&mut b).0.is_empty());
        assert_eq!(w.mesh.stream_info(2).unwrap().stats.blocked_in, 1);
    }

    #[test]
    fn a_pcm1_stream_and_a_raw_lane_share_a_nic() {
        let mut w = world();
        let (mut a, mut b) = pair(&mut w);
        let mut r = w.open_raw(3, 1).unwrap();
        let mut x = w.open_raw(4, 0).unwrap();
        // PCM1 frames go to the stream only.
        for i in 0..4 {
            send(&mut a, i, stream::KIND_VIDEO, b"pcm1 payload", i);
        }
        w.rounds(2);
        assert_eq!(reap_all(&mut b).iter().filter(|c| lane::parse_recv(c).is_some()).count(), 4);
        // Raw frames to the NIC, even to B's address and port from another
        // source, go to the raw lane only.
        let other =
            proto::build_udp(mac(0), mac(1), Endpoint::new(IP[0], 1234), Endpoint::new(IP[1], 6001), 3, b"r").unwrap();
        let elsewhere =
            proto::build_udp(mac(0), mac(1), Endpoint::new(IP[0], 1), Endpoint::new(IP[1], 9999), 4, b"s").unwrap();
        send_raw(&mut x, 0, &other, 1);
        send_raw(&mut x, 1, &elsewhere, 2);
        w.rounds(2);
        assert_eq!(take(&mut r).0, [other, elsewhere]);
        assert!(reap_all(&mut b).is_empty(), "the stream saw none of them");
        assert_eq!(w.mesh.nic_info(1).unwrap().stats.unclaimed, 0);
        // The raw lane's area is its own: it never maps the stream's plaintext.
        let (_, rx_r) = w.mesh.areas(3).unwrap();
        let (_, rx_b) = w.mesh.areas(2).unwrap();
        assert!(!core::ptr::eq(rx_r.unwrap().words().as_ptr(), rx_b.unwrap().words().as_ptr()));
        // SET_IPV4: the raw lane gives its NIC an address and a gateway MAC.
        assert_eq!(w.mesh.set_ipv4(2, A_IP, None), Err(NetError::Invalid), "a PCM1 stream");
        assert_eq!(w.mesh.set_ipv4(3, IP[0], None), Err(NetError::Busy), "another NIC's address");
        assert_eq!(w.mesh.set_ipv4(3, [255; 4], None), Err(NetError::Invalid));
        assert_eq!(w.mesh.set_ipv4(3, A_IP, Some([1, 0, 0, 0, 0, 1])), Err(NetError::Invalid));
        w.mesh.set_ipv4(3, A_IP, Some(mac(0))).unwrap();
        let n = w.mesh.nic_info(1).unwrap();
        assert_eq!((n.ip, n.gw), (A_IP, Some(mac(0))));
        assert!(w.mesh.close(3).is_some());
        let n = w.mesh.nic_info(1).unwrap();
        assert_eq!((n.ip, n.gw, n.raw), (IP[1], None, None), "the boot address is back");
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
                        if let Err(e) = service::charge(reg, client, client, LANE_BYTES) {
                            return e;
                        }
                        let id = table.next_id();
                        match service::finish_open(reg, client, parent, id, 100 + id, spec.auth != Auth::None) {
                            Ok((cap, lane)) => {
                                let ring = (100 + id, cap);
                                table.insert(
                                    id,
                                    Entry { owner: client, cap, lane, ring, payer: client, charged: LANE_BYTES },
                                );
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
                        let _ = reg.refund(e.payer, Resource::MemoryBytes, e.charged);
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
