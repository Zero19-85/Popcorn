//! The data plane: NICs, streams with their lanes, the blackhole policy.
//!
//! The kernel drives it in rounds, so that the `popcorn-ext` filter hook
//! (which takes the extension runtime's own lock) never runs under the mesh
//! lock:
//!
//! 1. [`Mesh::collect`] (mesh locked): reclaim transmit buffers; take
//!    received frames from every NIC, parse them, match them to the NIC's
//!    receiving stream and open them (tag, replay, clock, decryption); take
//!    submissions from every lane (a send copies the payload out of the
//!    transmit slot and seals it); judge each packet with the policy table.
//!    The result is a list of [`Pending`] packets, each with the event the
//!    filter hook will see ([`filter_event`]).
//! 2. The kernel runs the filter hook on every event (mesh unlocked).
//! 3. [`Mesh::settle`] (mesh locked): a packet that the policy or the hook
//!    blocked is dropped *before* the device or the lane sees it (a
//!    transmit completes `-EPERM`; a received slot is zeroed and re-posted)
//!    and reported as an [`Event::Blocked`] for the owner's audit chain.
//!    Allowed transmits go to the device; allowed receives are completed to
//!    the stream's lane (the payload stays in the receive slot, decrypted in
//!    place).
//!
//! Timestamps come from one [`Stamper`], the monotonic TSC clock that also
//! stamps HID input, so frame and input timestamps are comparable.
//!
//! **Raw lanes** ([`Mesh::open_raw`], one per NIC) carry whole Ethernet II
//! frames for a user-space TCP/IP stack. A send is copied once out of the
//! transmit slot; its source MAC must be the NIC's own (`-EINVAL`), it must
//! be ARP or IPv4 carrying TCP, UDP or ICMP (anything else, IPv6 and
//! fragments included, completes `-EPERM`, audited as rule 0), and the
//! policy table and the filter hook judge exactly those bytes before the
//! device sees them. Every received frame that no PCM1 stream claims and
//! that is addressed to the NIC (its MAC, broadcast or multicast) is judged
//! inbound and copied into the lane's **own** receive area (never the
//! NIC's: a PCM1 stream's plaintext, decrypted in place in the NIC's area,
//! is never visible to a raw lane, and a slow raw client never holds the
//! NIC's slots). A raw lane may give the NIC its real IPv4 address and the
//! gateway's MAC ([`Mesh::set_ipv4`]), so PCM1 streams on that NIC keep
//! working; the NIC's boot address comes back when the lane closes.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use popcorn_agent::AgentId;
use popcorn_hal::hid::Stamper;
use popcorn_ring::{Cqe, Server};

use crate::lane::{self, Op};
use crate::nic::{DriverStats, Link, NicDriver};
use crate::policy::{Action, Direction, Packet, PolicyTable, Verdict};
use crate::proto::{self, Endpoint, Parsed};
use crate::stream::{self, Auth, Received, Session, StreamError};
use crate::{Area, Dma, NetError, read_area, write_area, zero_area};

/// The shared-memory type of driver `N`'s DMA space.
pub type AreaOf<N> = <<N as NicDriver>::Dma as Dma>::Area;

/// `HELLO` retransmissions before a handshake gives up waiting.
pub const MAX_HELLO: u32 = 64;
/// Payload bytes of a packet the filter hook sees.
pub const EVENT_PAYLOAD: usize = 240;
/// The rule a `NetBlocked` audit names for a raw frame of a kind the mesh
/// does not carry (IPv6, fragments, other EtherTypes): no table rule has
/// id 0.
pub const RULE_REFUSED: u32 = 0;

/// A stream as requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamSpec {
    /// NIC index.
    pub nic: usize,
    /// Local UDP port.
    pub local_port: u16,
    /// Peer.
    pub remote: Endpoint,
    /// Session security.
    pub auth: Auth,
    /// Receive on the NIC (one receiving stream per NIC; required for an
    /// authenticated stream).
    pub receive: bool,
}

/// Per-stream counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamStats {
    /// Frames handed to the device.
    pub sent: u64,
    /// Frames completed to the lane.
    pub received: u64,
    /// Outgoing frames blackholed.
    pub blocked_out: u64,
    /// Incoming frames blackholed.
    pub blocked_in: u64,
    /// Incoming frames refused (tag, replay, clock, downgrade).
    pub rejected: u64,
    /// Incoming frames dropped because the lane's completion queue was full.
    pub overrun: u64,
    /// One-way latency (receiver TSC - sender stamp), in TSC ticks.
    pub latency_min: u64,
    /// See [`latency_min`](Self::latency_min).
    pub latency_max: u64,
    /// Sum, for the mean.
    pub latency_sum: u64,
    /// `HELLO`s sent.
    pub hellos: u32,
}

/// A raw lane's own receive area and the slots its client holds.
struct RawRx<A: Area> {
    area: A,
    /// Bit `i`: slot `i` holds a frame the client has not recycled.
    held: u64,
}

const _: () = assert!(lane::RX_SLOTS == 64, "RawRx::held is one bit per receive slot");

struct StreamState<A: Area> {
    owner: AgentId,
    spec: StreamSpec,
    session: Session,
    lane: Option<Server>,
    tx_area: A,
    /// Completions promised to transmits in flight through the hook.
    reserved: u64,
    stats: StreamStats,
    /// A raw lane (whole Ethernet frames) instead of a PCM1 stream.
    raw: Option<RawRx<A>>,
    /// A raw lane's next send sequence number.
    tx_seq: u64,
}

/// What the kernel learns from a round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A packet was blackholed (audit `NetBlocked` in `owner`'s chain).
    Blocked {
        /// The stream's owner (`None`: an inbound packet for no stream).
        owner: Option<AgentId>,
        /// Stream id (0: none).
        stream: u64,
        /// Direction.
        dir: Direction,
        /// Deciding rule (`None`: the filter hook).
        rule: Option<u32>,
        /// The far end.
        remote: Endpoint,
    },
    /// An incoming frame failed its checks (audit `StreamRejected`).
    Rejected {
        /// The stream's owner.
        owner: AgentId,
        /// Stream id.
        stream: u64,
        /// Why.
        error: StreamError,
    },
    /// A stream's lane is gone (capability revoked): the kernel closes it.
    LaneLost {
        /// Stream id.
        stream: u64,
    },
}

enum What {
    /// A lane send (`user_data`) or a kernel handshake frame (`None`).
    Send { frame: Vec<u8>, user_data: Option<u64>, seq: u64 },
    /// A received frame in `slot`: data (plaintext) or a handshake reply.
    Recv { slot: usize, kind: u8, payload: Vec<u8>, encrypted: bool, latency: u64, handshake: bool },
    /// A received frame for a raw lane (the NIC's slot is already posted
    /// again: this is the kernel's copy).
    RawRecv { frame: Vec<u8> },
}

/// A packet judged by the policy, waiting for the filter hook.
pub struct Pending {
    nic: usize,
    stream: u64,
    dir: Direction,
    remote: Endpoint,
    verdict: Verdict,
    event: Vec<u8>,
    what: What,
}

impl core::fmt::Debug for Pending {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pending")
            .field("stream", &self.stream)
            .field("dir", &self.dir)
            .field("remote", &self.remote)
            .field("verdict", &self.verdict)
            .finish()
    }
}

impl Pending {
    /// What the filter hook sees.
    pub fn event(&self) -> &[u8] {
        &self.event
    }

    /// The policy table's verdict.
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }
}

/// The filter hook's view of a packet:
///
/// ```text
/// 0 0x45 (IPv4) or 0x06 (ARP, raw lanes)  1 direction (0 out, 1 in)  2..4 remote port (BE)
/// 4..8 remote IPv4  8..10 local port (BE)  10 IP protocol (0 for ARP)  11 frame kind (0: raw)
/// 12..16 payload bytes (LE)  16.. the first 240 payload bytes (plaintext; the layer-4
/// payload for raw frames, none for ARP)
/// ```
pub fn filter_event(dir: Direction, remote: Endpoint, local_port: u16, kind: u8, payload: &[u8]) -> Vec<u8> {
    event_bytes(EVENT_IPV4, dir, remote, local_port, proto::PROTO_UDP, kind, payload)
}

/// [`filter_event`]'s first byte for IPv4 packets.
pub const EVENT_IPV4: u8 = 0x45;
/// [`filter_event`]'s first byte for ARP frames (raw lanes).
pub const EVENT_ARP: u8 = 0x06;

fn event_bytes(
    head: u8,
    dir: Direction,
    remote: Endpoint,
    local_port: u16,
    ip_proto: u8,
    kind: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut e = Vec::with_capacity(16 + payload.len().min(EVENT_PAYLOAD));
    e.push(head);
    e.push(u8::from(dir == Direction::In));
    e.extend_from_slice(&remote.port.to_be_bytes());
    e.extend_from_slice(&remote.ip);
    e.extend_from_slice(&local_port.to_be_bytes());
    e.push(ip_proto);
    e.push(kind);
    e.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    e.extend_from_slice(&payload[..payload.len().min(EVENT_PAYLOAD)]);
    e
}

/// Per-NIC counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NicStats {
    /// Frames for no stream (or not UDP/IPv4 to this address).
    pub unclaimed: u64,
    /// Runt or malformed completions.
    pub bad: u64,
    /// Frames for the raw lane it refused (not addressed to the NIC; IPv6,
    /// fragments, other EtherTypes; malformed).
    pub raw_refused: u64,
}

/// A NIC: driver, address and receive area.
pub struct Nic<N: NicDriver> {
    driver: N,
    ip: [u8; 4],
    /// The address the NIC was given (back when its raw lane closes).
    boot_ip: [u8; 4],
    /// The gateway's MAC (set by the raw lane's client).
    gw: Option<[u8; 6]>,
    area: AreaOf<N>,
    area_iova: u64,
    receiver: Option<u64>,
    /// The raw lane.
    raw: Option<u64>,
    held: BTreeSet<usize>,
    stats: NicStats,
}

impl<N: NicDriver> core::fmt::Debug for Nic<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Nic").field("kind", &self.driver.kind()).field("ip", &self.ip).finish()
    }
}

/// A NIC that could not be set up: why, and its driver (boxed: it is
/// large) for the caller to shut down.
pub type SetupFailed<N> = Box<(NetError, N)>;

impl<N: NicDriver> Nic<N> {
    /// Give `driver` address `ip`: allocate its receive area, map it rw-
    /// into the device's domain and post every slot. On failure the driver
    /// comes back (boxed: it is large) for the caller to shut down.
    pub fn new(mut driver: N, ip: [u8; 4]) -> Result<Self, SetupFailed<N>> {
        if driver.rx_capacity() < lane::RX_SLOTS {
            return Err(Box::new((NetError::NotSupported, driver)));
        }
        let Some(area) = driver.dma_mut().alloc_area(lane::RX_PAGES) else {
            return Err(Box::new((NetError::NoMemory, driver)));
        };
        let Some(area_iova) = driver.dma_mut().map_area(&area, true) else {
            return Err(Box::new((NetError::Dma, driver)));
        };
        let mut n = Self {
            driver,
            ip,
            boot_ip: ip,
            gw: None,
            area,
            area_iova,
            receiver: None,
            raw: None,
            held: BTreeSet::new(),
            stats: NicStats::default(),
        };
        for slot in 0..lane::RX_SLOTS {
            if let Err(e) = n.post(slot) {
                return Err(Box::new((e, n.shutdown_inner())));
            }
        }
        Ok(n)
    }

    fn post(&mut self, slot: usize) -> Result<(), NetError> {
        let iova = self.area_iova + (slot * lane::SLOT) as u64;
        self.driver.post_slot(iova, lane::SLOT as u32, slot as u64)
    }

    /// Zero `slot` and post it again (nothing of the old frame survives).
    fn repost(&mut self, slot: usize) {
        let _ = zero_area(self.area.words(), slot * lane::SLOT, lane::SLOT);
        let _ = self.post(slot);
    }

    fn shutdown_inner(mut self) -> N {
        // Posted slots point into the area: stop the device before the
        // area (and with it the slots) can go away.
        self.driver.quiesce();
        let _ = self.driver.dma_mut().unmap_area(self.area_iova, self.area.pages());
        self.driver
    }

    /// The driver.
    pub fn driver(&self) -> &N {
        &self.driver
    }

    /// IPv4 address.
    pub fn ip(&self) -> [u8; 4] {
        self.ip
    }

    /// The receive area (handed to the receiving stream's client).
    pub fn area(&self) -> &AreaOf<N> {
        &self.area
    }

    /// Reset the device, then unmap the receive area: the device can reach
    /// nothing of it afterwards. The (stopped) driver comes back for the
    /// caller to release.
    pub fn shutdown(self) -> N {
        self.shutdown_inner()
    }
}

/// What the kernel inspects of a NIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NicInfo {
    /// Driver ("virtio-net", "rtl8125").
    pub kind: &'static str,
    /// MAC.
    pub mac: [u8; 6],
    /// IPv4 address.
    pub ip: [u8; 4],
    /// Interrupt vectors (receive, transmit; a shared vector twice).
    pub msix: [Option<u8>; 2],
    /// Physical link.
    pub link: Link,
    /// Driver counters.
    pub driver: DriverStats,
    /// Mesh counters.
    pub stats: NicStats,
    /// Receive slots posted to the device.
    pub posted: usize,
    /// Receive slots held by the receiving stream's client.
    pub held: usize,
    /// The receiving stream.
    pub receiver: Option<u64>,
    /// The raw lane.
    pub raw: Option<u64>,
    /// The gateway MAC the raw lane's client set.
    pub gw: Option<[u8; 6]>,
    /// IOVA pages mapped in the device's domain.
    pub mapped_pages: usize,
}

/// What the kernel inspects of a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamInfo {
    /// Owner.
    pub owner: AgentId,
    /// Request.
    pub spec: StreamSpec,
    /// Data may flow.
    pub established: bool,
    /// Encrypted and authenticated.
    pub keyed: bool,
    /// Counters.
    pub stats: StreamStats,
    /// Lane attached.
    pub lane: bool,
    /// A raw lane.
    pub raw: bool,
    /// Receive slots of a raw lane's own area its client holds.
    pub raw_held: u32,
}

/// The data plane.
pub struct Mesh<N: NicDriver> {
    nics: Vec<Nic<N>>,
    /// The blackhole rules.
    pub policy: PolicyTable,
    streams: BTreeMap<u64, StreamState<AreaOf<N>>>,
    clock: Stamper,
    ident: u16,
    /// Kernel-generated handshake frames waiting to be judged and sent.
    control: Vec<(u64, Vec<u8>)>,
}

impl<N: NicDriver> core::fmt::Debug for Mesh<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mesh").field("nics", &self.nics.len()).field("streams", &self.streams.len()).finish()
    }
}

impl<N: NicDriver> Mesh<N> {
    /// A mesh over `nics` with `policy`.
    pub fn new(nics: Vec<Nic<N>>, policy: PolicyTable) -> Self {
        Self { nics, policy, streams: BTreeMap::new(), clock: Stamper::default(), ident: 0, control: Vec::new() }
    }

    /// NICs.
    pub fn nics(&self) -> usize {
        self.nics.len()
    }

    /// NIC `i`.
    pub fn nic(&self, i: usize) -> Option<&Nic<N>> {
        self.nics.get(i)
    }

    /// Inspect NIC `i`.
    pub fn nic_info(&self, i: usize) -> Option<NicInfo> {
        let n = self.nics.get(i)?;
        Some(NicInfo {
            kind: n.driver.kind(),
            mac: n.driver.mac(),
            ip: n.ip,
            msix: n.driver.irq_vectors(),
            link: n.driver.link(),
            driver: n.driver.stats(),
            stats: n.stats,
            posted: n.driver.rx_posted(),
            held: n.held.len(),
            receiver: n.receiver,
            raw: n.raw,
            gw: n.gw,
            mapped_pages: n.driver.dma().mapped_pages(),
        })
    }

    /// Live streams.
    pub fn streams(&self) -> usize {
        self.streams.len()
    }

    /// Inspect stream `id`.
    pub fn stream_info(&self, id: u64) -> Option<StreamInfo> {
        let s = self.streams.get(&id)?;
        Some(StreamInfo {
            owner: s.owner,
            spec: s.spec,
            established: s.session.established(),
            keyed: s.session.keyed(),
            stats: s.stats,
            lane: s.lane.is_some(),
            raw: s.raw.is_some(),
            raw_held: s.raw.as_ref().map_or(0, |r| r.held.count_ones()),
        })
    }

    /// Stream `id`'s transmit area and its receive area: the NIC's for a
    /// receiving PCM1 stream, the lane's own for a raw lane.
    pub fn areas(&self, id: u64) -> Option<(AreaOf<N>, Option<AreaOf<N>>)> {
        let s = self.streams.get(&id)?;
        let rx = match &s.raw {
            Some(r) => Some(r.area.clone()),
            None => s.spec.receive.then(|| self.nics[s.spec.nic].area.clone()),
        };
        Some((s.tx_area.clone(), rx))
    }

    /// Open raw lane `id` on NIC `nic` for `owner` with its lane `server`,
    /// transmit area and its own receive area ([`lane::RX_PAGES`], never
    /// mapped for a device). One raw lane per NIC (`Busy`).
    pub fn open_raw(
        &mut self,
        id: u64,
        owner: AgentId,
        nic: usize,
        tx_area: AreaOf<N>,
        rx_area: AreaOf<N>,
        server: Server,
    ) -> Result<(), NetError> {
        let n = self.nics.get(nic).ok_or(NetError::NotFound)?;
        if tx_area.pages() < lane::TX_PAGES || rx_area.pages() < lane::RX_PAGES {
            return Err(NetError::Invalid);
        }
        if self.streams.contains_key(&id) || n.raw.is_some() {
            return Err(NetError::Busy);
        }
        self.nics[nic].raw = Some(id);
        let spec = StreamSpec { nic, local_port: 0, remote: Endpoint::new([0; 4], 0), auth: Auth::None, receive: true };
        let session = Session::new(id as u32, Auth::None, &mut |_| {});
        self.streams.insert(
            id,
            StreamState {
                owner,
                spec,
                session,
                lane: Some(server),
                tx_area,
                reserved: 0,
                stats: StreamStats::default(),
                raw: Some(RawRx { area: rx_area, held: 0 }),
                tx_seq: 0,
            },
        );
        Ok(())
    }

    /// Raw lane `id` gives its NIC IPv4 address `ip` and the gateway MAC
    /// `gw` (PCM1 streams on the NIC then use both). `Invalid` for a stream
    /// that is not a raw lane, an unspecified / broadcast / multicast
    /// address or a multicast gateway; `Busy` if another NIC has `ip`.
    pub fn set_ipv4(&mut self, id: u64, ip: [u8; 4], gw: Option<[u8; 6]>) -> Result<(), NetError> {
        let s = self.streams.get(&id).ok_or(NetError::NotFound)?;
        if s.raw.is_none() {
            return Err(NetError::Invalid);
        }
        if ip == [0; 4] || ip == [255; 4] || ip[0] >= 224 || gw.is_some_and(|m| m[0] & 1 != 0 || m == [0; 6]) {
            return Err(NetError::Invalid);
        }
        let nic = s.spec.nic;
        if self.nics.iter().enumerate().any(|(i, n)| i != nic && n.ip == ip) {
            return Err(NetError::Busy);
        }
        let n = &mut self.nics[nic];
        n.ip = ip;
        n.gw = gw;
        Ok(())
    }

    /// The monotonic stamp for raw TSC `tsc` (the HID provenance clock).
    pub fn tick(&mut self, tsc: u64) -> u64 {
        self.clock.tick(tsc)
    }

    /// Open stream `id` for `owner` with its lane `server` and transmit
    /// area (`tsc`: now). An initiator's `HELLO` is queued for the next round.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        &mut self,
        id: u64,
        owner: AgentId,
        spec: StreamSpec,
        tx_area: AreaOf<N>,
        server: Server,
        rng: &mut dyn FnMut(&mut [u8]),
        tsc: u64,
    ) -> Result<(), NetError> {
        let nic = self.nics.get(spec.nic).ok_or(NetError::NotFound)?;
        if spec.local_port == 0 || spec.remote.port == 0 || tx_area.pages() < lane::TX_PAGES {
            return Err(NetError::Invalid);
        }
        if spec.auth != Auth::None && !spec.receive {
            return Err(NetError::Invalid);
        }
        if self.streams.contains_key(&id)
            || (spec.receive && nic.receiver.is_some())
            || self.streams.values().any(|s| s.spec.nic == spec.nic && s.spec.local_port == spec.local_port)
        {
            return Err(NetError::Busy);
        }
        let mut session = Session::new(id as u32, spec.auth, rng);
        if spec.receive {
            self.nics[spec.nic].receiver = Some(id);
        }
        let mut stats = StreamStats::default();
        if let Some(hello) = session.hello(self.clock.tick(tsc)) {
            stats.hellos = 1;
            self.control.push((id, hello));
        }
        self.streams.insert(
            id,
            StreamState { owner, spec, session, lane: Some(server), tx_area, reserved: 0, stats, raw: None, tx_seq: 0 },
        );
        Ok(())
    }

    /// Close stream `id`: its NIC stops delivering to it and every receive
    /// slot its client held is zeroed and posted again (a raw lane's NIC
    /// gets its boot address back). Returns the lane server (the caller
    /// destroys the ring), the transmit area, the counters and a raw lane's
    /// own receive area, for the caller to release outside its locks.
    #[allow(clippy::type_complexity)]
    pub fn close(&mut self, id: u64) -> Option<(Option<Server>, AreaOf<N>, StreamStats, Option<AreaOf<N>>)> {
        let s = self.streams.remove(&id)?;
        self.control.retain(|(sid, _)| *sid != id);
        let nic = &mut self.nics[s.spec.nic];
        if nic.raw == Some(id) {
            nic.raw = None;
            nic.ip = nic.boot_ip;
            nic.gw = None;
        }
        if nic.receiver == Some(id) {
            nic.receiver = None;
            let held: Vec<usize> = core::mem::take(&mut nic.held).into_iter().collect();
            for slot in held {
                nic.repost(slot);
            }
        }
        Some((s.lane, s.tx_area, s.stats, s.raw.map(|r| r.area)))
    }

    /// Ids of every stream.
    pub fn stream_ids(&self) -> Vec<u64> {
        self.streams.keys().copied().collect()
    }

    /// Queue another `HELLO` for every initiator still waiting (at most
    /// [`MAX_HELLO`] each).
    pub fn retransmit(&mut self, tsc: u64) {
        let now = self.clock.tick(tsc);
        for (&id, s) in &mut self.streams {
            if s.stats.hellos < MAX_HELLO
                && !self.control.iter().any(|(sid, _)| *sid == id)
                && let Some(h) = s.session.hello(now)
            {
                s.stats.hellos += 1;
                self.control.push((id, h));
            }
        }
    }

    fn is_local(&self, ip: [u8; 4]) -> bool {
        self.nics.iter().any(|n| n.ip == ip)
    }

    /// The MAC a frame from NIC `nic` to `ip` goes to: a local NIC's, else
    /// the NIC's gateway (if its raw lane set one), else broadcast.
    fn dst_mac(&self, nic: usize, ip: [u8; 4]) -> [u8; 6] {
        match self.nics.iter().find(|n| n.ip == ip) {
            Some(n) => n.driver.mac(),
            None => self.nics[nic].gw.unwrap_or(proto::BROADCAST),
        }
    }

    /// Round step 1 (see the module docs): everything that arrived or was
    /// submitted, judged by the policy table, for the filter hook.
    pub fn collect(&mut self, tsc: u64, rng: &mut dyn FnMut(&mut [u8])) -> (Vec<Pending>, Vec<Event>) {
        let now = self.clock.tick(tsc);
        let mut pending = Vec::new();
        let mut events = Vec::new();
        self.collect_rx(now, rng, &mut pending, &mut events);
        // Kernel handshake frames.
        for (id, payload) in core::mem::take(&mut self.control) {
            let kind = payload.get(4).copied().unwrap_or(stream::KIND_HELLO);
            if let Some(p) = self.outgoing_with(id, payload, kind, None, 0, None) {
                pending.push(p);
            }
        }
        self.collect_lanes(now, &mut pending, &mut events);
        (pending, events)
    }

    fn collect_rx(
        &mut self,
        now: u64,
        rng: &mut dyn FnMut(&mut [u8]),
        pending: &mut Vec<Pending>,
        events: &mut Vec<Event>,
    ) {
        for ni in 0..self.nics.len() {
            self.nics[ni].driver.poll_tx();
            let done = self.nics[ni].driver.poll_rx();
            for d in done {
                let slot = d.token as usize;
                let nic = &mut self.nics[ni];
                if slot >= lane::RX_SLOTS || d.len == 0 {
                    nic.stats.bad += 1;
                    if slot < lane::RX_SLOTS {
                        nic.repost(slot);
                    }
                    continue;
                }
                let mut frame = alloc::vec![0u8; d.len];
                if !read_area(nic.area.words(), slot * lane::SLOT + lane::RX_FRAME, &mut frame) {
                    nic.repost(slot);
                    continue;
                }
                let parsed = proto::parse(&frame);
                let claimed = match parsed {
                    Parsed::Udp(u) if u.dst.ip == nic.ip => nic
                        .receiver
                        .filter(|id| {
                            self.streams
                                .get(id)
                                .is_some_and(|s| s.spec.local_port == u.dst.port && s.spec.remote == u.src)
                        })
                        .map(|sid| (u, sid)),
                    _ => None,
                };
                if claimed.is_none()
                    && let Some(rid) = nic.raw
                {
                    // The kernel has its copy: the NIC's slot goes back now.
                    nic.repost(slot);
                    self.raw_rx(ni, rid, frame, pending);
                    continue;
                }
                let udp = match parsed {
                    Parsed::Udp(u) if u.dst.ip == nic.ip => u,
                    _ => {
                        nic.stats.unclaimed += 1;
                        nic.repost(slot);
                        continue;
                    }
                };
                let Some((_, sid)) = claimed else {
                    // Still judged: an unclaimed packet may be telemetry too.
                    let payload = &frame[udp.payload..udp.payload + udp.len];
                    let v = self.policy.evaluate(&Packet {
                        dir: Direction::In,
                        remote: udp.src,
                        proto: proto::PROTO_UDP,
                        payload,
                    });
                    if v.action == Action::Block {
                        events.push(Event::Blocked {
                            owner: None,
                            stream: 0,
                            dir: Direction::In,
                            rule: v.rule,
                            remote: udp.src,
                        });
                    }
                    let nic = &mut self.nics[ni];
                    nic.stats.unclaimed += 1;
                    nic.repost(slot);
                    continue;
                };
                let bound = if self.is_local(udp.src.ip) { now } else { u64::MAX };
                let s = self.streams.get_mut(&sid).expect("receiver is live");
                let payload = &frame[udp.payload..udp.payload + udp.len];
                let (kind, plain, handshake, latency, encrypted) = match s.session.open(payload, rng, bound) {
                    Ok(Received::Data { header, payload }) => {
                        let enc = header.flags & stream::FLAG_ENCRYPTED != 0;
                        (header.kind, payload, false, now.saturating_sub(header.tsc), enc)
                    }
                    Ok(Received::Handshake { reply, .. }) => {
                        if let Some(r) = reply {
                            self.control.push((sid, r));
                        }
                        (payload[4], payload.to_vec(), true, 0, false)
                    }
                    Err(error) => {
                        s.stats.rejected += 1;
                        events.push(Event::Rejected { owner: s.owner, stream: sid, error });
                        self.nics[ni].repost(slot);
                        continue;
                    }
                };
                let verdict = self.policy.evaluate(&Packet {
                    dir: Direction::In,
                    remote: udp.src,
                    proto: proto::PROTO_UDP,
                    payload: &plain,
                });
                pending.push(Pending {
                    nic: ni,
                    stream: sid,
                    dir: Direction::In,
                    remote: udp.src,
                    verdict,
                    event: filter_event(Direction::In, udp.src, udp.dst.port, kind, &plain),
                    what: What::Recv { slot, kind, payload: plain, encrypted, latency, handshake },
                });
            }
        }
    }

    /// A frame no PCM1 stream claimed, for NIC `ni`'s raw lane `rid`: drop
    /// it unless it is addressed to the NIC and of a carried kind, else
    /// judge it inbound for the hook.
    fn raw_rx(&mut self, ni: usize, rid: u64, frame: Vec<u8>, pending: &mut Vec<Pending>) {
        let nic = &mut self.nics[ni];
        if frame.len() < proto::ETH_LEN || (frame[..6] != nic.driver.mac() && frame[0] & 1 == 0) {
            nic.stats.raw_refused += 1;
            return;
        }
        let (head, remote, local_port, ip_proto, payload) = match proto::classify(&frame) {
            proto::Frame::Arp { sender, .. } => (EVENT_ARP, Endpoint::new(sender, 0), 0, 0, (0, 0)),
            proto::Frame::Ip { src, dst, proto, payload } => (EVENT_IPV4, src, dst.port, proto, payload),
            proto::Frame::Refused | proto::Frame::Malformed => {
                nic.stats.raw_refused += 1;
                return;
            }
        };
        let body = &frame[payload.0..payload.1];
        let verdict = self.policy.evaluate(&Packet { dir: Direction::In, remote, proto: ip_proto, payload: body });
        let event = event_bytes(head, Direction::In, remote, local_port, ip_proto, 0, body);
        pending.push(Pending {
            nic: ni,
            stream: rid,
            dir: Direction::In,
            remote,
            verdict,
            event,
            what: What::RawRecv { frame },
        });
    }

    /// A raw lane's send: the frame copied out of transmit slot `slot`,
    /// checked (source MAC, kind) and judged, or completed with an error.
    #[allow(clippy::too_many_arguments)]
    fn raw_send(
        &mut self,
        id: u64,
        slot: usize,
        len: usize,
        user_data: u64,
        pending: &mut Vec<Pending>,
        events: &mut Vec<Event>,
    ) {
        let s = self.streams.get_mut(&id).expect("live");
        let mut frame = alloc::vec![0u8; len];
        if !read_area(s.tx_area.words(), slot * lane::SLOT, &mut frame) {
            s.complete(user_data, -lane::EINVAL);
            return;
        }
        let nic = &self.nics[s.spec.nic];
        if frame[6..12] != nic.driver.mac() {
            s.complete(user_data, -lane::EINVAL); // no spoofing
            return;
        }
        let (head, remote, local_port, ip_proto, payload) = match proto::classify(&frame) {
            proto::Frame::Arp { target, .. } => (EVENT_ARP, Endpoint::new(target, 0), 0, 0, (0, 0)),
            proto::Frame::Ip { src, dst, proto, payload } => (EVENT_IPV4, dst, src.port, proto, payload),
            proto::Frame::Malformed => {
                s.complete(user_data, -lane::EINVAL);
                return;
            }
            proto::Frame::Refused => {
                // Not carried (IPv6, fragments, other EtherTypes): refused
                // like a blackholed frame, audited as rule 0.
                s.stats.blocked_out += 1;
                s.complete(user_data, -lane::EPERM);
                events.push(Event::Blocked {
                    owner: Some(s.owner),
                    stream: id,
                    dir: Direction::Out,
                    rule: Some(RULE_REFUSED),
                    remote: Endpoint::new([0; 4], 0),
                });
                return;
            }
        };
        let body = &frame[payload.0..payload.1];
        let verdict = self.policy.evaluate(&Packet { dir: Direction::Out, remote, proto: ip_proto, payload: body });
        let event = event_bytes(head, Direction::Out, remote, local_port, ip_proto, 0, body);
        let s = self.streams.get_mut(&id).expect("live");
        s.reserved += 1;
        let seq = s.tx_seq;
        s.tx_seq += 1;
        pending.push(Pending {
            nic: s.spec.nic,
            stream: id,
            dir: Direction::Out,
            remote,
            verdict,
            event,
            what: What::Send { frame, user_data: Some(user_data), seq },
        });
    }

    /// Judge and frame an outgoing frame of stream `id`: `sealed` is the
    /// stream frame, `plain` what the policy and the hook see (the
    /// plaintext payload; the frame itself for handshakes).
    fn outgoing_with(
        &mut self,
        id: u64,
        sealed: Vec<u8>,
        kind: u8,
        user_data: Option<u64>,
        seq: u64,
        plain: Option<&[u8]>,
    ) -> Option<Pending> {
        let s = self.streams.get(&id)?;
        let nic = &self.nics[s.spec.nic];
        let src = Endpoint::new(nic.ip, s.spec.local_port);
        let remote = s.spec.remote;
        let plain = plain.unwrap_or(&sealed);
        let verdict =
            self.policy.evaluate(&Packet { dir: Direction::Out, remote, proto: proto::PROTO_UDP, payload: plain });
        let event = filter_event(Direction::Out, remote, src.port, kind, plain);
        self.ident = self.ident.wrapping_add(1);
        let frame =
            proto::build_udp(nic.driver.mac(), self.dst_mac(s.spec.nic, remote.ip), src, remote, self.ident, &sealed)?;
        Some(Pending {
            nic: s.spec.nic,
            stream: id,
            dir: Direction::Out,
            remote,
            verdict,
            event,
            what: What::Send { frame, user_data, seq },
        })
    }

    fn collect_lanes(&mut self, now: u64, pending: &mut Vec<Pending>, events: &mut Vec<Event>) {
        let ids: Vec<u64> = self.streams.keys().copied().collect();
        for id in ids {
            loop {
                let s = self.streams.get_mut(&id).expect("live");
                let Some(server) = s.lane.as_mut() else { break };
                let space = match server.completion_space() {
                    Ok(n) => n,
                    Err(_) => {
                        s.lane = None;
                        events.push(Event::LaneLost { stream: id });
                        break;
                    }
                };
                if space <= s.reserved {
                    break;
                }
                let sqe = match server.take() {
                    Ok(Some(q)) => q,
                    Ok(None) => break,
                    Err(_) => {
                        s.lane = None;
                        events.push(Event::LaneLost { stream: id });
                        break;
                    }
                };
                if let Some(raw) = s.raw.as_mut() {
                    match lane::decode_raw(&sqe) {
                        Op::Bad { user_data, errno } => s.complete(user_data, errno),
                        Op::Recycle { slot, user_data } => {
                            if raw.held & (1 << slot) != 0 {
                                raw.held &= !(1 << slot);
                            } else {
                                s.complete(user_data, -lane::EINVAL);
                            }
                        }
                        Op::Send { slot, len, user_data, .. } => {
                            self.raw_send(id, slot, len, user_data, pending, events)
                        }
                    }
                    continue;
                }
                match lane::decode(&sqe) {
                    Op::Bad { user_data, errno } => s.complete(user_data, errno),
                    Op::Recycle { slot, user_data } => {
                        let nic = &mut self.nics[s.spec.nic];
                        if nic.receiver == Some(id) && nic.held.remove(&slot) {
                            nic.repost(slot);
                        } else {
                            s.complete(user_data, -lane::EINVAL);
                        }
                    }
                    Op::Send { slot, len, kind, user_data } => {
                        let mut payload = alloc::vec![0u8; len];
                        if !read_area(s.tx_area.words(), slot * lane::SLOT, &mut payload) {
                            s.complete(user_data, -lane::EINVAL);
                            continue;
                        }
                        let seq = s.session.sent();
                        match s.session.seal(kind, &payload, now) {
                            Ok(sealed) => {
                                s.reserved += 1;
                                match self.outgoing_with(id, sealed, kind, Some(user_data), seq, Some(&payload)) {
                                    Some(p) => pending.push(p),
                                    None => {
                                        let s = self.streams.get_mut(&id).expect("live");
                                        s.reserved -= 1;
                                        s.complete(user_data, -lane::EMSGSIZE);
                                    }
                                }
                            }
                            Err(StreamError::NotReady) => s.complete(user_data, -lane::EAGAIN),
                            Err(StreamError::TooLarge) => s.complete(user_data, -lane::EMSGSIZE),
                            Err(_) => s.complete(user_data, -lane::EINVAL),
                        }
                    }
                }
            }
        }
    }

    /// Round step 3: apply the filter hook's answer (`pass`) to `p`.
    pub fn settle(&mut self, p: Pending, pass: bool) -> Option<Event> {
        let blocked = p.verdict.action == Action::Block || !pass;
        let rule = if p.verdict.action == Action::Block { p.verdict.rule } else { None };
        if let What::RawRecv { frame } = p.what {
            return self.settle_raw(p.stream, p.dir, p.remote, rule, blocked, &frame);
        }
        let Some(s) = self.streams.get_mut(&p.stream) else {
            // Closed meanwhile: give a received slot back.
            if let What::Recv { slot, .. } = p.what {
                self.nics[p.nic].repost(slot);
            }
            return None;
        };
        let event = blocked.then_some(Event::Blocked {
            owner: Some(s.owner),
            stream: p.stream,
            dir: p.dir,
            rule,
            remote: p.remote,
        });
        match p.what {
            What::Send { frame, user_data, seq } => {
                if user_data.is_some() {
                    s.reserved = s.reserved.saturating_sub(1);
                }
                let r = if blocked {
                    s.stats.blocked_out += 1;
                    -lane::EPERM
                } else {
                    match self.nics[p.nic].driver.send(&frame) {
                        Ok(()) => {
                            s.stats.sent += 1;
                            seq as i64
                        }
                        Err(NetError::QueueFull) => -lane::EAGAIN,
                        Err(e) => -e.errno(),
                    }
                };
                if let Some(ud) = user_data {
                    s.complete(ud, r);
                }
            }
            What::RawRecv { .. } => unreachable!("settled above"),
            What::Recv { slot, kind, payload, encrypted, latency, handshake } => {
                let nic = &mut self.nics[p.nic];
                if blocked {
                    s.stats.blocked_in += 1;
                    nic.repost(slot);
                } else if handshake {
                    nic.repost(slot);
                } else {
                    let base = slot * lane::SLOT;
                    if encrypted {
                        let _ = write_area(nic.area.words(), base + lane::RX_PAYLOAD, &payload);
                    }
                    let space = s.lane.as_ref().map_or(Ok(0), Server::completion_space).unwrap_or(0);
                    let delivered = space > s.reserved
                        && s.lane
                            .as_mut()
                            .is_some_and(|l| l.complete(&lane::recv_cqe(slot, kind, payload.len())).is_ok());
                    if delivered {
                        nic.held.insert(slot);
                        s.stats.received += 1;
                        let l = latency;
                        s.stats.latency_min = if s.stats.received == 1 { l } else { s.stats.latency_min.min(l) };
                        s.stats.latency_max = s.stats.latency_max.max(l);
                        s.stats.latency_sum += l;
                    } else {
                        s.stats.overrun += 1;
                        nic.repost(slot);
                    }
                }
            }
        }
        event
    }

    /// Settle a received frame for raw lane `id`: copy it into a free slot
    /// of the lane's own receive area and complete it, or drop it (blocked,
    /// no free slot, completion queue full).
    fn settle_raw(
        &mut self,
        id: u64,
        dir: Direction,
        remote: Endpoint,
        rule: Option<u32>,
        blocked: bool,
        frame: &[u8],
    ) -> Option<Event> {
        let s = self.streams.get_mut(&id)?;
        if blocked {
            s.stats.blocked_in += 1;
            return Some(Event::Blocked { owner: Some(s.owner), stream: id, dir, remote, rule });
        }
        let raw = s.raw.as_mut()?;
        let space = s.lane.as_ref().map_or(Ok(0), Server::completion_space).unwrap_or(0);
        let free = (!raw.held).trailing_zeros() as usize;
        let delivered = free < lane::RX_SLOTS
            && space > s.reserved
            && write_area(raw.area.words(), free * lane::SLOT + lane::RX_FRAME, frame)
            && s.lane.as_mut().is_some_and(|l| l.complete(&lane::recv_cqe(free, 0, frame.len())).is_ok());
        if delivered {
            raw.held |= 1 << free;
            s.stats.received += 1;
        } else {
            s.stats.overrun += 1;
        }
        None
    }

    /// Shut every NIC down (devices reset, receive areas unmapped); the
    /// stopped drivers come back.
    pub fn shutdown(self) -> Vec<N> {
        self.nics.into_iter().map(Nic::shutdown).collect()
    }
}

impl<A: Area> StreamState<A> {
    fn complete(&mut self, user_data: u64, result: i64) {
        if let Some(l) = self.lane.as_mut()
            && l.complete(&Cqe { user_data, result }).is_err()
        {
            // Full despite the reservation, or revoked: the client loses
            // this completion (counted as an overrun).
            self.stats.overrun += 1;
        }
    }
}
