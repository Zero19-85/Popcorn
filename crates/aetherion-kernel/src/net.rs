//! The streaming mesh ([`power_net_mesh`]).
//!
//! * Every modern VirtIO-Net function and every Realtek RTL8125 (together up
//!   to [`MAX_NICS`], address order) is attached behind its own IOMMU domain
//!   (refused without an enforcing IOMMU, and VirtIO-Net without
//!   `VIRTIO_F_ACCESS_PLATFORM`; fresh default-deny domain *before* bus
//!   mastering; VirtIO: receive and transmit MSI-X entries, RTL8125: one
//!   MSI-X entry or MSI, all on CPU 0) and given the address
//!   `10.77.0.(i + 1)`. Its receive area (64 slots of 2 KiB,
//!   `SharedMemory`) is mapped rw- into its domain and posted to the device.
//! * Agent `net` (child of `init`) serves `net.status`, `net.policy` and
//!   `net.stream` in a new top-level `net` namespace; `init` holds the
//!   originals `Object::Net(1)` and `Object::NetPolicy(1)`. The policy table
//!   starts with the built-in telemetry blackhole.
//! * Thread `net_keeper` serves the intents and runs the data plane in rounds:
//!   collect (under `NET`), the `power-ext` filter hook on every packet
//!   (`NET` dropped: `EXT` is never held with another sleeping mutex), then
//!   settle (under `NET`). Blackholed packets are audited `NetBlocked` in the
//!   stream owner's chain (the `net` agent's for packets of no stream),
//!   refused frames `StreamRejected`. MSI-X completions and lane submitters
//!   (`kick`) wake it; streams whose capability is gone are closed.
//! * Frame timestamps come from the mesh's monotonic [`Stamper`] over the
//!   TSC, the HID provenance clock of `attest`. Session randomness (ML-KEM
//!   seeds) comes from a DRBG seeded once at init from the attestation
//!   entropy (so `ATTEST` is never taken under `NET`).
//!
//! Lock order: `NET` is a sleeping mutex, never taken under a spinlock and
//! never held with another sleeping mutex or `LINUX`; it is taken before the
//! `RINGS` / `BUS` / registry / `SCHED` spinlocks.
//!
//! [`Stamper`]: seraph_hal::hid::Stamper

#![cfg_attr(not(feature = "selftest-mesh"), allow(dead_code))] // inspection API: first user is the mesh self-test

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use cherub_cap::{CapId, Rights};
use cherub_crypto::rand::Drbg;
use dominion_bus::{BusError, Inbound, Listener, SchemaId};
use dominion_ring::{Reaper, RingError, Submitter};
use ophanim_agent::sched::{self, Placement, Process, Tid};
use ophanim_agent::sync::Mutex;
use ophanim_agent::{AgentId, Budget, Object, Resource, with_registry};
use power_ext::runtime::Verdict;
use power_net_mesh::hw::{self, Binding, HwNic};
use power_net_mesh::mesh::{Event, Mesh, Nic, NicInfo, StreamInfo};
use power_net_mesh::policy::{PolicyTable, Rule};
use power_net_mesh::service::{self, Entry, Grant, Request, Table};
use power_net_mesh::stream::Auth;
use power_net_mesh::{Link, NicDriver, lane, rtl8125, virtio_net};
use seraph_frame::pci::{AspmWas, PciAddress};
use seraph_frame::shm::SharedMemory;
use seraph_frame::sync::SpinLock;
use seraph_frame::{cpu, iommu};

use crate::{ext, ipc, kprintln, platform};

/// NICs attached at most.
pub const MAX_NICS: usize = 4;
/// CPU the MSI-X entries target.
const IRQ_CPU: usize = 0;
/// `net_keeper` period with streams open / idle.
const ACTIVE_PERIOD_NS: u64 = 1_000_000;
const IDLE_PERIOD_NS: u64 = 50_000_000;
/// `HELLO` retransmission period.
const HELLO_PERIOD_NS: u64 = 20_000_000;

type KMesh = Mesh<HwNic>;

struct NetBus {
    agent: AgentId,
    listeners: Vec<Listener>,
    inbound: Vec<Inbound>,
}

/// The mesh service's state.
pub struct Net {
    mesh: KMesh,
    bindings: Vec<Binding>,
    table: Table,
    drbg: Drbg,
    agent: AgentId,
}

/// The mesh (sleeping mutex; see the module docs).
pub static NET: Mutex<Option<Net>> = Mutex::new(None);
static NETD: AtomicU64 = AtomicU64::new(0);
/// The RTL8125 bring-up clock without a calibrated TSC (see [`clock`]).
static FALLBACK_NS: AtomicU64 = AtomicU64::new(0);

/// The NIC drivers' clock: calibrated TSC time, or (no calibration) a
/// counter that advances 1 us per reading, so every wait stays bounded.
fn clock() -> u64 {
    match platform::now_ns() {
        0 => FALLBACK_NS.fetch_add(1_000, Ordering::Relaxed),
        t => t,
    }
}
static IRQS: AtomicU64 = AtomicU64::new(0);

/// The service's agent, `init`'s capability naming it, and its intents.
pub type ServiceInfo = (AgentId, CapId, [(SchemaId, CapId); 3]);
static SERVICE: seraph_frame::sync::SpinLock<Option<ServiceInfo>> = seraph_frame::sync::SpinLock::new(None);
/// `init`'s originals: `Object::Net(1)`, `Object::NetPolicy(1)`.
static INIT_CAPS: seraph_frame::sync::SpinLock<Option<(CapId, CapId)>> = seraph_frame::sync::SpinLock::new(None);

/// MSI-X handler (interrupt context): wake `net_keeper`.
fn on_irq(_vector: u8, _cpu: usize) {
    IRQS.fetch_add(1, Ordering::Relaxed);
    kick();
}

fn find() -> Vec<PciAddress> {
    platform::devices()
        .iter()
        .map(|d| d.addr)
        .filter(|a| hw::is_virtio_net(*a) || hw::is_rtl8125(*a))
        .take(MAX_NICS)
        .collect()
}

/// What the boot log and the hardware inventory show of a NIC.
#[derive(Clone, Copy, Debug)]
pub struct NicSummary {
    /// PCI function.
    pub addr: PciAddress,
    /// Driver ("virtio-net", "rtl8125").
    pub kind: &'static str,
    /// RTL8125 chip family.
    pub chip: Option<&'static str>,
    /// MAC address.
    pub mac: [u8; 6],
    /// Physical link, read now.
    pub link: Link,
    /// RTL8125: bring-up and data-path diagnostics.
    pub diag: Option<RtlDiag>,
}

/// What an RTL8125's attach found and did, and how its data path is doing
/// (the inventory screen is the only diagnostic on a desktop).
#[derive(Clone, Copy, Debug)]
pub struct RtlDiag {
    /// Firmware leftovers cleared, PHY state, timeouts.
    pub bring_up: rtl8125::BringUp,
    /// Interrupt status bits seen so far.
    pub seen: u32,
    /// ASPM found enabled on the link and turned off (`None`: no PCIe
    /// capability).
    pub aspm: Option<AspmWas>,
    /// The requester ID the IOMMU sees for it, when IVRS says it is not its own.
    pub alias: Option<PciAddress>,
    /// Interrupt vector; `msi`: a single MSI rather than MSI-X.
    pub irq: Option<u8>,
    /// See [`RtlDiag::irq`].
    pub msi: bool,
    /// Frames received / sent, completions refused, raw-lane frames refused.
    pub rx: u64,
    /// See [`RtlDiag::rx`].
    pub tx: u64,
    /// See [`RtlDiag::rx`].
    pub bad: u64,
    /// See [`RtlDiag::rx`].
    pub refused: u64,
}

impl core::fmt::Display for RtlDiag {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let b = &self.bring_up;
        let aspm = |bits: u8| match bits {
            1 => "L0s",
            2 => "L1",
            _ => "L0s+L1",
        };
        let mut items: Vec<alloc::string::String> = Vec::new();
        let mut say = |on: bool, what: &str| {
            if on {
                items.push(what.into());
            }
        };
        say(b.oob_was_on, "out-of-band firmware evicted");
        say(b.rss_was_on, "RSS off");
        say(b.new_desc_was_on, "legacy TX descriptors");
        say(b.chip_aspm_was_on, "chip ASPM off");
        say(!b.phy_answered, "PHY silent");
        say(b.phy_was_down, "PHY woken");
        say(b.autoneg_was_off, "autoneg was off");
        say(b.adv_changed, "advertisement fixed");
        say(b.phy_answered && !b.adv_2500, "no 2.5G ability");
        say(b.autoneg_restarted, "autoneg restarted");
        if let Some(a) = self.aspm {
            if a.link != 0 {
                items.push(alloc::format!("link ASPM {} off", aspm(a.link)));
            }
            if let Some(p) = a.port.filter(|&p| p != 0) {
                items.push(alloc::format!("port ASPM {} off", aspm(p)));
            }
        }
        if b.timeouts > 0 {
            items.push(alloc::format!("{} timeouts", b.timeouts));
        }
        if let Some(a) = self.alias {
            items.push(alloc::format!("DMA alias {}", a));
        }
        if items.is_empty() {
            items.push("clean".into());
        }
        let irq = match (self.irq, self.msi) {
            (Some(v), false) => alloc::format!("MSI-X {:#x}", v),
            (Some(v), true) => alloc::format!("MSI {:#x}", v),
            (None, _) => "polled".into(),
        };
        write!(
            f,
            "{}; irq {} seen {:#x}; rx {} tx {} bad {} refused {}",
            items.join(", "),
            irq,
            self.seen,
            self.rx,
            self.tx,
            self.bad,
            self.refused
        )
    }
}

/// The diagnostics of NIC `i` (RTL8125 only).
fn rtl_diag(n: &Net, i: usize) -> Option<RtlDiag> {
    let b = n.bindings.get(i)?;
    let (bring_up, seen) = n.mesh.nic(i)?.driver().rtl_report()?;
    let info = n.mesh.nic_info(i)?;
    Some(RtlDiag {
        bring_up,
        seen,
        aspm: b.aspm_was(),
        alias: iommu::dma_alias(b.addr()),
        irq: info.msix[0],
        msi: b.uses_msi(),
        rx: info.driver.rx_frames,
        tx: info.driver.tx_frames,
        bad: info.driver.bad,
        refused: info.stats.raw_refused,
    })
}

/// Every attached NIC (link state read from the device now).
pub fn summaries() -> Vec<NicSummary> {
    let g = NET.lock();
    let Some(n) = g.as_ref() else { return Vec::new() };
    n.bindings
        .iter()
        .enumerate()
        .filter_map(|(i, b)| {
            let nic = n.mesh.nic(i)?.driver();
            Some(NicSummary {
                addr: b.addr(),
                kind: nic.kind(),
                chip: nic.chip(),
                mac: nic.mac(),
                link: nic.link(),
                diag: rtl_diag(n, i),
            })
        })
        .collect()
}

fn session_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    if crate::attest::with(|a| a.random(&mut seed)).is_none() {
        crate::linux::random(&mut seed);
    }
    seed
}

/// Attach the NICs, start agent `net`, namespace `net`, thread `net_keeper`.
pub fn init() {
    let Some(caps) = ipc::boot_caps() else { return };
    let addrs = find();
    if addrs.is_empty() {
        kprintln!("  net         no VirtIO-Net or RTL8125");
        return;
    }
    let Some(frames) = cherub_mm::frames() else { return };
    let mut nics = Vec::new();
    let mut bindings = Vec::new();
    for (i, addr) in addrs.iter().enumerate() {
        let attached = if hw::is_rtl8125(*addr) {
            let cfg = rtl8125::Config { fallback_mac: [0x02, 0x50, 0x43, 0x52, 0x54, i as u8 + 1], clock };
            hw::attach_rtl8125(*addr, frames, on_irq, IRQ_CPU, cfg).map(|(n, b)| (HwNic::Rtl8125(n), b))
        } else {
            let cfg =
                virtio_net::Config { fallback_mac: [0x02, 0x50, 0x43, 0x4e, 0, i as u8 + 1], ..Default::default() };
            hw::attach(*addr, frames, on_irq, IRQ_CPU, cfg).map(|(n, b)| (HwNic::Virtio(n), b))
        };
        let (driver, binding) = match attached {
            Ok(x) => x,
            Err(e) => {
                kprintln!("  net         {}: not attached: {}", addr, e);
                continue;
            }
        };
        let ip = [10, 77, 0, nics.len() as u8 + 1];
        match Nic::new(driver, ip) {
            Ok(n) => {
                nics.push(n);
                bindings.push(binding);
            }
            Err(failed) => {
                let (e, driver) = *failed;
                kprintln!("  net         {}: receive area not set up: {}", addr, e);
                binding.detach(driver);
            }
        }
    }
    if nics.is_empty() {
        return;
    }
    let started = {
        let mut bus = ipc::BUS.lock();
        with_registry(|r| {
            let auth = r.agent(caps.init).expect("init").self_cap();
            let (agent, to_agent) =
                r.spawn(caps.init, auth, "net", Budget::ZERO, Rights::READ).map_err(BusError::Denied)?;
            let ns = bus.create_namespace(r, caps.init, caps.root, "net")?;
            let ns_svc = r.delegate(caps.init, ns, to_agent, Rights::WRITE).map_err(BusError::Denied)?;
            let [status, policy, stream] = service::schemas();
            let intents = [
                bus.register(r, agent, ns_svc, status)?,
                bus.register(r, agent, ns_svc, policy)?,
                bus.register(r, agent, ns_svc, stream)?,
            ];
            let listeners = intents.iter().map(|&(_, c)| bus.listen(r, agent, c)).collect::<Result<Vec<_>, _>>()?;
            let net = r.grant_original(caps.init, Object::Net(1), Rights::ALL).map_err(BusError::Denied)?;
            let pol = r.grant_original(caps.init, Object::NetPolicy(1), Rights::ALL).map_err(BusError::Denied)?;
            Ok::<_, BusError>((agent, to_agent, intents, listeners, net, pol))
        })
    };
    let (agent, to_agent, intents, listeners, net, pol) = match started {
        Ok(s) => s,
        Err(e) => {
            kprintln!("  net         \x1b[91mservice not started: {:?}\x1b[0m", e);
            return;
        }
    };
    *INIT_CAPS.lock() = Some((net, pol));
    *SERVICE.lock() = Some((agent, to_agent, intents));
    #[allow(clippy::type_complexity)]
    let report: Vec<(PciAddress, u16, [Option<u8>; 2], [u8; 6], &'static str, Option<&'static str>, Link)> = bindings
        .iter()
        .zip(&nics)
        .map(|(b, n)| {
            let d = n.driver();
            (b.addr(), b.domain(), d.irq_vectors(), d.mac(), d.kind(), d.chip(), d.link())
        })
        .collect();
    let mesh = Mesh::new(nics, PolicyTable::with_defaults());
    let rules = mesh.policy.rules().len();
    let drbg = Drbg::new("power-net-mesh session randomness", &session_seed());
    *NET.lock() = Some(Net { mesh, bindings, table: Table::default(), drbg, agent });
    let mut p = Process::kernel("net");
    let bus = NetBus { agent, listeners, inbound: Vec::new() };
    match p.spawn_on("net-keeper", Some(agent), Placement::Any, move || net_keeper(bus)) {
        Ok(t) => NETD.store(t.0, Ordering::Release),
        Err(e) => kprintln!("  net         \x1b[91mnet-keeper not started: {:?}\x1b[0m", e),
    }
    for (i, (addr, domain, irq, mac, kind, chip, link)) in report.iter().enumerate() {
        let mac_text =
            alloc::format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        match chip {
            None => kprintln!(
                "  net         {} {} {} = 10.77.0.{}: IOMMU domain {}, bus mastering on, MSI-X rx {:?} tx {:?}, {} receive slots posted",
                addr,
                kind,
                mac_text,
                i + 1,
                domain,
                irq[0],
                irq[1],
                lane::RX_SLOTS
            ),
            Some(chip) => kprintln!(
                "  net         {} {} {} {} = 10.77.0.{}: IOMMU domain {}, bus mastering on, interrupt {:?}, {}, {} receive slots posted",
                addr,
                kind,
                chip,
                mac_text,
                i + 1,
                domain,
                irq[0],
                if link.up {
                    alloc::format!("\x1b[92m{}\x1b[0m", link)
                } else {
                    alloc::format!("\x1b[93m{}\x1b[0m", link)
                },
                lane::RX_SLOTS
            ),
        }
        if chip.is_some() {
            let diag = NET.lock().as_ref().and_then(|n| rtl_diag(n, i));
            if let Some(d) = diag {
                kprintln!("  net         {} bring-up: {}", addr, d);
            }
        }
    }
    kprintln!(
        "  net         agent {} serves net.status/net.policy/net.stream: {} NIC(s), {} telemetry blackhole rules",
        agent,
        report.len(),
        rules
    );
}

fn net_keeper(mut bus: NetBus) {
    let mut last_hello = platform::now_ns();
    loop {
        for l in &bus.listeners {
            while let Some(i) = l.accept() {
                bus.inbound.push(i);
            }
        }
        for inbound in &mut bus.inbound {
            let _ = inbound.serve(8, serve);
        }
        let work = round(bus.agent);
        sweep();
        // Ring-3 lanes: completions may be waiting for pollers (`LINUX` is
        // taken with no sleeping mutex held).
        if USER_LANES.load(Ordering::Acquire) > 0 {
            crate::linux::net_wake();
        }
        let now = platform::now_ns();
        if now - last_hello > HELLO_PERIOD_NS {
            last_hello = now;
            if let Some(n) = NET.lock().as_mut() {
                n.mesh.retransmit(cpu::rdtsc());
            }
        }
        let active = NET.lock().as_ref().is_some_and(|n| n.mesh.streams() > 0);
        let period = if work > 0 {
            1
        } else if active {
            ACTIVE_PERIOD_NS
        } else {
            IDLE_PERIOD_NS
        };
        sched::block(Some(platform::now_ns() + period));
    }
}

/// One data-plane round (see the module docs); returns packets handled.
fn round(svc: AgentId) -> usize {
    let (pending, mut events) = {
        let mut g = NET.lock();
        let Some(n) = g.as_mut() else { return 0 };
        let Net { mesh, drbg, .. } = n;
        mesh.collect(cpu::rdtsc(), &mut |b| drbg.fill(b))
    };
    let count = pending.len();
    // The filter hook, with `NET` dropped.
    let verdicts: Vec<bool> = pending.iter().map(|p| ext::filter(p.event()).verdict == Verdict::Pass).collect();
    if count > 0 {
        let mut g = NET.lock();
        if let Some(n) = g.as_mut() {
            for (p, pass) in pending.into_iter().zip(verdicts) {
                if let Some(e) = n.mesh.settle(p, pass) {
                    events.push(e);
                }
            }
        }
    }
    let lost: Vec<u64> =
        events.iter().filter_map(|e| if let Event::LaneLost { stream } = e { Some(*stream) } else { None }).collect();
    if !events.is_empty() {
        with_registry(|r| {
            for e in &events {
                service::audit_event(r, svc, e);
            }
        });
    }
    for id in lost {
        close(id);
    }
    count
}

/// Close streams whose capability is gone.
fn sweep() {
    let dead = {
        let mut g = NET.lock();
        let Some(n) = g.as_mut() else { return };
        if n.table.is_empty() {
            return;
        }
        with_registry(|r| n.table.sweep(r))
    };
    for (id, e) in dead {
        let (closed, svc) = {
            let mut g = NET.lock();
            let Some(n) = g.as_mut() else { return };
            (n.mesh.close(id), n.agent)
        };
        finish_close(svc, id, e, closed.map_or(0, |c| c.2.sent));
    }
}

/// Close stream `id`: the mesh stops it, the ring is destroyed, the budget
/// refunded and the owner's capabilities deleted. `-ENOENT` if not open.
fn close(id: u64) -> i64 {
    let (entry, closed, svc) = {
        let mut g = NET.lock();
        let Some(n) = g.as_mut() else { return -38 };
        (n.table.remove(id), n.mesh.close(id), n.agent)
    };
    let Some(e) = entry else { return -service::ENOENT };
    finish_close(svc, id, e, closed.map_or(0, |c| c.2.sent));
    0
}

fn finish_close(svc: AgentId, id: u64, e: Entry, sent: u64) {
    release_claim(id);
    let mut rings = ipc::RINGS.lock();
    with_registry(|r| {
        let _ = rings.destroy(r, svc, e.ring.1);
        let _ = r.refund(e.payer, Resource::MemoryBytes, e.charged);
        let _ = r.delete(e.owner, e.cap);
        service::audit_close(r, e.owner, id, sent);
    });
}

/// Bytes of lane memory a stream is charged.
fn lane_bytes(raw: bool) -> u64 {
    let rx = if raw { lane::RX_PAGES } else { 0 };
    ((lane::ring_pages() + lane::TX_PAGES + rx) * 4096) as u64
}

fn open(client: AgentId, parent: CapId, spec: power_net_mesh::mesh::StreamSpec) -> i64 {
    match open_stream(client, client, parent, spec, false, false) {
        Ok(o) => o.cap.handle() as i64,
        Err(e) => e,
    }
}

/// A stream [`open_stream`] opened.
struct Opened {
    /// The owner's stream capability.
    cap: CapId,
    /// The mesh stream id.
    id: u64,
    /// A handle to the lane's ring memory.
    ring: SharedMemory,
}

/// Open a stream for `client` through its `Object::Net` capability `parent`.
/// `user`: the lane is driven from Ring 3, so the ring's submit + reap roles
/// are claimed here (held in [`USER_CLAIMS`] until the stream closes).
/// `raw`: a raw lane on `spec.nic` (whole Ethernet frames, its own receive
/// area); the rest of `spec` is unused. The lane memory is charged to
/// `payer`'s `MemoryBytes` budget.
fn open_stream(
    client: AgentId,
    payer: AgentId,
    parent: CapId,
    spec: power_net_mesh::mesh::StreamSpec,
    user: bool,
    raw: bool,
) -> Result<Opened, i64> {
    let svc = match NET.lock().as_ref() {
        Some(n) => n.agent,
        None => return Err(-38),
    };
    if user && USER_CLAIMS.lock().iter().all(Option::is_some) {
        return Err(with_registry(|r| service::denied(r, client, 0, service::ENOMEM)));
    }
    let bytes = lane_bytes(raw);
    with_registry(|r| service::charge(r, client, payer, bytes))?;
    let refund = |errno: i64| {
        with_registry(|r| {
            let _ = r.refund(payer, Resource::MemoryBytes, bytes);
            service::denied(r, client, 0, errno)
        })
    };
    let (Ok(ring_mem), Ok(tx)) = (SharedMemory::new(lane::ring_pages()), SharedMemory::new(lane::TX_PAGES)) else {
        return Err(refund(service::ENOMEM));
    };
    let rx = if raw {
        match SharedMemory::new(lane::RX_PAGES) {
            Ok(m) => Some(m),
            Err(_) => return Err(refund(service::ENOMEM)),
        }
    } else {
        None
    };
    let ring_view = ring_mem.clone();
    let made = {
        let mut rings = ipc::RINGS.lock();
        with_registry(|r| {
            let (rid, rcap) = rings.create(r, svc, lane::ring_config(), Arc::new(ring_mem))?;
            let roles = rings.server(r, svc, rcap).and_then(|s| {
                let claim = if user { Some(rings.attach_user(r, svc, rcap)?) } else { None };
                Ok((s, claim))
            });
            match roles {
                Ok((s, claim)) => Ok((rid, rcap, s, claim)),
                Err(e) => {
                    let _ = rings.destroy(r, svc, rcap);
                    Err(e)
                }
            }
        })
    };
    let Ok((rid, rcap, server, claim)) = made else { return Err(refund(service::ENOMEM)) };
    let destroy_ring = || {
        let mut rings = ipc::RINGS.lock();
        with_registry(|r| {
            let _ = rings.destroy(r, svc, rcap);
        });
    };
    let opened = {
        let mut g = NET.lock();
        let Some(n) = g.as_mut() else { return Err(-38) };
        let id = n.table.next_id();
        let Net { mesh, drbg, .. } = n;
        match rx {
            Some(rx) => mesh.open_raw(id, client, spec.nic, tx, rx, server).map(|()| id),
            None => mesh.open(id, client, spec, tx, server, &mut |b| drbg.fill(b), cpu::rdtsc()).map(|()| id),
        }
    };
    let id = match opened {
        Ok(id) => id,
        Err(e) => {
            drop(claim);
            destroy_ring();
            return Err(refund(e.errno()));
        }
    };
    match with_registry(|r| service::finish_open(r, client, parent, id, rid.get(), spec.auth != Auth::None)) {
        Ok((cap, lane)) => {
            if let Some(n) = NET.lock().as_mut() {
                n.table.insert(id, Entry { owner: client, cap, lane, ring: (rid.get(), rcap), payer, charged: bytes });
            }
            if let Some(c) = claim {
                let mut claims = USER_CLAIMS.lock();
                if let Some(slot) = claims.iter_mut().find(|s| s.is_none()) {
                    *slot = Some((id, c));
                    USER_LANES.fetch_add(1, Ordering::AcqRel);
                }
            }
            Ok(Opened { cap, id, ring: ring_view })
        }
        Err(e) => {
            drop(claim);
            let closed = NET.lock().as_mut().and_then(|n| n.mesh.close(id));
            drop(closed);
            destroy_ring();
            with_registry(|r| {
                let _ = r.refund(payer, Resource::MemoryBytes, bytes);
            });
            Err(e)
        }
    }
}

/// Open a Ring-3 stream lane for process agent `client` through its
/// `Object::Net` capability `net` (`/dev/aetherion-net`, READ | WRITE |
/// EXECUTE, checked by the mesh service like `net.stream`).
pub fn open_user(
    client: AgentId,
    net: CapId,
    spec: &virtue_linux::netdev::NetSpec,
) -> Result<virtue_linux::netdev::NetLane<SharedMemory>, i64> {
    let needed = Rights::READ | Rights::WRITE | Rights::EXECUTE;
    match with_registry(|r| r.lookup(client, net, needed)) {
        Ok(Object::Net(_)) => {}
        _ => return Err(with_registry(|r| service::denied(r, client, 0, service::EACCES))),
    }
    let auth = match spec.auth {
        0 => Auth::None,
        1 => Auth::Initiate(spec.psk),
        _ => Auth::Respond(spec.psk),
    };
    let ms = power_net_mesh::mesh::StreamSpec {
        nic: spec.nic as usize,
        local_port: spec.local_port,
        remote: power_net_mesh::proto::Endpoint { ip: spec.remote.0, port: spec.remote.1 },
        auth,
        receive: spec.receive,
    };
    // Process agents have no memory budget: the personality that spawned
    // the process pays for its lanes (refunded at close).
    let payer = crate::linux::agent().unwrap_or(client);
    let o = open_stream(client, payer, net, ms, true, spec.raw)?;
    let (tx, rx) = NET.lock().as_ref().and_then(|n| n.mesh.areas(o.id)).ok_or(-service::ENOENT)?;
    kick();
    Ok(virtue_linux::netdev::NetLane { stream: o.id, ring: o.ring, config: lane::ring_config(), tx, rx, raw: spec.raw })
}

/// IP MTU of every NIC (`NIC_INFO`, `/sys/class/net/*/mtu`).
pub const MTU: u16 = 1500;

/// `/dev/aetherion-net` `NIC_INFO`: NIC `nic`'s facts through `client`'s
/// `Object::Net` capability `net` (READ). `-ENODEV` for no such NIC.
pub fn nic_facts(client: AgentId, net: CapId, nic: u32) -> Result<virtue_linux::netdev::NicFacts, i64> {
    match with_registry(|r| r.lookup(client, net, Rights::READ)) {
        Ok(Object::Net(_)) => {}
        _ => return Err(with_registry(|r| service::denied(r, client, 0, service::EACCES))),
    }
    let i = NET.lock().as_ref().and_then(|n| n.mesh.nic_info(nic as usize)).ok_or(-19)?;
    Ok(virtue_linux::netdev::NicFacts {
        link_up: i.link.up,
        raw: i.raw.is_some(),
        receiving: i.receiver.is_some(),
        mac: i.mac,
        mtu: MTU,
        speed_mbps: i.link.mbps,
        ipv4: i.ip,
        driver: i.kind,
    })
}

/// `/dev/aetherion-net` policy ioctls through `client`'s `Object::NetPolicy`
/// capability `pol`: WRITE adds Ring-3 block rules / removes them, READ
/// lists. Changes are audited `NetPolicy`, refusals `NetDenied`.
pub fn policy_user(
    client: AgentId,
    pol: CapId,
    op: virtue_linux::netdev::PolicyOp,
) -> Result<virtue_linux::netdev::PolicyOut, i64> {
    use power_net_mesh::policy::{Action, Direction, PolicyError, RuleSpec};
    use virtue_linux::netdev::{NetRule, PolicyOp, PolicyOut, rule_flags};
    let needed = if op == PolicyOp::List { Rights::READ } else { Rights::WRITE };
    match with_registry(|r| r.lookup(client, pol, needed)) {
        Ok(Object::NetPolicy(_)) => {}
        _ => return Err(with_registry(|r| service::denied(r, client, 0, service::EACCES))),
    }
    let errno = |e: PolicyError| match e {
        PolicyError::Full => 28,    // ENOSPC
        PolicyError::Invalid => 22, // EINVAL
        PolicyError::NotFound => 2, // ENOENT
        PolicyError::Denied => 1,   // EPERM
    };
    let deny = |e: i64| with_registry(|r| service::denied(r, client, 0, e));
    match op {
        PolicyOp::Add(r) => {
            let spec = RuleSpec {
                dir: Direction::from_code(u64::from(r.dir)).ok_or(-22)?,
                remote: r.remote,
                prefix: r.prefix,
                ports: r.ports,
                proto: r.proto,
                pattern: r.pattern,
                action: Action::Block,
            };
            let first = r.flags & rule_flags::FIRST != 0;
            match NET.lock().as_mut().map(|n| n.mesh.policy.add_user(spec, first)) {
                Some(Ok(id)) => {
                    with_registry(|reg| service::audit_policy(reg, client, id, 0));
                    Ok(PolicyOut::Added(id))
                }
                Some(Err(e)) => Err(deny(errno(e))),
                None => Err(-19),
            }
        }
        PolicyOp::Del(id) => match NET.lock().as_mut().map(|n| n.mesh.policy.remove_user(id)) {
            Some(Ok(())) => {
                with_registry(|reg| service::audit_policy(reg, client, id, 1));
                Ok(PolicyOut::Removed)
            }
            Some(Err(e)) => Err(deny(errno(e))),
            None => Err(-19),
        },
        PolicyOp::List => {
            let rules = NET.lock().as_ref().map(|n| n.mesh.policy.rules().to_vec()).ok_or(-19)?;
            Ok(PolicyOut::Rules(
                rules
                    .into_iter()
                    .map(|r| NetRule {
                        id: r.id,
                        dir: match r.dir {
                            Direction::Out => 0,
                            Direction::In => 1,
                            Direction::Both => 2,
                        },
                        action: u8::from(r.action == Action::Block),
                        proto: r.proto,
                        prefix: r.prefix,
                        remote: r.remote,
                        ports: r.ports,
                        flags: if r.builtin { rule_flags::BUILTIN } else { 0 }
                            | if r.user { rule_flags::USER } else { 0 },
                        pattern: r.pattern,
                        hits: r.hits,
                    })
                    .collect(),
            ))
        }
    }
}

/// `SET_IPV4` on raw lane `stream` (owned by `client`, READ | WRITE |
/// EXECUTE on its `Object::Net` capability `net`): the NIC's IPv4 address
/// and gateway MAC.
pub fn set_ipv4_user(client: AgentId, net: CapId, stream: u64, ip: [u8; 4], gw: Option<[u8; 6]>) -> Result<(), i64> {
    let needed = Rights::READ | Rights::WRITE | Rights::EXECUTE;
    match with_registry(|r| r.lookup(client, net, needed)) {
        Ok(Object::Net(_)) => {}
        _ => return Err(with_registry(|r| service::denied(r, client, stream, service::EACCES))),
    }
    let mut g = NET.lock();
    let n = g.as_mut().ok_or(-19)?;
    if n.table.get(stream).is_none_or(|e| e.owner != client) {
        return Err(-service::EACCES);
    }
    n.mesh.set_ipv4(stream, ip, gw).map_err(|e| -e.errno())
}

/// Close a Ring-3 stream lane (its last descriptor went away).
pub fn close_user(stream: u64) {
    close(stream);
}

/// Mesh status through `client`'s capability `net` (READ): NICs, streams,
/// packets blackholed.
pub fn status_for(client: AgentId, net: CapId) -> Option<[u64; 3]> {
    match with_registry(|r| r.lookup(client, net, Rights::READ)) {
        Ok(Object::Net(_)) => {}
        _ => return None,
    }
    NET.lock().as_ref().map(|n| [n.mesh.nics() as u64, n.mesh.streams() as u64, n.mesh.policy.blocked])
}

/// Ring-3 lanes' ring claims (submit + reap held for the user mapping), by
/// stream id. A fixed table: the leak checks compare heap blocks.
static USER_CLAIMS: SpinLock<[Option<(u64, dominion_ring::UserClaim)>; MAX_USER_LANES]> =
    SpinLock::new([const { None }; MAX_USER_LANES]);
/// Ring-3 lanes open (`net_keeper` wakes the personality's pollers only then).
static USER_LANES: AtomicUsize = AtomicUsize::new(0);
/// Ring-3 lanes open at once, machine-wide.
const MAX_USER_LANES: usize = 32;

/// Drop the Ring-3 claim of stream `id`, if it has one.
fn release_claim(id: u64) {
    let claim = {
        let mut claims = USER_CLAIMS.lock();
        claims.iter_mut().find(|s| s.as_ref().is_some_and(|(i, _)| *i == id)).and_then(Option::take)
    };
    if claim.is_some() {
        USER_LANES.fetch_sub(1, Ordering::AcqRel);
    }
    drop(claim);
}

/// One `net.*` delivery: decode -> authorize (registry) -> act (under
/// `NET`) -> audit (registry).
fn serve(d: &dominion_bus::Delivery<'_>) -> i64 {
    let req = match service::decode(d) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let grant = match with_registry(|r| service::authorize(r, &req)) {
        Ok(g) => g,
        Err(e) => return e,
    };
    match (req, grant) {
        (Request::Status { lane: false, .. }, Grant::Net(_)) => NET
            .lock()
            .as_ref()
            .map_or(-38, |n| service::net_status(n.mesh.nics(), n.mesh.streams(), n.mesh.policy.blocked)),
        (Request::Status { lane: false, .. }, Grant::Policy(_)) => {
            NET.lock().as_ref().map_or(-38, |n| n.mesh.policy.rules().len() as i64)
        }
        (Request::Status { client, lane, .. }, Grant::Stream { id, .. }) => {
            let g = NET.lock();
            let Some(n) = g.as_ref() else { return -38 };
            match (n.table.get(id), n.mesh.stream_info(id)) {
                (Some(e), _) if lane && e.owner == client => e.lane.handle() as i64,
                (Some(_), _) if lane => -service::EACCES,
                (Some(_), Some(i)) => service::stream_status(i.established, i.keyed, i.stats.received),
                _ => -service::ENOENT,
            }
        }
        (Request::AddRule { client, spec, first, .. }, Grant::Policy(_)) => {
            let r = NET.lock().as_mut().map(|n| n.mesh.policy.add(spec, first));
            with_registry(|reg| match r {
                Some(Ok(id)) => {
                    service::audit_policy(reg, client, id, 0);
                    i64::from(id)
                }
                _ => service::denied(reg, client, 0, service::EINVAL),
            })
        }
        (Request::RemoveRule { client, rule, .. }, Grant::Policy(_)) => {
            let r = NET.lock().as_mut().map(|n| n.mesh.policy.remove(rule));
            with_registry(|reg| match r {
                Some(Ok(())) => {
                    service::audit_policy(reg, client, rule, 1);
                    0
                }
                _ => service::denied(reg, client, 0, service::ENOENT),
            })
        }
        (Request::Open { client, spec, .. }, Grant::Net(parent)) => open(client, parent, spec),
        (Request::Close { .. }, Grant::Stream { id, .. }) => close(id),
        _ => -service::EINVAL,
    }
}

/// Wake `net_keeper` (an intent was sent, a lane submitted, a frame arrived).
pub fn kick() {
    let t = NETD.load(Ordering::Acquire);
    if t != 0 {
        sched::wake(Tid(t));
    }
}

/// MSI-X interrupts taken.
pub fn irqs() -> u64 {
    IRQS.load(Ordering::Relaxed)
}

/// `init`'s originals: `Object::Net(1)`, `Object::NetPolicy(1)`.
pub fn init_caps() -> Option<(CapId, CapId)> {
    *INIT_CAPS.lock()
}

/// The service's agent, `init`'s capability naming it, and its intents.
pub fn service() -> Option<ServiceInfo> {
    *SERVICE.lock()
}

/// NICs attached.
pub fn nics() -> usize {
    NET.lock().as_ref().map_or(0, |n| n.mesh.nics())
}

/// Inspect NIC `i`.
pub fn nic_info(i: usize) -> Option<NicInfo> {
    NET.lock().as_ref().and_then(|n| n.mesh.nic_info(i))
}

/// IOMMU domain of NIC `i`.
pub fn nic_domain(i: usize) -> Option<(PciAddress, u16)> {
    NET.lock().as_ref().and_then(|n| n.bindings.get(i).map(|b| (b.addr(), b.domain())))
}

/// Streams open.
pub fn streams() -> usize {
    NET.lock().as_ref().map_or(0, |n| n.mesh.streams())
}

/// Inspect stream `id`.
pub fn stream_info(id: u64) -> Option<StreamInfo> {
    NET.lock().as_ref().and_then(|n| n.mesh.stream_info(id))
}

/// The policy table's rules and counters `(blocked, allowed)`.
pub fn policy() -> Option<(Vec<Rule>, u64, u64)> {
    NET.lock().as_ref().map(|n| (n.mesh.policy.rules().to_vec(), n.mesh.policy.blocked, n.mesh.policy.allowed))
}

/// The stream id `client`'s capability `handle` names, with `needed`.
pub fn stream_id(client: AgentId, handle: u64, needed: Rights) -> Option<u64> {
    with_registry(|r| {
        let c = r.resolve_handle(client, handle).ok()?;
        match r.lookup(client, c, needed) {
            Ok(Object::Stream(id)) => Some(id),
            _ => None,
        }
    })
}

/// A kernel client's view of its stream's memory: the transmit area and
/// the NIC's receive area (READ | WRITE on the stream capability `handle`).
/// Ring-3 clients would map the same regions `MAP_SHARED` rw- NX.
pub fn areas(client: AgentId, handle: u64) -> Option<(SharedMemory, Option<SharedMemory>)> {
    let id = stream_id(client, handle, Rights::READ | Rights::WRITE)?;
    NET.lock().as_ref().and_then(|n| n.mesh.areas(id))
}

/// Attach a kernel client to its lane: the submitter and reaper endpoints
/// of the ring its lane capability `handle` names (WRITE / READ checked by
/// the ring table, audited).
pub fn attach_lane(client: AgentId, handle: u64) -> Result<(Submitter, Reaper), RingError> {
    let rings = ipc::RINGS.lock();
    with_registry(|r| {
        let cap = r.resolve_handle(client, handle).map_err(RingError::Denied)?;
        Ok((rings.submitter(r, client, cap)?, rings.reaper(r, client, cap)?))
    })
}
