//! The Type-1 hypervisor ([`seraph_hv`]).
//!
//! * Agent `hv` (child of `init`) serves `hv.create`, `hv.run` and
//!   `hv.destroy` in a new top-level `hv` namespace; `init` holds the
//!   original `Object::Hypervisor(1)` capability and one
//!   `Object::PciDevice(bdf)` per function that may be passed through.
//! * Backends: AMD-V when the CPU offers SVM with nested paging (enabled on
//!   every online CPU at init: host save areas, `EFER.SVME`), else the
//!   deterministic emulated vCPU. Intel VT-x is detected and its capability
//!   MSRs decoded, but VMX is never entered (no launch path yet): Intel
//!   hosts run guests on the emulated backend. A VM may ask for the
//!   emulated backend explicitly.
//! * Passthrough candidates: segment-0 endpoints of class 0x00
//!   (unclassified, VGA-compatible excepted), 0x12 (processing accelerator)
//!   or 0xFF (other) that an enforcing IOMMU guards. No host driver binds
//!   those classes, so a function is never shared between the host and a
//!   guest; the VM table keeps it exclusive between guests.
//! * Thread `hv_keeper` serves the intents. A run gives the CPU away (blocks until
//!   the next tick, `HV` dropped) on every host interrupt and `YIELD`
//!   hypercall, so a spinning guest never starves its CPU's home context.
//!   IOMMU faults of a passed-through function are attributed to its VM
//!   (`HvDmaBlocked` in the owner's chain); VMs whose capability is gone are
//!   destroyed by `hv_keeper`'s sweep.
//!
//! Lock order: `HV` is a sleeping mutex, never taken under a spinlock and
//! never held with another sleeping mutex or `LINUX`; it is taken before the
//! registry / `BUS` / `SCHED` spinlocks (and the frame's SVM and IOMMU
//! locks, inside frame calls).

#![cfg_attr(not(feature = "selftest-hv"), allow(dead_code))] // inspection API: first user is the hv self-test

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use cherub_cap::{CapId, Rights};
use dominion_bus::{BusError, Inbound, Listener, SchemaId};
use ophanim_agent::sched::{self, Placement, Process, Tid};
use ophanim_agent::sync::Mutex;
use ophanim_agent::{AgentId, Budget, Object, Resource, with_registry};
use seraph_frame::iommu;
use seraph_frame::pci::PciAddress;
use seraph_frame::shm::SharedMemory;
use seraph_hv::hw::{self, Hardware, PciPassthrough, SvmBackend};
use seraph_hv::mem::{Access, GuestMemory};
use seraph_hv::service::{self, Auth, Choice, Entry, Request, Table};
use seraph_hv::vcpu::{BackendKind, Emulated, VcpuBackend};
use seraph_hv::vm::{Outcome, State, Stats, Vm};
use seraph_hv::{CODE_GPA, DATA_GPA, HvError, MMIO_GPA, MMIO_LEN, PAGE};

use crate::{ipc, kprintln, platform};

/// `hv_keeper` period when idle.
const IDLE_PERIOD_NS: u64 = 50_000_000;
/// Exits per slice of an `hv.run` before the budget is re-checked.
const CHUNK: u64 = 4096;

type KVm = Vm<SharedMemory>;

struct HvBus {
    agent: AgentId,
    intents: [(SchemaId, CapId); 3],
    listeners: Vec<Listener>,
    inbound: Vec<Inbound>,
}

/// The hypervisor's state.
pub struct Hv {
    hw: Hardware,
    table: Table<KVm>,
    /// DMA faults attributed to each VM.
    blocked: BTreeMap<u64, u64>,
}

/// The hypervisor (sleeping mutex; see the module docs).
pub static HV: Mutex<Option<Hv>> = Mutex::new(None);
static HVD: AtomicU64 = AtomicU64::new(0);

/// `init`'s original capabilities: the hypervisor and the passthrough
/// candidates (requester ID, capability).
#[derive(Clone, Debug)]
pub struct InitCaps {
    /// `Object::Hypervisor(1)`.
    pub hv: CapId,
    /// `Object::PciDevice(bdf)`.
    pub devices: Vec<(u16, CapId)>,
}

static INIT_CAPS: seraph_frame::sync::SpinLock<Option<InitCaps>> = seraph_frame::sync::SpinLock::new(None);
/// The service's agent, `init`'s capability naming it, and its intents.
pub type ServiceInfo = (AgentId, CapId, [(SchemaId, CapId); 3]);
static SERVICE: seraph_frame::sync::SpinLock<Option<ServiceInfo>> = seraph_frame::sync::SpinLock::new(None);

fn passthrough_candidates() -> Vec<PciAddress> {
    platform::devices()
        .iter()
        .filter(|d| d.header_type & 0x7F == 0 && (matches!(d.class, 0xFF | 0x12) || (d.class == 0 && d.subclass != 1)))
        .map(|d| d.addr)
        .filter(|a| a.segment() == 0 && iommu::guards(*a))
        .collect()
}

/// Bring the hypervisor up: SVM on every CPU (if usable), agent `hv`,
/// namespace `hv`, `init`'s capabilities, thread `hv_keeper`.
pub fn init() {
    let Some(caps) = ipc::boot_caps() else { return };
    let hw = hw::bring_up();
    let candidates = passthrough_candidates();
    let started = {
        let mut bus = ipc::BUS.lock();
        with_registry(|r| {
            let auth = r.agent(caps.init).expect("init").self_cap();
            let (agent, to_agent) =
                r.spawn(caps.init, auth, "hv", Budget::ZERO, Rights::READ).map_err(BusError::Denied)?;
            let ns = bus.create_namespace(r, caps.init, caps.root, "hv")?;
            let ns_svc = r.delegate(caps.init, ns, to_agent, Rights::WRITE).map_err(BusError::Denied)?;
            let [create, run, destroy] = service::schemas();
            let intents = [
                bus.register(r, agent, ns_svc, create)?,
                bus.register(r, agent, ns_svc, run)?,
                bus.register(r, agent, ns_svc, destroy)?,
            ];
            let listeners = intents.iter().map(|&(_, c)| bus.listen(r, agent, c)).collect::<Result<Vec<_>, _>>()?;
            let hv = r.grant_original(caps.init, Object::Hypervisor(1), Rights::ALL).map_err(BusError::Denied)?;
            let mut devices = Vec::new();
            for a in &candidates {
                let c = r
                    .grant_original(caps.init, Object::PciDevice(u64::from(a.bdf())), Rights::ALL)
                    .map_err(BusError::Denied)?;
                devices.push((a.bdf(), c));
            }
            Ok::<_, BusError>((HvBus { agent, intents, listeners, inbound: Vec::new() }, to_agent, hv, devices))
        })
    };
    let (bus, to_agent, hv, devices) = match started {
        Ok(s) => s,
        Err(e) => {
            kprintln!("  hv          \x1b[91mservice not started: {:?}\x1b[0m", e);
            return;
        }
    };
    *INIT_CAPS.lock() = Some(InitCaps { hv, devices });
    *SERVICE.lock() = Some((bus.agent, to_agent, bus.intents));
    let agent = bus.agent;
    *HV.lock() = Some(Hv { hw, table: Table::default(), blocked: BTreeMap::new() });
    let mut p = Process::kernel("hv");
    match p.spawn_on("hv-keeper", Some(agent), Placement::Any, move || hv_keeper(bus)) {
        Ok(t) => HVD.store(t.0, Ordering::Release),
        Err(e) => kprintln!("  hv          \x1b[91mhv-keeper not started: {:?}\x1b[0m", e),
    }
    match hw.svm {
        Some(s) => kprintln!(
            "  hv          agent {} serves hv.create/hv.run/hv.destroy: AMD-V SVM rev {}, {} ASIDs, nested paging, VMRUN backend (+ emulated); {} passthrough candidate(s) behind the IOMMU",
            agent,
            s.revision,
            s.asids,
            candidates.len()
        ),
        None if hw.vmx.vmx => kprintln!(
            "  hv          agent {} serves hv.create/hv.run/hv.destroy: VT-x detected (VMCS rev {:#x}, EPT {}), emulated backend (no VMX launch path); {} passthrough candidate(s) behind the IOMMU",
            agent,
            hw.vmx.revision,
            if hw.vmx.ept() { "yes" } else { "no" },
            candidates.len()
        ),
        None => kprintln!(
            "  hv          agent {} serves hv.create/hv.run/hv.destroy: no hardware virtualization, emulated backend; {} passthrough candidate(s) behind the IOMMU",
            agent,
            candidates.len()
        ),
    }
}

fn hv_keeper(mut bus: HvBus) {
    loop {
        for l in &bus.listeners {
            while let Some(i) = l.accept() {
                bus.inbound.push(i);
            }
        }
        for inbound in &mut bus.inbound {
            let _ = inbound.serve(8, serve);
        }
        if let Some(h) = HV.lock().as_mut() {
            h.attribute_faults();
            let dead = with_registry(|r| h.table.sweep(r));
            if !dead.is_empty() {
                let n = dead.len();
                for (id, e) in dead {
                    h.blocked.remove(&id);
                    let charged = e.charged;
                    let owner = e.owner;
                    drop(e); // device released, memory freed
                    with_registry(|r| {
                        let _ = r.refund(owner, Resource::MemoryBytes, charged);
                    });
                }
                kprintln!("hv: destroyed {} VM(s) whose capability is gone", n);
            }
        }
        sched::block(Some(platform::now_ns() + IDLE_PERIOD_NS));
    }
}

impl Hv {
    /// Attribute pending IOMMU faults to the VMs owning the faulting
    /// functions (audited in their owners' chains).
    fn attribute_faults(&mut self) {
        let owners: Vec<(u16, u64, AgentId)> =
            self.table.iter().filter_map(|(id, e)| e.device.map(|b| (b, id, e.owner))).collect();
        if owners.is_empty() {
            return;
        }
        let faults = iommu::drain_faults();
        for (bdf, id, owner) in owners {
            let n = faults.iter().filter(|f| f.segment == 0 && f.source == bdf).count();
            if n > 0 {
                *self.blocked.entry(id).or_default() += n as u64;
                with_registry(|r| service::audit_dma_blocked(r, owner, id, bdf, n));
            }
        }
    }
}

fn build(
    hw: &Hardware,
    id: u64,
    code: &[u8],
    data_pages: u64,
    data: &[u8],
    choice: Choice,
    device: Option<u16>,
) -> Result<KVm, HvError> {
    let code_mem = SharedMemory::new(1).map_err(|_| HvError::NoMemory)?;
    let data_mem = SharedMemory::new(data_pages as usize).map_err(|_| HvError::NoMemory)?;
    let mut mem = GuestMemory::new();
    mem.add_ram(CODE_GPA, Access::ReadExecute, code_mem)?;
    mem.add_ram(DATA_GPA, Access::ReadWrite, data_mem)?;
    if !mem.poke(CODE_GPA, code) || !mem.poke(DATA_GPA, data) {
        return Err(HvError::BadLayout);
    }
    let (entry, stack) = (CODE_GPA as u32, (DATA_GPA + data_pages * PAGE) as u32);
    let backend: Box<dyn VcpuBackend<SharedMemory>> = match (choice, hw.svm) {
        (Choice::Auto, Some(_)) => Box::new(SvmBackend::new(&mem, entry, stack)?),
        _ => Box::new(Emulated::new(entry, stack)),
    };
    let mut vm = Vm::new(id, mem, backend);
    if let Some(bdf) = device {
        let dev = PciPassthrough::open(PciAddress::from_bdf(0, bdf), 0, MMIO_LEN)?;
        vm.assign(Box::new(dev), MMIO_GPA, MMIO_LEN).map_err(|(e, _)| e)?;
    }
    Ok(vm)
}

/// One `hv.*` delivery: decode -> authorize (registry) -> act (under `HV`)
/// -> audit (registry).
fn serve(d: &dominion_bus::Delivery<'_>) -> i64 {
    let req = match service::decode(d) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let auth = match with_registry(|r| service::authorize(r, &req)) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let client = req.client();
    match (req, auth) {
        (Request::Create { code, data_pages, data, backend, .. }, Auth::Create { parent, device }) => {
            let mut g = HV.lock();
            let Some(h) = g.as_mut() else { return -38 };
            if device.is_some_and(|b| h.table.device_in_use(b)) {
                return with_registry(|r| service::denied(r, client, 0, 16));
            }
            let bytes = (1 + data_pages) * PAGE;
            if let Err(e) = with_registry(|r| service::charge(r, client, bytes)) {
                return e;
            }
            let id = h.table.next_id();
            let vm = match build(&h.hw, id, &code, data_pages, &data, backend, device) {
                Ok(v) => v,
                Err(e) => {
                    return with_registry(|r| {
                        let _ = r.refund(client, Resource::MemoryBytes, bytes);
                        service::denied(r, client, 0, e.errno())
                    });
                }
            };
            match with_registry(|r| service::finish_create(r, client, parent, id, 1 + data_pages, device)) {
                Ok(cap) => {
                    h.table.insert(id, Entry { vm, owner: client, cap, charged: bytes, device });
                    cap.handle() as i64
                }
                Err(e) => {
                    drop(vm);
                    with_registry(|r| {
                        let _ = r.refund(client, Resource::MemoryBytes, bytes);
                    });
                    e
                }
            }
        }
        (Request::Run { exits, .. }, Auth::Vm { id, .. }) => {
            let mut left = exits;
            let mut g = HV.lock();
            let outcome = loop {
                let Some(h) = g.as_mut() else { return -38 };
                let Some(e) = h.table.get_mut(id) else { return -2 };
                let before = e.vm.stats().exits;
                let o = e.vm.run(left.min(CHUNK));
                left = left.saturating_sub((e.vm.stats().exits - before).max(1));
                match o {
                    Outcome::Yield | Outcome::Budget if left > 0 => {
                        // Collect the device's faults while the guest waits
                        // (an IOMMU may keep only a few fault records), then
                        // give the CPU away with `HV` dropped.
                        h.attribute_faults();
                        drop(g);
                        sched::block(Some(platform::now_ns() + 1));
                        g = HV.lock();
                    }
                    o => break o,
                }
            };
            let Some(h) = g.as_mut() else { return -38 };
            h.attribute_faults();
            with_registry(|r| service::audit_run(r, client, id, outcome))
        }
        (Request::Destroy { .. }, Auth::Vm { id, cap }) => {
            let mut g = HV.lock();
            let Some(h) = g.as_mut() else { return -38 };
            h.attribute_faults();
            let Some(e) = h.table.remove(id) else { return -2 };
            h.blocked.remove(&id);
            let exits = e.vm.stats().exits;
            let (owner, charged) = (e.owner, e.charged);
            drop(e); // device released (bus mastering off, detached, unmapped), memory freed
            with_registry(|r| {
                let _ = r.refund(owner, Resource::MemoryBytes, charged);
                let _ = r.delete(client, cap);
                service::audit_destroy(r, client, id, exits)
            })
        }
        _ => -22,
    }
}

/// What the self-test inspects of a VM.
#[derive(Clone, Debug)]
pub struct VmInfo {
    /// Backend.
    pub backend: BackendKind,
    /// State.
    pub state: State,
    /// Exit counters.
    pub stats: Stats,
    /// Console output.
    pub console: Vec<u8>,
    /// Passed-through function.
    pub device: Option<u16>,
    /// DMA faults attributed to it.
    pub dma_blocked: u64,
}

/// Inspect VM `id`.
pub fn inspect(id: u64) -> Option<VmInfo> {
    let g = HV.lock();
    let h = g.as_ref()?;
    let e = h.table.get(id)?;
    Some(VmInfo {
        backend: e.vm.backend(),
        state: e.vm.state(),
        stats: e.vm.stats(),
        console: e.vm.console().to_vec(),
        device: e.vm.device(),
        dma_blocked: h.blocked.get(&id).copied().unwrap_or(0),
    })
}

/// Read guest RAM of VM `id`.
pub fn peek(id: u64, gpa: u64, buf: &mut [u8]) -> bool {
    HV.lock().as_ref().and_then(|h| h.table.get(id)).is_some_and(|e| e.vm.peek(gpa, buf))
}

/// Live VMs.
pub fn vms() -> usize {
    HV.lock().as_ref().map_or(0, |h| h.table.len())
}

/// The hardware the hypervisor found.
pub fn hardware() -> Option<Hardware> {
    HV.lock().as_ref().map(|h| h.hw)
}

/// Wake `hv_keeper` (an intent was sent).
pub fn kick() {
    let t = HVD.load(Ordering::Acquire);
    if t != 0 {
        sched::wake(Tid(t));
    }
}

/// `init`'s original capabilities.
pub fn init_caps() -> Option<InitCaps> {
    INIT_CAPS.lock().clone()
}

/// The service's agent, `init`'s capability naming it, and its intents.
pub fn service() -> Option<ServiceInfo> {
    *SERVICE.lock()
}
