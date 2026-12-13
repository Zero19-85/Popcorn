//! Kernel IPC objects: the ring table and the intent bus, with the boot-time
//! namespaces (owned by `init`) and the kernel's own intents.
//!
//! Lock order: `RINGS` / `BUS` before the agent registry.

use popcorn_agent::AgentId;
use popcorn_bus::{Bus, FieldType, Schema, SchemaId};
use popcorn_cap::CapId;
use popcorn_frame::sync::{InitOnce, SpinLock};
use popcorn_ring::Rings;

use crate::kprintln;

/// Every shared-memory ring in the system.
#[cfg_attr(not(feature = "selftest"), allow(dead_code))] // first users: self-tests; Phase 3.2 processes
pub static RINGS: SpinLock<Rings> = SpinLock::new(Rings::new());
/// The intent broker.
pub static BUS: SpinLock<Bus> = SpinLock::new(Bus::new());

/// Top-level intent namespaces created at boot (`app`: intents Ring-3
/// processes register through `/dev/popcorn-bus`).
pub const NAMESPACES: [&str; 5] = ["file", "window", "agent", "sys", "app"];
/// Index of `app` in [`NAMESPACES`].
pub const APP: usize = 4;

/// `init`'s capabilities to the boot namespaces and kernel intents.
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)] // the handles are kept for later phases (and partly used by self-tests)
pub struct BootCaps {
    /// The `init` agent.
    pub init: AgentId,
    /// Root namespace.
    pub root: CapId,
    /// `NAMESPACES[i]`.
    pub namespaces: [CapId; 5],
    /// `sys.status` (handled by the kernel as `init`).
    pub sys_status: (SchemaId, CapId),
    /// `agent.query`.
    pub agent_query: (SchemaId, CapId),
}

static BOOT: InitOnce<Option<BootCaps>> = InitOnce::new(None);

/// The `init` agent (created by `kmain`).
pub fn init_agent() -> AgentId {
    popcorn_agent::with_registry(|r| r.agents().find(|a| a.name() == "init").map(|a| a.id())).expect("init agent")
}

/// Capabilities created by [`init`].
#[cfg_attr(not(feature = "selftest"), allow(dead_code))] // used by later phases + self-tests
pub fn boot_caps() -> Option<BootCaps> {
    BOOT.get().copied().flatten()
}

/// Create the root namespace, the top-level namespaces and the kernel's
/// own intents; report.
pub fn init() {
    let init = init_agent();
    let mut bus = BUS.lock();
    let caps = popcorn_agent::with_registry(|r| {
        let root = bus.create_root(r, init)?;
        let mut namespaces = [root; 5];
        for (slot, name) in namespaces.iter_mut().zip(NAMESPACES) {
            *slot = bus.create_namespace(r, init, root, name)?;
        }
        let status = Schema::new("sys.status", 1, &[("verbose", FieldType::Bool, false)])
            .map_err(popcorn_bus::BusError::Schema)?;
        let query = Schema::new(
            "agent.query",
            1,
            &[("agent", FieldType::U64, true), ("question", FieldType::Str { max: 512 }, true)],
        )
        .map_err(popcorn_bus::BusError::Schema)?;
        let sys_status = bus.register(r, init, namespaces[3], status)?;
        let agent_query = bus.register(r, init, namespaces[2], query)?;
        Ok::<_, popcorn_bus::BusError>(BootCaps { init, root, namespaces, sys_status, agent_query })
    })
    .unwrap_or_else(|e| panic!("intent bus: {:?}", e));
    let schemas = bus.schema_count();
    drop(bus);
    BOOT.init(|b| *b = Some(caps));
    kprintln!(
        "  ipc         popcorn-ring (lock-free SPSC/MPSC, capability-gated); intent bus: namespaces {}, {} kernel intents (sys.status, agent.query), /dev/popcorn-bus",
        NAMESPACES.join(", "),
        schemas
    );
}

/// The kernel's answer to one of its own intents called from Ring 3
/// (`/dev/popcorn-bus`), with no lock held; `None`: not a kernel intent.
///
/// * `sys.status` -> milliseconds since boot (TSC);
/// * `agent.query` -> 1 if agent `agent` is alive, `-ESRCH` otherwise.
pub fn kernel_answer(name: &str, msg: &popcorn_bus::MessageView<'_>) -> Option<i64> {
    match name {
        "sys.status" => Some((crate::platform::now_ns() / 1_000_000) as i64),
        "agent.query" => {
            let Some(popcorn_bus::Value::U64(id)) = msg.get("agent") else {
                return Some(-popcorn_linux_abi::errno::EINVAL);
            };
            let live = popcorn_agent::with_registry(|r| r.agents().any(|a| a.id().get() == id));
            Some(if live { 1 } else { -popcorn_linux_abi::errno::ESRCH })
        }
        _ => None,
    }
}

/// The intent bus for the Linux personality: `BUS` before the registry.
pub struct KernelBus;

impl popcorn_linux_abi::bus::BusHost for KernelBus {
    fn with_bus(&mut self, f: &mut dyn FnMut(&mut Bus, &mut popcorn_agent::Registry)) {
        let mut bus = BUS.lock();
        popcorn_agent::with_registry(|r| f(&mut bus, r));
    }
    fn with_registry(&mut self, f: &mut dyn FnMut(&mut popcorn_agent::Registry)) {
        popcorn_agent::with_registry(|r| f(r));
    }
    fn answer(&mut self, name: &str, _caller: AgentId, msg: &popcorn_bus::MessageView<'_>) -> Option<i64> {
        kernel_answer(name, msg)
    }
}
