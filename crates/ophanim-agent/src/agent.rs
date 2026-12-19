//! Agents: first-class, resumable principals with their own capability
//! table, resource budget and audit log. Every operation between agents is
//! mediated by a capability the acting agent holds; there is no superuser.

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::fmt;

use cherub_cap::{CapError, CapId, CapSpace, CapTable, Rights};

use crate::audit::{AuditKind, AuditLog};
use crate::budget::{Budget, BudgetExceeded, Resource};

/// Audit ring size per agent.
pub const AUDIT_ENTRIES: usize = 256;

/// Agent identity (never reused).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AgentId(u64);

impl AgentId {
    /// Numeric value.
    pub fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for AgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "agent#{}", self.0)
    }
}

/// Kernel objects a capability can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    /// An agent (rights: EXECUTE = suspend/resume, GRANT = give it
    /// capabilities, BUDGET = move budget to it, SPAWN on its own
    /// self-capability = create children, REVOKE = revoke what was derived).
    Agent(AgentId),
    /// A process (address space).
    Process(u64),
    /// A thread.
    Thread(u64),
    /// A memory object of `bytes`.
    Memory {
        /// Size in bytes.
        bytes: u64,
    },
    /// A shared-memory submission/completion ring (dominion-ring; rights:
    /// WRITE = submit, READ = reap completions, EXECUTE = serve it).
    Ring(u64),
    /// An intent namespace (dominion-bus; WRITE = register schemas and create
    /// sub-namespaces in it).
    Namespace(u64),
    /// A registered intent schema (dominion-bus; EXECUTE = invoke it, READ =
    /// listen for it as its handler).
    Intent(u64),
    /// A mounted AetherionFS volume (cherub-fs; READ = look up, read, list and
    /// stat; WRITE = create, write, remove, set attributes; EXECUTE = take
    /// snapshots; WRITE + EXECUTE = roll back to a snapshot).
    Volume(u64),
    /// Part of a mounted AetherionFS volume: what lies beneath directory
    /// (or file) object `dir` (cherub-fs checks it on every path it is used
    /// for). Rights as [`Object::Volume`]; only ever derived from a
    /// whole-volume capability ([`Registry::derive_scope`]).
    VolumeDir {
        /// Volume id.
        volume: u64,
        /// The directory (or file) object the scope is rooted at.
        dir: u64,
    },
    /// A GPU (seraph-gpu; READ = open `/dev/dri` and query, WRITE = buffers,
    /// framebuffers, mode setting and flush lanes, EXECUTE = 3D command
    /// submission).
    Gpu(u64),
    /// NT synchronization (`/dev/ntsync`, [`crate::ntsync`]; READ = open the
    /// device, wait and query; WRITE = create objects and change their state).
    NtSync(u64),
    /// A raw block extent of an NVMe namespace served through zero-copy
    /// bypass lanes (READ = create lanes, read blocks into lane buffers and
    /// flush the device's write cache; WRITE = write blocks).
    BlockLane(u64),
    /// A KV-cache pool of dominion-kv (READ = status and reading resident
    /// pages; WRITE = allocate, write and free; EXECUTE = move allocations
    /// between tiers: `kv.evict` / `kv.restore`).
    KvPool(u64),
    /// The unified CPU / GPU / NPU deadline scheduler of dominion-npu
    /// (READ = query; EXECUTE = submit jobs, charged to the agent's
    /// `AccelMicros` budget).
    Accel(u64),
    /// Attestation and sealed game enclaves (ophanim-attest; READ = quotes,
    /// verification, session keys and signed HID batches; EXECUTE = seal a
    /// process into an enclave). No right lets anything inject hardware
    /// input.
    Attest(u64),
    /// The sandboxed kernel-extension runtime of power-ext (WRITE = load
    /// extensions: each loaded one is minted as an [`Object::Extension`]
    /// child of this capability carrying its EXECUTE / WRITE / GRANT).
    ExtRuntime(u64),
    /// The host functions an extension may call: a bit set of
    /// `power_ext::host::Class` bits (EXECUTE = let an extension loaded
    /// with this capability call them). Re-checked on every host call, so
    /// revoking it stops the calls at once.
    ExtHost(u64),
    /// One loaded extension (EXECUTE = invoke it, WRITE = unload it).
    Extension(u64),
    /// The process checkpoint service of ophanim-snap (READ = status,
    /// WRITE = checkpoint a process: each checkpoint is minted as an
    /// [`Object::Checkpoint`] child of this capability).
    Snap(u64),
    /// One process checkpoint (READ = status, EXECUTE = restore the process
    /// to it or fork a new process from it, WRITE = drop it).
    Checkpoint(u64),
    /// A Win32 kernel object behind one handle of a process's handle table
    /// (virtue-win32; value = kind << 56 | object id). READ = wait /
    /// query / read data, WRITE = change state / write data, EXECUTE =
    /// present / submit (GPU lanes), GRANT = duplicate the handle.
    Win32(u64),
    /// The Virtue soft-start service of virtue-adapt (READ = status, WRITE =
    /// install shims: each is minted as an [`Object::Shim`] child of this
    /// capability, EXECUTE = export anonymized shim bundles).
    Adapt(u64),
    /// One installed Win32 shim (READ = status, EXECUTE = export its bundle,
    /// WRITE = retire it). Deleting or revoking it retires the shim.
    Shim(u64),
    /// The hypervisor of seraph-hv (READ = status, WRITE = create VMs:
    /// each is minted as an [`Object::Vm`] child of this capability, so
    /// revoking it destroys every VM created through it).
    Hypervisor(u64),
    /// One virtual machine (READ = status and guest-memory reads, EXECUTE =
    /// run its vCPU, WRITE = map guest RAM, assign devices, destroy it).
    Vm(u64),
    /// One PCIe function, by bus/device/function (`bus << 8 | dev << 3 |
    /// fn`) (WRITE = hand it to a VM for passthrough behind its own IOMMU
    /// domain). Minted only for functions an enforcing IOMMU guards.
    PciDevice(u64),
    /// The streaming mesh of power-net-mesh (READ = `net.status`;
    /// READ | WRITE | EXECUTE = open streams: each is minted as an
    /// [`Object::Stream`] child, so revoking it closes every stream opened
    /// through it, and a lane needs READ | WRITE on its ring).
    Net(u64),
    /// The mesh's Ring-0 telemetry policy table (READ = list, WRITE = add
    /// and remove rules).
    NetPolicy(u64),
    /// One zero-copy framed stream over a bypass lane (READ = status and
    /// the lane's ring capability, WRITE = close it). Its lane is an
    /// [`Object::Ring`] capability minted as its child (READ | WRITE).
    Stream(u64),
    /// An open file or directory of a volume (cherub-fs; READ = read,
    /// WRITE = write/truncate). Minted as a child of the volume capability
    /// it was opened through, so it dies with it.
    File {
        /// Volume id.
        volume: u64,
        /// Object (inode) number inside the volume.
        node: u64,
    },
    /// Human input devices (USB HID keyboards and mice) as Linux evdev nodes
    /// `/dev/input/event*` (READ = open and read input events). The console
    /// TTY's line input is not gated by it (stdin is the terminal's). Input
    /// never reaches a holder while a sealed session has the input focus.
    Input(u64),
    /// Machine power control (EXECUTE = restart, halt or power off: the
    /// Linux `reboot` system call).
    Power(u64),
    /// The boot disk's log record files (`/dev/aetherion-logs`: READ = open
    /// and read, WRITE = write in place). Minted only when the boot disk was
    /// identified uniquely and holds a log partition; the files' blocks are
    /// the only USB blocks anything can write.
    Logs(u64),
    /// The Ring-3 network provider seat (`/dev/aetherion-inet`: EXECUTE =
    /// register as the provider that carries every non-loopback `AF_INET`
    /// socket of the Linux personality).
    InetProvider(u64),
    /// The kernel's record log (`/dev/kmsg`, `syslog`: READ = read the
    /// boot's records). Never writable: Ring 3 cannot add kernel records.
    KernelLog(u64),
    /// The Ring-3 W^X compatibility opt-in (PUI-42; EXECUTE = a process may
    /// `prctl(PR_AETHERION_WX, ENABLE)` and then map private W+X pages).
    /// Ring-0 W^X is never affected.
    WxCompat(u64),
}

/// Lifecycle of a live agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentState {
    /// Runnable.
    Ready,
    /// Checkpointed and not running.
    Suspended,
}

/// What remains of an agent after [`Registry::exit`]: its history.
#[derive(Debug)]
pub struct ExitedAgent {
    /// Identity.
    pub id: AgentId,
    /// Name.
    pub name: String,
    /// Final budget.
    pub budget: Budget,
    /// Final audit log.
    pub audit: AuditLog,
}

/// A principal.
#[derive(Debug)]
pub struct Agent {
    id: AgentId,
    name: String,
    state: AgentState,
    caps: CapTable,
    self_cap: CapId,
    budget: Budget,
    audit: AuditLog,
    parent: Option<AgentId>,
    epoch: u64,
}

impl Agent {
    /// Identity.
    pub fn id(&self) -> AgentId {
        self.id
    }
    /// Name.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// State.
    pub fn state(&self) -> AgentState {
        self.state
    }
    /// Its own capability table.
    pub fn caps(&self) -> &CapTable {
        &self.caps
    }
    /// Its capability to itself (rights set by its creator).
    pub fn self_cap(&self) -> CapId {
        self.self_cap
    }
    /// Its budget.
    pub fn budget(&self) -> &Budget {
        &self.budget
    }
    /// Its audit log (read-only).
    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }
    /// Creator, if any.
    pub fn parent(&self) -> Option<AgentId> {
        self.parent
    }
    /// Times it was resumed from a checkpoint.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// Persistent state of a suspended agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentCheckpoint {
    /// Identity.
    pub id: AgentId,
    /// Name.
    pub name: String,
    /// Budget at suspension.
    pub budget: Budget,
    /// Audit chain head at suspension (integrity check on resume).
    pub audit_head: u64,
    /// Audit entries written so far.
    pub audit_total: u64,
    /// Resume count.
    pub epoch: u64,
}

/// Registry failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentError {
    /// No such (live) agent.
    NoSuchAgent,
    /// The capability check failed.
    Cap(CapError),
    /// The capability does not name an agent.
    NotAnAgent,
    /// A budget limit was hit.
    Budget(BudgetExceeded),
    /// Wrong lifecycle state for the operation.
    BadState(AgentState),
    /// The checkpoint does not match the agent's recorded history.
    CheckpointMismatch,
    /// `bootstrap` was already called.
    AlreadyBootstrapped,
}

impl From<CapError> for AgentError {
    fn from(e: CapError) -> Self {
        AgentError::Cap(e)
    }
}

impl From<BudgetExceeded> for AgentError {
    fn from(e: BudgetExceeded) -> Self {
        AgentError::Budget(e)
    }
}

/// All agents and the capability space they share.
#[derive(Debug, Default)]
pub struct Registry {
    caps: CapSpace<Object>,
    agents: BTreeMap<AgentId, Agent>,
    exited: BTreeMap<AgentId, ExitedAgent>,
    next: u64,
}

impl Registry {
    /// Empty registry.
    pub fn new() -> Self {
        Self { caps: CapSpace::new(), agents: BTreeMap::new(), exited: BTreeMap::new(), next: 1 }
    }

    /// The live agent `id`.
    pub fn agent(&self, id: AgentId) -> Option<&Agent> {
        self.agents.get(&id)
    }

    /// The record of an agent that exited.
    pub fn exited(&self, id: AgentId) -> Option<&ExitedAgent> {
        self.exited.get(&id)
    }

    /// All agents.
    pub fn agents(&self) -> impl Iterator<Item = &Agent> {
        self.agents.values()
    }

    /// Capability space (read-only).
    pub fn caps(&self) -> &CapSpace<Object> {
        &self.caps
    }

    /// Whether any live agent holds a capability naming `object` (any
    /// rights). A volume keeps an unlinked file while this is true.
    pub fn holds(&self, object: &Object) -> bool {
        self.agents.values().any(|a| self.caps.caps(&a.caps).any(|(_, o)| o == object))
    }

    fn live(&self, id: AgentId) -> Result<&Agent, AgentError> {
        self.agents.get(&id).ok_or(AgentError::NoSuchAgent)
    }

    fn live_mut(&mut self, id: AgentId) -> Result<&mut Agent, AgentError> {
        self.agents.get_mut(&id).ok_or(AgentError::NoSuchAgent)
    }

    fn new_agent(&mut self) -> (AgentId, CapTable) {
        let id = AgentId(self.next);
        self.next += 1;
        (id, self.caps.create_table())
    }

    /// Create the first agent (the kernel's `init`), holding every right on
    /// itself. Only possible while the registry is empty.
    pub fn bootstrap(&mut self, name: &str, budget: Budget) -> Result<AgentId, AgentError> {
        if !self.agents.is_empty() {
            return Err(AgentError::AlreadyBootstrapped);
        }
        let (id, caps) = self.new_agent();
        let self_cap = self.caps.insert_original(&caps, Object::Agent(id), Rights::ALL)?;
        let mut audit = AuditLog::new(AUDIT_ENTRIES);
        audit.append(AuditKind::Created, 0, 0);
        let agent = Agent {
            id,
            name: name.into(),
            state: AgentState::Ready,
            caps,
            self_cap,
            budget,
            audit,
            parent: None,
            epoch: 0,
        };
        self.agents.insert(id, agent);
        Ok(id)
    }

    /// Resolve `cap` in `by`'s table to an agent, requiring `needed`.
    fn agent_cap(&self, by: AgentId, cap: CapId, needed: Rights) -> Result<AgentId, AgentError> {
        let a = self.live(by)?;
        match self.caps.lookup(&a.caps, cap, needed)? {
            Object::Agent(id) => Ok(*id),
            _ => Err(AgentError::NotAnAgent),
        }
    }

    /// `parent` creates a child agent. `authority` must be a capability to
    /// `parent` itself with SPAWN (and BUDGET, since the child's `budget` is
    /// carved out of the parent's). The parent receives the original
    /// capability to the child (all rights); the child receives a
    /// self-capability with `child_rights`, derived from the parent's, so the
    /// parent can revoke it. Returns the child and the parent's capability.
    pub fn spawn(
        &mut self,
        parent: AgentId,
        authority: CapId,
        name: &str,
        budget: Budget,
        child_rights: Rights,
    ) -> Result<(AgentId, CapId), AgentError> {
        if self.agent_cap(parent, authority, Rights::SPAWN | Rights::BUDGET)? != parent {
            return Err(AgentError::NotAnAgent);
        }
        let p = self.live_mut(parent)?;
        let mut parent_budget = p.budget;
        parent_budget.charge(Resource::Spawns, 1)?;
        let child_budget = parent_budget.split_budget(&budget)?;

        let (id, caps) = self.new_agent();
        let p = self.agents.get(&parent).expect("live above");
        let to_child = self.caps.insert_original(&p.caps, Object::Agent(id), Rights::ALL)?;
        let self_cap = self.caps.derive(&p.caps, to_child, &caps, child_rights)?;

        let p = self.agents.get_mut(&parent).expect("live above");
        p.budget = parent_budget;
        p.audit.append(AuditKind::Spawned, id.0, 0);
        let mut audit = AuditLog::new(AUDIT_ENTRIES);
        audit.append(AuditKind::Created, parent.0, u64::from(child_rights.bits()));
        let child = Agent {
            id,
            name: name.into(),
            state: AgentState::Ready,
            caps,
            self_cap,
            budget: child_budget,
            audit,
            parent: Some(parent),
            epoch: 0,
        };
        self.agents.insert(id, child);
        Ok((id, to_child))
    }

    /// Give a kernel object to `owner` as an original capability. Kernel use
    /// only, when it creates the object on `owner`'s behalf.
    pub fn grant_original(&mut self, owner: AgentId, object: Object, rights: Rights) -> Result<CapId, AgentError> {
        let a = self.agents.get(&owner).ok_or(AgentError::NoSuchAgent)?;
        Ok(self.caps.insert_original(&a.caps, object, rights)?)
    }

    /// `from` gives `to` a copy of `cap` with `rights` (attenuated). Needs
    /// GRANT on `cap` and GRANT on `to_cap` (a capability naming the target).
    pub fn delegate(&mut self, from: AgentId, cap: CapId, to_cap: CapId, rights: Rights) -> Result<CapId, AgentError> {
        let to = self.agent_cap(from, to_cap, Rights::GRANT)?;
        let get = |id| self.agents.get(&id).map(|a: &Agent| &a.caps).ok_or(AgentError::NoSuchAgent);
        let (src, dst) = (get(from)?, get(to)?);
        let copy = self.caps.derive(src, cap, dst, rights)?;
        let r = u64::from(rights.bits());
        self.live_mut(from)?.audit.append(AuditKind::Delegated, to.0, r);
        self.live_mut(to)?.audit.append(AuditKind::Delegated, from.0, r);
        Ok(copy)
    }

    /// Kernel use only: like [`delegate`](Self::delegate), but the target is
    /// named by id instead of by a capability `from` holds. For brokers in
    /// the kernel that decide on an agent's behalf who may receive a copy
    /// (the Linux personality handing a process's intent to another
    /// process). Still needs GRANT on `cap`; the copy is `cap`'s child, so
    /// revoking `cap` removes it. Audited `Delegated` in both chains.
    pub fn grant_copy(&mut self, from: AgentId, cap: CapId, to: AgentId, rights: Rights) -> Result<CapId, AgentError> {
        self.live(to)?;
        let get = |id| self.agents.get(&id).map(|a: &Agent| &a.caps).ok_or(AgentError::NoSuchAgent);
        let (src, dst) = (get(from)?, get(to)?);
        let copy = self.caps.derive(src, cap, dst, rights)?;
        let r = u64::from(rights.bits());
        self.live_mut(from)?.audit.append(AuditKind::Delegated, to.0, r);
        self.live_mut(to)?.audit.append(AuditKind::Delegated, from.0, r);
        Ok(copy)
    }

    /// Kernel use only: give agent `to` a capability to the part of the
    /// volume beneath object `dir`, derived from `from`'s whole-volume
    /// capability `cap` (GRANT on it; never from another scoped one, so a
    /// scope is never widened through a chain). `rights` attenuate as every
    /// derivation; the copy is `cap`'s child. The caller (the Linux
    /// personality) decides which directory; cherub-fs enforces it.
    pub fn derive_scope(
        &mut self,
        from: AgentId,
        cap: CapId,
        to: AgentId,
        dir: u64,
        rights: Rights,
    ) -> Result<CapId, AgentError> {
        self.live(to)?;
        let volume = match self.lookup(from, cap, Rights::GRANT)? {
            Object::Volume(v) => v,
            _ => return Err(AgentError::Cap(cherub_cap::CapError::WrongTable)),
        };
        let get = |id| self.agents.get(&id).map(|a: &Agent| &a.caps).ok_or(AgentError::NoSuchAgent);
        let (src, dst) = (get(from)?, get(to)?);
        let copy = self.caps.derive_object_to(src, cap, dst, Object::VolumeDir { volume, dir }, rights)?;
        let r = u64::from(rights.bits());
        self.live_mut(from)?.audit.append(AuditKind::Delegated, to.0, r);
        self.live_mut(to)?.audit.append(AuditKind::Delegated, from.0, r);
        Ok(copy)
    }

    /// Revoke everything derived from `agent`'s `cap` (needs REVOKE).
    pub fn revoke(&mut self, agent: AgentId, cap: CapId) -> Result<usize, AgentError> {
        let table = &self.agents.get(&agent).ok_or(AgentError::NoSuchAgent)?.caps;
        let n = self.caps.revoke(table, cap)?;
        self.live_mut(agent)?.audit.append(AuditKind::Revoked, n as u64, 0);
        Ok(n)
    }

    /// `agent` gives up `cap`: it and everything derived from it are deleted
    /// (needs no rights). Returns capabilities removed.
    pub fn delete(&mut self, agent: AgentId, cap: CapId) -> Result<usize, AgentError> {
        let table = &self.agents.get(&agent).ok_or(AgentError::NoSuchAgent)?.caps;
        let n = self.caps.delete(table, cap)?;
        self.live_mut(agent)?.audit.append(AuditKind::Deleted, n as u64, 0);
        Ok(n)
    }

    /// Kernel use only: mint a capability to `object` (a sub-object of what
    /// `agent`'s `parent` names, e.g. a file of a volume) into `agent`'s own
    /// table as a child of `parent`, with `rights` (a subset of `parent`'s).
    /// Revoking or deleting `parent` (or anything it was derived from)
    /// deletes it.
    pub fn mint_derived(
        &mut self,
        agent: AgentId,
        parent: CapId,
        object: Object,
        rights: Rights,
    ) -> Result<CapId, AgentError> {
        let table = &self.agents.get(&agent).ok_or(AgentError::NoSuchAgent)?.caps;
        Ok(self.caps.derive_object(table, parent, object, rights)?)
    }

    /// Resolve a [`CapId::handle`] that `agent` sent (e.g. in an intent) to
    /// the live capability in `agent`'s own table.
    pub fn resolve_handle(&self, agent: AgentId, handle: u64) -> Result<CapId, AgentError> {
        Ok(self.caps.from_handle(&self.live(agent)?.caps, handle)?)
    }

    /// The object behind `agent`'s `cap`, requiring `needed`.
    pub fn lookup(&self, agent: AgentId, cap: CapId, needed: Rights) -> Result<Object, AgentError> {
        Ok(*self.caps.lookup(&self.live(agent)?.caps, cap, needed)?)
    }

    /// Kernel use only: append an event about a service the kernel performed
    /// for (or refused to) `agent` to its audit chain. Returns the entry's
    /// sequence number.
    pub fn record(&mut self, agent: AgentId, kind: AuditKind, a: u64, b: u64) -> Result<u64, AgentError> {
        Ok(self.live_mut(agent)?.audit.append(kind, a, b))
    }

    /// Charge `agent`'s own budget. Exceeding it is refused and audited.
    pub fn charge(&mut self, agent: AgentId, r: Resource, amount: u64) -> Result<(), AgentError> {
        let a = self.live_mut(agent)?;
        if a.state != AgentState::Ready {
            return Err(AgentError::BadState(a.state));
        }
        match a.budget.charge(r, amount) {
            Ok(()) => {
                a.audit.append(AuditKind::Charged, r as u64, amount);
                Ok(())
            }
            Err(e) => {
                a.audit.append(AuditKind::BudgetExceeded, r as u64, amount);
                Err(e.into())
            }
        }
    }

    /// Return `amount` of `r` to `agent`'s budget (e.g. memory freed).
    pub fn refund(&mut self, agent: AgentId, r: Resource, amount: u64) -> Result<(), AgentError> {
        self.live_mut(agent)?.budget.refund(r, amount);
        Ok(())
    }

    /// Move `amount` of `from`'s unused `r` to the agent named by `to_cap`
    /// (needs BUDGET on it).
    pub fn transfer(&mut self, from: AgentId, to_cap: CapId, r: Resource, amount: u64) -> Result<(), AgentError> {
        let to = self.agent_cap(from, to_cap, Rights::BUDGET)?;
        self.live(to)?;
        self.live_mut(from)?.budget.split(r, amount)?;
        self.live_mut(to)?.budget.grant(r, amount);
        Ok(())
    }

    /// Suspend the agent named by `cap` (needs EXECUTE) and checkpoint it.
    pub fn suspend(&mut self, by: AgentId, cap: CapId) -> Result<AgentCheckpoint, AgentError> {
        let target = self.agent_cap(by, cap, Rights::EXECUTE)?;
        let a = self.live_mut(target)?;
        if a.state != AgentState::Ready {
            return Err(AgentError::BadState(a.state));
        }
        a.state = AgentState::Suspended;
        a.audit.append(AuditKind::Suspended, by.0, 0);
        a.audit.append(AuditKind::Checkpointed, a.epoch, 0);
        Ok(AgentCheckpoint {
            id: a.id,
            name: a.name.clone(),
            budget: a.budget,
            audit_head: a.audit.head(),
            audit_total: a.audit.total(),
            epoch: a.epoch,
        })
    }

    /// Resume a suspended agent from its checkpoint (needs EXECUTE). The
    /// checkpoint must match the agent's audit chain exactly.
    pub fn resume(&mut self, by: AgentId, cap: CapId, cp: &AgentCheckpoint) -> Result<(), AgentError> {
        let target = self.agent_cap(by, cap, Rights::EXECUTE)?;
        let a = self.live_mut(target)?;
        if a.state != AgentState::Suspended {
            return Err(AgentError::BadState(a.state));
        }
        if cp.id != a.id || cp.audit_head != a.audit.head() || cp.audit_total != a.audit.total() || cp.epoch != a.epoch
        {
            return Err(AgentError::CheckpointMismatch);
        }
        a.budget = cp.budget;
        a.epoch += 1;
        a.state = AgentState::Ready;
        a.audit.append(AuditKind::Resumed, by.0, a.epoch);
        Ok(())
    }

    /// Drop the record of an exited agent (its audit log included); for
    /// short-lived agents such as user processes, once nobody needs it.
    pub fn forget(&mut self, agent: AgentId) -> Option<ExitedAgent> {
        self.exited.remove(&agent)
    }

    /// `agent` exits: its table is destroyed, which revokes everything it
    /// derived to others. Its unused budget is not returned (by design: a
    /// parent reclaims budget explicitly via [`transfer`](Self::transfer)).
    pub fn exit(&mut self, agent: AgentId) -> Result<usize, AgentError> {
        let a = self.agents.remove(&agent).ok_or(AgentError::NoSuchAgent)?;
        let removed = self.caps.destroy_table(a.caps);
        let mut audit = a.audit;
        audit.append(AuditKind::Note, removed as u64, 0);
        self.exited.insert(agent, ExitedAgent { id: agent, name: a.name, budget: a.budget, audit });
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> (Registry, AgentId) {
        let mut r = Registry::new();
        let init = r.bootstrap("init", Budget::new(100, 10_000, 1 << 20, 8)).unwrap();
        (r, init)
    }

    fn child(r: &mut Registry, parent: AgentId, budget: Budget, rights: Rights) -> (AgentId, CapId) {
        let auth = r.agent(parent).unwrap().self_cap();
        r.spawn(parent, auth, "child", budget, rights).unwrap()
    }

    #[test]
    fn grant_copy_needs_grant_and_follows_revocation() {
        let (mut r, init) = registry();
        let (a, _) = child(&mut r, init, Budget::ZERO, Rights::READ);
        let (b, _) = child(&mut r, init, Budget::ZERO, Rights::READ);
        let obj = r.grant_original(a, Object::Intent(7), Rights::ALL).unwrap();
        let copy = r.grant_copy(a, obj, b, Rights::EXECUTE).unwrap();
        assert_eq!(r.lookup(b, copy, Rights::EXECUTE), Ok(Object::Intent(7)));
        assert!(r.lookup(b, copy, Rights::READ).is_err(), "attenuated");
        // Amplification and copies of a GRANT-less capability are refused.
        assert!(matches!(r.grant_copy(b, copy, a, Rights::EXECUTE), Err(AgentError::Cap(_))));
        let weak = r.grant_original(a, Object::Intent(8), Rights::EXECUTE).unwrap();
        assert!(matches!(r.grant_copy(a, weak, b, Rights::EXECUTE), Err(AgentError::Cap(_))));
        assert_eq!(r.agent(b).unwrap().audit().count(AuditKind::Delegated), 1);
        r.revoke(a, obj).unwrap();
        assert!(r.lookup(b, copy, Rights::EXECUTE).is_err(), "the copy is the original's child");
    }

    #[test]
    fn budget_is_enforced_and_audited() {
        let (mut r, init) = registry();
        let (a, _) = child(&mut r, init, Budget::new(3, 50, 0, 0), Rights::READ);
        for _ in 0..3 {
            r.charge(a, Resource::CpuSlices, 1).unwrap();
        }
        assert_eq!(
            r.charge(a, Resource::CpuSlices, 1),
            Err(AgentError::Budget(BudgetExceeded { resource: Resource::CpuSlices, requested: 1, remaining: 0 }))
        );
        assert!(r.charge(a, Resource::Tokens, 51).is_err(), "single overdraft refused");
        r.charge(a, Resource::Tokens, 50).unwrap();
        assert!(r.charge(a, Resource::MemoryBytes, 1).is_err(), "zero memory budget");
        let log = r.agent(a).unwrap().audit();
        assert_eq!(log.count(AuditKind::Charged), 4);
        assert_eq!(log.count(AuditKind::BudgetExceeded), 3);
        assert!(log.verify());
    }

    #[test]
    fn spawning_needs_authority_and_carves_budget() {
        let (mut r, init) = registry();
        let (a, to_a) = child(&mut r, init, Budget::new(10, 100, 4096, 1), Rights::READ | Rights::SPAWN);
        assert_eq!(r.agent(init).unwrap().budget().limit(Resource::CpuSlices), 90, "carved out of init");
        assert_eq!(r.agent(init).unwrap().budget().used(Resource::Spawns), 1);
        // `a` has SPAWN but no BUDGET on itself: it cannot create children.
        let auth = r.agent(a).unwrap().self_cap();
        assert!(matches!(
            r.spawn(a, auth, "grandchild", Budget::ZERO, Rights::NONE),
            Err(AgentError::Cap(CapError::MissingRights { .. }))
        ));
        // A child asking for more than its parent has is refused.
        let auth = r.agent(init).unwrap().self_cap();
        assert!(matches!(
            r.spawn(init, auth, "greedy", Budget::new(1000, 0, 0, 0), Rights::NONE),
            Err(AgentError::Budget(_))
        ));
        // init's capability to `a` is the original; `a`'s self-capability derives from it.
        assert_eq!(r.lookup(init, to_a, Rights::ALL), Ok(Object::Agent(a)));
        assert_eq!(r.caps().descendants(r.agent(init).unwrap().caps(), to_a), Ok(1));
    }

    #[test]
    fn delegation_attenuates_and_revocation_cascades() {
        let (mut r, init) = registry();
        let (a, to_a) = child(&mut r, init, Budget::ZERO, Rights::READ);
        let (b, _) = child(&mut r, init, Budget::ZERO, Rights::READ);
        let mem = r.grant_original(init, Object::Memory { bytes: 4096 }, Rights::ALL).unwrap();
        let ro = r.delegate(init, mem, to_a, Rights::READ).unwrap();
        assert_eq!(r.lookup(a, ro, Rights::READ), Ok(Object::Memory { bytes: 4096 }));
        assert!(matches!(r.lookup(a, ro, Rights::WRITE), Err(AgentError::Cap(CapError::MissingRights { .. }))));
        // `a` holds no capability naming `b`: it cannot even address it.
        let a_self = r.agent(a).unwrap().self_cap();
        assert!(matches!(r.delegate(a, ro, a_self, Rights::READ), Err(AgentError::Cap(_))));
        let _ = b;
        // Revoking init's original takes the delegated copy with it.
        assert_eq!(r.revoke(init, mem), Ok(1));
        assert_eq!(r.lookup(a, ro, Rights::NONE), Err(AgentError::Cap(CapError::Stale)));
        // Revoking init's capability to `a` strips `a`'s self-capability.
        assert_eq!(r.revoke(init, to_a), Ok(1));
        assert_eq!(r.lookup(a, a_self, Rights::NONE), Err(AgentError::Cap(CapError::Stale)));
    }

    #[test]
    fn budget_transfer_needs_the_budget_right() {
        let (mut r, init) = registry();
        let (a, to_a) = child(&mut r, init, Budget::new(1, 0, 0, 0), Rights::READ);
        r.transfer(init, to_a, Resource::Tokens, 500).unwrap();
        assert_eq!(r.agent(a).unwrap().budget().remaining(Resource::Tokens), 500);
        assert_eq!(r.agent(init).unwrap().budget().limit(Resource::Tokens), 9_500);
        let weak = r.delegate(init, to_a, to_a, Rights::READ).unwrap(); // a's own read-only handle to itself
        assert!(matches!(r.transfer(a, weak, Resource::Tokens, 1), Err(AgentError::Cap(_))));
    }

    #[test]
    fn suspend_checkpoint_resume() {
        let (mut r, init) = registry();
        let (a, to_a) = child(&mut r, init, Budget::new(5, 0, 0, 0), Rights::READ);
        r.charge(a, Resource::CpuSlices, 2).unwrap();
        let cp = r.suspend(init, to_a).unwrap();
        assert_eq!(r.agent(a).unwrap().state(), AgentState::Suspended);
        assert_eq!(r.charge(a, Resource::CpuSlices, 1), Err(AgentError::BadState(AgentState::Suspended)));
        let mut forged = cp.clone();
        forged.budget = Budget::new(1000, 0, 0, 0);
        forged.audit_head ^= 1;
        assert_eq!(r.resume(init, to_a, &forged), Err(AgentError::CheckpointMismatch));
        r.resume(init, to_a, &cp).unwrap();
        let ag = r.agent(a).unwrap();
        assert_eq!((ag.state(), ag.epoch(), ag.budget().used(Resource::CpuSlices)), (AgentState::Ready, 1, 2));
        assert!(ag.audit().verify());
        // Without EXECUTE on `a`, `a` cannot suspend itself.
        let own = ag.self_cap();
        assert!(matches!(r.suspend(a, own), Err(AgentError::Cap(CapError::MissingRights { .. }))));
    }

    #[test]
    fn exit_revokes_what_the_agent_handed_out() {
        let (mut r, init) = registry();
        let (a, to_a) = child(&mut r, init, Budget::ZERO, Rights::READ | Rights::GRANT);
        let (b, to_b) = child(&mut r, init, Budget::ZERO, Rights::READ);
        // init lets `a` give things to `b`.
        let a_to_b = r.delegate(init, to_b, to_a, Rights::GRANT).unwrap();
        let mem = r.grant_original(a, Object::Memory { bytes: 64 }, Rights::ALL).unwrap();
        let in_b = r.delegate(a, mem, a_to_b, Rights::READ).unwrap();
        assert!(r.lookup(b, in_b, Rights::READ).is_ok());
        assert!(r.exit(a).unwrap() >= 3);
        assert_eq!(r.lookup(b, in_b, Rights::NONE), Err(AgentError::Cap(CapError::Stale)));
        assert_eq!(r.charge(a, Resource::CpuSlices, 0), Err(AgentError::NoSuchAgent));
        assert!(r.agent(a).is_none());
        assert!(r.exited(a).unwrap().audit.verify());
    }
}
