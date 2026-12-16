//! Measured boot, attestation and hardware-input provenance
//! ([`ophanim_attest`]) in the kernel.
//!
//! `init` (before storage, after IPC) does, in order:
//! 1. **TPM.** `frame::tpm::probe` finds a TPM 2.0 through the ACPI `TPM2`
//!    table (CRB or FIFO/TIS locality 0, a claimed MMIO window); the safe
//!    [`ophanim_attest::tpm::Tpm`] driver speaks the command protocol over
//!    it. Without one, the PCR bank is software only (deterministic, logged).
//! 2. **Entropy.** RDRAND, TSC jitter and the TPM's `GetRandom` are mixed
//!    into a SHAKE256 pool.
//! 3. **Machine key.** With a TPM: a 32-byte seed in TPM NV index
//!    [`NV_MACHINE_SEED`] (created from the pool the first time), so the key,
//!    the attestation key and every AetherionFS volume key survive reboots.
//!    Without persistent NV: a **per-boot** key from the pool (attributes
//!    MAC'd in an earlier boot then read as tampered; see
//!    [`crate::storage::volume_key`]).
//! 4. **Measurements.** The kernel image (text + rodata as loaded) into PCR
//!    8, the attestation key and the key source into PCR 11, and the
//!    security invariants into PCR 10: IOMMU enforcement, a live walk of the
//!    kernel page tables for W^X, NX/SMEP/SMAP, the framekernel build rule,
//!    SEV/SEV-ES/SEV-SNP/TDX. Ring-3 programs are measured into PCR 9 as the
//!    Linux personality loads them (a job: no `LINUX` lock).
//! 5. **Service.** Agent `attest` (child of `init`) serves `attest.quote`,
//!    `attest.verify` and `attest.hid_batch` in a new `attest` namespace;
//!    `init` holds the original `Object::Attest(1)` capability and the
//!    Linux personality a READ | EXECUTE | GRANT copy (`/dev/aetherion-attest`).
//!    Thread `attest_keeper` serves the intents and polls the HID source (the
//!    simulated player under QEMU), stamping every report with the TSC as
//!    it arrives; input is routed only to the focused sealed session, in
//!    batches signed with that session's ML-DSA key.
//!
//! Lock order: `ATTEST` is a sleeping mutex, never held with `LINUX`, `KV`,
//! `ACCEL`, `STORAGE` or `GPU`, taken before the registry / `BUS` /
//! `SCHED` spinlocks. Signing (slow) runs under `ATTEST` with no spinlock
//! held: the intent path authorizes under the registry, drops it, signs,
//! then audits.

#![cfg_attr(not(feature = "selftest-attest"), allow(dead_code))] // agent API: first user is the attest self-test

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use cherub_cap::{CapId, Rights};
use cherub_crypto::rand::{EntropyPool, Source};
use cherub_crypto::secret::Key32;
use cherub_crypto::sha2::sha256;
use cherub_crypto::sha3::shake256;
use dominion_bus::{BusError, Inbound, Listener, SchemaId};
use ophanim_agent::sched::{self, Placement, Process, Tid};
use ophanim_agent::sync::Mutex;
use ophanim_agent::{AgentId, Budget, Object, with_registry};
use ophanim_attest::pcr::{EventKind, PCR_KERNEL, PCR_KEYS};
use ophanim_attest::security::flag;
use ophanim_attest::service::{self, Outbox};
use ophanim_attest::tpm::{Interface, Tpm, TpmRegs};
use ophanim_attest::{AttestConfig, Attestor, IommuKind, SecurityState, SignedQuote};
use seraph_frame::mmio::MmioRegion;
use seraph_frame::sync::{InitOnce, SpinLock};
use seraph_frame::{cpu, paging, tpm as ftpm};
use seraph_hal::hid::{HidSource, RawInput, SimulatedHid, Stamper};

use crate::{ipc, kprintln, platform};

/// TPM NV index of the machine seed (owner range).
pub const NV_MACHINE_SEED: u32 = 0x01C2_0F00;
/// `attest_keeper` period while a session is sealed (HID polling).
pub const HID_PERIOD_NS: u64 = 10_000_000;
/// `attest_keeper` period otherwise (intents only).
pub const IDLE_PERIOD_NS: u64 = 50_000_000;

/// Locality-0 registers of the TPM as [`TpmRegs`] (bounds-checked MMIO;
/// a failed access reads as all-ones, like an absent device).
struct MmioTpm(MmioRegion);

impl TpmRegs for MmioTpm {
    fn read8(&mut self, off: u64) -> u8 {
        self.0.read8(off).unwrap_or(0xff)
    }
    fn write8(&mut self, off: u64, v: u8) {
        let _ = self.0.write8(off, v);
    }
    fn read32(&mut self, off: u64) -> u32 {
        self.0.read32(off).unwrap_or(u32::MAX)
    }
    fn write32(&mut self, off: u64, v: u32) {
        let _ = self.0.write32(off, v);
    }
    fn pause(&mut self) {
        let until = platform::now_ns() + 10_000;
        while platform::now_ns() < until {
            core::hint::spin_loop();
        }
    }
}

/// Where the machine key comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySource {
    /// TPM NV storage (persistent); `created` on this boot.
    TpmNv {
        /// The seed was created on this boot.
        created: bool,
    },
    /// Per boot (no persistent TPM storage).
    Ephemeral,
}

/// The machine key and its source (fixed at boot).
#[derive(Clone, Copy)]
struct MachineKey {
    key: [u8; 32],
    source: KeySource,
}

static MACHINE: InitOnce<Option<MachineKey>> = InitOnce::new(None);

/// The `attest` service: agent, intents, connections.
#[derive(Debug)]
pub struct AttestService {
    /// The agent (handler of the `attest.*` intents).
    pub agent: AgentId,
    /// `init`'s capability naming the agent.
    pub to_agent: CapId,
    /// `attest.quote`, `attest.verify`, `attest.hid_batch`: schema ids and
    /// the service's original intent capabilities.
    pub intents: [(SchemaId, CapId); 3],
    listeners: Vec<Listener>,
    inbound: Vec<Inbound>,
}

/// The attestation subsystem.
pub struct Attest {
    /// The attestor.
    pub attestor: Attestor,
    /// Quotes signed for `attest.quote` senders.
    pub outbox: Outbox,
    /// The service (if it started).
    pub service: Option<AttestService>,
    /// The hardware input source.
    hid: Box<dyn HidSource + Send>,
    stamper: Stamper,
    raw: Vec<(RawInput, u64)>,
}

/// The attestation subsystem (sleeping mutex; see the module docs).
pub static ATTEST: Mutex<Option<Box<Attest>>> = Mutex::new(None);
/// What the TPM probe found (for the hardware inventory).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TpmStatus {
    /// Not probed yet.
    Unknown,
    /// No ACPI `TPM2` table.
    Absent,
    /// A TPM 2.0 driven by Aetherion (measurements mirrored into its PCRs).
    Active(Interface),
    /// Described by firmware but not usable here (e.g. an AMD fTPM or Intel
    /// PTT that needs ACPI start methods, or a CRB outside the PC-client
    /// window).
    Unusable(ftpm::TpmProbeError),
    /// Found, but `TPM2_Startup` failed.
    Failed(Interface),
}

static TPM_STATUS: SpinLock<TpmStatus> = SpinLock::new(TpmStatus::Unknown);

/// The TPM probe result.
pub fn tpm_status() -> TpmStatus {
    *TPM_STATUS.lock()
}

static ATTESTD: AtomicU64 = AtomicU64::new(0);
/// A sealed session has the input focus (kept by `attest_keeper`).
static SEALED: AtomicBool = AtomicBool::new(false);
/// Name of the HID source `attest_keeper` reads.
static HID_NAME: SpinLock<&'static str> = SpinLock::new("none");
static RUNNING: AtomicBool = AtomicBool::new(false);
/// `init`'s original `Object::Attest` capability.
static INIT_CAP: SpinLock<Option<CapId>> = SpinLock::new(None);

/// The machine key (32 bytes): persistent with a TPM, per boot otherwise.
/// Before [`init`] (or if it never ran) a per-boot key is made on first use.
/// The copy handed out is wiped when the caller drops it.
pub fn machine_key() -> Key32 {
    MACHINE.init(|m| *m = Some(MachineKey { key: pool(None).extract(), source: KeySource::Ephemeral }));
    loop {
        // Set by [`init`] on the BSP before any user; spin only past a
        // concurrent first initialisation.
        if let Some(Some(m)) = MACHINE.get() {
            return Key32::new(m.key);
        }
        core::hint::spin_loop();
    }
}

/// Where the machine key came from.
pub fn key_source() -> KeySource {
    MACHINE.get().and_then(|m| *m).map_or(KeySource::Ephemeral, |m| m.source)
}

/// Whether attestation runs.
pub fn running() -> bool {
    RUNNING.load(Ordering::Acquire)
}

/// `init`'s original attestation capability (for the Linux personality).
pub fn init_cap() -> Option<CapId> {
    *INIT_CAP.lock()
}

/// An entropy pool: RDRAND, TSC jitter, boot facts, and the TPM if given.
fn pool(tpm: Option<&mut Tpm<MmioTpm>>) -> EntropyPool {
    let mut p = EntropyPool::new();
    for _ in 0..32 {
        if let Some(r) = cpu::rdrand64() {
            p.add(Source::Rdrand, &r.to_le_bytes());
        }
    }
    // Jitter: the low bits of TSC deltas around a little work.
    let mut prev = cpu::rdtsc();
    let mut acc = [0u8; 64];
    for slot in acc.iter_mut() {
        let mut x = prev;
        for _ in 0..64 {
            x = x.rotate_left(7) ^ cpu::rdtsc();
        }
        let now = cpu::rdtsc();
        *slot = (now.wrapping_sub(prev) ^ x) as u8;
        prev = now;
    }
    p.add(Source::Jitter, &acc);
    p.add(Source::Other, &platform::now_ns().to_le_bytes());
    if let Some(t) = tpm {
        let _ = t.stir(&mut p, 32);
    }
    p
}

/// The security state as found now.
fn security_state(tpm: bool, key: KeySource) -> SecurityState {
    let mut s = SecurityState::default();
    let fw = platform::firewall();
    if fw.is_enforcing() {
        s.flags |= flag::IOMMU_ENFORCING;
        s.iommu = match fw {
            power_iommu::Firewall::Enforcing { kind: seraph_frame::iommu::Kind::AmdVi, .. }
            | power_iommu::Firewall::Degraded { kind: seraph_frame::iommu::Kind::AmdVi, .. } => IommuKind::AmdVi,
            _ => IommuKind::VtD,
        };
    }
    if let Some(wx) = paging::audit_kernel_wx() {
        s.wx_pages = wx.leaves;
        s.wx_violations = wx.writable_executable + wx.user;
        if s.wx_violations == 0 && wx.leaves > 0 {
            s.flags |= flag::KERNEL_WX;
        }
    }
    let (smep, smap, nx) = cpu::protections();
    for (on, f) in [(nx, flag::NX), (smep, flag::SMEP), (smap, flag::SMAP)] {
        if on {
            s.flags |= f;
        }
    }
    // `cargo xtask check-unsafe` refuses to build a kernel that breaks it.
    s.flags |= flag::FRAMEKERNEL;
    let c = cpu::confidential();
    for (on, f) in [(c.sev, flag::SEV), (c.sev_es, flag::SEV_ES), (c.sev_snp, flag::SEV_SNP), (c.tdx, flag::TDX)] {
        if on {
            s.flags |= f;
        }
    }
    s.flags |= if tpm { flag::HW_TPM } else { flag::SOFT_PCR };
    s.flags |= match key {
        KeySource::TpmNv { .. } => flag::KEY_TPM_NV,
        KeySource::Ephemeral => flag::KEY_EPHEMERAL,
    };
    s.flags |= flag::ENCLAVE_KERNEL;
    if c.sev_snp || c.tdx {
        s.flags |= flag::ENCLAVE_HW;
    }
    s
}

/// The TPM, if the firmware describes a usable one.
fn probe_tpm() -> Option<Tpm<MmioTpm>> {
    match ftpm::probe() {
        Ok(w) => {
            let iface = match w.interface {
                ftpm::TpmInterface::Crb => Interface::Crb,
                ftpm::TpmInterface::Fifo => Interface::Fifo,
            };
            let mut t = Tpm::new(MmioTpm(w.regs), iface);
            match t.startup() {
                Ok(()) => {
                    *TPM_STATUS.lock() = TpmStatus::Active(iface);
                    Some(t)
                }
                Err(e) => {
                    *TPM_STATUS.lock() = TpmStatus::Failed(iface);
                    kprintln!("  attest      \x1b[91mTPM 2.0 ({:?}) does not start: {:?}\x1b[0m", iface, e);
                    None
                }
            }
        }
        Err(ftpm::TpmProbeError::NoTable) => {
            *TPM_STATUS.lock() = TpmStatus::Absent;
            None
        }
        Err(e) => {
            *TPM_STATUS.lock() = TpmStatus::Unusable(e);
            kprintln!("  attest      TPM 2.0 not usable: {:?}", e);
            None
        }
    }
}

/// Measure the boot, derive the machine key and start the `attest` service.
pub fn init() {
    let t0 = platform::now_ns();
    let mut tpm = probe_tpm();
    let iface = tpm.as_ref().map(Tpm::interface);
    // Seeds and keys below are `Key32`s: wiped when `init` returns.
    let fresh = Key32::new(pool(tpm.as_mut()).extract());
    // The machine key.
    let (seed, source) = match tpm.as_mut().map(|t| t.machine_seed(NV_MACHINE_SEED, &fresh)) {
        Some(Ok((s, created))) => (Key32::new(s), KeySource::TpmNv { created }),
        Some(Err(e)) => {
            kprintln!("  attest      TPM NV unavailable ({:?}): per-boot machine key", e);
            (fresh, KeySource::Ephemeral)
        }
        None => (fresh, KeySource::Ephemeral),
    };
    let key = Key32::new(shake256(&[b"aetherion machine key v1", &seed[..]]));
    if MACHINE.init(|m| *m = Some(MachineKey { key: *key, source })).is_none() {
        kprintln!("  attest      \x1b[91mmachine key was used before attestation started\x1b[0m");
    }
    // The attestation key: persistent with the machine seed, else per boot.
    let ak_seed = Key32::new(shake256(&[b"aetherion attestation key v1", &seed[..]]));
    let drbg_seed = Key32::new(pool(tpm.as_mut()).extract());
    let boot: [u8; 32] = shake256(&[b"aetherion boot id", &drbg_seed[..]]);
    let has_tpm = tpm.is_some();
    let mut a = Attestor::new(AttestConfig {
        seed: drbg_seed,
        ak_seed,
        boot_id: boot[..16].try_into().expect("16 bytes"),
        tsc_hz: platform::clock().map_or(0, |c| c.tsc_hz),
        tpm: tpm.map(|t| Box::new(t) as Box<dyn ophanim_attest::tpm::PcrDevice>),
    });
    let img = paging::kernel_image();
    a.measure(PCR_KERNEL, EventKind::Kernel, &sha256(&[img]), ophanim_attest::pcr::KERNEL_EVENT);
    let what: &[u8] = match source {
        KeySource::TpmNv { .. } => b"machine key: TPM NV seed",
        KeySource::Ephemeral => b"machine key: per boot",
    };
    a.measure(PCR_KEYS, EventKind::Key, &sha256(&[what]), what);
    let sec = security_state(has_tpm, source);
    a.set_security(sec);
    let svc = start_service();
    let agent = svc.as_ref().map(|s| s.agent);
    // Real keyboards and mice when an xHCI is attached (the USB driver
    // queues their reports with the TSC of arrival), else the simulated
    // player.
    let hid: Box<dyn HidSource + Send> =
        crate::usb::hid_source().unwrap_or_else(|| Box::new(SimulatedHid::new()) as Box<dyn HidSource + Send>);
    let hid_name = hid.name();
    *HID_NAME.lock() = hid_name;
    let pcr8 = a.bank().read(PCR_KERNEL);
    let log = a.log().len();
    *ATTEST.lock() = Some(Box::new(Attest {
        attestor: a,
        outbox: Outbox::default(),
        service: svc,
        hid,
        stamper: Stamper::default(),
        raw: Vec::new(),
    }));
    let mut p = Process::kernel("attest");
    match p.spawn_on("attest-keeper", agent, Placement::Any, attest_keeper) {
        Ok(t) => ATTESTD.store(t.0, Ordering::Release),
        Err(e) => kprintln!("  attest      \x1b[91mattest-keeper not started: {:?}\x1b[0m", e),
    }
    RUNNING.store(true, Ordering::Release);
    let c = cpu::confidential();
    kprintln!(
        "  attest      PCRs: {}; machine key: {}; kernel image {} KiB -> PCR 8 {:02x}{:02x}{:02x}{:02x}..; {} events in {} ms",
        match iface {
            Some(i) => alloc::format!("TPM 2.0 {:?} + software log", i),
            None => alloc::string::String::from("software bank (no TPM)"),
        },
        match source {
            KeySource::TpmNv { created: true } => "TPM NV (created)",
            KeySource::TpmNv { created: false } => "TPM NV",
            KeySource::Ephemeral => "per boot (no persistent TPM NV)",
        },
        img.len() >> 10,
        pcr8[0],
        pcr8[1],
        pcr8[2],
        pcr8[3],
        log,
        (platform::now_ns() - t0) / 1_000_000,
    );
    kprintln!(
        "              security: iommu {} ({}), kernel W^X {} leaves / {} violations, nx {} smep {} smap {}; SEV {} SEV-ES {} SEV-SNP {} TDX {}; enclaves: {}",
        sec.iommu.name(),
        if sec.has(flag::IOMMU_ENFORCING) { "enforcing" } else { "absent" },
        sec.wx_pages,
        sec.wx_violations,
        sec.has(flag::NX),
        sec.has(flag::SMEP),
        sec.has(flag::SMAP),
        c.sev,
        c.sev_es,
        c.sev_snp,
        c.tdx,
        if sec.has(flag::ENCLAVE_HW) { "kernel + memory encryption" } else { "kernel-enforced" },
    );
    match agent {
        Some(a) => kprintln!(
            "              agent {} serves attest.quote/attest.verify/attest.hid_batch (ML-DSA-65 quotes, ML-KEM-768); HID: {}",
            a,
            hid_name
        ),
        None => kprintln!("              \x1b[91mattest.* intents not served\x1b[0m"),
    }
}

/// Agent `attest`, the `attest` namespace and its intents; `init`'s
/// original `Object::Attest(1)` capability.
fn start_service() -> Option<AttestService> {
    let caps = ipc::boot_caps()?;
    let mut bus = ipc::BUS.lock();
    let r = with_registry(|r| {
        let auth = r.agent(caps.init).expect("init").self_cap();
        let (agent, to_agent) =
            r.spawn(caps.init, auth, "attest", Budget::ZERO, Rights::READ).map_err(BusError::Denied)?;
        let ns = bus.create_namespace(r, caps.init, caps.root, "attest")?;
        let ns_svc = r.delegate(caps.init, ns, to_agent, Rights::WRITE).map_err(BusError::Denied)?;
        let [quote, verify, hid] = service::schemas();
        let intents = [
            bus.register(r, agent, ns_svc, quote)?,
            bus.register(r, agent, ns_svc, verify)?,
            bus.register(r, agent, ns_svc, hid)?,
        ];
        let listeners = intents.iter().map(|&(_, c)| bus.listen(r, agent, c)).collect::<Result<Vec<_>, _>>()?;
        let cap = r.grant_original(caps.init, Object::Attest(1), Rights::ALL).map_err(BusError::Denied)?;
        Ok::<_, BusError>((AttestService { agent, to_agent, intents, listeners, inbound: Vec::new() }, cap))
    });
    match r {
        Ok((svc, cap)) => {
            *INIT_CAP.lock() = Some(cap);
            Some(svc)
        }
        Err(e) => {
            kprintln!("  attest      \x1b[91mservice not started: {:?}\x1b[0m", e);
            None
        }
    }
}

impl Attest {
    /// Accept new intent connections and serve what they sent.
    fn serve_intents(&mut self) {
        let Attest { attestor, outbox, service: Some(svc), .. } = self else { return };
        for l in &svc.listeners {
            while let Some(i) = l.accept() {
                svc.inbound.push(i);
            }
        }
        for inbound in &mut svc.inbound {
            let _ = inbound.serve(8, |d| {
                let req = match service::decode(d) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                if let Err(e) = with_registry(|r| service::authorize(r, &req)) {
                    return e;
                }
                // Signing is slow: no spinlock held.
                let o = service::execute(attestor, outbox, &req, cpu::rdtsc(), platform::now_ns());
                with_registry(|r| service::audit(r, &req, o))
            });
        }
    }

    /// Poll the input source and route what arrived (stamped now).
    fn poll_hid(&mut self) {
        self.raw.clear();
        self.hid.poll_timed(cpu::rdtsc(), &mut self.raw);
        for &(r, tsc) in &self.raw {
            let e = self.stamper.stamp(r, tsc);
            self.attestor.hid_input(e);
        }
    }
}

/// Whether a sealed session has the input focus: input then goes only to
/// it, so nothing (the USB console echo included) may show it.
pub fn input_sealed() -> bool {
    SEALED.load(Ordering::Acquire)
}

/// The HID source attestation reads ("usb-hid", "simulated", ...).
pub fn hid_source_name() -> &'static str {
    *HID_NAME.lock()
}

fn attest_keeper() {
    loop {
        let sealed = {
            let mut g = ATTEST.lock();
            let Some(at) = g.as_mut() else { break };
            at.serve_intents();
            let sealed = at.attestor.focus().is_some();
            SEALED.store(sealed, Ordering::Release);
            if sealed {
                at.poll_hid();
            }
            sealed
        };
        let period = if sealed { HID_PERIOD_NS } else { IDLE_PERIOD_NS };
        sched::block(Some(platform::now_ns() + period));
    }
}

/// Wake `attest_keeper` (an intent was sent, a session was sealed).
pub fn kick() {
    let t = ATTESTD.load(Ordering::Acquire);
    if t != 0 {
        sched::wake(Tid(t));
    }
}

/// Run `f` on the attestor (`None`: attestation is not running). Takes
/// `ATTEST`: never call with a spinlock or another sleeping mutex held.
pub fn with<R>(f: impl FnOnce(&mut Attestor) -> R) -> Option<R> {
    let (r, focused) = {
        let mut g = ATTEST.lock();
        let at = g.as_mut()?;
        let before = at.attestor.focus();
        let r = f(&mut at.attestor);
        (r, at.attestor.focus().is_some() && at.attestor.focus() != before)
    };
    if focused {
        kick();
    }
    Some(r)
}

/// Hand `agent` the quote `attest.quote` signed for it (serial `serial`).
pub fn take_quote(agent: AgentId, serial: u64) -> Option<SignedQuote> {
    ATTEST.lock().as_mut()?.outbox.take(agent, serial)
}

/// Quotes waiting in the outbox.
pub fn outbox_len() -> usize {
    ATTEST.lock().as_ref().map_or(0, |a| a.outbox.len())
}

/// The `attest` service's intents (for clients to connect).
pub fn intents() -> Option<[(SchemaId, CapId); 3]> {
    ATTEST.lock().as_ref()?.service.as_ref().map(|s| s.intents)
}

/// The service's agent and `init`'s capability naming it.
pub fn service_agent() -> Option<(AgentId, CapId)> {
    ATTEST.lock().as_ref()?.service.as_ref().map(|s| (s.agent, s.to_agent))
}
