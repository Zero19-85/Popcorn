//! Storage: NVMe controllers behind the IOMMU, PopcornFS on namespace 1,
//! served under capabilities on the intent bus.
//!
//! Boot ([`init`]) attaches the first NVMe controller (an enforcing IOMMU
//! must guard it, else it is left with bus mastering off) and mounts a
//! PopcornFS volume if namespace 1 holds one. It never formats: a blank
//! disk is reported and left alone. A mounted volume is served by the
//! `popcorn-fs` agent: `init` delegates the `file` namespace to it, it
//! registers `file.open`, `file.snapshot.create` and
//! `file.snapshot.rollback`, and `init` holds the original volume
//! capability.
//!
//! `STORAGE` is a *sleeping* mutex ([`popcorn_agent::sync::Mutex`]): it is
//! held across disk I/O with interrupts on, and contenders sleep in the
//! scheduler instead of spinning. Never take it while holding a spinlock
//! (`LINUX`, `BUS`, the registry, ...). Lock order: `STORAGE` before `BUS`
//! before the agent registry. NVMe I/O is polled (MSI-X completions are
//! counted per CPU).
//!
//! The Linux personality reaches the volume only from jobs and deferred
//! work, i.e. never under its own lock (`linux.rs`).

use alloc::sync::Arc;

use popcorn_agent::sync::Mutex;
use popcorn_agent::{AgentId, Budget, with_registry};
use popcorn_bus::{BusError, SchemaId};
use popcorn_cap::{CapId, Rights};
use popcorn_frame::smp;
use popcorn_fs::blake3;
use popcorn_fs::service::{self, Volume};
use popcorn_fs::{BLOCK_SIZE, BlockDevice, FsError, IoError, PopcornFs};
use popcorn_hal::pci::{self as pcidev, PciDevice};
use popcorn_mm::Bytes;
use popcorn_nvme::hw::{self, PciNvme};
use popcorn_nvme::{Config, NvmeError};

use crate::{ipc, kprintln, platform};

/// The namespace PopcornFS lives on.
pub const NSID: u32 = 1;
/// Volume id of the boot volume.
pub const BOOT_VOLUME: u64 = 1;
/// Per-queue depth requested.
const QUEUE_DEPTH: u16 = 64;
/// Command timeout.
const TIMEOUT_MS: u64 = 5_000;

/// Key material for attribute MACs. Phase 3.2: a constant compiled into the
/// kernel (Ring 3 cannot read it, but anyone with the kernel image can);
/// a sealed per-machine key replaces it once there is somewhere to keep one.
const VOLUME_KEY_SEED: &str = "popcorn kernel volume attribute key, phase 3.2";

/// The MAC key for volume `uuid`.
pub fn volume_key(uuid: [u8; 16]) -> [u8; 32] {
    blake3::derive_key(VOLUME_KEY_SEED, &uuid)
}

/// NVMe namespace as a PopcornFS block device: 4 KiB blocks map to whole
/// LBAs; each request is split at the controller's transfer limit and
/// issued on the calling CPU's I/O queue.
pub struct NvmeDisk {
    dev: Arc<PciNvme>,
    nsid: u32,
    lbas_per_block: u64,
    blocks: u64,
    chunk: usize,
}

impl core::fmt::Debug for NvmeDisk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NvmeDisk({} ns{} {} blocks)", self.dev.addr(), self.nsid, self.blocks)
    }
}

fn io_error(e: NvmeError) -> IoError {
    IoError::Device(match e {
        NvmeError::Status { sct, sc } => (u32::from(sct) << 8) | u32::from(sc),
        NvmeError::Timeout(_) => 0x1_0000,
        _ => 0x2_0000,
    })
}

impl NvmeDisk {
    /// Namespace `nsid` of `dev` (its LBA size must divide 4 KiB).
    pub fn new(dev: Arc<PciNvme>, nsid: u32) -> Result<Self, NvmeError> {
        let ns = dev.controller().namespace(nsid)?;
        let lba = ns.lba_size as usize;
        if lba == 0 || !BLOCK_SIZE.is_multiple_of(lba) {
            return Err(NvmeError::Unsupported("LBA size does not divide 4 KiB"));
        }
        let lbas_per_block = (BLOCK_SIZE / lba) as u64;
        let max = dev.controller().info().max_transfer;
        let chunk = (max / BLOCK_SIZE).max(1) * BLOCK_SIZE;
        Ok(Self { nsid, lbas_per_block, blocks: ns.blocks / lbas_per_block, chunk, dev })
    }

    /// The controller.
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))] // self-tests; later phases
    pub fn nvme(&self) -> &Arc<PciNvme> {
        &self.dev
    }

    /// Give the controller back.
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    pub fn into_nvme(self) -> Arc<PciNvme> {
        self.dev
    }

    /// First LBA of filesystem block `block`.
    pub fn lba(&self, block: u64) -> u64 {
        block * self.lbas_per_block
    }

    fn range(&self, start: u64, len: usize) -> Result<(), IoError> {
        let n = (len / BLOCK_SIZE) as u64;
        if len == 0 || !len.is_multiple_of(BLOCK_SIZE) || start.checked_add(n).is_none_or(|e| e > self.blocks) {
            return Err(IoError::OutOfRange);
        }
        Ok(())
    }

    fn queue(&self) -> usize {
        self.dev.controller().queue_for_cpu(smp::cpu_index())
    }
}

impl BlockDevice for NvmeDisk {
    fn block_count(&self) -> u64 {
        self.blocks
    }

    fn read_blocks(&mut self, start: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.range(start, buf.len())?;
        let q = self.queue();
        let mut block = start;
        for part in buf.chunks_mut(self.chunk) {
            self.dev.controller().read(q, self.nsid, self.lba(block), part).map_err(io_error)?;
            block += (part.len() / BLOCK_SIZE) as u64;
        }
        Ok(())
    }

    fn write_blocks(&mut self, start: u64, data: &[u8]) -> Result<(), IoError> {
        self.range(start, data.len())?;
        let q = self.queue();
        let mut block = start;
        for part in data.chunks(self.chunk) {
            self.dev.controller().write(q, self.nsid, self.lba(block), part).map_err(io_error)?;
            block += (part.len() / BLOCK_SIZE) as u64;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), IoError> {
        self.dev.controller().flush(self.queue(), self.nsid).map_err(io_error)
    }
}

/// The `popcorn-fs` service agent and its intents.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(feature = "selftest"), allow(dead_code))] // read by self-tests; later phases
pub struct FileService {
    /// The agent.
    pub agent: AgentId,
    /// `init`'s capability to it.
    pub to_service: CapId,
    /// `file.open`, `file.snapshot.create`, `file.snapshot.rollback`:
    /// schema ids and the service's (original) intent capabilities.
    pub intents: [(SchemaId, CapId); 3],
}

/// Attached controllers and the served volume.
pub struct Storage {
    /// The NVMe controller, while no volume owns it.
    pub nvme: Option<Arc<PciNvme>>,
    /// The boot volume.
    pub volume: Option<Volume<NvmeDisk>>,
    /// `init`'s original capability to the volume (all rights).
    pub volume_cap: Option<CapId>,
    /// The file service, once a volume has been served.
    pub service: Option<FileService>,
}

/// Storage state (a sleeping lock: see the module docs).
pub static STORAGE: Mutex<Storage> = Mutex::new(Storage { nvme: None, volume: None, volume_cap: None, service: None });

/// The first NVMe controller (class 01:08:02) found on PCI.
pub fn find_nvme() -> Option<PciDevice> {
    pcidev::find_class(platform::devices(), pcidev::NVME_CLASS).next()
}

/// Attach the controller at `dev` with one I/O queue per CPU.
pub fn attach(dev: &PciDevice) -> Result<Arc<PciNvme>, NvmeError> {
    let frames = popcorn_mm::frames().ok_or(NvmeError::Dma)?;
    let cpus = smp::cpu_count().max(1);
    let cfg = Config {
        io_queues: cpus.min(64) as u16,
        queue_depth: QUEUE_DEPTH,
        cpus,
        now_ns: platform::now_ns,
        command_timeout_ms: TIMEOUT_MS,
    };
    hw::attach(dev.addr, frames, cfg).map(Arc::new)
}

/// Mount PopcornFS on namespace [`NSID`] of `nvme`. On failure the
/// controller comes back with the error.
pub fn mount(nvme: Arc<PciNvme>) -> Result<PopcornFs<NvmeDisk>, (FsError, Arc<PciNvme>)> {
    let mut disk = match NvmeDisk::new(nvme.clone(), NSID) {
        Ok(d) => d,
        Err(e) => return Err((FsError::Io(io_error(e)), nvme)),
    };
    // The key depends on the volume's UUID: read the superblocks first.
    let Some(uuid) = superblock_uuid(&mut disk) else {
        drop(disk);
        return Err((FsError::NotFormatted, nvme));
    };
    // A failed mount drops the disk; `nvme` keeps the controller.
    match PopcornFs::mount(disk, volume_key(uuid)) {
        Ok(fs) => Ok(fs),
        Err(e) => Err((e, nvme)),
    }
}

/// UUID of the newest valid superblock, if any.
fn superblock_uuid(disk: &mut NvmeDisk) -> Option<[u8; 16]> {
    let mut best: Option<popcorn_fs::format::Superblock> = None;
    let mut b = alloc::vec![0u8; BLOCK_SIZE];
    for slot in 0..popcorn_fs::format::RESERVED_BLOCKS {
        disk.read_blocks(slot, &mut b).ok()?;
        if let Some(sb) = popcorn_fs::format::Superblock::decode(&b)
            && best.is_none_or(|x| sb.generation > x.generation)
        {
            best = Some(sb);
        }
    }
    best.map(|s| s.uuid)
}

/// Serve `fs` as the boot volume: (once) spawn the `popcorn-fs` agent,
/// delegate it the `file` namespace and register the file intents; give
/// `init` the original volume capability. Returns it.
pub fn serve(fs: PopcornFs<NvmeDisk>) -> CapId {
    let mut st = STORAGE.lock();
    let volume = Volume::new(BOOT_VOLUME, fs);
    let caps = ipc::boot_caps().expect("boot namespaces");
    if st.service.is_none() {
        let mut bus = ipc::BUS.lock();
        let svc = with_registry(|r| {
            let auth = r.agent(caps.init).expect("init").self_cap();
            let (agent, to_service) =
                r.spawn(caps.init, auth, "popcorn-fs", Budget::ZERO, Rights::READ).map_err(BusError::Denied)?;
            let ns = r.delegate(caps.init, caps.namespaces[0], to_service, Rights::WRITE).map_err(BusError::Denied)?;
            let [open, create, rollback] = service::schemas();
            let intents = [
                bus.register(r, agent, ns, open)?,
                bus.register(r, agent, ns, create)?,
                bus.register(r, agent, ns, rollback)?,
            ];
            Ok::<_, BusError>(FileService { agent, to_service, intents })
        })
        .unwrap_or_else(|e| panic!("file service: {e:?}"));
        st.service = Some(svc);
    }
    let cap =
        with_registry(|r| volume.grant(r, caps.init, Rights::ALL)).unwrap_or_else(|e| panic!("volume cap: {e:?}"));
    st.volume = Some(volume);
    st.volume_cap = Some(cap);
    cap
}

#[cfg_attr(not(feature = "selftest"), allow(dead_code))]
/// Stop serving the boot volume (revoking every capability to it and to
/// files opened through it) and hand the filesystem back.
pub fn unserve() -> Option<PopcornFs<NvmeDisk>> {
    let mut st = STORAGE.lock();
    let vol = st.volume.take()?;
    if let Some(cap) = st.volume_cap.take() {
        let init = ipc::init_agent();
        let _ = with_registry(|r| {
            r.revoke(init, cap)?;
            r.delete(init, cap)
        });
    }
    Some(vol.into_fs())
}

fn report_controller(nvme: &PciNvme) {
    let c = nvme.controller();
    let info = c.info();
    let (major, minor, _) = info.version;
    kprintln!(
        "  nvme        {} '{}' sn '{}' fw '{}' NVMe {}.{}; IOMMU domain {}, bus mastering on",
        nvme.addr(),
        info.identify.model,
        info.identify.serial,
        info.identify.firmware,
        major,
        minor,
        nvme.domain(),
    );
    for ns in c.namespaces() {
        kprintln!("              ns{} {} ({} x {} B LBAs)", ns.nsid, Bytes(ns.bytes()), ns.blocks, ns.lba_size);
    }
    kprintln!(
        "              {} I/O queue pair(s) x {} (one per CPU), {} MSI-X vector(s), max transfer {}",
        c.queue_count(),
        info.queue_depth,
        nvme.routes().len(),
        Bytes(info.max_transfer as u64),
    );
}

fn report_volume(fs: &PopcornFs<NvmeDisk>) {
    let i = fs.info();
    kprintln!(
        "  popcornfs   mounted ns{}: generation {}, {} of {} blocks in use, root {}",
        NSID,
        i.generation,
        i.used_blocks,
        i.total_blocks,
        i.root_digest.short(8),
    );
}

/// Find, attach and mount; report.
pub fn init() {
    let Some(dev) = find_nvme() else {
        kprintln!("  storage     no NVMe controller");
        return;
    };
    let nvme = match attach(&dev) {
        Ok(n) => n,
        Err(e) => {
            kprintln!("  storage     NVMe {} not attached: {} (bus mastering stays off)", dev.addr, e.describe());
            return;
        }
    };
    report_controller(&nvme);
    match mount(nvme) {
        Ok(fs) => {
            report_volume(&fs);
            serve(fs);
            kprintln!(
                "              served by agent 'popcorn-fs': file.open, file.snapshot.create, file.snapshot.rollback"
            );
        }
        Err((e, nvme)) => {
            match e {
                FsError::NotFormatted => {
                    kprintln!("  popcornfs   ns{} holds no PopcornFS volume (not formatting)", NSID)
                }
                e => kprintln!("  popcornfs   \x1b[91mmount failed: {:?}\x1b[0m", e),
            }
            STORAGE.lock().nvme = Some(nvme);
        }
    }
}
