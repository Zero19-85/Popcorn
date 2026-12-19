//! Storage: NVMe controllers behind the IOMMU, AetherionFS on namespace 1,
//! served under capabilities on the intent bus.
//!
//! Boot ([`init`]) attaches the NVMe controllers in address order (an
//! enforcing IOMMU must guard each, else it is left with bus mastering off)
//! and mounts the first AetherionFS volume found on a namespace 1.
//!
//! **RAM root from a boot module.** If no NVMe namespace 1 holds a valid
//! AetherionFS volume and Limine loaded a module whose path ends in `.pfs` or
//! `rootfs.img` (`module_path:` in `limine.conf`, e.g. `cargo xtask
//! usb-image --rootfs`), that image is copied into owned 4 KiB frames
//! ([`RamDisk`]) and mounted as the boot volume instead. It is writable in
//! RAM and **volatile**: writes, commits and snapshots (including the commit
//! `reboot` / `poweroff` performs) reach only the copy, which is discarded
//! at power-off; the module bytes (read-only `KernelAndModules` memory) and
//! the stick they came from are never written. An NVMe volume always wins.
//!
//! **Bare metal is non-destructive.** Boot never formats, and a controller
//! whose namespace 1 holds no valid AetherionFS superblock is never written:
//! only its superblock slots are read, nothing of it is served (no volume,
//! no raw lane namespace, no KV cold tier), and it is shut down again (in
//! self-test builds the first one is kept for the NVMe self-test, which
//! formats its scratch image). The raw namespaces 2 and 3 are served only
//! on the controller that holds the mounted AetherionFS volume, so a desktop's
//! Windows or Linux drive is never handed to a writer. A mounted volume is
//! served by the
//! `cherub-fs` agent: `init` delegates the `file` namespace to it, it
//! registers `file.open`, `file.snapshot.create` and
//! `file.snapshot.rollback`, and `init` holds the original volume
//! capability.
//!
//! `STORAGE` is a *sleeping* mutex ([`ophanim_agent::sync::Mutex`]): it is
//! held across disk I/O with interrupts on, and contenders sleep in the
//! scheduler instead of spinning. Never take it while holding a spinlock
//! (`LINUX`, `BUS`, the registry, ...). Lock order: `STORAGE` before `BUS`
//! before the agent registry. NVMe I/O is polled (MSI-X completions are
//! counted per CPU).
//!
//! The Linux personality reaches the volume only from jobs and deferred
//! work, i.e. never under its own lock (`linux.rs`).
//!
//! **Bypass lanes.** If the controller has a namespace [`LANE_NSID`] (never
//! the AetherionFS one), it is served raw to `/dev/nvme-lane` ([`NvmeLanes`]):
//! a lane's data area (shared memory Ring 3 maps rw- NX) is mapped into the
//! controller's IOMMU domain together with a read-only PRP table page, and
//! its batches go to the controller zero copy, one doorbell per batch.
//! `init` holds the original `Object::BlockLane` capability. Lane work runs
//! under `STORAGE` like volume work; a region is unmapped from the domain
//! (IOTLB invalidated) before its memory can be freed.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use cherub_fs::blake3;
use cherub_fs::service::{self, Volume};
use cherub_fs::{AetherionFs, BLOCK_SIZE, BlockDevice, FsError, IoError};
use cherub_mm::Bytes;
use dominion_bus::{BusError, SchemaId};
use ophanim_agent::sync::Mutex;
use ophanim_agent::{AgentId, Budget, with_registry};
use seraph_frame::addr::PageSize;
use seraph_frame::boot::Module;
use seraph_frame::mem::PhysFrame;
use seraph_frame::shm::SharedMemory;
use seraph_frame::smp;
use seraph_frame::sync::SpinLock;
use seraph_hal::pci::{self as pcidev, PciDevice};
use seraph_nvme::hw::{self, PciNvme};
use seraph_nvme::{Config, DirectIo, DirectOp, DirectRegion, NamespaceInfo, NvmeError};
use virtue_linux::errno::{self, Errno};
use virtue_linux::sysfs::NvmeController;
use virtue_linux::{BlockGeometry, BlockLanes, BlockOp, BlockOpKind};

use crate::{ipc, kprintln, platform};

/// The namespace AetherionFS lives on.
pub const NSID: u32 = 1;
/// The namespace served raw to bypass lanes, if the controller has it.
pub const LANE_NSID: u32 = 2;
/// NVMe namespace reserved for the KV-cache cold tier (dominion-kv; zero-copy
/// writes and BLAKE3-verified reads through the same direct path as lanes).
pub const KV_NSID: u32 = 3;
/// Volume id of the boot volume.
pub const BOOT_VOLUME: u64 = 1;
/// Per-queue depth requested.
const QUEUE_DEPTH: u16 = 64;
/// Command timeout.
const TIMEOUT_MS: u64 = 5_000;

/// Key material for attribute MACs. Phase 3.2: a constant compiled into the
/// kernel (Ring 3 cannot read it, but anyone with the kernel image can);
/// a sealed per-machine key replaces it once there is somewhere to keep one.
const VOLUME_KEY_CONTEXT: &str = "aetherion volume attribute key v2 (machine key, volume uuid)";

/// The MAC key for volume `uuid`: derived from the machine key
/// ([`crate::attest::machine_key`]), so it is sealed in the TPM's NV storage
/// when there is one and **per boot** otherwise (attributes MAC'd in an
/// earlier boot then read as tampered). Never a constant in the image.
pub fn volume_key(uuid: [u8; 16]) -> cherub_crypto::secret::Key32 {
    let mut m = cherub_crypto::secret::Secret::new([0u8; 48]);
    m[..32].copy_from_slice(&crate::attest::machine_key()[..]);
    m[32..].copy_from_slice(&uuid);
    cherub_crypto::secret::Key32::new(blake3::derive_key(VOLUME_KEY_CONTEXT, &m[..]))
}

/// A volatile RAM copy of a boot module: one owned 4 KiB frame per
/// AetherionFS block (no large contiguous allocation), read and written by
/// copy. Flushing has nothing to make durable. Dropping it gives every frame
/// back.
pub struct RamDisk {
    blocks: Vec<PhysFrame>,
    /// Where it came from (`limine.conf`'s module path).
    path: alloc::string::String,
    /// The module's size in bytes (the disk is that, rounded up to blocks).
    bytes: u64,
}

impl core::fmt::Debug for RamDisk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "RamDisk({} {} blocks)", self.path, self.blocks.len())
    }
}

impl RamDisk {
    /// Copy `module` into fresh frames (the tail of its last block zeroed).
    /// On failure every frame taken is given back.
    pub fn copy_of(module: &Module) -> Result<Self, &'static str> {
        let frames = cherub_mm::frames().ok_or("no frame allocator")?;
        let count = module.len().div_ceil(BLOCK_SIZE as u64);
        let mut disk = Self { blocks: Vec::new(), path: module.path().into(), bytes: module.len() };
        disk.blocks.try_reserve_exact(count as usize).map_err(|_| "out of memory")?;
        let mut buf = alloc::vec![0u8; BLOCK_SIZE];
        for b in 0..count {
            let frame = frames.alloc(PageSize::Size4K).ok_or("out of memory")?;
            let at = b * BLOCK_SIZE as u64;
            let n = (module.len() - at).min(BLOCK_SIZE as u64) as usize;
            buf.fill(0);
            let ok = module.read(at, &mut buf[..n]) && frame.write_bytes(0, &buf);
            disk.blocks.push(frame);
            if !ok {
                return Err("module read failed");
            }
        }
        Ok(disk)
    }

    /// The module path it was copied from.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The module's size in bytes.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Drop for RamDisk {
    fn drop(&mut self) {
        if let Some(frames) = cherub_mm::frames() {
            for f in self.blocks.drain(..) {
                frames.free(f);
            }
        }
    }
}

impl BlockDevice for RamDisk {
    fn block_count(&self) -> u64 {
        self.blocks.len() as u64
    }

    fn read_blocks(&mut self, start: u64, buf: &mut [u8]) -> Result<(), IoError> {
        ram_range(start, buf.len(), self.block_count())?;
        for (i, chunk) in buf.as_chunks_mut::<BLOCK_SIZE>().0.iter_mut().enumerate() {
            if !self.blocks[start as usize + i].read_bytes(0, chunk) {
                return Err(IoError::Device(0));
            }
        }
        Ok(())
    }

    fn write_blocks(&mut self, start: u64, data: &[u8]) -> Result<(), IoError> {
        ram_range(start, data.len(), self.block_count())?;
        for (i, chunk) in data.as_chunks::<BLOCK_SIZE>().0.iter().enumerate() {
            if !self.blocks[start as usize + i].write_bytes(0, chunk) {
                return Err(IoError::Device(0));
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

fn ram_range(start: u64, len: usize, count: u64) -> Result<(), IoError> {
    let n = (len / BLOCK_SIZE) as u64;
    if len == 0 || !len.is_multiple_of(BLOCK_SIZE) || start.checked_add(n).is_none_or(|e| e > count) {
        return Err(IoError::OutOfRange);
    }
    Ok(())
}

/// The device under a served volume: for the boot volume an NVMe namespace
/// or the RAM copy of a boot module, for `/data` the boot disk's data
/// partition ([`crate::data`]).
#[derive(Debug)]
pub enum RootDisk {
    /// AetherionFS on an NVMe namespace 1 (persistent).
    Nvme(NvmeDisk),
    /// A boot module copied into RAM (volatile).
    Ram(RamDisk),
    /// The boot disk's `SOVDATA` partition (persistent; `/data`).
    Usb(crate::data::UsbDisk),
}

impl RootDisk {
    /// The NVMe namespace, if the root is on one.
    #[cfg_attr(not(feature = "selftest-nvme"), allow(dead_code))]
    pub fn nvme(&self) -> Option<&NvmeDisk> {
        match self {
            Self::Nvme(d) => Some(d),
            _ => None,
        }
    }

    /// The NVMe namespace, giving up the rest.
    #[cfg_attr(not(feature = "selftest-nvme"), allow(dead_code))]
    pub fn into_nvme(self) -> Option<NvmeDisk> {
        match self {
            Self::Nvme(d) => Some(d),
            _ => None,
        }
    }

    /// The RAM copy, if the root came from a boot module.
    pub fn ram(&self) -> Option<&RamDisk> {
        match self {
            Self::Ram(r) => Some(r),
            _ => None,
        }
    }

    /// The data partition, if this is `/data`.
    pub fn usb_mut(&mut self) -> Option<&mut crate::data::UsbDisk> {
        match self {
            Self::Usb(d) => Some(d),
            _ => None,
        }
    }
}

impl BlockDevice for RootDisk {
    fn block_count(&self) -> u64 {
        match self {
            Self::Nvme(d) => d.block_count(),
            Self::Ram(d) => d.block_count(),
            Self::Usb(d) => d.block_count(),
        }
    }
    fn read_blocks(&mut self, start: u64, buf: &mut [u8]) -> Result<(), IoError> {
        match self {
            Self::Nvme(d) => d.read_blocks(start, buf),
            Self::Ram(d) => d.read_blocks(start, buf),
            Self::Usb(d) => d.read_blocks(start, buf),
        }
    }
    fn write_blocks(&mut self, start: u64, data: &[u8]) -> Result<(), IoError> {
        match self {
            Self::Nvme(d) => d.write_blocks(start, data),
            Self::Ram(d) => d.write_blocks(start, data),
            Self::Usb(d) => d.write_blocks(start, data),
        }
    }
    fn flush(&mut self) -> Result<(), IoError> {
        match self {
            Self::Nvme(d) => d.flush(),
            Self::Ram(d) => d.flush(),
            Self::Usb(d) => d.flush(),
        }
    }
}

/// NVMe namespace as an AetherionFS block device: 4 KiB blocks map to whole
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

/// One lane data area mapped into the controller's domain. Both handles
/// are kept until after the unmap, so the domain never drops the last one.
struct LaneRegion {
    region: DirectRegion,
    _data: SharedMemory,
    _table: SharedMemory,
}

/// Namespace [`LANE_NSID`] served to block lanes (zero copy, batched).
pub struct NvmeLanes {
    dev: Arc<PciNvme>,
    ns: NamespaceInfo,
    regions: BTreeMap<u64, LaneRegion>,
    next: u64,
    /// Batches and commands sent (report / self-tests).
    pub batches: u64,
    /// Commands sent to the controller.
    pub commands: u64,
}

impl core::fmt::Debug for NvmeLanes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NvmeLanes(ns{} {} regions)", self.ns.nsid, self.regions.len())
    }
}

impl NvmeLanes {
    /// Lanes on namespace `nsid` of `dev`, if it exists and is not the volume's.
    pub fn new(dev: Arc<PciNvme>, nsid: u32) -> Option<Self> {
        if nsid == NSID {
            return None;
        }
        let ns = dev.controller().namespace(nsid).ok()?;
        Some(Self { dev, ns, regions: BTreeMap::new(), next: 1, batches: 0, commands: 0 })
    }

    /// The controller.
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    pub fn nvme(&self) -> &Arc<PciNvme> {
        &self.dev
    }
}

fn lane_errno(e: NvmeError) -> Errno {
    match e {
        NvmeError::BadLength => errno::EINVAL,
        NvmeError::Status { sct: 0, sc: 0x80 } => errno::EFAULT,
        _ => errno::EIO,
    }
}

impl BlockLanes for NvmeLanes {
    type Memory = SharedMemory;

    fn geometry(&self) -> BlockGeometry {
        let max = self.dev.controller().info().max_transfer as u32;
        BlockGeometry { block: self.ns.lba_size, blocks: self.ns.blocks, max_transfer: max }
    }

    fn attach(&mut self, data: &SharedMemory) -> Result<u64, Errno> {
        let table = SharedMemory::new(1).map_err(|_| errno::ENOMEM)?;
        let region = self.dev.map_region(data, &table).map_err(|_| errno::ENOMEM)?;
        let token = self.next;
        self.next += 1;
        self.regions.insert(token, LaneRegion { region, _data: data.clone(), _table: table });
        Ok(token)
    }

    fn detach(&mut self, token: u64) {
        let Some(r) = self.regions.remove(&token) else { return };
        if let Err(e) = self.dev.unmap_region(&r.region) {
            // The domain keeps what it could not prove unmapped (leaked,
            // never freed under the device).
            kprintln!("  nvme lane   \x1b[91munmap of lane region failed: {}\x1b[0m", e.describe());
        }
        drop(r); // after the IOTLB invalidation, outside the DMA lock
    }

    fn run(&mut self, token: u64, ops: &[BlockOp]) -> Vec<i64> {
        let Some(r) = self.regions.get(&token) else { return alloc::vec![-errno::EBADF; ops.len()] };
        let lba = u64::from(self.ns.lba_size);
        let ios: Vec<DirectIo> = ops
            .iter()
            .map(|o| DirectIo {
                op: match o.kind {
                    BlockOpKind::Read => DirectOp::Read,
                    BlockOpKind::Write => DirectOp::Write,
                    BlockOpKind::Flush => DirectOp::Flush,
                },
                lba: o.dev / lba,
                offset: o.offset,
                bytes: o.bytes,
            })
            .collect();
        let c = self.dev.controller();
        let queue = c.queue_for_cpu(smp::cpu_index());
        self.batches += 1;
        self.commands += ios.len() as u64;
        match c.submit_direct(queue, self.ns.nsid, &r.region, &ios) {
            Ok(res) => res
                .into_iter()
                .zip(ops)
                .map(|(r, o)| match r {
                    Ok(()) => o.bytes as i64,
                    Err(e) => -lane_errno(e),
                })
                .collect(),
            Err(e) => alloc::vec![-lane_errno(e); ops.len()],
        }
    }

    fn attached(&self) -> usize {
        self.regions.len()
    }
}

/// The `cherub-fs` service agent and its intents.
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
    pub volume: Option<Volume<RootDisk>>,
    /// `init`'s original capability to the volume (all rights).
    pub volume_cap: Option<CapId>,
    /// The file service, once a volume has been served.
    pub service: Option<FileService>,
    /// Bypass lanes on [`LANE_NSID`], if the controller has it.
    pub lanes: Option<NvmeLanes>,
    /// `init`'s original `Object::BlockLane` capability.
    pub lane_cap: Option<CapId>,
    /// The KV-cache cold tier on [`KV_NSID`], if the controller has it.
    pub kv_cold: Option<NvmeLanes>,
}

/// Storage state (a sleeping lock: see the module docs).
pub static STORAGE: Mutex<Storage> = Mutex::new(Storage {
    nvme: None,
    volume: None,
    volume_cap: None,
    service: None,
    lanes: None,
    lane_cap: None,
    kv_cold: None,
});

/// The controller holding the volume, as `/sys/class/nvme/nvme0` and
/// `/sys/block` show it (a leaf lock: set once at mount, copied out).
static SERVED_NVME: SpinLock<Option<NvmeController>> = SpinLock::new(None);

/// The controller holding the volume (Identify facts, namespaces in
/// 512-byte sectors), if the volume is on NVMe.
pub fn served_nvme() -> Option<NvmeController> {
    SERVED_NVME.lock().clone()
}

fn record_served(nvme: &PciNvme) {
    let c = nvme.controller();
    let id = &c.info().identify;
    let facts = NvmeController {
        model: id.model.clone(),
        serial: id.serial.clone(),
        firmware: id.firmware.clone(),
        namespaces: c.namespaces().iter().map(|ns| (ns.nsid, ns.bytes() / 512)).collect(),
    };
    let old = SERVED_NVME.lock().replace(facts);
    drop(old);
}

/// The first NVMe controller (class 01:08:02) found on PCI.
#[cfg_attr(not(feature = "selftest"), allow(dead_code))] // the NVMe self-test
pub fn find_nvme() -> Option<PciDevice> {
    pcidev::find_class(platform::devices(), pcidev::NVME_CLASS).next()
}

/// Attach the controller at `dev` with one I/O queue per CPU.
pub fn attach(dev: &PciDevice) -> Result<Arc<PciNvme>, NvmeError> {
    let frames = cherub_mm::frames().ok_or(NvmeError::Dma)?;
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

/// Mount AetherionFS on namespace [`NSID`] of `nvme`. On failure the
/// controller comes back with the error.
pub fn mount(nvme: Arc<PciNvme>) -> Result<AetherionFs<RootDisk>, (FsError, Arc<PciNvme>)> {
    let disk = match NvmeDisk::new(nvme.clone(), NSID) {
        Ok(d) => d,
        Err(e) => return Err((FsError::Io(io_error(e)), nvme)),
    };
    // A failed mount drops the disk; `nvme` keeps the controller.
    mount_disk(RootDisk::Nvme(disk)).map_err(|e| (e, nvme))
}

/// Mount AetherionFS on `disk` (never formatting it). The key depends on the
/// volume's UUID: the superblocks are read first.
pub(crate) fn mount_disk(mut disk: RootDisk) -> Result<AetherionFs<RootDisk>, FsError> {
    let Some(uuid) = superblock_uuid(&mut disk) else {
        return Err(FsError::NotFormatted);
    };
    let mut fs = AetherionFs::mount(disk, *volume_key(uuid))?;
    // Modification times are wall-clock (CMOS RTC at boot + TSC).
    fs.set_clock(crate::platform::realtime_ns);
    Ok(fs)
}

/// UUID of the newest valid superblock, if any.
fn superblock_uuid(disk: &mut impl BlockDevice) -> Option<[u8; 16]> {
    let mut best: Option<cherub_fs::format::Superblock> = None;
    let mut b = alloc::vec![0u8; BLOCK_SIZE];
    for slot in 0..cherub_fs::format::RESERVED_BLOCKS {
        disk.read_blocks(slot, &mut b).ok()?;
        if let Some(sb) = cherub_fs::format::Superblock::decode(&b, None)
            && best.is_none_or(|x| sb.generation > x.generation)
        {
            best = Some(sb);
        }
    }
    best.map(|s| s.uuid)
}

/// Serve `fs` as the boot volume: (once) spawn the `cherub-fs` agent,
/// delegate it the `file` namespace and register the file intents; give
/// `init` the original volume capability. Returns it.
pub fn serve(fs: AetherionFs<RootDisk>) -> CapId {
    let mut st = STORAGE.lock();
    let volume = Volume::new(BOOT_VOLUME, fs);
    let caps = ipc::boot_caps().expect("boot namespaces");
    if st.service.is_none() {
        let mut bus = ipc::BUS.lock();
        let svc = with_registry(|r| {
            let auth = r.agent(caps.init).expect("init").self_cap();
            let (agent, to_service) =
                r.spawn(caps.init, auth, "cherub-fs", Budget::ZERO, Rights::READ).map_err(BusError::Denied)?;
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

/// Objects the boot volume keeps for files that are open and unlinked
/// (released with their last capability; self-tests check it is 0).
#[cfg_attr(not(feature = "selftest"), allow(dead_code))]
pub fn orphans() -> usize {
    STORAGE.lock().volume.as_mut().map_or(0, |v| v.fs().orphans().len())
}

#[cfg_attr(not(feature = "selftest"), allow(dead_code))]
/// Stop serving the boot volume (revoking every capability to it and to
/// files opened through it) and hand the filesystem back.
pub fn unserve() -> Option<AetherionFs<RootDisk>> {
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

fn report_volume(fs: &AetherionFs<RootDisk>) {
    let i = fs.info();
    kprintln!(
        "  aetherionfs mounted ns{}: generation {}, {} of {} blocks in use, root {}",
        NSID,
        i.generation,
        i.used_blocks,
        i.total_blocks,
        i.root_digest.short(8),
    );
}

/// Serve the raw namespaces of the controller holding the boot volume:
/// [`LANE_NSID`] to bypass lanes, [`KV_NSID`] as the KV-cache cold tier.
fn serve_raw_namespaces(nvme: &Arc<PciNvme>) {
    if let Some(lanes) = NvmeLanes::new(nvme.clone(), LANE_NSID) {
        let init = ipc::init_agent();
        let cap = with_registry(|r| {
            r.grant_original(init, ophanim_agent::Object::BlockLane(u64::from(LANE_NSID)), Rights::ALL)
        })
        .unwrap_or_else(|e| panic!("block lane cap: {e:?}"));
        let g = lanes.geometry();
        kprintln!(
            "  nvme lane   ns{} {} served raw to /dev/nvme-lane (zero-copy batches, IOMMU-mapped lane areas)",
            LANE_NSID,
            Bytes(g.blocks * u64::from(g.block)),
        );
        let mut st = STORAGE.lock();
        st.lanes = Some(lanes);
        st.lane_cap = Some(cap);
    }
    if let Some(cold) = NvmeLanes::new(nvme.clone(), KV_NSID) {
        let g = cold.geometry();
        kprintln!(
            "  kv cold     ns{} {} reserved as the KV-cache cold tier (zero-copy, BLAKE3-verified restores)",
            KV_NSID,
            Bytes(g.blocks * u64::from(g.block)),
        );
        STORAGE.lock().kv_cold = Some(cold);
    }
}

/// A controller without an AetherionFS volume: nothing of it is served. The
/// self-test build keeps the first one (its scratch disk gets formatted by
/// the NVMe self-test); otherwise it is shut down untouched.
fn leave_untouched(nvme: Arc<PciNvme>) {
    #[cfg(feature = "selftest")]
    {
        let mut st = STORAGE.lock();
        if st.nvme.is_none() {
            st.nvme = Some(nvme);
            return;
        }
    }
    match Arc::try_unwrap(nvme) {
        Ok(n) => {
            let addr = n.addr();
            if let Err(e) = n.detach() {
                kprintln!("              \x1b[91m{} shutdown: {}\x1b[0m", addr, e.describe());
            }
        }
        // Still referenced (cannot happen after a failed mount): keep it
        // attached but unserved.
        Err(n) => {
            let mut st = STORAGE.lock();
            if st.nvme.is_none() {
                st.nvme = Some(n);
            }
        }
    }
}

/// Most NVMe controllers probed for an AetherionFS volume.
const MAX_CONTROLLERS: usize = 8;

/// Whether a boot module is a root volume image (`*.pfs`, `*rootfs.img`).
pub fn is_root_image(path: &str) -> bool {
    path.ends_with(".pfs") || path.ends_with("rootfs.img")
}

/// Where the boot volume came from, for the inventory screen.
pub fn root_source() -> Option<alloc::string::String> {
    let mut st = STORAGE.lock();
    let vol = st.volume.as_mut()?;
    Some(match vol.fs().device().ram() {
        Some(r) => alloc::format!("module {} in RAM (volatile, {})", r.path(), Bytes(r.bytes())),
        None => alloc::format!("NVMe ns{} (persistent)", NSID),
    })
}

/// No NVMe volume: mount the first root image module in RAM, if any.
fn mount_module_root() {
    let Some(boot) = seraph_frame::boot::info() else { return };
    if boot.modules_refused() > 0 {
        kprintln!(
            "  aetherionfs \x1b[93m{} boot module(s) refused (outside kernel/module memory)\x1b[0m",
            boot.modules_refused()
        );
    }
    let Some(module) = boot.modules().iter().find(|m| is_root_image(m.path())) else {
        if let Some(m) = boot.modules().first() {
            kprintln!("  aetherionfs boot module {} is not a root image (*.pfs, rootfs.img): ignored", m.path());
        }
        return;
    };
    let disk = match RamDisk::copy_of(module) {
        Ok(d) => d,
        Err(e) => {
            kprintln!(
                "  aetherionfs \x1b[91mmodule {} ({}): not copied: {}\x1b[0m",
                module.path(),
                Bytes(module.len()),
                e
            );
            return;
        }
    };
    match mount_disk(RootDisk::Ram(disk)) {
        Ok(fs) => {
            let i = fs.info();
            kprintln!(
                "  aetherionfs mounted module {} in RAM (volatile, {}): generation {}, {} of {} blocks in use, root {}",
                module.path(),
                Bytes(module.len()),
                i.generation,
                i.used_blocks,
                i.total_blocks,
                i.root_digest.short(8),
            );
            serve(fs);
            kprintln!(
                "              served by agent 'cherub-fs': file.open, file.snapshot.create, file.snapshot.rollback; writes stay in RAM, the module is never written"
            );
        }
        // The copy's frames go back when the disk drops.
        Err(e) => kprintln!("  aetherionfs \x1b[91mmodule {}: mount failed: {:?}\x1b[0m", module.path(), e),
    }
}

/// Find, attach and mount; report. Without an NVMe volume, fall back to a
/// root image module in RAM.
pub fn init() {
    probe_nvme();
    if STORAGE.lock().volume.is_none() {
        mount_module_root();
    }
}

/// Attach every NVMe controller (class 01:08:02) and mount the first
/// AetherionFS volume on a namespace 1.
fn probe_nvme() {
    let controllers: Vec<PciDevice> = pcidev::find_class(platform::devices(), pcidev::NVME_CLASS).collect();
    if controllers.is_empty() {
        kprintln!("  storage     no NVMe controller");
        return;
    }
    for dev in controllers.iter().take(MAX_CONTROLLERS) {
        let nvme = match attach(dev) {
            Ok(n) => n,
            Err(e) => {
                kprintln!("  storage     NVMe {} not attached: {} (bus mastering stays off)", dev.addr, e.describe());
                continue;
            }
        };
        report_controller(&nvme);
        let keep = nvme.clone();
        match mount(nvme) {
            Ok(fs) => {
                report_volume(&fs);
                // Only the controller holding the volume gets its raw
                // namespaces served (and so ever written).
                record_served(&keep);
                serve_raw_namespaces(&keep);
                drop(keep);
                serve(fs);
                kprintln!(
                    "              served by agent 'cherub-fs': file.open, file.snapshot.create, file.snapshot.rollback"
                );
                return;
            }
            Err((e, nvme)) => {
                drop(keep);
                match e {
                    FsError::NotFormatted => kprintln!(
                        "  aetherionfs {} ns{} holds no AetherionFS volume (not formatting): not an Aetherion disk, left untouched (never written)",
                        dev.addr,
                        NSID
                    ),
                    e => kprintln!(
                        "  aetherionfs \x1b[91m{} ns{}: mount failed: {:?}; left untouched\x1b[0m",
                        dev.addr,
                        NSID,
                        e
                    ),
                }
                leave_untouched(nvme);
            }
        }
    }
    if controllers.len() > MAX_CONTROLLERS {
        kprintln!("  storage     {} more NVMe controller(s) not probed", controllers.len() - MAX_CONTROLLERS);
    }
}
