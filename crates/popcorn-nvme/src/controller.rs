//! Controller bring-up, multi-queue setup, block I/O and shutdown.

use alloc::vec::Vec;

use popcorn_frame::sync::SpinLock;

use crate::queue::{Clock, QueuePair};
use crate::spec::{
    self, CC_EN, CC_ENTRY_SIZES, CC_SHN_NORMAL, CSTS_CFS, CSTS_RDY, CSTS_SHST_DONE, CSTS_SHST_MASK, Capabilities,
    Command, IdentifyController, IdentifyNamespace, REG_ACQ, REG_AQA, REG_ASQ, REG_CAP, REG_CC, REG_CSTS, REG_VS,
};
use crate::{DmaMemory, InterruptRouter, MAX_QUEUE_DEPTH, MAX_TRANSFER_PAGES, NvmeError, PAGE, Registers, irqstat};

/// Most namespaces the driver tracks.
const MAX_NAMESPACES: usize = 16;

/// Driver configuration.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// I/O queue pairs to ask for (one per CPU is typical).
    pub io_queues: u16,
    /// Entries per queue (clamped to the controller's MQES and [`MAX_QUEUE_DEPTH`]).
    pub queue_depth: u16,
    /// CPUs to spread queue interrupts over (queue q -> CPU (q - 1) % cpus).
    pub cpus: usize,
    /// Monotonic nanoseconds, for timeouts.
    pub now_ns: fn() -> u64,
    /// Per-command timeout.
    pub command_timeout_ms: u64,
}

/// What Identify Controller (and CAP/VS) said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerInfo {
    /// Version (major, minor, tertiary).
    pub version: (u16, u8, u8),
    /// Decoded CAP.
    pub caps: Capabilities,
    /// Identify Controller.
    pub identify: IdentifyController,
    /// Largest transfer one command may carry, in bytes.
    pub max_transfer: usize,
    /// Entries per queue in use.
    pub queue_depth: u16,
}

/// An active namespace the driver can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceInfo {
    /// Namespace ID.
    pub nsid: u32,
    /// Size in logical blocks.
    pub blocks: u64,
    /// Logical block size.
    pub lba_size: u32,
}

impl NamespaceInfo {
    /// Size in bytes.
    pub fn bytes(&self) -> u64 {
        self.blocks * u64::from(self.lba_size)
    }
}

/// Counters of one I/O queue pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueStats {
    /// Queue ID (1-based; 0 is the admin queue).
    pub qid: u16,
    /// CPU its MSI-X interrupt is routed to.
    pub cpu: usize,
    /// Its vector, if routed.
    pub vector: Option<u8>,
    /// Commands submitted.
    pub submitted: u64,
    /// Completions reaped.
    pub completed: u64,
    /// Interrupts received on its vector.
    pub interrupts: u64,
    /// CPU that took the last one.
    pub last_cpu: Option<usize>,
}

/// An enabled NVMe controller with its admin queue and I/O queue pairs.
pub struct Controller<R: Registers, D: DmaMemory> {
    regs: R,
    dma: D,
    stride: u64,
    clock: Clock,
    admin: SpinLock<QueuePair>,
    io: Vec<SpinLock<QueuePair>>,
    info: ControllerInfo,
    namespaces: Vec<NamespaceInfo>,
}

impl<R: Registers, D: DmaMemory> core::fmt::Debug for Controller<R, D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Controller")
            .field("model", &self.info.identify.model)
            .field("io_queues", &self.io.len())
            .field("namespaces", &self.namespaces)
            .finish()
    }
}

fn wait_status(
    regs: &impl Registers,
    mask: u32,
    want: u32,
    ms: u64,
    now: fn() -> u64,
    what: &'static str,
) -> Result<(), NvmeError> {
    let start = now();
    loop {
        let s = regs.read32(REG_CSTS).ok_or(NvmeError::Mmio)?;
        if s & mask == want {
            return Ok(());
        }
        if s & CSTS_CFS != 0 && want & CSTS_RDY != 0 {
            return Err(NvmeError::Fatal);
        }
        if now().saturating_sub(start) > ms * 1_000_000 {
            return Err(NvmeError::Timeout(what));
        }
        core::hint::spin_loop();
    }
}

/// Clear CC.EN and wait until the controller reports not ready.
fn disable(regs: &impl Registers, caps: &Capabilities, now: fn() -> u64) -> Result<(), NvmeError> {
    let cc = regs.read32(REG_CC).ok_or(NvmeError::Mmio)?;
    if cc & CC_EN != 0 && !regs.write32(REG_CC, cc & !CC_EN) {
        return Err(NvmeError::Mmio);
    }
    wait_status(regs, CSTS_RDY, 0, caps.timeout_ms, now, "controller disable")
}

struct Setup<'a, R, D> {
    regs: &'a R,
    dma: &'a mut D,
    stride: u64,
    clock: Clock,
    pairs: Vec<QueuePair>,
}

impl<R: Registers, D: DmaMemory> Setup<'_, R, D> {
    fn admin(&mut self, cmd: Command) -> Result<u32, NvmeError> {
        let (regs, dma, stride, clock) = (self.regs, &*self.dma, self.stride, self.clock);
        self.pairs[0].execute(regs, dma, stride, clock, cmd)
    }

    fn identify(&mut self, cns: u32, nsid: u32) -> Result<Vec<u8>, NvmeError> {
        let page = self.pairs[0].buffers[0];
        self.dma.write_bytes(page, 0, &[0; PAGE]);
        self.admin(Command::identify(cns, nsid, page))?;
        let mut out = alloc::vec![0u8; PAGE];
        if !self.dma.read_bytes(page, 0, &mut out) {
            return Err(NvmeError::Dma);
        }
        Ok(out)
    }
}

impl<R: Registers, D: DmaMemory> Controller<R, D> {
    /// Reset and enable the controller, identify it and its namespaces, and
    /// create up to `cfg.io_queues` I/O queue pairs. The controller must
    /// already be able to reach `dma` (attached to its IOMMU domain, bus
    /// mastering on). On failure the controller is disabled again, its DMA
    /// pages are returned, and `regs`/`dma` are handed back so the caller can
    /// switch bus mastering off before tearing the domain down.
    pub fn init(regs: R, mut dma: D, router: &mut dyn InterruptRouter, cfg: Config) -> Result<Self, (NvmeError, R, D)> {
        let Some(cap) = regs.read64(REG_CAP) else { return Err((NvmeError::Mmio, regs, dma)) };
        let caps = Capabilities::decode(cap);
        if !caps.nvm_command_set {
            return Err((NvmeError::Unsupported("NVM command set"), regs, dma));
        }
        if caps.min_page > PAGE as u64 {
            return Err((NvmeError::Unsupported("4 KiB memory pages"), regs, dma));
        }
        if let Err(e) = disable(&regs, &caps, cfg.now_ns) {
            return Err((e, regs, dma));
        }
        let clock = Clock { now_ns: cfg.now_ns, timeout_ns: cfg.command_timeout_ms.max(1) * 1_000_000 };
        let depth =
            cfg.queue_depth.clamp(2, MAX_QUEUE_DEPTH).min(caps.max_queue_entries.min(u32::from(u16::MAX)) as u16);
        let mut s = Setup { regs: &regs, dma: &mut dma, stride: caps.doorbell_stride, clock, pairs: Vec::new() };
        let result = Self::bring_up(&mut s, router, &caps, depth, cfg);
        let pairs = core::mem::take(&mut s.pairs);
        match result {
            Ok((info, namespaces)) => {
                let mut pairs = pairs.into_iter();
                let admin = SpinLock::new(pairs.next().expect("admin queue"));
                let io = pairs.map(SpinLock::new).collect();
                Ok(Self { stride: caps.doorbell_stride, clock, admin, io, info, namespaces, regs, dma })
            }
            Err(e) => {
                router.release();
                let _ = disable(&regs, &caps, cfg.now_ns);
                for page in pairs.iter().flat_map(QueuePair::pages).collect::<Vec<_>>() {
                    dma.free_page(page);
                }
                Err((e, regs, dma))
            }
        }
    }

    fn bring_up(
        s: &mut Setup<'_, R, D>,
        router: &mut dyn InterruptRouter,
        caps: &Capabilities,
        depth: u16,
        cfg: Config,
    ) -> Result<(ControllerInfo, Vec<NamespaceInfo>), NvmeError> {
        // Admin queue: SQ + CQ + one page for Identify data.
        let mut admin = QueuePair::new(s.dma, 0, depth, 1, 0)?;
        admin.vector = router.route(0, 0);
        let (asq, acq) = (admin.sq, admin.cq);
        s.pairs.push(admin);
        let aqa = (u32::from(depth - 1) << 16) | u32::from(depth - 1);
        if !(s.regs.write32(REG_AQA, aqa) && s.regs.write64(REG_ASQ, asq) && s.regs.write64(REG_ACQ, acq)) {
            return Err(NvmeError::Mmio);
        }
        // CSS = NVM, MPS = 4 KiB, round-robin arbitration, 64/16-byte entries.
        if !s.regs.write32(REG_CC, CC_ENTRY_SIZES | CC_EN) {
            return Err(NvmeError::Mmio);
        }
        wait_status(s.regs, CSTS_RDY, CSTS_RDY, caps.timeout_ms, cfg.now_ns, "controller enable")?;

        let vs = s.regs.read32(REG_VS).ok_or(NvmeError::Mmio)?;
        let identify = IdentifyController::parse(&s.identify(spec::admin::CNS_CONTROLLER, 0)?);
        if identify.sqes != 0 && (identify.sqes & 0xf > 6 || identify.sqes >> 4 < 6) {
            return Err(NvmeError::Unsupported("64-byte submission entries"));
        }
        let mut max_transfer = MAX_TRANSFER_PAGES * PAGE;
        if identify.mdts != 0 {
            let limit = (caps.min_page as usize).saturating_mul(1usize << identify.mdts.min(20));
            max_transfer = max_transfer.min(limit);
        }

        let mut ids = s
            .identify(spec::admin::CNS_ACTIVE_NAMESPACES, 0)
            .map(|p| spec::parse_namespace_list(&p))
            .unwrap_or_default();
        if ids.is_empty() {
            ids = (1..=identify.namespaces.min(MAX_NAMESPACES as u32)).collect();
        }
        let mut namespaces = Vec::new();
        for nsid in ids.into_iter().take(MAX_NAMESPACES) {
            let Ok(page) = s.identify(spec::admin::CNS_NAMESPACE, nsid) else { continue };
            if let Some(ns) = IdentifyNamespace::parse(&page)
                && ns.metadata == 0
                && ns.lba_size as usize <= PAGE
            {
                namespaces.push(NamespaceInfo { nsid, blocks: ns.size, lba_size: ns.lba_size });
            }
        }

        // Multi-queue: as many I/O pairs as asked for and granted.
        let granted = s.admin(Command::set_num_queues(cfg.io_queues.max(1)))?;
        let n = cfg.io_queues.max(1).min((granted & 0xffff) as u16 + 1).min((granted >> 16) as u16 + 1);
        for qid in 1..=n {
            let cpu = usize::from(qid - 1) % cfg.cpus.max(1);
            let mut pair = QueuePair::new(s.dma, qid, depth, MAX_TRANSFER_PAGES, cpu)?;
            pair.vector = router.route(qid, cpu);
            let (sq, cq, irq) = (pair.sq, pair.cq, pair.vector.map(|_| qid));
            s.pairs.push(pair);
            s.admin(Command::create_cq(qid, depth, cq, irq))?;
            s.admin(Command::create_sq(qid, depth, sq, qid))?;
        }
        let info = ControllerInfo {
            version: ((vs >> 16) as u16, (vs >> 8) as u8, vs as u8),
            caps: *caps,
            identify,
            max_transfer,
            queue_depth: depth,
        };
        Ok((info, namespaces))
    }

    /// Identify data and limits.
    pub fn info(&self) -> &ControllerInfo {
        &self.info
    }

    /// Usable namespaces (no metadata, LBA size <= 4 KiB).
    pub fn namespaces(&self) -> &[NamespaceInfo] {
        &self.namespaces
    }

    /// Namespace `nsid`.
    pub fn namespace(&self, nsid: u32) -> Result<NamespaceInfo, NvmeError> {
        self.namespaces.iter().copied().find(|n| n.nsid == nsid).ok_or(NvmeError::BadNamespace)
    }

    /// Number of I/O queue pairs.
    pub fn queue_count(&self) -> usize {
        self.io.len()
    }

    /// The I/O queue a CPU should use.
    pub fn queue_for_cpu(&self, cpu: usize) -> usize {
        cpu % self.io.len().max(1)
    }

    /// Per-queue counters.
    pub fn queue_stats(&self) -> Vec<QueueStats> {
        self.io
            .iter()
            .map(|q| {
                let q = q.lock();
                QueueStats {
                    qid: q.id,
                    cpu: q.cpu,
                    vector: q.vector,
                    submitted: q.submitted,
                    completed: q.completed,
                    interrupts: q.vector.map_or(0, irqstat::count),
                    last_cpu: q.vector.and_then(irqstat::last_cpu),
                }
            })
            .collect()
    }

    /// Interrupts seen on the admin queue's vector.
    pub fn admin_interrupts(&self) -> u64 {
        self.admin.lock().vector.map_or(0, irqstat::count)
    }

    fn check(&self, nsid: u32, len: usize) -> Result<(NamespaceInfo, u32), NvmeError> {
        let ns = self.namespace(nsid)?;
        let lba = ns.lba_size as usize;
        if len == 0 || !len.is_multiple_of(lba) || len > self.info.max_transfer {
            return Err(NvmeError::BadLength);
        }
        Ok((ns, (len / lba) as u32))
    }

    fn io(&self, queue: usize) -> Result<&SpinLock<QueuePair>, NvmeError> {
        self.io.get(queue).ok_or(NvmeError::NoQueue)
    }

    pub(crate) fn io_queue(&self, queue: usize) -> Result<&SpinLock<QueuePair>, NvmeError> {
        self.io(queue)
    }

    pub(crate) fn regs(&self) -> &R {
        &self.regs
    }

    pub(crate) fn stride(&self) -> u64 {
        self.stride
    }

    pub(crate) fn clock(&self) -> Clock {
        self.clock
    }

    /// The controller's DMA memory (e.g. to map lane regions into its
    /// domain while it runs).
    pub fn dma(&self) -> &D {
        &self.dma
    }

    /// Read `out.len()` bytes (whole logical blocks, at most
    /// [`ControllerInfo::max_transfer`]) from `lba` of `nsid` through I/O
    /// queue `queue`.
    pub fn read(&self, queue: usize, nsid: u32, lba: u64, out: &mut [u8]) -> Result<(), NvmeError> {
        let (_, blocks) = self.check(nsid, out.len())?;
        let mut q = self.io(queue)?.lock();
        let (prp1, prp2) = q.prps(&self.dma, out.len().div_ceil(PAGE))?;
        q.execute(
            &self.regs,
            &self.dma,
            self.stride,
            self.clock,
            Command::rw(spec::nvm::READ, nsid, lba, blocks, prp1, prp2),
        )?;
        q.drain(&self.dma, out)
    }

    /// Write `data` (whole logical blocks) at `lba` of `nsid`.
    pub fn write(&self, queue: usize, nsid: u32, lba: u64, data: &[u8]) -> Result<(), NvmeError> {
        let (_, blocks) = self.check(nsid, data.len())?;
        let mut q = self.io(queue)?.lock();
        q.fill(&self.dma, data)?;
        let (prp1, prp2) = q.prps(&self.dma, data.len().div_ceil(PAGE))?;
        q.execute(
            &self.regs,
            &self.dma,
            self.stride,
            self.clock,
            Command::rw(spec::nvm::WRITE, nsid, lba, blocks, prp1, prp2),
        )
        .map(|_| ())
    }

    /// Diagnostic for the DMA firewall: read logical block 0 of `nsid`
    /// into device address `iova`, which the driver did *not* map for the
    /// controller. Under an enforcing IOMMU the transfer is blocked. The
    /// result is only the completion status: a controller may report
    /// success for a DMA the IOMMU dropped (QEMU's does), so check the
    /// target memory, not this.
    pub fn probe_dma(&self, queue: usize, nsid: u32, iova: u64) -> Result<(), NvmeError> {
        let ns = self.namespace(nsid)?;
        if ns.lba_size as usize > PAGE || !iova.is_multiple_of(PAGE as u64) {
            return Err(NvmeError::BadLength);
        }
        let mut q = self.io(queue)?.lock();
        q.execute(&self.regs, &self.dma, self.stride, self.clock, Command::rw(spec::nvm::READ, nsid, 0, 1, iova, 0))
            .map(|_| ())
    }

    /// Make every completed write of `nsid` durable.
    pub fn flush(&self, queue: usize, nsid: u32) -> Result<(), NvmeError> {
        self.namespace(nsid)?;
        let mut q = self.io(queue)?.lock();
        q.execute(&self.regs, &self.dma, self.stride, self.clock, Command::flush(nsid)).map(|_| ())
    }

    /// Delete the I/O queues, perform a normal shutdown, disable the
    /// controller and return its DMA pages. Hands back the register window
    /// and DMA memory (the caller then drops bus mastering and the domain)
    /// and the first error met, if any.
    pub fn shutdown(self) -> (R, D, Result<(), NvmeError>) {
        let Self { regs, mut dma, stride, clock, admin, io, .. } = self;
        let mut admin = admin.into_inner();
        let mut result = Ok(());
        let mut note = |r: Result<u32, NvmeError>| {
            if let (Err(e), Ok(())) = (r, &result) {
                result = Err(e);
            }
        };
        let io: Vec<QueuePair> = io.into_iter().map(SpinLock::into_inner).collect();
        for q in io.iter().rev() {
            note(admin.execute(&regs, &dma, stride, clock, Command::delete_sq(q.id)));
            note(admin.execute(&regs, &dma, stride, clock, Command::delete_cq(q.id)));
        }
        let caps = regs.read64(REG_CAP).map(Capabilities::decode);
        if let (Some(cc), Some(caps)) = (regs.read32(REG_CC), caps) {
            regs.write32(REG_CC, (cc & !(3 << 14)) | CC_SHN_NORMAL);
            note(
                wait_status(&regs, CSTS_SHST_MASK, CSTS_SHST_DONE, caps.timeout_ms, clock.now_ns, "shutdown")
                    .map(|_| 0),
            );
            note(disable(&regs, &caps, clock.now_ns).map(|_| 0));
        } else {
            note(Err(NvmeError::Mmio));
        }
        for q in core::iter::once(&admin).chain(&io) {
            for page in q.pages().collect::<Vec<_>>() {
                dma.free_page(page);
            }
        }
        (regs, dma, result)
    }
}
