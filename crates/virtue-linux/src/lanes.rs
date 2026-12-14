//! Zero-copy bypass lanes: `dominion-ring` submission/completion rings that
//! Ring 3 shares with the kernel, served in batches straight against a
//! device.
//!
//! * **Block lanes** (`/dev/nvme-lane`, gated by the process's
//!   `Object::BlockLane` capability: READ to open, create and read, WRITE to
//!   write). `BLK_CREATE` returns a lane descriptor with a ring and a data
//!   area (up to 512 pages). The kernel maps the data area into the NVMe
//!   controller's IOMMU domain (rw-, plus a read-only PRP table page) the
//!   first time the lane is entered, so the device reads and writes it
//!   in place: DirectStorage-style, no bounce copy.
//! * **GPU lanes** (DRM private ioctl `0x40` on `/dev/dri/card0`, gated by
//!   WRITE on the process's `Object::Gpu` capability). The ring carries 2D
//!   flushes (framebuffer + rectangle) of buffers Ring 3 draws into through
//!   its dumb-buffer mappings; one `ENTER` runs the whole batch as one GPU
//!   job instead of one `DIRTYFB` ioctl (and lock round trip) per rectangle.
//!
//! A lane descriptor is mapped with `mmap(MAP_SHARED)`: offset 0 is the
//! ring (SQ of `sq_entries` 32-byte [`Sqe`]s at byte 0, CQ of `cq_entries`
//! 16-byte [`Cqe`]s at `cq_offset`, dominion-ring SPSC layout: tail at word
//! 0, head at word 8, slots from word 16, free-running indices), offset
//! [`DATA_OFFSET`] the data area. Both are **rw- and never executable**
//! (device mappings cannot be `mprotect`ed); the ring is never in any
//! device's IOMMU domain. `ENTER` (`arg` = most entries to serve, 0 = as many
//! as fit) re-checks the capability, then serves the batch in one job and
//! returns how many entries completed.
//!
//! The ring is a `dominion_ring::IoRing` owned by the personality's agent:
//! the user mapping holds its submit + reap roles (`UserClaim`), the kernel
//! its `Server` role. Closing the last descriptor destroys the ring (every
//! endpoint is revoked), and a lane whose capability was revoked is torn
//! down at its next `ENTER` (`EACCES` from then on): the data area leaves
//! the device's domain (IOTLB invalidated) before its memory can be freed.
//! A job checks the lane's server out exclusively (`EBUSY` for a
//! concurrent `ENTER` of the same lane), so ring indices never race.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;

use cherub_cap::{CapId, Rights};
use dominion_ring::{Backing, Cqe, RingConfig, RingError, RingId, Server, Sqe, UserClaim};
use ophanim_agent::Object;
use seraph_frame::sync::SpinLock;
use seraph_gpu::kms::{ClientId, GpuDevice, Kms};
use seraph_gpu::{Memory, Rect};

use crate::errno::*;
use crate::files::o;
use crate::jobs::kms_errno;
use crate::linux::{Host, Id, Linux, Obj, Ret, SysResult};
use crate::mm::{PAGE, Prot, UserSpace};

/// Request codes.
#[allow(missing_docs)]
pub mod ioc {
    const fn io(dir: u32, ty: u8, nr: u32, size: u32) -> u32 {
        (dir << 30) | (size << 16) | ((ty as u32) << 8) | nr
    }
    /// `sizeof(struct aetherion_lane_create)`.
    pub const CREATE_SIZE: u32 = 56;
    /// `/dev/nvme-lane`: create a block lane (`_IOWR('P', 1, ...)`).
    pub const BLK_CREATE: u32 = io(3, b'P', 0x01, CREATE_SIZE);
    /// Lane descriptor: serve the SQ (`_IO('P', 2)`, arg = most entries).
    pub const ENTER: u32 = io(0, b'P', 0x02, 0);
    /// `/dev/dri/card0`: create a GPU flush lane (`DRM_IOWR(0x40, ...)`).
    pub const DRM_LANE_CREATE: u32 = io(3, b'd', 0x40, CREATE_SIZE);
}

/// SQE opcodes.
pub mod op {
    /// Complete with 0 (both kinds).
    pub const NOP: u16 = 0;
    /// Block: device bytes `arg..arg+len` -> data area at `addr`.
    pub const READ: u16 = 1;
    /// Block: data area at `addr` -> device bytes `arg..arg+len`.
    pub const WRITE: u16 = 2;
    /// Block: make completed writes durable.
    pub const FLUSH: u16 = 3;
    /// GPU: transfer + flush rectangle `addr` (x, y, w, h as 16-bit fields,
    /// x lowest) of framebuffer `arg`.
    pub const GPU_FLUSH: u16 = 1;
}

/// `mmap` offset of a block lane's data area.
pub const DATA_OFFSET: u64 = 1 << 32;
/// Largest submission queue.
pub const MAX_SQ_ENTRIES: u32 = 1024;
/// Largest data area, in pages (one PRP table page describes it).
pub const MAX_DATA_PAGES: u32 = 512;

/// A block lane device's shape.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockGeometry {
    /// Logical block size in bytes (device offsets and lengths are multiples).
    pub block: u32,
    /// Capacity in blocks.
    pub blocks: u64,
    /// Largest single transfer in bytes.
    pub max_transfer: u32,
}

/// What a block operation does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockOpKind {
    /// Device -> data area.
    Read,
    /// Data area -> device.
    Write,
    /// Durability barrier.
    Flush,
}

/// One validated block operation of a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockOp {
    /// What.
    pub kind: BlockOpKind,
    /// Byte offset in the data area (page-aligned).
    pub offset: u64,
    /// Bytes (whole blocks, at most the transfer limit).
    pub bytes: u64,
    /// Byte offset on the device (whole blocks).
    pub dev: u64,
}

/// The device behind block lanes (kernel: an NVMe namespace reserved for
/// lanes, never the AetherionFS one). Called only from jobs and deferred
/// work, under the storage lock.
pub trait BlockLanes {
    /// Shared memory (what user spaces map).
    type Memory: Memory;
    /// Shape of the device.
    fn geometry(&self) -> BlockGeometry;
    /// Make `data` device-visible (rw-) for zero-copy I/O; returns a token.
    fn attach(&mut self, data: &Self::Memory) -> Result<u64, Errno>;
    /// Undo [`attach`](Self::attach): when it returns, the device can no
    /// longer reach the memory.
    fn detach(&mut self, token: u64);
    /// Run a batch against attached memory: one result per operation
    /// (bytes moved, 0 for a flush, or `-errno`).
    fn run(&mut self, token: u64, ops: &[BlockOp]) -> Vec<i64>;
    /// Memory regions attached (leak accounting).
    fn attached(&self) -> usize;
}

/// Lane memory as a ring backing.
struct LaneMem<M>(M);

impl<M: Memory> Backing for LaneMem<M> {
    fn words(&self) -> &[AtomicU64] {
        self.0.words()
    }
}

/// Which device a lane feeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LaneKind {
    Block,
    Gpu { client: ClientId },
}

struct LaneState {
    /// The kernel's ring endpoint; `None` while a job has it checked out.
    server: Option<Server>,
    /// Held for the user mapping's submit + reap roles.
    _claim: Option<UserClaim>,
    /// Device attachment of the data area (block lanes, once entered).
    token: Option<u64>,
    closed: bool,
}

/// A lane: its ring, data area and server state.
pub(crate) struct LaneCore<M> {
    kind: LaneKind,
    ring_cap: CapId,
    ring_id: RingId,
    ring: M,
    data: Option<M>,
    geo: BlockGeometry,
    state: SpinLock<LaneState>,
}

impl<M> core::fmt::Debug for LaneCore<M> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Lane({:?}, ring {})", self.kind, self.ring_id.get())
    }
}

fn ring_errno(e: RingError) -> Errno {
    match e {
        RingError::Revoked | RingError::Denied(_) => EACCES,
        RingError::Busy => EBUSY,
        _ => EIO,
    }
}

impl<M> LaneCore<M> {
    /// A GPU lane (flush rectangles of the client's framebuffers).
    pub(crate) fn is_gpu(&self) -> bool {
        matches!(self.kind, LaneKind::Gpu { .. })
    }
}

impl<M: Memory> LaneCore<M> {
    fn checkout(&self) -> Result<Server, Errno> {
        let mut st = self.state.lock();
        if st.closed {
            return Err(EACCES);
        }
        st.server.take().ok_or(EBUSY)
    }

    fn checkin(&self, server: Server) {
        self.state.lock().server = Some(server);
    }

    /// Take up to `max` submissions that are sure to get a completion slot.
    fn take(server: &mut Server, max: u32) -> Result<Vec<Sqe>, Errno> {
        let room = server.completion_space().map_err(ring_errno)?;
        let n = if max == 0 { room } else { room.min(u64::from(max)) };
        let mut out = Vec::new();
        while (out.len() as u64) < n {
            match server.take().map_err(ring_errno)? {
                Some(s) => out.push(s),
                None => break,
            }
        }
        Ok(out)
    }

    fn complete(server: &mut Server, done: &[(u64, i64)]) -> Result<u64, Errno> {
        for &(user_data, result) in done {
            server.complete(&Cqe { user_data, result }).map_err(ring_errno)?;
        }
        Ok(done.len() as u64)
    }

    /// Check one block submission.
    fn block_op(&self, s: &Sqe, write: bool, data_bytes: u64) -> Result<Option<BlockOp>, Errno> {
        let g = self.geo;
        let kind = match s.opcode {
            op::NOP => return Ok(None),
            op::FLUSH => return Ok(Some(BlockOp { kind: BlockOpKind::Flush, offset: 0, bytes: 0, dev: 0 })),
            op::READ => BlockOpKind::Read,
            op::WRITE if write => BlockOpKind::Write,
            op::WRITE => return Err(EACCES),
            _ => return Err(EOPNOTSUPP),
        };
        let (bytes, block) = (u64::from(s.len), u64::from(g.block.max(1)));
        let dev_ok = s.arg.is_multiple_of(block)
            && s.arg.checked_add(bytes).is_some_and(|e| e <= g.blocks.saturating_mul(block));
        let mem_ok = s.addr.is_multiple_of(PAGE) && s.addr.checked_add(bytes).is_some_and(|e| e <= data_bytes);
        if s.flags != 0 || bytes == 0 || !bytes.is_multiple_of(block) || bytes > u64::from(g.max_transfer) {
            return Err(EINVAL);
        }
        if !dev_ok || !mem_ok {
            return Err(EFAULT);
        }
        Ok(Some(BlockOp { kind, offset: s.addr, bytes, dev: s.arg }))
    }

    /// Serve one batch of a block lane on `dev` (storage lock held).
    fn serve_block<D: BlockLanes<Memory = M>>(
        &self,
        dev: &mut D,
        server: &mut Server,
        max: u32,
        write: bool,
    ) -> Result<u64, Errno> {
        let data = self.data.as_ref().ok_or(EINVAL)?;
        let token = {
            let token = self.state.lock().token;
            match token {
                Some(t) => t,
                None => {
                    let t = dev.attach(data)?;
                    self.state.lock().token = Some(t);
                    t
                }
            }
        };
        let sqes = Self::take(server, max)?;
        let data_bytes = data.pages() as u64 * PAGE;
        let mut done: Vec<(u64, i64)> = Vec::with_capacity(sqes.len());
        let mut ops = Vec::new();
        let mut slots = Vec::new();
        for s in &sqes {
            match self.block_op(s, write, data_bytes) {
                Ok(Some(o)) => {
                    slots.push(done.len());
                    ops.push(o);
                    done.push((s.user_data, 0));
                }
                Ok(None) => done.push((s.user_data, 0)),
                Err(e) => done.push((s.user_data, -e)),
            }
        }
        if !ops.is_empty() {
            let results = dev.run(token, &ops);
            for (i, slot) in slots.into_iter().enumerate() {
                done[slot].1 = results.get(i).copied().unwrap_or(-EIO);
            }
        }
        Self::complete(server, &done)
    }

    /// Serve one batch of a GPU lane (GPU lock held).
    fn serve_gpu<G: GpuDevice>(&self, k: &mut Kms<G>, server: &mut Server, max: u32) -> Result<u64, Errno> {
        let LaneKind::Gpu { client } = self.kind else { return Err(EINVAL) };
        let sqes = Self::take(server, max)?;
        let mut flushes = Vec::new();
        let mut slots = Vec::new();
        let mut done: Vec<(u64, i64)> = Vec::with_capacity(sqes.len());
        for s in &sqes {
            match s.opcode {
                op::NOP => done.push((s.user_data, 0)),
                op::GPU_FLUSH if s.flags == 0 && s.len == 0 => {
                    let f = |i: u32| u32::from((s.addr >> (16 * i)) as u16);
                    slots.push(done.len());
                    flushes.push((s.arg as u32, Rect::new(f(0), f(1), f(2), f(3))));
                    done.push((s.user_data, 0));
                }
                op::GPU_FLUSH => done.push((s.user_data, -EINVAL)),
                _ => done.push((s.user_data, -EOPNOTSUPP)),
            }
        }
        if !flushes.is_empty() {
            for (slot, r) in slots.into_iter().zip(k.flush_batch(client, &flushes)) {
                done[slot].1 = r.map_or_else(|e| -kms_errno(e), |()| 0);
            }
        }
        Self::complete(server, &done)
    }

    /// Detach the data area from the device (deferred close, storage lock).
    fn detach<D: BlockLanes<Memory = M>>(&self, dev: &mut D) {
        let token = self.state.lock().token.take();
        if let Some(t) = token {
            dev.detach(t);
        }
    }
}

/// Flush one rectangle of framebuffer `fb` through GPU lane `core` (a job:
/// no personality lock held). A closed or revoked lane answers `EACCES`.
pub(crate) fn run_present<H: Host>(
    host: &mut H,
    core: Option<Arc<LaneCore<<H::Space as UserSpace>::Shared>>>,
    fb: u32,
    rect: [u32; 4],
) -> Result<u64, Errno> {
    let core = core.ok_or(EACCES)?;
    let LaneKind::Gpu { client } = core.kind else { return Err(EINVAL) };
    if core.state.lock().closed {
        return Err(EACCES);
    }
    let r = Rect::new(rect[0], rect[1], rect[2], rect[3]);
    let out = host.gpu(|k| k.flush_batch(client, &[(fb, r)])).ok_or(ENODEV)?;
    match out.into_iter().next() {
        Some(Ok(())) => Ok(1),
        Some(Err(e)) => Err(kms_errno(e)),
        None => Err(EIO),
    }
}

/// Serve lane `core` (a job: no personality lock held).
pub(crate) fn run_lane<H: Host>(
    host: &mut H,
    core: Option<Arc<LaneCore<<H::Space as UserSpace>::Shared>>>,
    max: u32,
    write: bool,
) -> Result<u64, Errno> {
    let core = core.ok_or(EACCES)?;
    let mut server = core.checkout()?;
    let r = match core.kind {
        LaneKind::Block => host.blk(|d| core.serve_block(d, &mut server, max, write)).unwrap_or(Err(ENODEV)),
        LaneKind::Gpu { .. } => host.gpu(|k| core.serve_gpu(k, &mut server, max)).unwrap_or(Err(ENODEV)),
    };
    core.checkin(server);
    r
}

/// Tear a closed lane down (deferred: no personality lock held).
pub(crate) fn close_lane<H: Host>(host: &mut H, core: Arc<LaneCore<<H::Space as UserSpace>::Shared>>) {
    if core.kind == LaneKind::Block {
        host.blk(|d| core.detach(d));
    }
    // The ring and data memory go with the last handle (user mappings may
    // still hold theirs).
    drop(core);
}

/// The block device's geometry (a job).
pub(crate) fn run_geometry<H: Host>(host: &mut H) -> Result<BlockGeometry, Errno> {
    host.blk(|d| d.geometry()).ok_or(ENODEV)
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

impl<S: UserSpace> Linux<S> {
    /// Rights process `pid` holds on its block-lane capability (`needed`
    /// at least).
    fn authorize_blk<H: Host<Space = S>>(&self, host: &mut H, pid: Id, needed: Rights) -> Result<Rights, Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, cap) = (p.agent, p.blk.ok_or(EACCES)?);
        host.registry(|r| match r.lookup(agent, cap, needed) {
            Ok(Object::BlockLane(_)) => Ok([Rights::READ, Rights::WRITE]
                .into_iter()
                .filter(|&x| r.lookup(agent, cap, x).is_ok())
                .fold(Rights::NONE, |acc, x| acc | x)),
            _ => Err(EACCES),
        })
    }

    /// Open `/dev/nvme-lane` (READ).
    pub(crate) fn open_blk_lanes<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) -> Result<Obj, Errno> {
        self.authorize_blk(host, pid, Rights::READ)?;
        Ok(Obj::BlkLanes)
    }

    /// Ioctls of an open `/dev/nvme-lane`.
    pub(crate) fn blk_lanes_ioctl<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        req: u32,
        arg: u64,
    ) -> SysResult {
        if req != ioc::BLK_CREATE {
            return Err(ENOTTY);
        }
        self.authorize_blk(host, pid, Rights::READ)?;
        let req = self.lane_request(tid, arg)?;
        if req.1 == 0 || req.1 > MAX_DATA_PAGES {
            return Err(EINVAL);
        }
        let geo = self.blk_geometry()?;
        // Nothing changed so far; everything below is bookkeeping.
        self.create_lane(host, tid, pid, LaneKind::Block, req, geo, arg)
    }

    /// `DRM_IOCTL_AETHERION_LANE_CREATE` on a card node (WRITE on the GPU).
    pub(crate) fn drm_lane_create<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        client: ClientId,
        arg: u64,
    ) -> SysResult {
        self.authorize_gpu(host, pid, Rights::WRITE)?;
        let req = self.lane_request(tid, arg)?;
        if req.1 != 0 {
            return Err(EINVAL);
        }
        self.create_lane(host, tid, pid, LaneKind::Gpu { client }, req, BlockGeometry::default(), arg)
    }

    /// Decode `struct aetherion_lane_create`: (sq entries, data pages).
    fn lane_request(&mut self, tid: Id, arg: u64) -> Result<(u32, u32), Errno> {
        let mut b = [0u8; ioc::CREATE_SIZE as usize];
        self.mm(tid)?.copy_in(arg, &mut b)?;
        let sq = u32_at(&b, 0);
        if !sq.is_power_of_two() || !(2..=MAX_SQ_ENTRIES).contains(&sq) || b[8..].iter().any(|&x| x != 0) {
            return Err(EINVAL);
        }
        Ok((sq, u32_at(&b, 4)))
    }

    #[allow(clippy::too_many_arguments)]
    fn create_lane<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        kind: LaneKind,
        (sq, data_pages): (u32, u32),
        geo: BlockGeometry,
        arg: u64,
    ) -> SysResult {
        let cfg = RingConfig::new(sq, Some(sq * 2), false).map_err(|_| EINVAL)?;
        let ring_pages = (cfg.words() * 8).div_ceil(PAGE as usize);
        let ring = host.new_shared(ring_pages)?;
        let data = if data_pages > 0 { Some(host.new_shared(data_pages as usize)?) } else { None };
        let agent = self.cfg.agent;
        let backing: Arc<dyn Backing> = Arc::new(LaneMem(ring.clone()));
        let rings = &mut self.rings;
        let made = host.registry(|r| {
            let (id, cap) = rings.create(r, agent, cfg, backing)?;
            let endpoints =
                rings.attach_user(r, agent, cap).and_then(|claim| Ok((claim, rings.server(r, agent, cap)?)));
            match endpoints {
                Ok((claim, server)) => Ok((id, cap, claim, server)),
                Err(e) => {
                    let _ = rings.destroy(r, agent, cap);
                    Err(e)
                }
            }
        });
        let (ring_id, ring_cap, claim, server) = made.map_err(ring_errno)?;
        let core = Arc::new(LaneCore {
            kind,
            ring_cap,
            ring_id,
            ring,
            data,
            geo,
            state: SpinLock::new(LaneState { server: Some(server), _claim: Some(claim), token: None, closed: false }),
        });
        let lane = self.alloc_obj();
        self.lanes.insert(lane, core);
        self.stats.lanes_created += 1;
        let file = self.new_file(Obj::Lane { lane }, o::RDWR);
        let fd = self.install_new(host, pid, file, true)?;
        let mut b = [0u8; ioc::CREATE_SIZE as usize];
        put32(&mut b, 0, sq);
        put32(&mut b, 4, data_pages);
        put32(&mut b, 8, sq * 2);
        put32(&mut b, 12, fd as u32);
        put64(&mut b, 16, ring_pages as u64 * PAGE);
        put64(&mut b, 24, cfg.cq_offset() as u64 * 8);
        put64(&mut b, 32, if data_pages > 0 { DATA_OFFSET } else { 0 });
        put32(&mut b, 40, geo.block);
        put32(&mut b, 44, geo.max_transfer);
        put64(&mut b, 48, geo.blocks * u64::from(geo.block));
        if let Err(e) = self.mm(tid).and_then(|m| m.copy_out(arg, &b)) {
            let _ = self.close_fd(host, pid, fd);
            return Err(e);
        }
        Ok(Ret::Val(i64::from(fd)))
    }

    /// Ioctls of a lane descriptor.
    pub(crate) fn lane_ioctl<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        lane: u64,
        req: u32,
        arg: u64,
    ) -> SysResult {
        if req != ioc::ENTER {
            return Err(ENOTTY);
        }
        let max = u32::try_from(arg).map_err(|_| EINVAL)?;
        let kind = self.lanes.get(&lane).ok_or(EACCES)?.kind;
        // The capability is checked on every entry: a revoked lane is torn
        // down here (and answers EACCES from then on).
        let auth = match kind {
            LaneKind::Block => self.authorize_blk(host, pid, Rights::READ).map(|r| r.contains(Rights::WRITE)),
            LaneKind::Gpu { .. } => self.authorize_gpu(host, pid, Rights::WRITE).map(|_| false),
        };
        let write = match auth {
            Ok(w) => w,
            Err(e) => {
                self.stats.lanes_revoked += 1;
                self.drop_lane(host, lane);
                return Err(e);
            }
        };
        let n = self.lane_job(lane, max, write)?;
        self.stats.lane_batches += 1;
        self.stats.lane_entries += n;
        Ok(Ret::Val(n as i64))
    }

    /// `mmap` of a lane descriptor: offset 0 the ring, [`DATA_OFFSET`] the
    /// data area; shared, never executable.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lane_mmap(
        &mut self,
        tid: Id,
        lane: u64,
        addr: u64,
        len: u64,
        prot: Prot,
        shared: bool,
        fixed: bool,
        off: u64,
    ) -> SysResult {
        if !shared {
            return Err(EINVAL);
        }
        if prot.contains(Prot::EXEC) {
            return Err(EACCES);
        }
        let core = self.lanes.get(&lane).ok_or(EACCES)?;
        let mem = match off {
            0 => core.ring.clone(),
            DATA_OFFSET => core.data.clone().ok_or(EINVAL)?,
            _ => return Err(EINVAL),
        };
        let start = self.mm(tid)?.map_device(addr, len, prot, &[mem], fixed)?;
        Ok(Ret::Val(start as i64))
    }

    /// Remove lane `lane`: its ring is destroyed now, the device detach and
    /// the memory release run deferred (after the personality lock drops).
    pub(crate) fn drop_lane<H: Host<Space = S>>(&mut self, host: &mut H, lane: u64) {
        let Some(core) = self.lanes.remove(&lane) else { return };
        core.state.lock().closed = true;
        let (agent, cap) = (self.cfg.agent, core.ring_cap);
        let rings = &mut self.rings;
        let _ = host.registry(|r| rings.destroy(r, agent, cap));
        self.deferred.lanes.push(core);
    }

    /// Live lanes and rings (leak accounting).
    pub fn lane_residue(&self) -> (usize, usize) {
        (self.lanes.len(), self.rings.len())
    }
}
