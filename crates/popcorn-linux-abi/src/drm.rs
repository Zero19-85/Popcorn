//! `/dev/dri/*`: the Linux DRM/KMS ioctl ABI over [`popcorn_gpu::Kms`].
//!
//! This module only translates: it decodes the ioctl structures from user
//! memory (sizes checked exactly against the uapi layouts), asks the KMS
//! core for the work as a GPU job (each ioctl is one job, run without the
//! personality lock under the GPU lock), and encodes the reply. Every
//! permission decision is the KMS core's, from the client's rights (the
//! process's GPU capability at open time) and node (card vs render).
//!
//! Supported: `VERSION`, `GET_CAP`, `SET_CLIENT_CAP`, `SET_MASTER`,
//! `DROP_MASTER`, `GEM_CLOSE`, `MODE_GETRESOURCES`, `MODE_GETCRTC`,
//! `MODE_SETCRTC`, `MODE_GETENCODER`, `MODE_GETCONNECTOR`, `MODE_GETFB`,
//! `MODE_ADDFB`, `MODE_RMFB`, `MODE_DIRTYFB`, `MODE_CREATE_DUMB`,
//! `MODE_MAP_DUMB`, `MODE_DESTROY_DUMB`, `MODE_GETPLANERESOURCES` (no planes),
//! `MODE_ADDFB2`, `MODE_PAGE_FLIP` and `WAIT_VBLANK`. Dumb buffers are
//! mapped with `mmap(MAP_SHARED)` at the `MAP_DUMB` offset, **rw- or r--,
//! never executable**.
//!
//! **Page flips and vblanks** work the same on VirtIO-GPU and on the GOP
//! framebuffer ([`popcorn_gpu::gop`]): a flip shows the new framebuffer at
//! once (scanout + full flush, one GPU job); its completion is timed on a
//! **synthetic vblank clock** of the CRTC's refresh rate (boundaries every
//! `1 s / vrefresh` from the personality's start, monotonic). With
//! `DRM_MODE_PAGE_FLIP_EVENT` the description queues a 32-byte
//! `drm_event_vblank` (`DRM_EVENT_FLIP_COMPLETE`) that becomes readable at
//! the next boundary; another flip on that CRTC before then is `EBUSY`.
//! `WAIT_VBLANK` (relative or absolute sequence, `NEXTONMISS`, `EVENT`)
//! sleeps until the boundary or queues a `DRM_EVENT_VBLANK`. The DRM file
//! is readable (`read`, `poll`, `epoll`) exactly when an event is due;
//! poll and epoll deadlines include the next due event.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use popcorn_gpu::kms::{ClientId, FbRequest, ModeInfo};
use popcorn_gpu::{Format, Rect};

use crate::errno::*;
use crate::jobs::{GpuJob, GpuVal};
use crate::linux::{Id, Linux, Obj, Pending, Ret, SysResult, Wait};
use crate::mm::{Prot, UserSpace};

/// The DRM ioctl type (`'d'`).
pub const DRM_TYPE: u32 = 0x64;

// Ioctl numbers (low byte) and argument sizes.
const VERSION: (u32, u32) = (0x00, 64);
const GEM_CLOSE: (u32, u32) = (0x09, 8);
const GET_CAP: (u32, u32) = (0x0c, 16);
const SET_CLIENT_CAP: (u32, u32) = (0x0d, 16);
const SET_MASTER: (u32, u32) = (0x1e, 0);
const DROP_MASTER: (u32, u32) = (0x1f, 0);
const GETRESOURCES: (u32, u32) = (0xa0, 64);
const GETCRTC: (u32, u32) = (0xa1, 104);
const SETCRTC: (u32, u32) = (0xa2, 104);
const GETENCODER: (u32, u32) = (0xa6, 20);
const GETCONNECTOR: (u32, u32) = (0xa7, 80);
const GETFB: (u32, u32) = (0xad, 28);
const ADDFB: (u32, u32) = (0xae, 28);
const RMFB: (u32, u32) = (0xaf, 4);
const DIRTYFB: (u32, u32) = (0xb1, 24);
const CREATE_DUMB: (u32, u32) = (0xb2, 32);
const MAP_DUMB: (u32, u32) = (0xb3, 16);
const DESTROY_DUMB: (u32, u32) = (0xb4, 4);
const GETPLANERESOURCES: (u32, u32) = (0xb5, 16);
const ADDFB2: (u32, u32) = (0xb8, 104);
const WAIT_VBLANK: (u32, u32) = (0x3a, 24);
const PAGE_FLIP: (u32, u32) = (0xb0, 24);

/// `DRM_MODE_PAGE_FLIP_EVENT` / `_ASYNC`.
const FLIP_EVENT: u32 = 1;
const FLIP_ASYNC: u32 = 2;
/// `DRM_EVENT_VBLANK` / `DRM_EVENT_FLIP_COMPLETE`.
const EVENT_VBLANK: u32 = 1;
const EVENT_FLIP: u32 = 2;
/// `sizeof(struct drm_event_vblank)`.
pub const EVENT_BYTES: usize = 32;
/// Events one description may have queued.
const MAX_EVENTS: usize = 64;
/// `_DRM_VBLANK_*`.
const VBL_RELATIVE: u32 = 0x1;
const VBL_EVENT: u32 = 0x400_0000;
const VBL_NEXTONMISS: u32 = 0x1000_0000;
const VBL_SECONDARY: u32 = 0x2000_0000;
const VBL_HIGH_CRTC_MASK: u32 = 0x3e;
const VBL_FLAGS: u32 = VBL_EVENT | VBL_NEXTONMISS | VBL_SECONDARY | VBL_HIGH_CRTC_MASK | 0x8000_0000 | 0x4000_0000;

/// Timed events of one DRM description.
#[derive(Debug, Default)]
pub(crate) struct DrmEvents {
    /// (due, event bytes) in due order.
    queue: VecDeque<(u64, [u8; EVENT_BYTES])>,
    /// Per pipe: a flip completes at this time (later flips are `EBUSY`).
    flip_due: [u64; 4],
    /// Events read so far (for [`edges`](Self::edges)).
    read: u64,
}

impl DrmEvents {
    /// An event is readable at `now`.
    pub(crate) fn ready(&self, now: u64) -> bool {
        self.queue.front().is_some_and(|e| e.0 <= now)
    }

    /// When the next queued event becomes readable.
    pub(crate) fn next_due(&self) -> Option<u64> {
        self.queue.front().map(|e| e.0)
    }

    /// When the next queued event after `now` becomes readable.
    pub(crate) fn next_after(&self, now: u64) -> Option<u64> {
        self.queue.iter().map(|e| e.0).find(|&due| due > now)
    }

    /// Read edges at `now` (`EPOLLET`): one per event that has become
    /// readable, read or not.
    pub(crate) fn edges(&self, now: u64) -> u64 {
        self.read.wrapping_add(self.queue.iter().take_while(|e| e.0 <= now).count() as u64)
    }

    fn push(&mut self, due: u64, e: [u8; EVENT_BYTES]) -> Result<(), Errno> {
        if self.queue.len() >= MAX_EVENTS {
            return Err(ENOMEM);
        }
        let at = self.queue.iter().position(|q| q.0 > due).unwrap_or(self.queue.len());
        self.queue.insert(at, (due, e));
        Ok(())
    }
}

/// A `drm_event_vblank`.
fn event(kind: u32, user_data: u64, at_ns: u64, seq: u64, crtc: u32) -> [u8; EVENT_BYTES] {
    let mut e = [0u8; EVENT_BYTES];
    w32(&mut e, 0, kind);
    w32(&mut e, 4, EVENT_BYTES as u32);
    w64(&mut e, 8, user_data);
    w32(&mut e, 16, (at_ns / 1_000_000_000) as u32);
    w32(&mut e, 20, ((at_ns % 1_000_000_000) / 1000) as u32);
    w32(&mut e, 24, seq as u32);
    w32(&mut e, 28, crtc);
    e
}

/// Most connectors `SETCRTC` may name, clips `DIRTYFB` may pass.
const MAX_CONNECTORS: u32 = 16;
const MAX_CLIPS: u32 = 256;
/// `sizeof(struct drm_mode_modeinfo)`.
const MODEINFO: usize = 68;

fn r32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn r64(b: &[u8], o: usize) -> u64 {
    u64::from(r32(b, o)) | (u64::from(r32(b, o + 4)) << 32)
}

fn w32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn w64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// Encode a `drm_mode_modeinfo`.
pub fn encode_mode(m: &ModeInfo) -> [u8; MODEINFO] {
    let mut b = [0u8; MODEINFO];
    w32(&mut b, 0, m.clock);
    for (i, v) in [
        m.hdisplay,
        m.hsync_start,
        m.hsync_end,
        m.htotal,
        m.hskew,
        m.vdisplay,
        m.vsync_start,
        m.vsync_end,
        m.vtotal,
        m.vscan,
    ]
    .into_iter()
    .enumerate()
    {
        b[4 + 2 * i..6 + 2 * i].copy_from_slice(&v.to_le_bytes());
    }
    w32(&mut b, 24, m.vrefresh);
    w32(&mut b, 28, m.flags);
    w32(&mut b, 32, m.kind);
    b[36..68].copy_from_slice(&m.name);
    b
}

/// Decode a `drm_mode_modeinfo`.
pub fn decode_mode(b: &[u8]) -> ModeInfo {
    let h = |i: usize| u16::from_le_bytes([b[4 + 2 * i], b[5 + 2 * i]]);
    let mut name = [0u8; 32];
    name.copy_from_slice(&b[36..68]);
    ModeInfo {
        clock: r32(b, 0),
        hdisplay: h(0),
        hsync_start: h(1),
        hsync_end: h(2),
        htotal: h(3),
        hskew: h(4),
        vdisplay: h(5),
        vsync_start: h(6),
        vsync_end: h(7),
        vtotal: h(8),
        vscan: h(9),
        vrefresh: r32(b, 24),
        flags: r32(b, 28),
        kind: r32(b, 32),
        name,
    }
}

impl<S: UserSpace> Linux<S> {
    fn copy_in(&mut self, tid: Id, addr: u64, len: usize) -> Result<Vec<u8>, Errno> {
        let mut b = alloc::vec![0u8; len];
        self.mm(tid)?.copy_in(addr, &mut b)?;
        Ok(b)
    }

    fn copy_out(&mut self, tid: Id, addr: u64, data: &[u8]) -> Result<(), Errno> {
        self.mm(tid)?.copy_out(addr, data)
    }

    /// Write `ids` to the user array at `ptr` (at most `room` of them).
    fn put_ids(&mut self, tid: Id, ptr: u64, room: u32, ids: &[u32]) -> Result<(), Errno> {
        let n = ids.len().min(room as usize);
        if n == 0 {
            return Ok(());
        }
        let bytes: Vec<u8> = ids[..n].iter().flat_map(|v| v.to_le_bytes()).collect();
        self.copy_out(tid, ptr, &bytes)
    }

    /// A string field of `drm_version`: copy what fits, report the length.
    fn put_string(&mut self, tid: Id, b: &mut [u8], len_at: usize, s: &str) -> Result<(), Errno> {
        let (room, ptr) = (r64(b, len_at) as usize, r64(b, len_at + 8));
        let n = room.min(s.len());
        if n > 0 && ptr != 0 {
            self.copy_out(tid, ptr, &s.as_bytes()[..n])?;
        }
        w64(b, len_at, s.len() as u64);
        Ok(())
    }

    /// The vblank clock of a CRTC refreshing at `hz`: (period, epoch).
    fn vblank_clock(&self, hz: u32) -> (u64, u64) {
        (1_000_000_000 / u64::from(hz.max(1)), self.boot_ns)
    }

    /// `MODE_PAGE_FLIP` (`b`: `struct drm_mode_crtc_page_flip`).
    fn drm_page_flip(&mut self, file: u64, client: ClientId, b: &[u8]) -> SysResult {
        let (crtc, fb, flags, user_data) = (r32(b, 0), r32(b, 4), r32(b, 8), r64(b, 16));
        if flags & !(FLIP_EVENT | FLIP_ASYNC) != 0 || r32(b, 12) != 0 {
            return Err(EINVAL);
        }
        let pipe = crtc.wrapping_sub(popcorn_gpu::kms::CRTC_BASE);
        if pipe >= 4 {
            return Err(EINVAL);
        }
        let now = self.now;
        let busy = match self.files.get(&file).map(|f| &f.obj) {
            Some(Obj::Drm { events, .. }) => events.flip_due[pipe as usize] > now,
            _ => return Err(EBADF),
        };
        if busy {
            return Err(EBUSY);
        }
        let GpuVal::Value(hz) = self.gpu(GpuJob::PageFlip { client, crtc, fb })? else { return Err(EIO) };
        // After the last job: time the completion on the next vblank.
        let (period, epoch) = self.vblank_clock(hz as u32);
        let seq = now.saturating_sub(epoch) / period + 1;
        let due = epoch + seq * period;
        if let Some(Obj::Drm { events, .. }) = self.files.get_mut(&file).map(|f| &mut f.obj) {
            events.flip_due[pipe as usize] = due;
            if flags & FLIP_EVENT != 0 {
                events.push(due, event(EVENT_FLIP, user_data, due, seq, crtc))?;
            }
        }
        Ok(Ret::Val(0))
    }

    /// `WAIT_VBLANK` (`b`: `union drm_wait_vblank`).
    #[allow(clippy::too_many_arguments)]
    fn drm_wait_vblank(
        &mut self,
        tid: Id,
        file: u64,
        client: ClientId,
        b: &mut [u8],
        arg: u64,
        n: u64,
        pending: Option<Pending>,
    ) -> SysResult {
        let (ty, seq_req, signal) = (r32(b, 0), r32(b, 4), r64(b, 8));
        if ty & !(VBL_FLAGS | VBL_RELATIVE) != 0 {
            return Err(EINVAL);
        }
        let pipe = if ty & VBL_SECONDARY != 0 { 1 } else { (ty & VBL_HIGH_CRTC_MASK) >> 1 };
        let GpuVal::Value(hz) = self.gpu(GpuJob::Vblank { client, pipe })? else { return Err(EIO) };
        let (period, epoch) = self.vblank_clock(hz as u32);
        let now = self.now;
        let seq_at = |t: u64| t.saturating_sub(epoch) / period;
        let reply = |b: &mut [u8], seq: u64, t: u64| {
            w32(b, 4, seq as u32);
            w64(b, 8, t / 1_000_000_000);
            w64(b, 16, (t % 1_000_000_000) / 1000);
        };
        // A blocked wait coming back: done once its boundary passed.
        if let Some(Pending { deadline: Some(d), .. }) = pending {
            if now < d {
                return Ok(Ret::Block(Pending { nr: n, deadline: Some(d), wait: Wait::Other }));
            }
            reply(b, seq_at(d), d);
            self.copy_out(tid, arg, b)?;
            return Ok(Ret::Val(0));
        }
        let cur = seq_at(now);
        let mut target = if ty & VBL_RELATIVE != 0 {
            cur + u64::from(seq_req)
        } else {
            // Absolute 32-bit sequence: the nearest one at or after `cur`
            // unless it is (by wrapping distance) in the past.
            let diff = seq_req.wrapping_sub(cur as u32) as i32;
            if diff >= 0 { cur + diff as u64 } else { cur.saturating_sub(diff.unsigned_abs() as u64) }
        };
        if target <= cur && ty & VBL_NEXTONMISS != 0 && ty & VBL_RELATIVE == 0 {
            target = cur + 1;
        }
        let at = epoch + target * period;
        if ty & VBL_EVENT != 0 {
            let crtc = popcorn_gpu::kms::CRTC_BASE + pipe;
            match self.files.get_mut(&file).map(|f| &mut f.obj) {
                Some(Obj::Drm { events, .. }) => {
                    events.push(at.max(now), event(EVENT_VBLANK, signal, at, target, crtc))?
                }
                _ => return Err(EBADF),
            }
            reply(b, target, at);
            self.copy_out(tid, arg, b)?;
            return Ok(Ret::Val(0));
        }
        if at <= now {
            reply(b, cur, now);
            self.copy_out(tid, arg, b)?;
            return Ok(Ret::Val(0));
        }
        Ok(Ret::Block(Pending { nr: n, deadline: Some(at), wait: Wait::Other }))
    }

    /// `read` of a DRM file: whole due events. `Ok(None)`: would block
    /// (until the next event is due, if one is queued: `block_until`).
    pub(crate) fn drm_read(&mut self, tid: Id, file: u64, iov: &[(u64, usize)]) -> Result<Option<usize>, Errno> {
        let room = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1));
        let now = self.now;
        let f = self.files.get(&file).ok_or(EBADF)?;
        let nonblock = f.flags & crate::files::o::NONBLOCK != 0;
        let Obj::Drm { events, .. } = &f.obj else { return Err(EBADF) };
        let due: Vec<[u8; EVENT_BYTES]> =
            events.queue.iter().take_while(|e| e.0 <= now).take(room / EVENT_BYTES).map(|e| e.1).collect();
        if due.is_empty() {
            if events.ready(now) {
                return Err(EINVAL); // buffer smaller than one event
            }
            if nonblock {
                return Err(EAGAIN);
            }
            self.block_until = events.next_due();
            return Ok(None);
        }
        let data: Vec<u8> = due.iter().flatten().copied().collect();
        let n = self.scatter(tid, iov, &data)? / EVENT_BYTES;
        if let Some(Obj::Drm { events, .. }) = self.files.get_mut(&file).map(|f| &mut f.obj) {
            events.queue.drain(..n);
            events.read = events.read.wrapping_add(n as u64);
        }
        Ok(Some(n * EVENT_BYTES))
    }

    /// An ioctl on a `/dev/dri` file.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn drm_ioctl(
        &mut self,
        tid: Id,
        file: u64,
        client: ClientId,
        req: u32,
        arg: u64,
        n: u64,
        pending: Option<Pending>,
    ) -> SysResult {
        if (req >> 8) & 0xff != DRM_TYPE {
            return Err(ENOTTY);
        }
        let (nr, size) = (req & 0xff, (req >> 16) & 0x3fff);
        let known = [
            VERSION,
            GEM_CLOSE,
            GET_CAP,
            SET_CLIENT_CAP,
            SET_MASTER,
            DROP_MASTER,
            GETRESOURCES,
            GETCRTC,
            SETCRTC,
            GETENCODER,
            GETCONNECTOR,
            GETFB,
            ADDFB,
            RMFB,
            DIRTYFB,
            CREATE_DUMB,
            MAP_DUMB,
            DESTROY_DUMB,
            GETPLANERESOURCES,
            ADDFB2,
            WAIT_VBLANK,
            PAGE_FLIP,
        ];
        let Some(&(nr, len)) = known.iter().find(|k| k.0 == nr) else { return Err(EINVAL) };
        if size != len {
            return Err(EINVAL);
        }
        let mut b = if len > 0 { self.copy_in(tid, arg, len as usize)? } else { Vec::new() };
        let ok = |v| Ok(Ret::Val(v));
        match (nr, len) {
            VERSION => {
                let GpuVal::Info(info) = self.gpu(GpuJob::Info)? else { return Err(EIO) };
                w32(&mut b, 0, 0);
                w32(&mut b, 4, 1);
                w32(&mut b, 8, 0);
                self.put_string(tid, &mut b, 16, &info.driver)?;
                self.put_string(tid, &mut b, 32, "0")?;
                self.put_string(tid, &mut b, 48, &info.description)?;
            }
            GET_CAP => {
                let GpuVal::Value(v) = self.gpu(GpuJob::GetCap { client, cap: r64(&b, 0) })? else { return Err(EIO) };
                w64(&mut b, 8, v);
            }
            SET_CLIENT_CAP => {
                self.gpu(GpuJob::SetClientCap { client, cap: r64(&b, 0), value: r64(&b, 8) })?;
                return ok(0);
            }
            SET_MASTER | DROP_MASTER => {
                self.gpu(GpuJob::SetMaster { client, on: nr == SET_MASTER.0 })?;
                return ok(0);
            }
            GEM_CLOSE | DESTROY_DUMB => {
                self.gpu(GpuJob::CloseHandle { client, handle: r32(&b, 0) })?;
                return ok(0);
            }
            GETRESOURCES => {
                let GpuVal::Resources(r) = self.gpu(GpuJob::Resources { client })? else { return Err(EIO) };
                for (i, ids) in [&r.fbs, &r.crtcs, &r.connectors, &r.encoders].into_iter().enumerate() {
                    let (ptr, room) = (r64(&b, 8 * i), r32(&b, 32 + 4 * i));
                    self.put_ids(tid, ptr, room, ids)?;
                    w32(&mut b, 32 + 4 * i, ids.len() as u32);
                }
                for (i, v) in [r.min_width, r.max_width, r.min_height, r.max_height].into_iter().enumerate() {
                    w32(&mut b, 48 + 4 * i, v);
                }
            }
            GETCRTC => {
                let GpuVal::Crtc(c) = self.gpu(GpuJob::Crtc { client, id: r32(&b, 12) })? else { return Err(EIO) };
                w32(&mut b, 16, c.fb);
                w32(&mut b, 20, c.x);
                w32(&mut b, 24, c.y);
                w32(&mut b, 28, c.gamma_size);
                w32(&mut b, 32, u32::from(c.mode.is_some()));
                b[36..36 + MODEINFO].copy_from_slice(&encode_mode(&c.mode.unwrap_or_default()));
            }
            SETCRTC => {
                let (ptr, count, crtc, fb_id) = (r64(&b, 0), r32(&b, 8), r32(&b, 12), r32(&b, 16));
                if count > MAX_CONNECTORS {
                    return Err(EINVAL);
                }
                let raw = self.copy_in(tid, ptr, 4 * count as usize)?;
                let connectors = (0..count as usize).map(|i| r32(&raw, 4 * i)).collect();
                let mode = (r32(&b, 32) != 0).then(|| decode_mode(&b[36..36 + MODEINFO]));
                // fb_id == -1: keep the current framebuffer.
                let fb = (fb_id != u32::MAX && fb_id != 0).then_some(fb_id);
                if mode.is_some() && fb_id == 0 {
                    return Err(EINVAL);
                }
                let (x, y) = (r32(&b, 20), r32(&b, 24));
                self.gpu(GpuJob::SetCrtc { client, crtc, fb, x, y, connectors, mode })?;
                return ok(0);
            }
            GETENCODER => {
                let GpuVal::Encoder(e) = self.gpu(GpuJob::Encoder { client, id: r32(&b, 0) })? else { return Err(EIO) };
                for (i, v) in [e.kind, e.crtc, e.possible_crtcs, e.possible_clones].into_iter().enumerate() {
                    w32(&mut b, 4 + 4 * i, v);
                }
            }
            GETCONNECTOR => {
                let GpuVal::Connector(c) = self.gpu(GpuJob::Connector { client, id: r32(&b, 48) })? else {
                    return Err(EIO);
                };
                // Arrays are copied only if they fit whole (the two-call protocol).
                let (enc_ptr, modes_ptr) = (r64(&b, 0), r64(&b, 8));
                let (room_modes, room_enc) = (r32(&b, 32), r32(&b, 40));
                if !c.modes.is_empty() && room_modes as usize >= c.modes.len() {
                    let bytes: Vec<u8> = c.modes.iter().flat_map(encode_mode).collect();
                    self.copy_out(tid, modes_ptr, &bytes)?;
                }
                if !c.encoders.is_empty() && room_enc as usize >= c.encoders.len() {
                    self.put_ids(tid, enc_ptr, room_enc, &c.encoders)?;
                }
                w32(&mut b, 32, c.modes.len() as u32);
                w32(&mut b, 36, 0); // no properties
                w32(&mut b, 40, c.encoders.len() as u32);
                for (i, v) in [c.encoder, c.id, c.kind, c.kind_id, c.connection, c.mm_width, c.mm_height, c.subpixel]
                    .into_iter()
                    .enumerate()
                {
                    w32(&mut b, 44 + 4 * i, v);
                }
            }
            GETFB => {
                let GpuVal::Fb(f) = self.gpu(GpuJob::GetFb { client, fb: r32(&b, 0) })? else { return Err(EIO) };
                for (i, v) in [f.width, f.height, f.pitch, f.bpp, f.depth, f.handle].into_iter().enumerate() {
                    w32(&mut b, 4 + 4 * i, v);
                }
            }
            ADDFB => {
                let (width, height, pitch, bpp, depth, handle) =
                    (r32(&b, 4), r32(&b, 8), r32(&b, 12), r32(&b, 16), r32(&b, 20), r32(&b, 24));
                let format = match (bpp, depth) {
                    (32, 24) => Format::Xrgb8888,
                    (32, 32) => Format::Argb8888,
                    _ => return Err(EINVAL),
                };
                let req = FbRequest { width, height, format, pitch, offset: 0, handle };
                let GpuVal::Value(fb) = self.gpu(GpuJob::AddFb { client, req })? else { return Err(EIO) };
                w32(&mut b, 0, fb as u32);
            }
            ADDFB2 => {
                let (width, height, fourcc, flags) = (r32(&b, 4), r32(&b, 8), r32(&b, 12), r32(&b, 16));
                let format = Format::from_fourcc(fourcc).ok_or(EINVAL)?;
                // One plane, no modifiers or interlacing.
                if flags != 0 || (1..4).any(|i| r32(&b, 20 + 4 * i) != 0) {
                    return Err(EINVAL);
                }
                let req =
                    FbRequest { width, height, format, pitch: r32(&b, 36), offset: r32(&b, 52), handle: r32(&b, 20) };
                let GpuVal::Value(fb) = self.gpu(GpuJob::AddFb { client, req })? else { return Err(EIO) };
                w32(&mut b, 0, fb as u32);
            }
            RMFB => {
                self.gpu(GpuJob::RmFb { client, fb: r32(&b, 0) })?;
                return ok(0);
            }
            DIRTYFB => {
                let (fb, n, ptr) = (r32(&b, 0), r32(&b, 12), r64(&b, 16));
                if n > MAX_CLIPS {
                    return Err(EINVAL);
                }
                let raw = self.copy_in(tid, ptr, 8 * n as usize)?;
                let mut clips = Vec::with_capacity(n as usize);
                for c in raw.as_chunks::<8>().0 {
                    let v = |i: usize| u32::from(u16::from_le_bytes([c[2 * i], c[2 * i + 1]]));
                    let (x1, y1, x2, y2) = (v(0), v(1), v(2), v(3));
                    if x2 < x1 || y2 < y1 {
                        return Err(EINVAL);
                    }
                    clips.push(Rect::new(x1, y1, x2 - x1, y2 - y1));
                }
                self.gpu(GpuJob::DirtyFb { client, fb, clips })?;
                return ok(0);
            }
            CREATE_DUMB => {
                let (height, width, bpp, flags) = (r32(&b, 0), r32(&b, 4), r32(&b, 8), r32(&b, 12));
                if flags != 0 {
                    return Err(EINVAL);
                }
                let GpuVal::Dumb(d) = self.gpu(GpuJob::CreateDumb { client, width, height, bpp })? else {
                    return Err(EIO);
                };
                w32(&mut b, 16, d.handle);
                w32(&mut b, 20, d.pitch);
                w64(&mut b, 24, d.size);
            }
            MAP_DUMB => {
                let GpuVal::Value(off) = self.gpu(GpuJob::MapDumb { client, handle: r32(&b, 0) })? else {
                    return Err(EIO);
                };
                w64(&mut b, 8, off);
            }
            GETPLANERESOURCES => {
                w32(&mut b, 8, 0);
            }
            PAGE_FLIP => return self.drm_page_flip(file, client, &b),
            WAIT_VBLANK => return self.drm_wait_vblank(tid, file, client, &mut b, arg, n, pending),
            _ => return Err(EINVAL),
        }
        self.copy_out(tid, arg, &b)?;
        ok(0)
    }

    /// `mmap` of a `/dev/dri` file: a dumb buffer at its `MAP_DUMB` offset,
    /// shared, never executable. `writable_fd`: the file is open for writing.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn drm_mmap(
        &mut self,
        tid: Id,
        client: ClientId,
        writable_fd: bool,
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
        if prot.contains(Prot::EXEC) || (prot.contains(Prot::WRITE) && !writable_fd) {
            return Err(EACCES);
        }
        let GpuVal::Memory(chunks) = self.gpu(GpuJob::Mmap { client, offset: off, len })? else { return Err(EIO) };
        let start = self.mm(tid)?.map_device(addr, len, prot, &chunks, fixed)?;
        Ok(Ret::Val(start as i64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modeinfo_layout() {
        let m = ModeInfo::new(1280, 800, true);
        let b = encode_mode(&m);
        assert_eq!(r32(&b, 0), m.clock);
        assert_eq!(u16::from_le_bytes([b[4], b[5]]), 1280);
        assert_eq!(u16::from_le_bytes([b[14], b[15]]), 800);
        assert_eq!(r32(&b, 24), 60);
        assert_eq!(&b[36..44], b"1280x800");
        assert_eq!(decode_mode(&b), m);
    }

    #[test]
    fn ioctl_numbers_match_the_uapi() {
        // _IOWR('d', nr, size) = 0xc0000000 | size << 16 | 'd' << 8 | nr.
        let iowr = |(nr, size): (u32, u32)| 0xc000_0000 | size << 16 | DRM_TYPE << 8 | nr;
        assert_eq!(iowr(VERSION), 0xc040_6400);
        assert_eq!(iowr(GET_CAP), 0xc010_640c);
        assert_eq!(iowr(GETRESOURCES), 0xc040_64a0);
        assert_eq!(iowr(GETCRTC), 0xc068_64a1);
        assert_eq!(iowr(SETCRTC), 0xc068_64a2);
        assert_eq!(iowr(GETENCODER), 0xc014_64a6);
        assert_eq!(iowr(GETCONNECTOR), 0xc050_64a7);
        assert_eq!(iowr(ADDFB), 0xc01c_64ae);
        assert_eq!(iowr(RMFB), 0xc004_64af);
        assert_eq!(iowr(DIRTYFB), 0xc018_64b1);
        assert_eq!(iowr(CREATE_DUMB), 0xc020_64b2);
        assert_eq!(iowr(MAP_DUMB), 0xc010_64b3);
        assert_eq!(iowr(DESTROY_DUMB), 0xc004_64b4);
        assert_eq!(iowr(ADDFB2), 0xc068_64b8);
        assert_eq!(iowr(PAGE_FLIP), 0xc018_64b0);
        assert_eq!(iowr(WAIT_VBLANK), 0xc018_643a);
    }
}
