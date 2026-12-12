//! `/dev/popcorn-net`: Ring-3 stream lanes of the streaming mesh
//! (popcorn-net-mesh).
//!
//! A user-space network daemon opens `/dev/popcorn-net` (misc 10:242),
//! asks for the mesh's status and opens framed UDP streams on a NIC (the
//! RTL8125 or VirtIO-Net the kernel drives). Each stream comes back as a
//! **lane descriptor** whose three shared areas it maps with
//! `mmap(MAP_SHARED)`:
//!
//! | offset            | area                                   | prot       |
//! |-------------------|----------------------------------------|------------|
//! | [`RING_OFFSET`]   | the lane's SQ/CQ ring (`popcorn-ring`) | rw-        |
//! | [`TX_OFFSET`]     | the stream's transmit slots            | rw-        |
//! | [`RX_OFFSET`]     | the NIC's receive slots                | r-- only   |
//!
//! never executable. The process submits transmit entries on the SQ and
//! reaps completions (sent frames, received frames) on the CQ itself; the
//! kernel's mesh data plane (`netd`) serves the ring, so the NIC registers
//! and DMA stay in the kernel (and their `unsafe` in popcorn-frame). `ENTER`
//! ([`ioc::ENTER`]) wakes the data plane after a submission; `poll`/`epoll`
//! report `IN` while the CQ holds completions and `OUT` while the SQ has
//! room, and the kernel wakes pollers whenever `netd` completes entries.
//!
//! **Authority**: opening the device needs the process's `Object::Net`
//! capability (READ for status; READ | WRITE | EXECUTE to open streams,
//! which only processes that may write the volume get). The stream is
//! minted in the *process's* agent as a child of that capability (revoking
//! the mesh capability closes every stream opened through it), its memory
//! is charged to that agent, and every open, denial and close is audited by
//! the mesh service. Closing the lane's last descriptor closes the stream;
//! mappings that outlive it keep their memory, which nothing serves any
//! more.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use popcorn_gpu::Memory;

use crate::errno::*;
use crate::files::{ev, o};
use crate::jobs::{HostJob, HostVal};
use crate::linux::{Host, Id, Linux, Obj, Ret, SysResult};
use crate::mm::{Prot, UserSpace};

/// `mmap` offset of the ring.
pub const RING_OFFSET: u64 = 0;
/// `mmap` offset of the transmit area.
pub const TX_OFFSET: u64 = 1 << 32;
/// `mmap` offset of the receive area (read-only).
pub const RX_OFFSET: u64 = 2 << 32;
/// Ring-3 lanes one process may hold.
pub const MAX_LANES: usize = 16;

/// Ioctls.
pub mod ioc {
    const fn io(dir: u32, ty: u8, nr: u32, size: u32) -> u32 {
        (dir << 30) | (size << 16) | ((ty as u32) << 8) | nr
    }
    /// `sizeof(struct popcorn_net_open)`.
    pub const OPEN_SIZE: u32 = 64;
    /// `sizeof(struct popcorn_net_lane_info)`.
    pub const INFO_SIZE: u32 = 48;
    /// `/dev/popcorn-net`: mesh status, three u64 (`_IOR('N', 1, u64[3])`):
    /// NICs, streams, packets blackholed.
    pub const STATUS: u32 = io(2, b'N', 0x01, 24);
    /// `/dev/popcorn-net`: open a stream (`_IOW('N', 2, popcorn_net_open)`);
    /// returns the lane descriptor (`O_CLOEXEC` by default).
    pub const OPEN: u32 = io(1, b'N', 0x02, OPEN_SIZE);
    /// Lane: its layout (`_IOR('N', 3, popcorn_net_lane_info)`).
    pub const INFO: u32 = io(2, b'N', 0x03, INFO_SIZE);
    /// Lane: wake the mesh data plane (`_IO('N', 4)`).
    pub const ENTER: u32 = io(0, b'N', 0x04, 0);
}

/// A stream request (`struct popcorn_net_open`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetSpec {
    /// NIC index.
    pub nic: u32,
    /// Local UDP port.
    pub local_port: u16,
    /// Peer IPv4 address and port.
    pub remote: ([u8; 4], u16),
    /// Receive on the NIC.
    pub receive: bool,
    /// 0: no session; 1: initiate the ML-KEM handshake; 2: respond.
    pub auth: u8,
    /// Optional pre-shared key mixed into the session.
    pub psk: Option<[u8; 32]>,
}

impl NetSpec {
    /// Decode a `popcorn_net_open`: `u32 nic; u16 local_port; u16
    /// remote_port; u8 remote_ip[4]; u8 receive; u8 auth; u8 has_psk; u8
    /// pad; u8 psk[32]; u64 reserved[2]` (reserved must be zero).
    pub fn decode(b: &[u8]) -> Result<Self, Errno> {
        if b.len() != ioc::OPEN_SIZE as usize || b[15] != 0 || b[48..].iter().any(|&x| x != 0) {
            return Err(EINVAL);
        }
        let (receive, auth, has_psk) = (b[12], b[13], b[14]);
        if receive > 1 || auth > 2 || has_psk > 1 || (has_psk == 1 && auth == 0) {
            return Err(EINVAL);
        }
        let mut psk = [0u8; 32];
        psk.copy_from_slice(&b[16..48]);
        Ok(Self {
            nic: u32::from_le_bytes(b[0..4].try_into().expect("4")),
            local_port: u16::from_le_bytes([b[4], b[5]]),
            remote: ([b[8], b[9], b[10], b[11]], u16::from_le_bytes([b[6], b[7]])),
            receive: receive == 1,
            auth,
            psk: (has_psk == 1).then_some(psk),
        })
    }
}

/// A stream lane as the host opened it.
#[derive(Clone, Debug)]
pub struct NetLane<M> {
    /// The host's handle for [`Host::net_close`] (the mesh stream id).
    pub stream: u64,
    /// Ring memory (the user claim is the host's, held until close).
    pub ring: M,
    /// Shape of the ring in `ring`.
    pub config: popcorn_ring::RingConfig,
    /// Transmit area.
    pub tx: M,
    /// The NIC's receive area (present for receiving streams).
    pub rx: Option<M>,
}

#[derive(Debug)]
pub(crate) struct Lane<M> {
    agent: popcorn_agent::AgentId,
    owner: Id,
    lane: NetLane<M>,
    waiters: BTreeSet<Id>,
}

/// Ring-3 lanes by id.
#[derive(Debug)]
pub struct NetLanes<M> {
    lanes: BTreeMap<u64, Lane<M>>,
}

impl<M> Default for NetLanes<M> {
    fn default() -> Self {
        Self { lanes: BTreeMap::new() }
    }
}

/// `(CQ completions pending, SQ free)` of a lane's ring.
fn ring_state<M: Memory>(l: &NetLane<M>) -> (u64, u64) {
    let words = l.ring.words();
    let cq = l.config.cq.and_then(|g| {
        let w = words.get(l.config.cq_offset()..)?;
        popcorn_ring::RingView::new(w, g).ok().map(|v| v.len_hint())
    });
    let sq = words
        .get(l.config.sq_offset()..)
        .and_then(|w| popcorn_ring::RingView::new(w, l.config.sq).ok())
        .map(|v| u64::from(l.config.sq.capacity()).saturating_sub(v.len_hint()));
    (cq.unwrap_or(0), sq.unwrap_or(0))
}

impl<S: UserSpace> Linux<S> {
    /// `open("/dev/popcorn-net")`: needs READ on the process's mesh capability.
    pub(crate) fn open_netdev<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) -> Result<Obj, Errno> {
        self.authorize_net(host, pid, popcorn_cap::Rights::READ)?;
        Ok(Obj::NetDev)
    }

    fn authorize_net<H: Host<Space = S>>(
        &self,
        host: &mut H,
        pid: Id,
        needed: popcorn_cap::Rights,
    ) -> Result<(popcorn_agent::AgentId, popcorn_cap::CapId), Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, cap) = (p.agent, p.net.ok_or(ENODEV)?);
        match host.registry(|r| r.lookup(agent, cap, needed)) {
            Ok(popcorn_agent::Object::Net(_)) => Ok((agent, cap)),
            _ => Err(EACCES),
        }
    }

    /// Ioctls of `/dev/popcorn-net`.
    pub(crate) fn netdev_ioctl<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        req: u32,
        arg: u64,
    ) -> SysResult {
        use popcorn_cap::Rights;
        match req {
            ioc::STATUS => {
                let (agent, net) = self.authorize_net(host, pid, Rights::READ)?;
                let HostVal::Status(s) = self.host_job(HostJob::NetStatus { agent, net })? else { return Err(EIO) };
                let mut b = [0u8; 24];
                for (i, v) in s.iter().enumerate() {
                    b[8 * i..8 * i + 8].copy_from_slice(&v.to_le_bytes());
                }
                self.mm(tid)?.copy_out(arg, &b)?;
                Ok(Ret::Val(0))
            }
            ioc::OPEN => {
                let mut b = [0u8; ioc::OPEN_SIZE as usize];
                self.mm(tid)?.copy_in(arg, &mut b)?;
                let spec = NetSpec::decode(&b)?;
                let (agent, net) = self.authorize_net(host, pid, Rights::READ | Rights::WRITE | Rights::EXECUTE)?;
                if self.net.lanes.values().filter(|l| l.owner == pid).count() >= MAX_LANES {
                    return Err(EMFILE);
                }
                let HostVal::Lane(lane) = self.host_job(HostJob::NetOpen { agent, net, spec })? else {
                    return Err(EIO);
                };
                // After the last job: commit.
                let id = self.alloc_obj();
                let stream = lane.stream;
                self.net.lanes.insert(id, Lane { agent, owner: pid, lane, waiters: BTreeSet::new() });
                let f = self.new_file(Obj::NetLane(id), o::RDWR);
                match self.install(pid, f, true, 0) {
                    Ok(fd) => Ok(Ret::Val(i64::from(fd))),
                    Err(e) => {
                        let _ = stream;
                        self.put_file(host, f);
                        Err(e)
                    }
                }
            }
            _ => Err(ENOTTY),
        }
    }

    /// Ioctls of a lane descriptor.
    pub(crate) fn netlane_ioctl<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        id: u64,
        req: u32,
        arg: u64,
    ) -> SysResult {
        let l = self.net.lanes.get(&id).ok_or(EBADF)?;
        match req {
            ioc::INFO => {
                // struct popcorn_net_lane_info { u32 sq_entries, cq_entries;
                // u64 cq_offset (bytes); u64 ring_bytes, tx_bytes, rx_bytes;
                // u64 stream }.
                let c = l.lane.config;
                let page = crate::mm::PAGE;
                let mut b = [0u8; ioc::INFO_SIZE as usize];
                b[0..4].copy_from_slice(&c.sq.capacity().to_le_bytes());
                b[4..8].copy_from_slice(&c.cq.map_or(0, |g| g.capacity()).to_le_bytes());
                b[8..16].copy_from_slice(&(c.cq_offset() as u64 * 8).to_le_bytes());
                b[16..24].copy_from_slice(&(l.lane.ring.pages() as u64 * page).to_le_bytes());
                b[24..32].copy_from_slice(&(l.lane.tx.pages() as u64 * page).to_le_bytes());
                b[32..40].copy_from_slice(&(l.lane.rx.as_ref().map_or(0, |m| m.pages() as u64) * page).to_le_bytes());
                b[40..48].copy_from_slice(&l.lane.stream.to_le_bytes());
                self.mm(tid)?.copy_out(arg, &b)?;
                Ok(Ret::Val(0))
            }
            ioc::ENTER => {
                host.net_kick();
                Ok(Ret::Val(0))
            }
            _ => Err(ENOTTY),
        }
    }

    /// `mmap` of a lane descriptor.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn netlane_mmap(
        &mut self,
        tid: Id,
        id: u64,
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
        let l = &self.net.lanes.get(&id).ok_or(EBADF)?.lane;
        let mem = match off {
            RING_OFFSET => l.ring.clone(),
            TX_OFFSET => l.tx.clone(),
            RX_OFFSET => {
                // The NIC writes it; Ring 3 only reads.
                if prot.contains(Prot::WRITE) {
                    return Err(EACCES);
                }
                l.rx.clone().ok_or(EINVAL)?
            }
            _ => return Err(EINVAL),
        };
        let start = self.mm(tid)?.map_device(addr, len, prot, &[mem], fixed)?;
        Ok(Ret::Val(start as i64))
    }

    /// The lane's last descriptor closed: close its stream (deferred).
    pub(crate) fn close_netlane(&mut self, id: u64) {
        if let Some(l) = self.net.lanes.remove(&id) {
            self.deferred.close.push(crate::jobs::Close::Net { agent: l.agent, stream: l.lane.stream });
            let w: Vec<Id> = l.waiters.into_iter().collect();
            self.wake_all(w);
        }
    }

    pub(crate) fn netlane_readiness(&self, id: u64) -> u32 {
        let Some(l) = self.net.lanes.get(&id) else { return ev::NVAL };
        let (cq, sq) = ring_state(&l.lane);
        (if cq > 0 { ev::IN } else { 0 }) | (if sq > 0 { ev::OUT } else { 0 })
    }

    pub(crate) fn netlane_wait(&mut self, tid: Id, id: u64) {
        if let Some(l) = self.net.lanes.get_mut(&id) {
            l.waiters.insert(tid);
        }
    }

    /// The mesh completed lane entries: wake every thread polling a Ring-3
    /// lane (the kernel calls this from its data plane, after dropping the
    /// mesh lock). Cheap when nobody waits.
    pub fn net_wake(&mut self) {
        let mut w = Vec::new();
        for l in self.net.lanes.values_mut() {
            w.extend(core::mem::take(&mut l.waiters));
        }
        self.wake_all(w);
    }

    /// Ring-3 lanes open (leak accounting).
    pub fn net_residue(&self) -> usize {
        self.net.lanes.len()
    }
}
