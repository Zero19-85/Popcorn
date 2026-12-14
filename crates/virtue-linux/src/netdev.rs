//! `/dev/aetherion-net`: Ring-3 stream lanes of the streaming mesh
//! (power-net-mesh).
//!
//! A user-space network service opens `/dev/aetherion-net` (misc 10:242),
//! asks for the mesh's status and opens framed UDP streams on a NIC (the
//! RTL8125 or VirtIO-Net the kernel drives). Each stream comes back as a
//! **lane descriptor** whose three shared areas it maps with
//! `mmap(MAP_SHARED)`:
//!
//! | offset            | area                                   | prot       |
//! |-------------------|----------------------------------------|------------|
//! | [`RING_OFFSET`]   | the lane's SQ/CQ ring (`dominion-ring`) | rw-        |
//! | [`TX_OFFSET`]     | the stream's transmit slots            | rw-        |
//! | [`RX_OFFSET`]     | the NIC's receive slots                | r-- only   |
//!
//! never executable. The process submits transmit entries on the SQ and
//! reaps completions (sent frames, received frames) on the CQ itself; the
//! kernel's mesh data plane (`net_keeper`) serves the ring, so the NIC registers
//! and DMA stay in the kernel (and their `unsafe` in seraph-frame). `ENTER`
//! ([`ioc::ENTER`]) wakes the data plane after a submission; `poll`/`epoll`
//! report `IN` while the CQ holds completions and `OUT` while the SQ has
//! room, and the kernel wakes pollers whenever `net_keeper` completes entries.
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
//!
//! **Raw lanes** (`mode` 1 in `aetherion_net_open`, one per NIC) carry whole
//! Ethernet II frames for a user-space TCP/IP stack (DHCP, ARP, DNS, TCP):
//! the source MAC must be the NIC's, only ARP and IPv4 TCP/UDP/ICMP leave
//! (the blackhole policy and the filter hook judge each frame before the
//! device sees it), and every frame addressed to the NIC that no PCM1 stream
//! claims is copied into the lane's own receive area. [`ioc::SET_IPV4`]
//! tells the mesh the address the service leased and the gateway's MAC.
//! [`ioc::NIC_INFO`] reports a NIC's MAC, link, speed, MTU and address.
//!
//! **Policy**: [`ioc::POLICY_ADD`] / [`ioc::POLICY_DEL`] /
//! [`ioc::POLICY_LIST`] edit the Ring-0 blackhole through the process's
//! `Object::NetPolicy` capability (a separate object: lanes never edit the
//! filter): WRITE to add block rules (never allow rules, at most 32 from
//! Ring 3) and remove rules Ring 3 added, READ to list. Writers get
//! READ | WRITE, readers READ; built-in rules can never be removed.
//!
//! The complete Ring-3 ABI is `docs/abi/aetherion-net.md`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use seraph_gpu::Memory;

use crate::errno::*;
use crate::files::{ev, o};
use crate::jobs::{HostJob, HostVal};
use crate::linux::{Host, Id, Linux, Obj, Ret, SysResult};
use crate::mm::{Prot, UserSpace};
use crate::waitq::{Edge, Waitq};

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
    /// `sizeof(struct aetherion_net_open)`.
    pub const OPEN_SIZE: u32 = 64;
    /// `sizeof(struct aetherion_net_lane_info)`.
    pub const INFO_SIZE: u32 = 48;
    /// `/dev/aetherion-net`: mesh status, three u64 (`_IOR('N', 1, u64[3])`):
    /// NICs, streams, packets blackholed.
    pub const STATUS: u32 = io(2, b'N', 0x01, 24);
    /// `/dev/aetherion-net`: open a stream (`_IOW('N', 2, aetherion_net_open)`);
    /// returns the lane descriptor (`O_CLOEXEC` by default).
    pub const OPEN: u32 = io(1, b'N', 0x02, OPEN_SIZE);
    /// Lane: its layout (`_IOR('N', 3, aetherion_net_lane_info)`).
    pub const INFO: u32 = io(2, b'N', 0x03, INFO_SIZE);
    /// Lane: wake the mesh data plane (`_IO('N', 4)`).
    pub const ENTER: u32 = io(0, b'N', 0x04, 0);
    /// `sizeof(struct aetherion_net_nic_info)`.
    pub const NIC_INFO_SIZE: u32 = 48;
    /// `sizeof(struct aetherion_net_rule)`.
    pub const RULE_SIZE: u32 = 96;
    /// `/dev/aetherion-net`: a NIC's link facts
    /// (`_IOWR('N', 5, aetherion_net_nic_info)`; READ on `Object::Net`).
    pub const NIC_INFO: u32 = io(3, b'N', 0x05, NIC_INFO_SIZE);
    /// `/dev/aetherion-net`: add a block rule (`_IOWR('N', 6,
    /// aetherion_net_rule)`; WRITE on `Object::NetPolicy`); the id is written
    /// back.
    pub const POLICY_ADD: u32 = io(3, b'N', 0x06, RULE_SIZE);
    /// `/dev/aetherion-net`: remove a rule Ring 3 added (`_IOW('N', 7, u64)`;
    /// WRITE on `Object::NetPolicy`).
    pub const POLICY_DEL: u32 = io(1, b'N', 0x07, 8);
    /// `/dev/aetherion-net`: list the rules (`_IOWR('N', 8,
    /// aetherion_net_rule_list)`; READ on `Object::NetPolicy`).
    pub const POLICY_LIST: u32 = io(3, b'N', 0x08, 16);
    /// Raw lane: the NIC's IPv4 address and gateway MAC (`_IOW('N', 9,
    /// aetherion_net_ipv4)`).
    pub const SET_IPV4: u32 = io(1, b'N', 0x09, 16);
}

/// `aetherion_net_rule.flags` bits.
pub mod rule_flags {
    /// In: put the rule in front of the table.
    pub const FIRST: u32 = 1;
    /// Out: a built-in rule (never removable).
    pub const BUILTIN: u32 = 2;
    /// Out: a rule Ring 3 added (removable through `POLICY_DEL`).
    pub const USER: u32 = 4;
}

/// Lane modes (`aetherion_net_open.mode`).
pub mod mode {
    /// A PCM1 stream.
    pub const STREAM: u8 = 0;
    /// Whole Ethernet II frames.
    pub const RAW: u8 = 1;
}

/// Most rules `POLICY_LIST` copies out in one call.
pub const MAX_LIST: u32 = 64;
/// Longest payload pattern of a rule.
pub const MAX_PATTERN: usize = 64;

/// A NIC's facts (`struct aetherion_net_nic_info`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NicFacts {
    /// Carrier present.
    pub link_up: bool,
    /// A raw lane is open on it.
    pub raw: bool,
    /// A PCM1 stream receives on it.
    pub receiving: bool,
    /// MAC address.
    pub mac: [u8; 6],
    /// IP MTU (1500).
    pub mtu: u16,
    /// Link speed (0: unknown).
    pub speed_mbps: u32,
    /// The mesh's IPv4 address for it.
    pub ipv4: [u8; 4],
    /// Driver name (at most 15 bytes are reported).
    pub driver: &'static str,
}

impl NicFacts {
    /// `u32 nic; u32 flags; u8 mac[6]; u16 mtu; u32 speed_mbps; u8 ipv4[4];
    /// char driver[16]; u64 reserved`.
    pub fn encode(&self, nic: u32) -> [u8; ioc::NIC_INFO_SIZE as usize] {
        let mut b = [0u8; ioc::NIC_INFO_SIZE as usize];
        b[0..4].copy_from_slice(&nic.to_le_bytes());
        let flags = u32::from(self.link_up) | (u32::from(self.raw) << 1) | (u32::from(self.receiving) << 2);
        b[4..8].copy_from_slice(&flags.to_le_bytes());
        b[8..14].copy_from_slice(&self.mac);
        b[14..16].copy_from_slice(&self.mtu.to_le_bytes());
        b[16..20].copy_from_slice(&self.speed_mbps.to_le_bytes());
        b[20..24].copy_from_slice(&self.ipv4);
        let name = self.driver.as_bytes();
        let n = name.len().min(15);
        b[24..24 + n].copy_from_slice(&name[..n]);
        b
    }
}

/// A blackhole rule (`struct aetherion_net_rule`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetRule {
    /// Id (out).
    pub id: u32,
    /// 0 out, 1 in, 2 both.
    pub dir: u8,
    /// 0 allow, 1 block (Ring 3 adds block rules only).
    pub action: u8,
    /// IP protocol (0: any).
    pub proto: u8,
    /// Remote prefix length (0..=32).
    pub prefix: u8,
    /// Remote address.
    pub remote: [u8; 4],
    /// Remote port range (inclusive).
    pub ports: (u16, u16),
    /// [`rule_flags`].
    pub flags: u32,
    /// Payload pattern (ASCII case-insensitive substring).
    pub pattern: Vec<u8>,
    /// Packets it decided (out).
    pub hits: u64,
}

impl NetRule {
    /// Decode a `POLICY_ADD` request: `u32 id (ignored); u8 dir; u8 action;
    /// u8 proto; u8 prefix; u8 remote[4]; u16 port_lo; u16 port_hi; u32
    /// flags; u32 pattern_len; u64 hits (ignored); u8 pattern[64]`. An allow
    /// rule is `EPERM`; anything malformed `EINVAL`.
    pub fn decode(b: &[u8]) -> Result<Self, Errno> {
        if b.len() != ioc::RULE_SIZE as usize {
            return Err(EINVAL);
        }
        let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().expect("4"));
        let (dir, action, proto, prefix) = (b[4], b[5], b[6], b[7]);
        let (ports, flags, len) = ((u16_at(12), u16_at(14)), u32_at(16), u32_at(20) as usize);
        if dir > 2 || action > 1 || prefix > 32 || ports.0 > ports.1 || flags & !rule_flags::FIRST != 0 {
            return Err(EINVAL);
        }
        if len > MAX_PATTERN {
            return Err(EINVAL);
        }
        if action == 0 {
            return Err(EPERM); // Ring 3 only ever tightens the blackhole
        }
        Ok(Self {
            id: 0,
            dir,
            action,
            proto,
            prefix,
            remote: [b[8], b[9], b[10], b[11]],
            ports,
            flags,
            pattern: b[32..32 + len].to_vec(),
            hits: 0,
        })
    }

    /// The 96-byte record (`POLICY_LIST`, and `POLICY_ADD`'s write-back).
    pub fn encode(&self) -> [u8; ioc::RULE_SIZE as usize] {
        let mut b = [0u8; ioc::RULE_SIZE as usize];
        b[0..4].copy_from_slice(&self.id.to_le_bytes());
        b[4..8].copy_from_slice(&[self.dir, self.action, self.proto, self.prefix]);
        b[8..12].copy_from_slice(&self.remote);
        b[12..14].copy_from_slice(&self.ports.0.to_le_bytes());
        b[14..16].copy_from_slice(&self.ports.1.to_le_bytes());
        b[16..20].copy_from_slice(&self.flags.to_le_bytes());
        let n = self.pattern.len().min(MAX_PATTERN);
        b[20..24].copy_from_slice(&(n as u32).to_le_bytes());
        b[24..32].copy_from_slice(&self.hits.to_le_bytes());
        b[32..32 + n].copy_from_slice(&self.pattern[..n]);
        b
    }
}

/// A policy request for the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyOp {
    /// Add a block rule (in front with [`rule_flags::FIRST`]).
    Add(NetRule),
    /// Remove a rule Ring 3 added.
    Del(u32),
    /// Every rule, in evaluation order.
    List,
}

/// What the host did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyOut {
    /// The new rule's id.
    Added(u32),
    /// Removed.
    Removed,
    /// The rules.
    Rules(Vec<NetRule>),
}

/// A stream request (`struct aetherion_net_open`).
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
    /// A raw lane ([`mode::RAW`]): whole Ethernet frames.
    pub raw: bool,
}

impl NetSpec {
    /// Decode a `aetherion_net_open`: `u32 nic; u16 local_port; u16
    /// remote_port; u8 remote_ip[4]; u8 receive; u8 auth; u8 has_psk; u8
    /// pad; u8 psk[32]; u8 mode; u8 reserved[15]` (pad and reserved zero).
    /// A raw lane needs `receive` 1, `auth` 0, no PSK, ports and remote 0.
    pub fn decode(b: &[u8]) -> Result<Self, Errno> {
        if b.len() != ioc::OPEN_SIZE as usize || b[15] != 0 || b[49..].iter().any(|&x| x != 0) {
            return Err(EINVAL);
        }
        let (receive, auth, has_psk, m) = (b[12], b[13], b[14], b[48]);
        if receive > 1 || auth > 2 || has_psk > 1 || (has_psk == 1 && auth == 0) || m > mode::RAW {
            return Err(EINVAL);
        }
        let raw = m == mode::RAW;
        if raw && (receive != 1 || auth != 0 || has_psk != 0 || b[4..12].iter().any(|&x| x != 0)) {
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
            raw,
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
    pub config: dominion_ring::RingConfig,
    /// Transmit area.
    pub tx: M,
    /// The receive area: the NIC's for a receiving stream, the lane's own
    /// for a raw lane.
    pub rx: Option<M>,
    /// A raw lane.
    pub raw: bool,
}

#[derive(Debug)]
pub(crate) struct Lane<M> {
    agent: ophanim_agent::AgentId,
    owner: Id,
    lane: NetLane<M>,
    /// Both edges on every mesh round that touched lanes.
    wq: Waitq,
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
        dominion_ring::RingView::new(w, g).ok().map(|v| v.len_hint())
    });
    let sq = words
        .get(l.config.sq_offset()..)
        .and_then(|w| dominion_ring::RingView::new(w, l.config.sq).ok())
        .map(|v| u64::from(l.config.sq.capacity()).saturating_sub(v.len_hint()));
    (cq.unwrap_or(0), sq.unwrap_or(0))
}

impl<S: UserSpace> Linux<S> {
    /// `open("/dev/aetherion-net")`: needs READ on the process's mesh capability.
    pub(crate) fn open_netdev<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) -> Result<Obj, Errno> {
        self.authorize_net(host, pid, cherub_cap::Rights::READ)?;
        Ok(Obj::NetDev)
    }

    fn authorize_policy<H: Host<Space = S>>(
        &self,
        host: &mut H,
        pid: Id,
        needed: cherub_cap::Rights,
    ) -> Result<(ophanim_agent::AgentId, cherub_cap::CapId), Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, cap) = (p.agent, p.netpolicy.ok_or(EACCES)?);
        match host.registry(|r| r.lookup(agent, cap, needed)) {
            Ok(ophanim_agent::Object::NetPolicy(_)) => Ok((agent, cap)),
            _ => Err(EACCES),
        }
    }

    fn authorize_net<H: Host<Space = S>>(
        &self,
        host: &mut H,
        pid: Id,
        needed: cherub_cap::Rights,
    ) -> Result<(ophanim_agent::AgentId, cherub_cap::CapId), Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, cap) = (p.agent, p.net.ok_or(ENODEV)?);
        match host.registry(|r| r.lookup(agent, cap, needed)) {
            Ok(ophanim_agent::Object::Net(_)) => Ok((agent, cap)),
            _ => Err(EACCES),
        }
    }

    /// Ioctls of `/dev/aetherion-net`.
    pub(crate) fn netdev_ioctl<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        req: u32,
        arg: u64,
    ) -> SysResult {
        use cherub_cap::Rights;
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
                self.net.lanes.insert(id, Lane { agent, owner: pid, lane, wq: Waitq::default() });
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
            ioc::NIC_INFO => {
                let mut b = [0u8; ioc::NIC_INFO_SIZE as usize];
                self.mm(tid)?.copy_in(arg, &mut b)?;
                let nic = u32::from_le_bytes(b[0..4].try_into().expect("4"));
                let (agent, net) = self.authorize_net(host, pid, Rights::READ)?;
                let HostVal::Nic(f) = self.host_job(HostJob::NetNicInfo { agent, net, nic })? else {
                    return Err(EIO);
                };
                self.mm(tid)?.copy_out(arg, &f.encode(nic))?;
                Ok(Ret::Val(0))
            }
            ioc::POLICY_ADD => {
                let mut b = [0u8; ioc::RULE_SIZE as usize];
                self.mm(tid)?.copy_in(arg, &mut b)?;
                let rule = NetRule::decode(&b)?;
                let (agent, pol) = self.authorize_policy(host, pid, Rights::WRITE)?;
                let HostVal::Policy(PolicyOut::Added(id)) =
                    self.host_job(HostJob::NetPolicy { agent, pol, op: PolicyOp::Add(rule.clone()) })?
                else {
                    return Err(EIO);
                };
                let out = NetRule { id, flags: (rule.flags & !rule_flags::FIRST) | rule_flags::USER, ..rule };
                self.mm(tid)?.copy_out(arg, &out.encode())?;
                Ok(Ret::Val(0))
            }
            ioc::POLICY_DEL => {
                let mut b = [0u8; 8];
                self.mm(tid)?.copy_in(arg, &mut b)?;
                let id = u32::try_from(u64::from_le_bytes(b)).map_err(|_| ENOENT)?;
                let (agent, pol) = self.authorize_policy(host, pid, Rights::WRITE)?;
                self.host_job(HostJob::NetPolicy { agent, pol, op: PolicyOp::Del(id) })?;
                Ok(Ret::Val(0))
            }
            ioc::POLICY_LIST => {
                let mut b = [0u8; 16];
                self.mm(tid)?.copy_in(arg, &mut b)?;
                let buf = u64::from_le_bytes(b[0..8].try_into().expect("8"));
                let capacity = u32::from_le_bytes(b[8..12].try_into().expect("4"));
                if capacity > MAX_LIST {
                    return Err(EINVAL);
                }
                let (agent, pol) = self.authorize_policy(host, pid, Rights::READ)?;
                let HostVal::Policy(PolicyOut::Rules(rules)) =
                    self.host_job(HostJob::NetPolicy { agent, pol, op: PolicyOp::List })?
                else {
                    return Err(EIO);
                };
                let mut out = Vec::with_capacity(rules.len().min(capacity as usize) * ioc::RULE_SIZE as usize);
                for r in rules.iter().take(capacity as usize) {
                    out.extend_from_slice(&r.encode());
                }
                let mm = self.mm(tid)?;
                if !out.is_empty() {
                    mm.copy_out(buf, &out)?;
                }
                b[12..16].copy_from_slice(&(rules.len() as u32).to_le_bytes());
                mm.copy_out(arg, &b)?;
                Ok(Ret::Val(0))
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
        use cherub_cap::Rights;
        let l = self.net.lanes.get(&id).ok_or(EBADF)?;
        match req {
            ioc::SET_IPV4 => {
                // struct aetherion_net_ipv4 { u8 addr[4]; u8 gw_mac[6]; u16
                // reserved; u32 reserved }: a zero MAC clears the gateway.
                if !l.lane.raw {
                    return Err(EINVAL);
                }
                let stream = l.lane.stream;
                let mut b = [0u8; 16];
                self.mm(tid)?.copy_in(arg, &mut b)?;
                if b[10..].iter().any(|&x| x != 0) {
                    return Err(EINVAL);
                }
                let ip = [b[0], b[1], b[2], b[3]];
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&b[4..10]);
                let gw = (mac != [0; 6]).then_some(mac);
                let pid = self.pid_of(tid)?;
                let (agent, net) = self.authorize_net(host, pid, Rights::READ | Rights::WRITE | Rights::EXECUTE)?;
                self.host_job(HostJob::NetSetIpv4 { agent, net, stream, ip, gw })?;
                Ok(Ret::Val(0))
            }
            ioc::INFO => {
                // struct aetherion_net_lane_info { u32 sq_entries, cq_entries;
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
            let w = l.wq.into_waiters();
            self.wake_all(w);
        }
    }

    pub(crate) fn netlane_readiness(&self, id: u64) -> u32 {
        let Some(l) = self.net.lanes.get(&id) else { return ev::NVAL };
        let (cq, sq) = ring_state(&l.lane);
        (if cq > 0 { ev::IN } else { 0 }) | (if sq > 0 { ev::OUT } else { 0 })
    }

    pub(crate) fn netlane_edges(&self, id: u64) -> (u64, u64) {
        self.net.lanes.get(&id).map_or((0, 0), |l| l.wq.seq())
    }

    pub(crate) fn netlane_wait(&mut self, tid: Id, id: u64) {
        if let Some(l) = self.net.lanes.get_mut(&id) {
            l.wq.wait(tid);
        }
    }

    /// The mesh completed lane entries: wake every thread polling a Ring-3
    /// lane (the kernel calls this from its data plane, after dropping the
    /// mesh lock). Cheap when nobody waits.
    pub fn net_wake(&mut self) {
        let mut w = Vec::new();
        for l in self.net.lanes.values_mut() {
            w.extend(l.wq.wake(Edge::Both));
        }
        self.wake_all(w);
    }

    /// Ring-3 lanes open (leak accounting).
    pub fn net_residue(&self) -> usize {
        self.net.lanes.len()
    }
}
