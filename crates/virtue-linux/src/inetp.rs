//! `/dev/aetherion-inet`: the Ring-3 network provider (issue #29b).
//!
//! Loopback `AF_INET` stays in the personality ([`crate::inet`]). Every other
//! destination is carried by **one registered Ring-3 process**, the
//! provider (a user-space TCP/IP stack on a raw lane of
//! `/dev/aetherion-net`, for instance):
//!
//! * **Registration.** Opening `/dev/aetherion-inet` (misc 10:244) needs
//!   EXECUTE on the process's `Object::InetProvider` capability (kind 12)
//!   and registers that open description as the provider (a second one:
//!   `EBUSY`). Its last close unregisters it: connections it carried are
//!   reset (`ECONNRESET`; connecting ones `ENETUNREACH`).
//! * **Who may leave loopback.** `connect` / `sendto` outside `127.0.0.0/8`
//!   need WRITE on the caller's `Object::Net` capability (kind 8; otherwise
//!   `EACCES`) and a registered provider (otherwise `ENETUNREACH`). The
//!   provider's own sockets never reach it (`ENETUNREACH`): it speaks to the
//!   network through its lane, and to loopback like any process.
//! * **Events and commands.** The provider `read`s 32-byte events (a
//!   socket wants a connection, has data to send, consumed received data,
//!   shut its side, closed) and `write`s 32-byte commands (connected or
//!   refused with an errno, rings changed, the remote end shut its side or
//!   reset, a closed socket released). Blocking, `O_NONBLOCK`, `EINTR` and
//!   readiness stay the kernel's.
//! * **Byte rings.** Each provided socket has one shared region
//!   ([`RING_PAGES`] pages: a header page with four free-running indices,
//!   then a 64 KiB transmit and a 64 KiB receive ring) that the provider
//!   maps at offset `id * RING_SPAN` of its descriptor (rw-, never
//!   executable). The kernel copies a caller's bytes in and out under the
//!   personality lock; it keeps the indices it owns itself and checks the
//!   provider's (a provider that moves them out of range resets the
//!   socket with `EIO`). Datagrams travel as records: an 8-byte header
//!   (length, port, address) and the payload, padded to 8 bytes.
//!
//! The complete Ring-3 ABI is `docs/abi/aetherion-inet.md`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use cherub_cap::Rights;
use ophanim_agent::Object;
use seraph_gpu::Memory;

use crate::errno::*;
use crate::files::ev;
use crate::inet::{MAX_UDP, parse, sin};
use crate::linux::{Host, Id, Linux, Obj, Pending, Ret, SysResult, Wait};
use crate::mm::{PAGE, Prot, UserSpace};
use crate::unix::{Kind, Received};
use crate::waitq::{Edge, Waitq};

/// `mmap` offset stride: socket `n`'s rings are at `n * RING_SPAN`.
pub const RING_SPAN: u64 = 1 << 20;
/// Pages of one socket's shared region.
pub const RING_PAGES: usize = 33;
/// Bytes of each ring.
pub const RING_BYTES: u64 = 64 << 10;
/// Where the transmit ring starts in the region.
pub const TX_AT: u64 = PAGE;
/// Where the receive ring starts in the region.
pub const RX_AT: u64 = PAGE + RING_BYTES;
/// Bytes of an event or a command.
pub const RECORD: usize = 32;
/// Provided sockets (live or closed and not yet released).
pub const MAX_SOCKETS: usize = 128;
/// A datagram record's header.
pub const DGRAM_HDR: u64 = 8;

/// Events (`aetherion_inet_event.op`).
pub mod event {
    /// A stream socket wants a connection to `addr:port`.
    pub const CONNECT: u32 = 1;
    /// A datagram socket now has rings.
    pub const OPEN: u32 = 2;
    /// The transmit ring has new bytes or datagrams.
    pub const TX: u32 = 3;
    /// The caller consumed from the receive ring.
    pub const RX_ROOM: u32 = 4;
    /// The caller shut its side (`how`: 0 read, 1 write, 2 both).
    pub const SHUTDOWN: u32 = 5;
    /// Its last descriptor closed: flush the transmit ring, close, then
    /// `RELEASE` it.
    pub const CLOSE: u32 = 6;
}

/// Commands (`aetherion_inet_cmd.op`).
pub mod cmd {
    /// A connection is up (`err` 0, `addr:port` its local end) or refused
    /// (`err` a positive errno).
    pub const CONNECTED: u32 = 1;
    /// Ring indices moved: wake the socket's waiters.
    pub const WAKE: u32 = 2;
    /// The remote end shut its side: reads end after the ring drains.
    pub const EOF: u32 = 3;
    /// The connection is gone with `err`.
    pub const RESET: u32 = 4;
    /// A closed socket is done with: its id and region go.
    pub const RELEASE: u32 = 5;
}

/// Header words (64-bit, little-endian, free-running byte counts).
mod hdr {
    /// Bytes the kernel put in the transmit ring.
    pub const TX_HEAD: usize = 0;
    /// Bytes the provider took out of it.
    pub const TX_TAIL: usize = 1;
    /// Bytes the provider put in the receive ring.
    pub const RX_HEAD: usize = 2;
    /// Bytes the kernel took out of it.
    pub const RX_TAIL: usize = 3;
}

const PENDING_TX: u8 = 1;
const PENDING_RX_ROOM: u8 = 2;

/// One provided socket's region and state.
#[derive(Debug)]
pub(crate) struct Ring<M> {
    mem: M,
    /// The personality socket (`None` once it closed).
    sock: Option<u64>,
    stream: bool,
    connected: bool,
    /// The remote end shut its side.
    eof: bool,
    /// Gone (reset, refused late, or a broken ring).
    dead: bool,
    /// The local end the provider reported (`CONNECTED`).
    local: Option<Vec<u8>>,
    /// The kernel's own indices (never read back from shared memory).
    tx_head: u64,
    rx_tail: u64,
    /// Coalesced events waiting in the queue.
    pending: u8,
}

impl<M: Memory> Ring<M> {
    fn word(&self, i: usize) -> u64 {
        self.mem.words()[i].load(Ordering::Acquire)
    }

    fn set(&self, i: usize, v: u64) {
        self.mem.words()[i].store(v, Ordering::Release);
    }

    /// Bytes waiting in the transmit ring, or `None` if the provider's
    /// tail is out of range.
    fn tx_used(&self) -> Option<u64> {
        let used = self.tx_head.wrapping_sub(self.word(hdr::TX_TAIL));
        (used <= RING_BYTES).then_some(used)
    }

    /// Bytes waiting in the receive ring, or `None` if out of range.
    fn rx_avail(&self) -> Option<u64> {
        let avail = self.word(hdr::RX_HEAD).wrapping_sub(self.rx_tail);
        (avail <= RING_BYTES).then_some(avail)
    }

    /// Copy `data` into the transmit ring at the head (it fits).
    fn put(&mut self, data: &[u8]) {
        let at = self.tx_head % RING_BYTES;
        let first = ((RING_BYTES - at) as usize).min(data.len());
        crate::shm::mem_write(core::slice::from_ref(&self.mem), TX_AT + at, &data[..first]);
        crate::shm::mem_write(core::slice::from_ref(&self.mem), TX_AT, &data[first..]);
        self.tx_head = self.tx_head.wrapping_add(data.len() as u64);
        self.set(hdr::TX_HEAD, self.tx_head);
    }

    /// Copy `out.len()` bytes from the receive ring `skip` bytes past the
    /// tail (they are there).
    fn get(&self, skip: u64, out: &mut [u8]) {
        let at = self.rx_tail.wrapping_add(skip) % RING_BYTES;
        let first = ((RING_BYTES - at) as usize).min(out.len());
        let (a, b) = out.split_at_mut(first);
        crate::shm::mem_read(core::slice::from_ref(&self.mem), RX_AT + at, a);
        crate::shm::mem_read(core::slice::from_ref(&self.mem), RX_AT, b);
    }

    fn consume(&mut self, n: u64) {
        self.rx_tail = self.rx_tail.wrapping_add(n);
        self.set(hdr::RX_TAIL, self.rx_tail);
    }
}

/// The registered provider.
#[derive(Debug, Clone, Copy)]
struct Reg {
    /// The `Obj::InetDev` token of its open description.
    token: u64,
    /// The process that registered.
    pid: Id,
}

/// The provider seat and every provided socket.
#[derive(Debug)]
pub struct Provider<M> {
    reg: Option<Reg>,
    events: VecDeque<[u8; RECORD]>,
    wq: Waitq,
    rings: BTreeMap<u32, Ring<M>>,
    next: u32,
}

impl<M> Default for Provider<M> {
    fn default() -> Self {
        Self { reg: None, events: VecDeque::new(), wq: Waitq::default(), rings: BTreeMap::new(), next: 0 }
    }
}

/// An event record.
fn record(op: u32, sock: u32, pid: Id, stream: bool, how: u16, to: Option<(u32, u16)>) -> [u8; RECORD] {
    let mut b = [0u8; RECORD];
    b[..4].copy_from_slice(&op.to_le_bytes());
    b[4..8].copy_from_slice(&sock.to_le_bytes());
    b[8..12].copy_from_slice(&pid.to_le_bytes());
    b[12..14].copy_from_slice(&(if stream { 1u16 } else { 2 }).to_le_bytes());
    b[14..16].copy_from_slice(&how.to_le_bytes());
    if let Some((ip, port)) = to {
        b[16..20].copy_from_slice(&ip.to_be_bytes());
        b[20..22].copy_from_slice(&port.to_be_bytes());
    }
    b
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("4"))
}

/// Bytes a datagram of `len` takes in a ring.
fn dgram_len(len: usize) -> u64 {
    DGRAM_HDR + (len as u64).next_multiple_of(8)
}

impl<S: UserSpace> Linux<S> {
    // ---- the device ---------------------------------------------------------

    /// Open `/dev/aetherion-inet`: register as the provider.
    pub(crate) fn open_inet_dev<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) -> Result<Obj, Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, cap) = (p.agent, p.inet.ok_or(EACCES)?);
        if !host.registry(|r| matches!(r.lookup(agent, cap, Rights::EXECUTE), Ok(Object::InetProvider(_)))) {
            return Err(EACCES);
        }
        if self.inetp.reg.is_some() {
            return Err(EBUSY);
        }
        let token = self.alloc_obj();
        self.inetp.reg = Some(Reg { token, pid });
        Ok(Obj::InetDev(token))
    }

    /// The registration's last description closed: every provided socket
    /// is cut off.
    pub(crate) fn close_inet_dev(&mut self, token: u64) {
        if self.inetp.reg.is_none_or(|r| r.token != token) {
            return;
        }
        self.inetp.reg = None;
        self.inetp.events.clear();
        let rings = core::mem::take(&mut self.inetp.rings);
        for r in rings.into_values() {
            let Some(id) = r.sock else { continue };
            let err = if r.connected || !r.stream { ECONNRESET } else { ENETUNREACH };
            if let Some(s) = self.unix.socks.get_mut(&id) {
                s.prov = None;
                if r.stream {
                    s.error = Some(err);
                    s.shut_wr = true;
                }
            }
            self.wake_sock(id, Edge::Both);
        }
        let w = core::mem::take(&mut self.inetp.wq).into_waiters();
        self.wake_all(w);
    }

    fn inet_token(&self, token: u64) -> Result<(), Errno> {
        if self.inetp.reg.is_some_and(|r| r.token == token) { Ok(()) } else { Err(EBADF) }
    }

    /// `read` of the provider's descriptor: whole events. `Ok(None)`: none
    /// queued (waiter registered).
    pub(crate) fn inet_dev_read(
        &mut self,
        tid: Id,
        token: u64,
        iov: &[(u64, usize)],
        nonblock: bool,
    ) -> Result<Option<usize>, Errno> {
        self.inet_token(token)?;
        let room = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1));
        if room < RECORD {
            return Err(EINVAL);
        }
        if self.inetp.events.is_empty() {
            if nonblock {
                return Err(EAGAIN);
            }
            self.inetp.wq.wait(tid);
            return Ok(None);
        }
        let k = (room / RECORD).min(self.inetp.events.len());
        let mut out = Vec::with_capacity(k * RECORD);
        for e in self.inetp.events.iter().take(k) {
            out.extend_from_slice(e);
        }
        // Copy out first: a bad buffer takes nothing.
        let n = self.scatter(tid, iov, &out)?;
        for e in self.inetp.events.drain(..k) {
            let (op, id) = (le32(&e, 0), le32(&e, 4));
            let bit = match op {
                event::TX => PENDING_TX,
                event::RX_ROOM => PENDING_RX_ROOM,
                _ => 0,
            };
            if let Some(r) = self.inetp.rings.get_mut(&id) {
                r.pending &= !bit;
            }
        }
        Ok(Some(n))
    }

    /// `write` of the provider's descriptor: commands, all checked before
    /// any is applied.
    pub(crate) fn inet_dev_write(&mut self, token: u64, data: &[u8]) -> Result<usize, Errno> {
        self.inet_token(token)?;
        if data.is_empty() || !data.len().is_multiple_of(RECORD) {
            return Err(EINVAL);
        }
        for c in data.chunks(RECORD) {
            let (op, id) = (le32(c, 0), le32(c, 4));
            let r = self.inetp.rings.get(&id).ok_or(ENOENT)?;
            match op {
                cmd::CONNECTED if !r.stream || r.connected || r.sock.is_none() => return Err(EINVAL),
                cmd::CONNECTED if le32(c, 8) > 4095 => return Err(EINVAL),
                cmd::RESET if !(1..=4095).contains(&le32(c, 8)) => return Err(EINVAL),
                cmd::RELEASE if r.sock.is_some() => return Err(EINVAL),
                cmd::CONNECTED | cmd::WAKE | cmd::EOF | cmd::RESET | cmd::RELEASE => {}
                _ => return Err(EINVAL),
            }
        }
        for c in data.chunks(RECORD) {
            let (op, id, err) = (le32(c, 0), le32(c, 4), le32(c, 8));
            if op == cmd::RELEASE {
                self.inetp.rings.remove(&id);
                continue;
            }
            let Some(r) = self.inetp.rings.get_mut(&id) else { continue };
            let Some(sock) = r.sock else { continue };
            match op {
                cmd::CONNECTED if err == 0 => {
                    r.connected = true;
                    let ip = u32::from_be_bytes(c[12..16].try_into().expect("4"));
                    r.local = Some(sin(ip, u16::from_be_bytes([c[16], c[17]])));
                }
                cmd::CONNECTED => {
                    // Refused: the region goes, the caller hears `err`.
                    self.inetp.rings.remove(&id);
                    if let Some(s) = self.unix.socks.get_mut(&sock) {
                        s.prov = None;
                        s.error = Some(i64::from(err));
                    }
                }
                cmd::EOF => r.eof = true,
                cmd::RESET => {
                    r.dead = true;
                    r.eof = true;
                    if let Some(s) = self.unix.socks.get_mut(&sock) {
                        s.error = Some(i64::from(err));
                    }
                }
                _ => {}
            }
            self.wake_sock(sock, Edge::Both);
        }
        Ok(data.len())
    }

    /// `mmap` of the provider's descriptor: socket `off / RING_SPAN`'s region.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn inet_dev_mmap(
        &mut self,
        tid: Id,
        token: u64,
        addr: u64,
        len: u64,
        prot: Prot,
        shared: bool,
        fixed: bool,
        off: u64,
    ) -> SysResult {
        self.inet_token(token)?;
        if !shared || !off.is_multiple_of(RING_SPAN) || len == 0 || len > RING_PAGES as u64 * PAGE {
            return Err(EINVAL);
        }
        if prot.contains(Prot::EXEC) {
            return Err(EACCES);
        }
        let id = u32::try_from(off / RING_SPAN).map_err(|_| EINVAL)?;
        let mem = self.inetp.rings.get(&id).ok_or(ENOENT)?.mem.clone();
        let start = self.mm(tid)?.map_device(addr, len, prot, &[mem], fixed)?;
        Ok(Ret::Val(start as i64))
    }

    pub(crate) fn inet_dev_readiness(&self, token: u64) -> u32 {
        if self.inet_token(token).is_err() {
            return ev::HUP;
        }
        ev::OUT | if self.inetp.events.is_empty() { 0 } else { ev::IN }
    }

    pub(crate) fn inet_dev_edges(&self) -> (u64, u64) {
        self.inetp.wq.seq()
    }

    pub(crate) fn inet_dev_wait(&mut self, tid: Id) {
        self.inetp.wq.wait(tid);
    }

    /// Queued events (`FIONREAD`, in bytes).
    pub(crate) fn inet_dev_pending(&self) -> usize {
        self.inetp.events.len() * RECORD
    }

    /// `(registered, provided regions, queued events)`: `(false, 0, 0)` once
    /// every process is gone.
    pub fn inet_residue(&self) -> (bool, usize, usize) {
        (self.inetp.reg.is_some(), self.inetp.rings.len(), self.inetp.events.len())
    }

    fn post(&mut self, e: [u8; RECORD]) {
        self.inetp.events.push_back(e);
        let w = self.inetp.wq.wake(Edge::Read);
        self.wake_all(w);
    }

    /// Queue a coalesced `TX` / `RX_ROOM` for ring `n`.
    fn post_once(&mut self, n: u32, op: u32, bit: u8) {
        let Some(r) = self.inetp.rings.get_mut(&n) else { return };
        if r.pending & bit != 0 {
            return;
        }
        r.pending |= bit;
        let stream = r.stream;
        self.post(record(op, n, 0, stream, 0, None));
    }

    // ---- provided sockets ------------------------------------------------

    /// May `pid` leave loopback? `EACCES` without WRITE on its mesh
    /// capability, `ENETUNREACH` without a provider (or as the provider).
    pub(crate) fn prov_reach<H: Host<Space = S>>(&self, host: &mut H, pid: Id) -> Result<(), Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let agent = p.agent;
        // No provider (or the caller is the provider): the network is
        // unreachable whatever the caller holds, as before any provider existed.
        match self.inetp.reg {
            Some(r) if r.pid != pid => {}
            _ => return Err(ENETUNREACH),
        }
        let net = p.net.ok_or(EACCES)?;
        if !host.registry(|r| matches!(r.lookup(agent, net, Rights::WRITE), Ok(Object::Net(_)))) {
            return Err(EACCES);
        }
        Ok(())
    }

    /// Give socket `id` a region and announce it (`CONNECT` to `to` for a
    /// stream, `OPEN` for datagrams).
    pub(crate) fn prov_attach<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        id: u64,
        to: Option<(u32, u16)>,
    ) -> Result<(), Errno> {
        if self.inetp.rings.len() >= MAX_SOCKETS {
            return Err(ENOBUFS);
        }
        let stream = self.sock(id)?.kind == Kind::Stream;
        let mem = host.new_shared(RING_PAGES)?;
        let mut n = self.inetp.next;
        loop {
            n = n.wrapping_add(1).max(1);
            if !self.inetp.rings.contains_key(&n) {
                break;
            }
        }
        self.inetp.next = n;
        self.inetp.rings.insert(
            n,
            Ring {
                mem,
                sock: Some(id),
                stream,
                connected: false,
                local: None,
                eof: false,
                dead: false,
                tx_head: 0,
                rx_tail: 0,
                pending: 0,
            },
        );
        let s = self.sock_mut(id)?;
        s.prov = Some(n);
        let (op, to) = if stream {
            (event::CONNECT, to)
        } else {
            // A datagram socket's bound port, if any (the provider may
            // use it as the source port).
            (event::OPEN, s.name.as_deref().map(parse))
        };
        self.post(record(op, n, pid, stream, 0, to));
        Ok(())
    }

    /// `connect` of a stream socket outside loopback.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prov_connect<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        id: u64,
        n: u64,
        to: (u32, u16),
        nonblock: bool,
    ) -> SysResult {
        self.prov_reach(host, pid)?;
        self.prov_attach(host, pid, id, Some(to))?;
        let s = self.sock_mut(id)?;
        s.remote = Some(sin(to.0, to.1));
        s.connecting = true;
        s.error = None;
        if nonblock {
            return Err(EINPROGRESS);
        }
        s.wq.wait(tid);
        Ok(Ret::Block(Pending { nr: n, deadline: None, wait: Wait::Other }))
    }

    /// `connect` again on a socket the provider carries.
    pub(crate) fn prov_reconnect(&mut self, tid: Id, id: u64, n: u64, nonblock: bool) -> SysResult {
        let s = self.sock(id)?;
        let ring = s.prov.and_then(|r| self.inetp.rings.get(&r));
        if ring.is_some_and(|r| r.connected) {
            let s = self.sock_mut(id)?;
            if s.connecting {
                s.connecting = false;
                return Ok(Ret::Val(0));
            }
            return Err(EISCONN);
        }
        if nonblock {
            return Err(EALREADY);
        }
        self.sock_mut(id)?.wq.wait(tid);
        Ok(Ret::Block(Pending { nr: n, deadline: None, wait: Wait::Other }))
    }

    /// The provider broke ring `n`: the socket is reset with `EIO`.
    fn prov_broken(&mut self, n: u32) -> Errno {
        if let Some(r) = self.inetp.rings.get_mut(&n) {
            r.dead = true;
            r.eof = true;
        }
        EIO
    }

    /// Send on a provided stream socket. `Ok(None)`: would block.
    pub(crate) fn prov_send(
        &mut self,
        tid: Id,
        id: u64,
        iov: &[(u64, usize)],
        len: usize,
        nonblock: bool,
    ) -> Result<Option<usize>, Errno> {
        let s = self.sock(id)?;
        let Some(n) = s.prov else { return Err(ENOTCONN) };
        if s.shut_wr {
            return Err(EPIPE);
        }
        let r = self.inetp.rings.get(&n).ok_or(ENOTCONN)?;
        if r.dead {
            return Err(EPIPE);
        }
        let used = match r.tx_used() {
            Some(u) => u,
            None => return Err(self.prov_broken(n)),
        };
        let room = (RING_BYTES - used) as usize;
        if !r.connected || (room == 0 && len > 0) {
            if nonblock {
                return Err(EAGAIN);
            }
            self.sock_mut(id)?.wq.wait(tid);
            return Ok(None);
        }
        let data = self.gather(tid, iov, len.min(room))?;
        let k = data.len();
        if let Some(r) = self.inetp.rings.get_mut(&n) {
            r.put(&data);
        }
        if k > 0 {
            self.post_once(n, event::TX, PENDING_TX);
        }
        Ok(Some(k))
    }

    /// Send one datagram to `to` (outside loopback) from `id`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prov_send_dgram<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        id: u64,
        iov: &[(u64, usize)],
        len: usize,
        to: (u32, u16),
        nonblock: bool,
    ) -> Result<Option<usize>, Errno> {
        if len > MAX_UDP {
            return Err(EMSGSIZE);
        }
        self.prov_reach(host, pid)?;
        if self.sock(id)?.prov.is_none() {
            self.prov_attach(host, pid, id, None)?;
        }
        let n = self.sock(id)?.prov.ok_or(EIO)?;
        let r = self.inetp.rings.get(&n).ok_or(EIO)?;
        if r.dead {
            return Err(EPIPE);
        }
        let used = match r.tx_used() {
            Some(u) => u,
            None => return Err(self.prov_broken(n)),
        };
        let need = dgram_len(len);
        if RING_BYTES - used < need {
            if nonblock {
                return Err(EAGAIN);
            }
            self.sock_mut(id)?.wq.wait(tid);
            return Ok(None);
        }
        let payload = self.gather(tid, iov, len)?;
        let mut rec = Vec::with_capacity(need as usize);
        rec.extend_from_slice(&(len as u16).to_le_bytes());
        rec.extend_from_slice(&to.1.to_be_bytes());
        rec.extend_from_slice(&to.0.to_be_bytes());
        rec.extend_from_slice(&payload);
        rec.resize(need as usize, 0);
        if let Some(r) = self.inetp.rings.get_mut(&n) {
            r.put(&rec);
        }
        self.post_once(n, event::TX, PENDING_TX);
        Ok(Some(len))
    }

    /// Receive from a provided socket into `iov`. `Ok(None)`: would block.
    pub(crate) fn prov_recv(
        &mut self,
        tid: Id,
        id: u64,
        iov: &[(u64, usize)],
        peek: bool,
        nonblock: bool,
    ) -> Result<Option<Received>, Errno> {
        let s = self.sock(id)?;
        let (shut_rd, stream) = (s.shut_rd, s.kind == Kind::Stream);
        let n = s.prov.ok_or(ENOTCONN)?;
        let r = self.inetp.rings.get(&n).ok_or(ENOTCONN)?;
        let avail = match r.rx_avail() {
            Some(a) => a,
            None => return Err(self.prov_broken(n)),
        };
        let room = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1));
        if avail == 0 {
            if r.eof || shut_rd || (stream && !r.connected && r.dead) {
                return Ok(Some(Received::empty()));
            }
            if nonblock {
                return Err(EAGAIN);
            }
            self.sock_mut(id)?.wq.wait(tid);
            return Ok(None);
        }
        let (out, used, from, full) = if stream {
            let k = (avail as usize).min(room).min(RING_BYTES as usize);
            let mut out = alloc::vec![0u8; k];
            r.get(0, &mut out);
            (out, k as u64, None, k)
        } else {
            let mut h = [0u8; DGRAM_HDR as usize];
            if avail < DGRAM_HDR {
                return Err(self.prov_broken(n));
            }
            r.get(0, &mut h);
            let len = usize::from(u16::from_le_bytes([h[0], h[1]]));
            let rec = dgram_len(len);
            if len > MAX_UDP || rec > avail {
                return Err(self.prov_broken(n));
            }
            let port = u16::from_be_bytes([h[2], h[3]]);
            let ip = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
            let from = sin(ip, port);
            if self.sock(id)?.remote.as_ref().is_some_and(|r| *r != from) {
                // A connected socket hears only its peer: drop it, look on.
                if let Some(r) = self.inetp.rings.get_mut(&n) {
                    r.consume(rec);
                }
                self.post_once(n, event::RX_ROOM, PENDING_RX_ROOM);
                return self.prov_recv(tid, id, iov, peek, nonblock);
            }
            let mut out = alloc::vec![0u8; len.min(room)];
            r.get(DGRAM_HDR, &mut out);
            (out, rec, Some(from), len)
        };
        // Copy out first: a bad buffer consumes nothing.
        let k = if out.is_empty() { 0 } else { self.scatter(tid, iov, &out)? };
        if !peek {
            if let Some(r) = self.inetp.rings.get_mut(&n) {
                r.consume(used);
            }
            self.post_once(n, event::RX_ROOM, PENDING_RX_ROOM);
        }
        let flags = if full > k { crate::unix::msg::TRUNC } else { 0 };
        Ok(Some(Received::new(k, full, flags, from)))
    }

    /// Readiness of a provided socket.
    pub(crate) fn prov_readiness(&self, id: u64, n: u32) -> u32 {
        let Some(s) = self.unix.socks.get(&id) else { return ev::NVAL };
        let Some(r) = self.inetp.rings.get(&n) else { return ev::ERR | ev::HUP };
        let mut bits = if s.error.is_some() { ev::ERR } else { 0 };
        let (avail, used) = (r.rx_avail(), r.tx_used());
        if avail.is_none() || used.is_none() || r.dead {
            return bits | ev::ERR | ev::HUP | ev::IN | ev::OUT;
        }
        if r.stream && !r.connected {
            return bits;
        }
        if avail.unwrap_or(0) > 0 || !s.rx.is_empty() || r.eof || s.shut_rd {
            bits |= ev::IN;
        }
        if r.eof {
            bits |= ev::RDHUP;
        }
        let room = RING_BYTES - used.unwrap_or(RING_BYTES);
        // A datagram socket is writable while an Ethernet-sized datagram fits.
        if !s.shut_wr && room >= if r.stream { 1 } else { dgram_len(1472) } {
            bits |= ev::OUT;
        }
        if r.eof && s.shut_wr {
            bits |= ev::HUP;
        }
        bits
    }

    /// Bytes readable on a provided socket (`FIONREAD`).
    pub(crate) fn prov_pending(&self, n: u32) -> usize {
        self.inetp.rings.get(&n).and_then(|r| r.rx_avail()).unwrap_or(0) as usize
    }

    /// `shutdown` of a provided socket.
    pub(crate) fn prov_shutdown(&mut self, id: u64, n: u32, how: u64) -> SysResult {
        let s = self.sock_mut(id)?;
        if how != 1 {
            s.shut_rd = true;
        }
        if how != 0 {
            s.shut_wr = true;
        }
        let (stream, connected) = self.inetp.rings.get(&n).map_or((false, false), |r| (r.stream, r.connected));
        if stream && !connected {
            return Err(ENOTCONN);
        }
        self.post(record(event::SHUTDOWN, n, 0, stream, how as u16, None));
        self.wake_sock(id, Edge::Both);
        Ok(Ret::Val(0))
    }

    /// The last descriptor of provided socket `id` closed.
    pub(crate) fn prov_close(&mut self, n: u32) {
        let Some(r) = self.inetp.rings.get_mut(&n) else { return };
        r.sock = None;
        let stream = r.stream;
        if self.inetp.reg.is_some() {
            self.post(record(event::CLOSE, n, 0, stream, 0, None));
        } else {
            self.inetp.rings.remove(&n);
        }
    }

    /// The local end of a provided socket, once the provider named it.
    pub(crate) fn prov_local(&self, n: u32) -> Option<Vec<u8>> {
        self.inetp.rings.get(&n)?.local.clone()
    }
}
