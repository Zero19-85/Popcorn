//! `AF_INET` sockets. Loopback (`127.0.0.0/8`) is served wholly by the
//! personality, on the same queues as `AF_UNIX` streams and datagrams
//! ([`crate::unix`]): no Ring-3 process is involved, so loopback keeps
//! working while a network service restarts and costs no round trip.
//!
//! * **Addresses.** A socket binds `0.0.0.0` (any) or an address of
//!   `127.0.0.0/8`; anything else is `EADDRNOTAVAIL`. A destination of
//!   `0.0.0.0` means `127.0.0.1` (as on Linux); one outside `127.0.0.0/8` is
//!   `ENETUNREACH`. Port 0 binds an ephemeral port (32768..=60999, Linux's
//!   `ip_local_port_range`); an unbound socket gets one when it connects,
//!   sends or listens, with the source address `127.0.0.1`.
//! * **Ports.** One socket per (protocol, port): a second bind of a port is
//!   `EADDRINUSE` whatever the addresses (Linux lets `127.0.0.1:80` and
//!   `127.0.0.2:80` coexist, and shares a port between `SO_REUSEPORT`
//!   sockets; neither is done here). A port is free again as soon as its
//!   socket closes (there is no `TIME_WAIT`), so `SO_REUSEADDR` is accepted
//!   and reported but never needed. An accepted connection shares its
//!   listener's port.
//! * **TCP.** `connect` to a listening socket completes at once (a full
//!   backlog blocks a blocking caller and answers `EAGAIN` otherwise); to a
//!   port nobody listens on it is `ECONNREFUSED`. A non-blocking `connect`
//!   answers `EINPROGRESS` as Linux does on loopback, whatever the outcome:
//!   the socket is then writable, `SO_ERROR` reports 0 or `ECONNREFUSED`
//!   (`POLLERR` until it is read), and a second `connect` reports the
//!   outcome once (`0` / the error), then `EISCONN`. Data, `shutdown`, end of
//!   file, `EPIPE` and readiness are an `AF_UNIX` stream's. `SCM_RIGHTS` is
//!   `EINVAL`.
//! * **UDP.** Datagrams up to 65507 bytes keep their boundaries and carry
//!   the sender's address. A send never blocks: a datagram for a port
//!   nobody bound, a full queue or a receiver connected elsewhere is
//!   dropped, and a socket connected to a port nobody bound gets
//!   `ECONNREFUSED` on its next call (Linux's ICMP port-unreachable report).
//!   `connect` with `AF_UNSPEC` dissolves the association.
//! * **Options.** `SO_REUSEADDR`, `SO_REUSEPORT`, `SO_KEEPALIVE`,
//!   `SO_BROADCAST` and `TCP_NODELAY` are kept and reported; buffer sizes,
//!   timeouts, linger, `TCP_KEEP*`, `IP_TOS`/`IP_TTL` and the like are
//!   accepted without effect.
//!
//! `AF_INET6` stays `EAFNOSUPPORT` (musl takes that as "no IPv6").

use alloc::vec::Vec;

use crate::errno::*;
use crate::linux::{Host, Id, Linux, Pending, Ret, SysResult, Wait};
use crate::mm::UserSpace;
use crate::unix::{Family, Kind, Msg, Sock, State};
use crate::waitq::Edge;

/// `AF_INET`.
pub const AF_INET: u64 = 2;
/// `AF_INET6` (not supported).
pub const AF_INET6: u64 = 10;
/// `sizeof(struct sockaddr_in)`.
const SOCKADDR_IN: u64 = 16;
/// `IPPROTO_TCP`.
pub const IPPROTO_TCP: u8 = 6;
/// `IPPROTO_UDP`.
pub const IPPROTO_UDP: u8 = 17;
const IPPROTO_IP: u64 = 0;
const IPPROTO_ICMP: u64 = 1;
const SOL_SOCKET: u64 = 1;
/// Ephemeral ports (Linux's default `ip_local_port_range`).
pub const EPHEMERAL: core::ops::RangeInclusive<u16> = 32768..=60999;
/// Largest UDP payload over IPv4.
pub const MAX_UDP: usize = 65507;
/// `127.0.0.1`.
pub const LOCALHOST: u32 = 0x7f00_0001;
/// Bytes of datagrams a UDP socket queues (Linux's default `rmem`).
const UDP_QUEUE_BYTES: usize = 208 << 10;

/// Boolean options kept per socket.
pub(crate) mod opt {
    pub const REUSEADDR: u32 = 1;
    pub const KEEPALIVE: u32 = 2;
    pub const BROADCAST: u32 = 4;
    pub const REUSEPORT: u32 = 8;
    pub const NODELAY: u32 = 16;
}

/// A `sockaddr_in` for `ip:port` (host order in, network order inside).
pub(crate) fn sin(ip: u32, port: u16) -> Vec<u8> {
    let mut b = alloc::vec![0u8; SOCKADDR_IN as usize];
    b[..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip.to_be_bytes());
    b
}

/// `(ip, port)` of a `sockaddr_in` built by [`sin`].
pub(crate) fn parse(b: &[u8]) -> (u32, u16) {
    (u32::from_be_bytes([b[4], b[5], b[6], b[7]]), u16::from_be_bytes([b[2], b[3]]))
}

/// In `127.0.0.0/8`.
pub(crate) fn loopback(ip: u32) -> bool {
    ip >> 24 == 127
}

/// A destination address as Linux routes it (`0.0.0.0` is this host).
pub(crate) fn dest(ip: u32) -> u32 {
    if ip == 0 { LOCALHOST } else { ip }
}

/// The protocol number of a socket kind.
pub(crate) fn proto(kind: Kind) -> u8 {
    if kind == Kind::Stream { IPPROTO_TCP } else { IPPROTO_UDP }
}

/// The kind of `socket(AF_INET, ty, protocol)` (flag bits already checked).
pub(crate) fn kind(ty: u64, protocol: u64) -> Result<Kind, Errno> {
    match (ty & 0xf, protocol) {
        (1, 0 | 6) => Ok(Kind::Stream),
        (2, 0 | 17) => Ok(Kind::Dgram),
        // Ping sockets: the default `ping_group_range` admits no group.
        (2, IPPROTO_ICMP) => Err(EACCES),
        (1 | 2, _) => Err(EPROTONOSUPPORT),
        _ => Err(ESOCKTNOSUPPORT),
    }
}

fn int(v: u32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

impl<S: UserSpace> Linux<S> {
    /// Read a `sockaddr_in` of `len` bytes: `Ok(None)` for `AF_UNSPEC`.
    pub(crate) fn read_sin(&mut self, tid: Id, addr: u64, len: u64) -> Result<Option<(u32, u16)>, Errno> {
        if !(2..=128).contains(&len) {
            return Err(EINVAL);
        }
        let mut b = [0u8; SOCKADDR_IN as usize];
        let k = len.min(SOCKADDR_IN) as usize;
        self.mm(tid)?.copy_in(addr, &mut b[..k])?;
        match u64::from(u16::from_le_bytes([b[0], b[1]])) {
            0 => Ok(None),
            _ if len < SOCKADDR_IN => Err(EINVAL),
            AF_INET => Ok(Some(parse(&b))),
            _ => Err(EAFNOSUPPORT),
        }
    }

    /// A free ephemeral port of `proto`.
    fn ephemeral(&mut self, proto: u8) -> Result<u16, Errno> {
        let span = u32::from(EPHEMERAL.end() - EPHEMERAL.start()) + 1;
        for _ in 0..span {
            let p = self.unix.next_port;
            self.unix.next_port =
                if EPHEMERAL.contains(&p) && p < *EPHEMERAL.end() { p + 1 } else { *EPHEMERAL.start() };
            let p = if EPHEMERAL.contains(&p) { p } else { *EPHEMERAL.start() };
            if !self.unix.ports.contains_key(&(proto, p)) {
                return Ok(p);
            }
        }
        Err(EADDRINUSE)
    }

    /// Bind socket `id` to `ip:port` (port 0: an ephemeral one).
    fn bind_port(&mut self, id: u64, ip: u32, port: u16) -> Result<(), Errno> {
        let proto = proto(self.sock(id)?.kind);
        let port = if port == 0 {
            self.ephemeral(proto)?
        } else if self.unix.ports.contains_key(&(proto, port)) {
            return Err(EADDRINUSE);
        } else {
            port
        };
        self.unix.ports.insert((proto, port), id);
        self.sock_mut(id)?.name = Some(sin(ip, port));
        Ok(())
    }

    /// The source address of socket `id` (bound or not: an unbound socket
    /// gets an ephemeral port on `127.0.0.1`; one bound to `0.0.0.0` speaks
    /// as `127.0.0.1`).
    fn source(&mut self, id: u64) -> Result<Vec<u8>, Errno> {
        match self.sock(id)?.name.as_deref().map(parse) {
            None => {
                self.bind_port(id, LOCALHOST, 0)?;
                Ok(self.sock(id)?.name.clone().unwrap_or_default())
            }
            Some((0, port)) => Ok(sin(LOCALHOST, port)),
            Some((ip, port)) => Ok(sin(ip, port)),
        }
    }

    /// The socket bound to `proto` `ip:port` (`ip` a destination: matched
    /// by an exact bind or a bind to any address).
    fn bound_at(&self, proto: u8, ip: u32, port: u16) -> Option<u64> {
        let id = *self.unix.ports.get(&(proto, port))?;
        let s = self.unix.socks.get(&id)?;
        let (bip, _) = parse(s.name.as_deref()?);
        (bip == 0 || bip == ip).then_some(id)
    }

    /// `bind` of an `AF_INET` socket.
    pub(crate) fn inet_bind(&mut self, tid: Id, id: u64, addr: u64, len: u64) -> SysResult {
        let (ip, port) = self.read_sin(tid, addr, len)?.ok_or(EAFNOSUPPORT)?;
        if self.sock(id)?.name.is_some() {
            return Err(EINVAL);
        }
        if ip != 0 && !loopback(ip) {
            return Err(EADDRNOTAVAIL);
        }
        self.bind_port(id, ip, port)?;
        Ok(Ret::Val(0))
    }

    /// `listen` of an unbound `AF_INET` socket binds an ephemeral port on
    /// any address first (as Linux does).
    pub(crate) fn inet_listen_bind(&mut self, id: u64) -> Result<(), Errno> {
        let s = self.sock(id)?;
        if s.kind == Kind::Stream && s.name.is_none() && matches!(s.state, State::Idle) {
            self.bind_port(id, 0, 0)?;
        }
        Ok(())
    }

    /// `connect` of an `AF_INET` socket.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn inet_connect<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        file: u64,
        id: u64,
        n: u64,
        addr: u64,
        len: u64,
    ) -> SysResult {
        let to = self.read_sin(tid, addr, len)?;
        let nonblock = self.files.get(&file).is_some_and(|f| f.flags & crate::files::o::NONBLOCK != 0);
        let s = self.sock(id)?;
        if s.kind == Kind::Stream && s.prov.is_some() {
            return self.prov_reconnect(tid, id, n, nonblock);
        }
        if s.kind == Kind::Dgram {
            let Some((ip, port)) = to else {
                // AF_UNSPEC: dissolve the association.
                let s = self.sock_mut(id)?;
                s.remote = None;
                s.error = None;
                return Ok(Ret::Val(0));
            };
            let ip = dest(ip);
            if loopback(ip) {
                self.source(id)?;
            } else {
                // Beyond loopback: through the provider (rings opened now,
                // so replies can arrive before the first send).
                self.prov_reach(host, pid)?;
                if self.sock(id)?.prov.is_none() {
                    self.prov_attach(host, pid, id, None)?;
                }
            }
            let s = self.sock_mut(id)?;
            s.remote = Some(sin(ip, port));
            s.error = None;
            return Ok(Ret::Val(0));
        }
        // A connect already answered EINPROGRESS: its outcome, once.
        if s.connecting {
            let s = self.sock_mut(id)?;
            s.connecting = false;
            return match s.state {
                State::Connected { .. } => Ok(Ret::Val(0)),
                _ => Err(s.error.take().unwrap_or(ECONNABORTED)),
            };
        }
        match s.state {
            State::Idle => {}
            State::Connected { .. } | State::Listening { .. } => return Err(EISCONN),
        }
        let (ip, port) = to.ok_or(EAFNOSUPPORT)?;
        let ip = dest(ip);
        if !loopback(ip) {
            return self.prov_connect(host, tid, pid, id, n, (ip, port), nonblock);
        }
        let listener = self
            .bound_at(IPPROTO_TCP, ip, port)
            .filter(|&t| self.unix.socks.get(&t).is_some_and(|t| matches!(t.state, State::Listening { .. })));
        let Some(target) = listener else {
            if nonblock {
                let s = self.sock_mut(id)?;
                s.error = Some(ECONNREFUSED);
                s.connecting = true;
                return Err(EINPROGRESS);
            }
            return Err(ECONNREFUSED);
        };
        let t = self.sock(target)?;
        if let State::Listening { backlog, queue } = &t.state
            && queue.len() >= *backlog
        {
            if nonblock {
                return Err(EAGAIN);
            }
            self.sock_mut(target)?.wq.wait(tid);
            return Ok(Ret::Block(Pending { nr: n, deadline: None, wait: Wait::Other }));
        }
        let (owner, lopts) = (t.owner, t.opts);
        let me = self.source(id)?;
        self.sock_mut(id)?.name = Some(me);
        // The server end, queued on the listener until accepted.
        let server = self.alloc_obj();
        let mut s = Sock::new(Kind::Stream, Family::Inet, owner);
        s.name = Some(sin(ip, port));
        s.peer_pid = pid;
        s.state = State::Connected { peer: id };
        s.acceptor = Some(target);
        s.opts = lopts;
        self.unix.socks.insert(server, s);
        let me = self.sock_mut(id)?;
        me.state = State::Connected { peer: server };
        me.peer_pid = owner;
        me.error = None;
        if let Some(Sock { state: State::Listening { queue, .. }, .. }) = self.unix.socks.get_mut(&target) {
            queue.push_back(server);
        }
        self.wake_sock(target, Edge::Read);
        self.wake_sock(id, Edge::Write);
        if nonblock {
            self.sock_mut(id)?.connecting = true;
            return Err(EINPROGRESS);
        }
        Ok(Ret::Val(0))
    }

    /// Send one UDP datagram of `len` bytes from `iov` (never blocks).
    pub(crate) fn inet_send(
        &mut self,
        tid: Id,
        id: u64,
        iov: &[(u64, usize)],
        len: usize,
        to: Option<Vec<u8>>,
    ) -> Result<Option<usize>, Errno> {
        let s = self.sock(id)?;
        let to = match to {
            Some(b) => b,
            None => s.remote.clone().ok_or(EDESTADDRREQ)?,
        };
        let (ip, port) = parse(&to);
        let ip = dest(ip);
        if !loopback(ip) {
            return Err(ENETUNREACH);
        }
        if port == 0 {
            return Err(EINVAL);
        }
        if len > MAX_UDP {
            return Err(EMSGSIZE);
        }
        let data = self.gather(tid, iov, len)?;
        let src = self.source(id)?;
        match self.bound_at(IPPROTO_UDP, ip, port) {
            None => {
                // ICMP port unreachable: reported to a connected sender.
                let s = self.sock_mut(id)?;
                if s.remote.as_deref() == Some(&sin(ip, port)[..]) {
                    s.error = Some(ECONNREFUSED);
                }
            }
            Some(t) => {
                let ts = self.sock(t)?;
                let accept = !ts.shut_rd
                    && ts.remote.as_ref().is_none_or(|r| *r == src)
                    && ts.rx.len() < crate::unix::DGRAM_QUEUE
                    && ts.rx_bytes + data.len() <= UDP_QUEUE_BYTES;
                if accept {
                    let ts = self.sock_mut(t)?;
                    ts.rx_bytes += data.len();
                    ts.rx.push_back(Msg { data, fds: Vec::new(), from: Some(src) });
                    self.wake_sock(t, Edge::Read);
                }
            }
        }
        Ok(Some(len))
    }

    /// `getsockname` / `getpeername` of an `AF_INET` socket.
    pub(crate) fn inet_sockname(&mut self, tid: Id, id: u64, addr: u64, lenp: u64, peer: bool) -> SysResult {
        let s = self.sock(id)?;
        let name = if peer {
            let p = match s.state {
                State::Connected { peer } => self.unix.socks.get(&peer).and_then(|p| p.name.clone()),
                _ => s.remote.clone(),
            };
            Some(p.ok_or(ENOTCONN)?)
        } else {
            s.prov.and_then(|r| self.prov_local(r)).or_else(|| s.name.clone())
        };
        self.write_name(tid, addr, lenp, Family::Inet, name.as_deref())?;
        Ok(Ret::Val(0))
    }

    /// `getsockopt` of an `AF_INET` socket.
    pub(crate) fn inet_getsockopt(&mut self, tid: Id, id: u64, a: [u64; 6]) -> SysResult {
        let s = self.sock(id)?;
        let (stream, opts) = (s.kind == Kind::Stream, s.opts);
        let flag = |bit: u32| int(u32::from(opts & bit != 0));
        let v: Vec<u8> = match (a[1], a[2]) {
            (SOL_SOCKET, 2) => flag(opt::REUSEADDR),
            (SOL_SOCKET, 3) => int(s.kind.code() as u32), // SO_TYPE
            (SOL_SOCKET, 4) => {
                // SO_ERROR: read and cleared.
                let e = self.sock_mut(id)?.error.take().unwrap_or(0);
                int(e as u32)
            }
            (SOL_SOCKET, 6) => flag(opt::BROADCAST),
            (SOL_SOCKET, 7 | 8) => int(crate::unix::STREAM_BUF as u32), // SO_SNDBUF / SO_RCVBUF
            (SOL_SOCKET, 9) => flag(opt::KEEPALIVE),
            (SOL_SOCKET, 13) => alloc::vec![0u8; 8], // SO_LINGER: off
            (SOL_SOCKET, 15) => flag(opt::REUSEPORT),
            (SOL_SOCKET, 20 | 21) => alloc::vec![0u8; 16], // SO_RCVTIMEO / SO_SNDTIMEO
            (SOL_SOCKET, 30) => int(u32::from(matches!(s.state, State::Listening { .. }))),
            (SOL_SOCKET, 38) => int(u32::from(proto(s.kind))), // SO_PROTOCOL
            (SOL_SOCKET, 39) => int(AF_INET as u32),           // SO_DOMAIN
            (6, _) if !stream => return Err(EOPNOTSUPP),
            (6, 1) => flag(opt::NODELAY),
            (6, 2) => int(65483),       // TCP_MAXSEG on loopback
            (6, 4) => int(7200),        // TCP_KEEPIDLE
            (6, 5) => int(75),          // TCP_KEEPINTVL
            (6, 6) => int(9),           // TCP_KEEPCNT
            (IPPROTO_IP, 1) => int(0),  // IP_TOS
            (IPPROTO_IP, 2) => int(64), // IP_TTL
            (SOL_SOCKET | 6 | IPPROTO_IP, _) => return Err(ENOPROTOOPT),
            _ => return Err(EOPNOTSUPP),
        };
        let room = self.mm(tid)?.read_u32(a[4])?;
        if (room as i32) < 0 {
            return Err(EINVAL);
        }
        let k = v.len().min(room as usize);
        self.mm(tid)?.copy_out(a[3], &v[..k])?;
        self.mm(tid)?.write_u32(a[4], k as u32)?;
        Ok(Ret::Val(0))
    }

    /// `setsockopt` of an `AF_INET` socket.
    pub(crate) fn inet_setsockopt(&mut self, tid: Id, id: u64, a: [u64; 6]) -> SysResult {
        let stream = self.sock(id)?.kind == Kind::Stream;
        let bit = match (a[1], a[2]) {
            (SOL_SOCKET, 2) => opt::REUSEADDR,
            (SOL_SOCKET, 6) => opt::BROADCAST,
            (SOL_SOCKET, 9) => opt::KEEPALIVE,
            (SOL_SOCKET, 15) => opt::REUSEPORT,
            // Buffers, linger, timeouts, priority, timestamps, busy poll.
            (SOL_SOCKET, 7 | 8 | 10 | 12 | 13 | 20 | 21 | 29 | 32 | 33 | 46) => 0,
            (6, _) if !stream => return Err(EOPNOTSUPP),
            (6, 1) => opt::NODELAY,
            // MAXSEG, CORK, KEEPIDLE/INTVL/CNT, LINGER2, DEFER_ACCEPT,
            // QUICKACK, USER_TIMEOUT, FASTOPEN, NOTSENT_LOWAT.
            (6, 2..=6 | 8 | 9 | 12 | 18 | 23 | 25) => 0,
            // TOS, TTL, RECVERR, MTU_DISCOVER, PKTINFO, RECVTOS, BIND_ADDRESS_NO_PORT.
            (IPPROTO_IP, 1 | 2 | 8 | 10 | 11 | 13 | 24) => 0,
            (SOL_SOCKET | 6 | IPPROTO_IP, _) => return Err(ENOPROTOOPT),
            _ => return Err(EOPNOTSUPP),
        };
        if a[4] < 4 {
            return Err(EINVAL);
        }
        let on = self.mm(tid)?.read_u32(a[3])? != 0;
        if bit != 0 {
            let s = self.sock_mut(id)?;
            s.opts = if on { s.opts | bit } else { s.opts & !bit };
        }
        Ok(Ret::Val(0))
    }

    /// An `AF_INET` socket's bound port goes with it.
    pub(crate) fn inet_unbind(&mut self, id: u64, s: &Sock) {
        if let Some(n) = &s.name {
            let key = (proto(s.kind), parse(n).1);
            if self.unix.ports.get(&key) == Some(&id) {
                self.unix.ports.remove(&key);
            }
        }
    }
}
