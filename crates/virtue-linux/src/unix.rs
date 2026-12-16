//! `AF_UNIX` sockets: `SOCK_STREAM`, `SOCK_DGRAM` and `SOCK_SEQPACKET`
//! between processes of the personality, with `SCM_RIGHTS` descriptor
//! passing (what a Wayland compositor and its clients use to hand each
//! other shared-memory pools, DMA buffers and keymaps).
//!
//! * **Names.** Abstract names (a leading NUL) and path names live in the
//!   personality's own socket namespace: binding a path needs WRITE on the
//!   process's volume capability, an existing directory and no file of that
//!   name on AetherionFS, but no inode is created there (`stat` of a bound
//!   path reports a socket). A name is released when its socket closes, and
//!   `unlink` of a bound path releases it too. `bind` with only the family
//!   autobinds an abstract name.
//! * **Connections.** `connect` to a listening stream (or seqpacket) socket
//!   completes at once: the server end is created and queued on the
//!   listener (backlog <= [`MAX_BACKLOG`]; a full backlog answers `EAGAIN`,
//!   never blocks), `accept4` hands it out. `socketpair` makes a connected
//!   pair of any type. A connected datagram socket only takes datagrams from
//!   its peer (`EPERM` for others).
//! * **Data.** A stream's receive queue holds [`STREAM_BUF`] bytes; a write
//!   takes what fits (short writes) and blocks only when nothing does. A
//!   datagram socket queues [`DGRAM_QUEUE`] messages of at most
//!   [`MAX_DGRAM`] bytes; longer reads are truncated (`MSG_TRUNC`). Seqpacket
//!   keeps message boundaries on a connection. A closed or write-shut peer
//!   reads as end of file; writing to it is `EPIPE` (no `SIGPIPE`: as for
//!   pipes, the personality does not raise signals).
//! * **`SCM_RIGHTS`.** `sendmsg` takes a reference to each named open file
//!   description (at most [`SCM_MAX_FD`]) and queues it with the bytes; the
//!   receiver installs them at its lowest free descriptors
//!   (`MSG_CMSG_CLOEXEC` honoured, `MSG_CTRUNC` and the excess closed if its
//!   control buffer is short). A stream read never merges data across a
//!   message that carries descriptors. Descriptors still queued when a
//!   socket closes are released.
//! * **Passing sockets, without a collector.** An `AF_UNIX` socket may be
//!   passed too, under one rule that keeps every reference graph acyclic:
//!   **a socket in flight never holds a socket in flight**. A message
//!   carrying sockets is refused with `ETOOMANYREFS` (Linux's errno for
//!   in-flight limits) when a socket it carries already holds one (in its
//!   receive queue, or in the queue of a connection waiting in its backlog),
//!   or when the socket that would hold them (the receiving socket, or the
//!   listener an unaccepted receiving connection waits on) is itself in
//!   flight or one of the sockets carried. In-flight sockets thus hold only
//!   other kinds of descriptions, so closing a holder releases everything
//!   queued in at most one more step and no socket can keep itself alive:
//!   Linux's garbage collector for in-flight sockets has nothing to do here.
//!   Linux accepts the refused shapes (a socket sent into its own queue,
//!   chains of sockets inside sockets); nothing that passes a connection or
//!   a listener to another process needs them.
//! * **Readiness.** `poll`/`epoll`: `IN` for queued data, a pending
//!   connection or end of file, `OUT` while the peer's queue has room,
//!   `RDHUP` once the peer shut its write side, `HUP` once it is gone.
//!
//! `SO_PEERCRED` reports the peer process (uid/gid 0); other socket options
//! are accepted and ignored or answered with their fixed values.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use cherub_cap::Rights;

use crate::errno::*;
use crate::files::{AT_FDCWD, ev, o};
use crate::jobs::{FsJob, FsVal};
use crate::linux::{Host, Id, Linux, Obj, Pending, Ret, SysResult, Wait};
use crate::mm::UserSpace;
use crate::vfs::{self, Route};
use crate::waitq::{Edge, Waitq};

/// `AF_UNIX`.
pub const AF_UNIX: u64 = 1;
/// Bytes a stream socket's receive queue holds.
pub const STREAM_BUF: usize = 256 << 10;
/// Datagrams a socket's receive queue holds.
pub const DGRAM_QUEUE: usize = 256;
/// Largest datagram (and seqpacket message).
pub const MAX_DGRAM: usize = 208 << 10;
/// Largest listen backlog.
pub const MAX_BACKLOG: usize = 128;
/// Most descriptors one message may carry (Linux's `SCM_MAX_FD`).
pub const SCM_MAX_FD: usize = 253;

const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_SEQPACKET: u64 = 5;
const SOL_SOCKET: u64 = 1;
const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;
/// `sizeof(struct sockaddr_un)`.
const SOCKADDR_UN: usize = 110;
/// `sizeof(struct cmsghdr)`.
const CMSG_HDR: usize = 16;

/// `MSG_*` flags.
#[allow(missing_docs)]
pub mod msg {
    pub const PEEK: u64 = 0x2;
    pub const CTRUNC: u64 = 0x8;
    pub const TRUNC: u64 = 0x20;
    pub const DONTWAIT: u64 = 0x40;
    pub const EOR: u64 = 0x80;
    pub const WAITALL: u64 = 0x100;
    pub const NOSIGNAL: u64 = 0x4000;
    pub const WAITFORONE: u64 = 0x1_0000;
    pub const CMSG_CLOEXEC: u64 = 0x4000_0000;
}

/// `struct mmsghdr`: a `msghdr` then `msg_len` (`u32`, padded).
const MMSGHDR: u64 = 64;
/// Where `msg_len` sits in a `struct mmsghdr`.
const MMSG_LEN_AT: u64 = 56;
/// Linux's `UIO_MAXIOV`: `vlen` is clamped to it.
const UIO_MAXIOV: u32 = 1024;

/// Socket type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Stream,
    Dgram,
    SeqPacket,
}

impl Kind {
    pub(crate) fn code(self) -> u64 {
        match self {
            Kind::Stream => SOCK_STREAM,
            Kind::Dgram => SOCK_DGRAM,
            Kind::SeqPacket => SOCK_SEQPACKET,
        }
    }
    fn connected_type(self) -> bool {
        self != Kind::Dgram
    }
}

#[derive(Debug)]
pub(crate) enum State {
    Idle,
    Listening { backlog: usize, queue: VecDeque<u64> },
    Connected { peer: u64 },
}

/// One queued message (a stream segment or a datagram).
#[derive(Debug, Default)]
pub(crate) struct Msg {
    pub(crate) data: Vec<u8>,
    /// Open file descriptions in flight (one reference each).
    pub(crate) fds: Vec<u64>,
    /// The sender's bound name (datagrams).
    pub(crate) from: Option<Vec<u8>>,
}

/// Address family of a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    Unix,
    /// `AF_INET` (loopback in the personality; see [`crate::inet`]).
    Inet,
}

#[derive(Debug)]
pub(crate) struct Sock {
    pub(crate) kind: Kind,
    pub(crate) family: Family,
    /// `AF_UNIX`: the bound name; `AF_INET`: the local `sockaddr_in`.
    pub(crate) name: Option<Vec<u8>>,
    pub(crate) state: State,
    /// The connected peer closed.
    peer_gone: bool,
    /// The peer shut its write side (or is gone): reads end at the queue's end.
    peer_shut_wr: bool,
    pub(crate) shut_rd: bool,
    pub(crate) shut_wr: bool,
    pub(crate) rx: VecDeque<Msg>,
    pub(crate) rx_bytes: usize,
    /// Threads waiting for any change of this socket (readers, writers
    /// blocked on this queue, pollers, acceptors). Read edges: data, a
    /// connection or a hang-up for this socket; write edges: room in its
    /// queue (for whoever writes into it).
    pub(crate) wq: Waitq,
    /// Process that created it, and its peer's (`SO_PEERCRED`).
    pub(crate) owner: Id,
    pub(crate) peer_pid: Id,
    /// A connected datagram socket's destination.
    dgram_peer: Option<u64>,
    passcred: bool,
    /// An unaccepted server end: the listener whose backlog holds it.
    pub(crate) acceptor: Option<u64>,
    /// `AF_INET`: the pending error (`SO_ERROR`; taken by the next call).
    pub(crate) error: Option<Errno>,
    /// `AF_INET` datagrams: the connected destination (`sockaddr_in`).
    pub(crate) remote: Option<Vec<u8>>,
    /// `AF_INET`: a non-blocking `connect` answered `EINPROGRESS`.
    pub(crate) connecting: bool,
    /// `AF_INET` boolean options (`crate::inet::opt`).
    pub(crate) opts: u32,
    /// `AF_INET` beyond loopback: the provider ring carrying it
    /// ([`crate::inetp`]).
    pub(crate) prov: Option<u32>,
}

impl Sock {
    /// Bytes queued to read.
    pub(crate) fn rx_bytes(&self) -> usize {
        self.rx_bytes
    }

    pub(crate) fn new(kind: Kind, family: Family, owner: Id) -> Self {
        Self {
            kind,
            family,
            name: None,
            state: State::Idle,
            peer_gone: false,
            peer_shut_wr: false,
            shut_rd: false,
            shut_wr: false,
            rx: VecDeque::new(),
            rx_bytes: 0,
            wq: Waitq::default(),
            owner,
            peer_pid: 0,
            dgram_peer: None,
            passcred: false,
            acceptor: None,
            error: None,
            remote: None,
            connecting: false,
            opts: 0,
            prov: None,
        }
    }

    fn peer(&self) -> Option<u64> {
        match self.state {
            State::Connected { peer } if !self.peer_gone => Some(peer),
            _ => None,
        }
    }
}

/// Every socket of the personality and the bound names.
#[derive(Debug, Default)]
pub(crate) struct Sockets {
    pub(crate) socks: BTreeMap<u64, Sock>,
    /// Abstract names (leading NUL) and absolute paths -> socket; a path
    /// whose socket is closed stays as [`STALE`] until it is unlinked (as
    /// Linux leaves the socket node on the filesystem).
    pub(crate) names: BTreeMap<Vec<u8>, u64>,
    autobind: u32,
    /// Sockets whose description is in flight -> queued references to it.
    inflight: BTreeMap<u64, u32>,
    /// `AF_INET` bound ports: (protocol, port) -> socket.
    pub(crate) ports: BTreeMap<(u8, u16), u64>,
    /// The next ephemeral port to try.
    pub(crate) next_port: u16,
}

impl Sockets {
    /// A bound path moved (`rename`).
    pub(crate) fn rename_sock(&mut self, id: u64, to: &[u8]) {
        if let Some(s) = self.socks.get_mut(&id) {
            s.name = Some(to.to_vec());
        }
    }
}

/// A parsed `sockaddr_un`: `None` = only the family (autobind / unnamed).
type Name = Option<Vec<u8>>;

/// A bound path whose socket is gone (object ids start at 1).
pub(crate) const STALE: u64 = 0;

fn is_path(name: &[u8]) -> bool {
    name.first().is_some_and(|&b| b != 0)
}

/// Encode `name` as a `sockaddr_un` (`AF_INET`: the `sockaddr_in` it is,
/// or the unbound `0.0.0.0:0`).
fn encode_addr(fam: Family, name: Option<&[u8]>) -> Vec<u8> {
    if fam == Family::Inet {
        return name.map_or_else(|| crate::inet::sin(0, 0), <[u8]>::to_vec);
    }
    let mut b = Vec::with_capacity(SOCKADDR_UN);
    b.extend_from_slice(&(AF_UNIX as u16).to_le_bytes());
    if let Some(n) = name {
        b.extend_from_slice(n);
        if is_path(n) {
            b.push(0);
        }
    }
    b
}

fn rd_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8"))
}

fn rd_i32(b: &[u8], o: usize) -> i32 {
    i32::from_le_bytes(b[o..o + 4].try_into().expect("4"))
}

/// What `recvmsg` produced.
pub(crate) struct Received {
    n: usize,
    /// The whole message's length (a datagram longer than the buffer).
    full: usize,
    flags: u64,
    from: Option<Vec<u8>>,
    fds: Vec<u64>,
}

impl Received {
    /// End of stream.
    pub(crate) fn empty() -> Self {
        Self { n: 0, full: 0, flags: 0, from: None, fds: Vec::new() }
    }

    /// `n` bytes copied of a message of `full`, from `from`.
    pub(crate) fn new(n: usize, full: usize, flags: u64, from: Option<Vec<u8>>) -> Self {
        Self { n, full, flags, from, fds: Vec::new() }
    }
}

impl<S: UserSpace> Linux<S> {
    // ---- helpers --------------------------------------------------------

    fn sock_of(&self, pid: Id, fd: i32) -> Result<(u64, u64), Errno> {
        let file = self.fd(pid, fd)?;
        match self.files.get(&file).map(|f| &f.obj) {
            Some(Obj::Unix(id)) => Ok((file, *id)),
            Some(_) => Err(ENOTSOCK),
            None => Err(EBADF),
        }
    }

    pub(crate) fn sock(&self, id: u64) -> Result<&Sock, Errno> {
        self.unix.socks.get(&id).ok_or(EBADF)
    }

    pub(crate) fn sock_mut(&mut self, id: u64) -> Result<&mut Sock, Errno> {
        self.unix.socks.get_mut(&id).ok_or(EBADF)
    }

    pub(crate) fn wake_sock(&mut self, id: u64, edge: Edge) {
        if let Some(s) = self.unix.socks.get_mut(&id) {
            let w = s.wq.wake(edge);
            self.wake_all(w);
        }
    }

    /// The socket a description is, if it is one.
    fn sock_file(&self, file: u64) -> Option<u64> {
        match self.files.get(&file).map(|f| &f.obj) {
            Some(Obj::Unix(id)) => Some(*id),
            _ => None,
        }
    }

    /// Socket `id`'s description is queued in some receive queue.
    fn in_flight(&self, id: u64) -> bool {
        self.unix.inflight.contains_key(&id)
    }

    /// Socket `id` holds a socket in flight: in its receive queue, or (a
    /// listener) in the queue of a connection waiting in its backlog.
    fn holds_socket(&self, id: u64) -> bool {
        let Some(s) = self.unix.socks.get(&id) else { return false };
        let queued = |s: &Sock| s.rx.iter().any(|m| m.fds.iter().any(|&f| self.sock_file(f).is_some()));
        queued(s)
            || match &s.state {
                State::Listening { queue, .. } => queue.iter().any(|q| self.unix.socks.get(q).is_some_and(queued)),
                _ => false,
            }
    }

    /// The cycle-free rule: may a message carrying `fds` be queued on
    /// `target`? (See the module documentation.)
    fn may_carry(&self, target: u64, fds: &[u64]) -> Result<(), Errno> {
        let sent: Vec<u64> = fds.iter().filter_map(|&f| self.sock_file(f)).collect();
        if sent.is_empty() {
            return Ok(());
        }
        if sent.iter().any(|&s| self.holds_socket(s)) {
            return Err(ETOOMANYREFS);
        }
        let acceptor = self.unix.socks.get(&target).and_then(|t| t.acceptor);
        for h in core::iter::once(target).chain(acceptor) {
            if self.in_flight(h) || sent.contains(&h) {
                return Err(ETOOMANYREFS);
            }
        }
        Ok(())
    }

    /// Queued references to socket descriptions among `fds` change by `+1`
    /// (queued) or `-1` (taken out of a queue).
    fn note_flight(&mut self, fds: &[u64], queued: bool) {
        for &f in fds {
            let Some(id) = self.sock_file(f) else { continue };
            let n = self.unix.inflight.entry(id).or_insert(0);
            if queued {
                *n += 1;
            } else {
                *n -= 1;
                if *n == 0 {
                    self.unix.inflight.remove(&id);
                }
            }
        }
    }

    fn nonblocking(&self, file: u64, flags: u64) -> bool {
        flags & msg::DONTWAIT != 0 || self.files.get(&file).is_some_and(|f| f.flags & o::NONBLOCK != 0)
    }

    /// Read a `sockaddr_un` of `len` bytes at `addr`.
    fn read_name(&mut self, tid: Id, pid: Id, addr: u64, len: u64) -> Result<Name, Errno> {
        if !(2..=SOCKADDR_UN as u64).contains(&len) {
            return Err(EINVAL);
        }
        let mut b = alloc::vec![0u8; len as usize];
        self.mm(tid)?.copy_in(addr, &mut b)?;
        if u64::from(u16::from_le_bytes([b[0], b[1]])) != AF_UNIX {
            return Err(EINVAL);
        }
        let path = &b[2..];
        if path.is_empty() {
            return Ok(None);
        }
        if path[0] == 0 {
            return Ok(Some(path.to_vec()));
        }
        let end = path.iter().position(|&c| c == 0).unwrap_or(path.len());
        let p = core::str::from_utf8(&path[..end]).map_err(|_| EINVAL)?;
        Ok(Some(self.abs_path(pid, AT_FDCWD, p)?.into_bytes()))
    }

    /// Read a destination address for a socket of family `fam` (`AF_INET`:
    /// the `sockaddr_in`, `None` for `AF_UNSPEC`).
    fn read_addr(&mut self, tid: Id, pid: Id, fam: Family, addr: u64, len: u64) -> Result<Name, Errno> {
        match fam {
            Family::Unix => self.read_name(tid, pid, addr, len),
            Family::Inet => Ok(self.read_sin(tid, addr, len)?.map(|(ip, port)| crate::inet::sin(ip, port))),
        }
    }

    /// Copy a `sockaddr_un` for `name` to `(addr, *lenp)` (truncated to
    /// the caller's room; the full length is written back).
    pub(crate) fn write_name(
        &mut self,
        tid: Id,
        addr: u64,
        lenp: u64,
        fam: Family,
        name: Option<&[u8]>,
    ) -> Result<(), Errno> {
        if addr == 0 || lenp == 0 {
            return Ok(());
        }
        let room = self.mm(tid)?.read_u32(lenp)?;
        if (room as i32) < 0 {
            return Err(EINVAL);
        }
        let b = encode_addr(fam, name);
        let k = b.len().min(room as usize);
        self.mm(tid)?.copy_out(addr, &b[..k])?;
        self.mm(tid)?.write_u32(lenp, b.len() as u32)
    }

    /// A socket name `pid` may connect / send to.
    fn lookup_name(&self, name: &[u8]) -> Result<u64, Errno> {
        match self.unix.names.get(name).copied() {
            Some(STALE) => Err(ECONNREFUSED),
            Some(id) => Ok(id),
            None => Err(if is_path(name) { ENOENT } else { ECONNREFUSED }),
        }
    }

    // ---- system calls ----------------------------------------------------

    /// `socket(domain, type, protocol)`.
    pub(crate) fn sys_socket<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, a: [u64; 6]) -> SysResult {
        let (fam, kind) = self.socket_kind(a[0], a[1], a[2])?;
        let id = self.alloc_obj();
        self.unix.socks.insert(id, Sock::new(kind, fam, pid));
        let nb = a[1] as u32 & o::NONBLOCK;
        let file = self.new_file(Obj::Unix(id), o::RDWR | nb);
        Ok(Ret::Val(i64::from(self.install_new(host, pid, file, a[1] as u32 & o::CLOEXEC != 0)?)))
    }

    fn socket_kind(&self, domain: u64, ty: u64, proto: u64) -> Result<(Family, Kind), Errno> {
        if domain != AF_UNIX && domain != crate::inet::AF_INET {
            return Err(EAFNOSUPPORT);
        }
        if ty as u32 & !(0xf | o::NONBLOCK | o::CLOEXEC) != 0 || ty >> 32 != 0 {
            return Err(EINVAL);
        }
        if domain == crate::inet::AF_INET {
            return Ok((Family::Inet, crate::inet::kind(ty, proto)?));
        }
        if proto != 0 && proto != AF_UNIX {
            return Err(EPROTONOSUPPORT);
        }
        match ty & 0xf {
            SOCK_STREAM => Ok((Family::Unix, Kind::Stream)),
            SOCK_DGRAM => Ok((Family::Unix, Kind::Dgram)),
            SOCK_SEQPACKET => Ok((Family::Unix, Kind::SeqPacket)),
            _ => Err(ESOCKTNOSUPPORT),
        }
    }

    /// `socketpair(domain, type, protocol, sv)`.
    pub(crate) fn sys_socketpair<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        a: [u64; 6],
    ) -> SysResult {
        let (fam, kind) = self.socket_kind(a[0], a[1], a[2])?;
        if fam != Family::Unix {
            return Err(EOPNOTSUPP);
        }
        let (x, y) = (self.alloc_obj(), self.alloc_obj());
        let mut sx = Sock::new(kind, fam, pid);
        let mut sy = Sock::new(kind, fam, pid);
        sx.peer_pid = pid;
        sy.peer_pid = pid;
        if kind == Kind::Dgram {
            sx.dgram_peer = Some(y);
            sy.dgram_peer = Some(x);
        }
        sx.state = State::Connected { peer: y };
        sy.state = State::Connected { peer: x };
        self.unix.socks.insert(x, sx);
        self.unix.socks.insert(y, sy);
        let nb = a[1] as u32 & o::NONBLOCK;
        let cloexec = a[1] as u32 & o::CLOEXEC != 0;
        let fx = self.new_file(Obj::Unix(x), o::RDWR | nb);
        let fy = self.new_file(Obj::Unix(y), o::RDWR | nb);
        let dx = match self.install(pid, fx, cloexec, 0) {
            Ok(d) => d,
            Err(e) => {
                self.put_file(host, fx);
                self.put_file(host, fy);
                return Err(e);
            }
        };
        let dy = match self.install(pid, fy, cloexec, 0) {
            Ok(d) => d,
            Err(e) => {
                let _ = self.close_fd(host, pid, dx);
                self.put_file(host, fy);
                return Err(e);
            }
        };
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&dx.to_le_bytes());
        b[4..].copy_from_slice(&dy.to_le_bytes());
        if let Err(e) = self.mm(tid).and_then(|m| m.copy_out(a[3], &b)) {
            let _ = self.close_fd(host, pid, dx);
            let _ = self.close_fd(host, pid, dy);
            return Err(e);
        }
        Ok(Ret::Val(0))
    }

    /// `bind(fd, addr, len)`.
    pub(crate) fn sys_bind<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id, pid: Id, a: [u64; 6]) -> SysResult {
        let (_, id) = self.sock_of(pid, a[0] as i32)?;
        if self.sock(id)?.family == Family::Inet {
            return self.inet_bind(tid, id, a[1], a[2]);
        }
        if self.sock(id)?.name.is_some() {
            return Err(EINVAL);
        }
        let name = match self.read_name(tid, pid, a[1], a[2])? {
            Some(n) => n,
            None => {
                // Autobind: a fresh abstract name of five hex digits.
                let mut n;
                loop {
                    self.unix.autobind = self.unix.autobind.wrapping_add(1) & 0xf_ffff;
                    n = alloc::format!("\0{:05x}", self.unix.autobind).into_bytes();
                    if !self.unix.names.contains_key(&n) {
                        break;
                    }
                }
                n
            }
        };
        if self.unix.names.contains_key(&name) {
            return Err(EADDRINUSE);
        }
        if is_path(&name) {
            // A path name: the directory must exist and the name be free on
            // the volume; binding it needs the authority to create there.
            let path = core::str::from_utf8(&name).map_err(|_| EINVAL)?;
            if vfs::route(path)? != Route::Volume {
                return Err(EACCES);
            }
            self.authorize(host, pid, Rights::WRITE, Some((path, true)))?;
            let p = self.procs.get(&pid).ok_or(ESRCH)?;
            let (agent, vol) = (p.agent, self.walk_cap(p, self.on_data(path)).ok_or(EACCES)?);
            let (dir, _) = vfs::split(path).ok_or(EINVAL)?;
            let FsVal::Stat(st) = self.fs(FsJob::Stat { agent, vol, path: dir.into() })? else { return Err(EIO) };
            if st.kind != cherub_fs::ObjectKind::Dir {
                return Err(ENOTDIR);
            }
            match self.fs(FsJob::Stat { agent, vol, path: path.into() }) {
                Ok(_) => return Err(EADDRINUSE),
                Err(ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        self.unix.names.insert(name.clone(), id);
        self.sock_mut(id)?.name = Some(name);
        Ok(Ret::Val(0))
    }

    /// `listen(fd, backlog)`.
    pub(crate) fn sys_listen(&mut self, pid: Id, fd: i32, backlog: i32) -> SysResult {
        let (_, id) = self.sock_of(pid, fd)?;
        if self.sock(id)?.family == Family::Inet {
            self.inet_listen_bind(id)?;
        }
        let s = self.sock_mut(id)?;
        if !s.kind.connected_type() {
            return Err(EOPNOTSUPP);
        }
        if s.name.is_none() {
            return Err(EINVAL);
        }
        let backlog = (backlog.max(1) as usize).min(MAX_BACKLOG);
        match &mut s.state {
            State::Idle => s.state = State::Listening { backlog, queue: VecDeque::new() },
            State::Listening { backlog: b, .. } => *b = backlog,
            State::Connected { .. } => return Err(EINVAL),
        }
        Ok(Ret::Val(0))
    }

    /// `connect(fd, addr, len)`.
    pub(crate) fn sys_connect<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        n: u64,
        a: [u64; 6],
    ) -> SysResult {
        let (file, id) = self.sock_of(pid, a[0] as i32)?;
        if self.sock(id)?.family == Family::Inet {
            return self.inet_connect(host, tid, pid, file, id, n, a[1], a[2]);
        }
        let name = self.read_name(tid, pid, a[1], a[2])?.ok_or(EINVAL)?;
        let target = self.lookup_name(&name)?;
        let kind = self.sock(id)?.kind;
        let tkind = self.sock(target)?.kind;
        if tkind != kind {
            return Err(EPROTOTYPE);
        }
        if kind == Kind::Dgram {
            self.sock_mut(id)?.dgram_peer = Some(target);
            return Ok(Ret::Val(0));
        }
        match self.sock(id)?.state {
            State::Idle => {}
            State::Connected { .. } => return Err(EISCONN),
            State::Listening { .. } => return Err(EINVAL),
        }
        let t = self.sock(target)?;
        let (owner, tname) = (t.owner, t.name.clone());
        match &t.state {
            State::Listening { backlog, queue } if queue.len() < *backlog => {}
            State::Listening { .. } => return Err(EAGAIN),
            _ => return Err(ECONNREFUSED),
        }
        // The server end, queued on the listener until accepted.
        let server = self.alloc_obj();
        let mut s = Sock::new(kind, Family::Unix, owner);
        s.name = tname;
        s.peer_pid = pid;
        s.state = State::Connected { peer: id };
        s.acceptor = Some(target);
        self.unix.socks.insert(server, s);
        let me = self.sock_mut(id)?;
        me.state = State::Connected { peer: server };
        me.peer_pid = owner;
        if let Some(Sock { state: State::Listening { queue, .. }, .. }) = self.unix.socks.get_mut(&target) {
            queue.push_back(server);
        }
        self.wake_sock(target, Edge::Read);
        Ok(Ret::Val(0))
    }

    /// `accept4(fd, addr, addrlen, flags)` (`accept`: flags 0).
    pub(crate) fn sys_accept<H: Host<Space = S>>(
        &mut self,
        _host: &mut H,
        tid: Id,
        pid: Id,
        n: u64,
        a: [u64; 6],
    ) -> SysResult {
        let flags = a[3] as u32;
        if flags & !(o::NONBLOCK | o::CLOEXEC) != 0 {
            return Err(EINVAL);
        }
        let (file, id) = self.sock_of(pid, a[0] as i32)?;
        let nonblock = self.nonblocking(file, 0);
        let State::Listening { queue, .. } = &self.sock(id)?.state else { return Err(EINVAL) };
        let Some(&server) = queue.front() else {
            if nonblock {
                return Err(EAGAIN);
            }
            self.sock_mut(id)?.wq.wait(tid);
            return Ok(Ret::Block(Pending { nr: n, deadline: None, wait: Wait::Other }));
        };
        let peer_name = match self.sock(server)?.state {
            State::Connected { peer } => self.unix.socks.get(&peer).and_then(|p| p.name.clone()),
            _ => None,
        };
        // Copy the peer's address first: a bad buffer accepts nothing.
        let fam = self.sock(id)?.family;
        self.write_name(tid, a[1], a[2], fam, peer_name.as_deref())?;
        let f = self.new_file(Obj::Unix(server), o::RDWR | (flags & o::NONBLOCK));
        let fd = match self.install(pid, f, flags & o::CLOEXEC != 0, 0) {
            Ok(fd) => fd,
            Err(e) => {
                // The connection stays queued.
                self.files.remove(&f);
                return Err(e);
            }
        };
        if let Some(Sock { state: State::Listening { queue, .. }, .. }) = self.unix.socks.get_mut(&id) {
            queue.pop_front();
        }
        if let Some(s) = self.unix.socks.get_mut(&server) {
            s.acceptor = None;
        }
        Ok(Ret::Val(i64::from(fd)))
    }

    /// `shutdown(fd, how)`.
    pub(crate) fn sys_shutdown(&mut self, pid: Id, fd: i32, how: u64) -> SysResult {
        let (_, id) = self.sock_of(pid, fd)?;
        if how > 2 {
            return Err(EINVAL);
        }
        if let Some(r) = self.sock(id)?.prov {
            return self.prov_shutdown(id, r, how);
        }
        let s = self.sock_mut(id)?;
        let peer = match s.state {
            State::Connected { peer } => peer,
            _ if s.kind == Kind::Dgram => {
                if how != 1 {
                    s.shut_rd = true;
                }
                if how != 0 {
                    s.shut_wr = true;
                }
                return Ok(Ret::Val(0));
            }
            _ => return Err(ENOTCONN),
        };
        if how != 1 {
            s.shut_rd = true;
        }
        if how != 0 {
            s.shut_wr = true;
            if let Some(p) = self.unix.socks.get_mut(&peer) {
                p.peer_shut_wr = true;
            }
        }
        self.wake_sock(id, Edge::Both);
        self.wake_sock(peer, Edge::Both);
        Ok(Ret::Val(0))
    }

    /// `getsockname` / `getpeername`.
    pub(crate) fn sys_sockname(&mut self, tid: Id, pid: Id, a: [u64; 6], peer: bool) -> SysResult {
        let (_, id) = self.sock_of(pid, a[0] as i32)?;
        let s = self.sock(id)?;
        if s.family == Family::Inet {
            return self.inet_sockname(tid, id, a[1], a[2], peer);
        }
        let name = if peer {
            let p = match s.state {
                State::Connected { peer } => Some(peer),
                _ => s.dgram_peer,
            }
            .ok_or(ENOTCONN)?;
            self.unix.socks.get(&p).and_then(|p| p.name.clone())
        } else {
            s.name.clone()
        };
        self.write_name(tid, a[1], a[2], Family::Unix, name.as_deref())?;
        Ok(Ret::Val(0))
    }

    /// `getsockopt(fd, level, name, val, lenp)`.
    pub(crate) fn sys_getsockopt(&mut self, tid: Id, pid: Id, a: [u64; 6]) -> SysResult {
        let (_, id) = self.sock_of(pid, a[0] as i32)?;
        if self.sock(id)?.family == Family::Inet {
            return self.inet_getsockopt(tid, id, a);
        }
        if a[1] != SOL_SOCKET {
            return Err(ENOPROTOOPT);
        }
        let s = self.sock(id)?;
        let v: Vec<u8> = match a[2] {
            3 => (s.kind.code() as u32).to_le_bytes().to_vec(),  // SO_TYPE
            4 => 0u32.to_le_bytes().to_vec(),                    // SO_ERROR
            7 | 8 => (STREAM_BUF as u32).to_le_bytes().to_vec(), // SO_SNDBUF / SO_RCVBUF
            16 => u32::from(s.passcred).to_le_bytes().to_vec(),  // SO_PASSCRED
            17 => {
                // SO_PEERCRED: struct ucred { pid, uid, gid }.
                let mut b = alloc::vec![0u8; 12];
                b[..4].copy_from_slice(&s.peer_pid.to_le_bytes());
                b
            }
            30 => u32::from(matches!(s.state, State::Listening { .. })).to_le_bytes().to_vec(), // SO_ACCEPTCONN
            38 => 0u32.to_le_bytes().to_vec(),                                                  // SO_PROTOCOL
            39 => (AF_UNIX as u32).to_le_bytes().to_vec(),                                      // SO_DOMAIN
            _ => return Err(ENOPROTOOPT),
        };
        let room = self.mm(tid)?.read_u32(a[4])? as usize;
        let k = v.len().min(room);
        self.mm(tid)?.copy_out(a[3], &v[..k])?;
        self.mm(tid)?.write_u32(a[4], k as u32)?;
        Ok(Ret::Val(0))
    }

    /// `setsockopt(fd, level, name, val, len)`: `SO_PASSCRED` is kept, the
    /// buffer, timeout, linger and reuse options are accepted and ignored.
    pub(crate) fn sys_setsockopt(&mut self, tid: Id, pid: Id, a: [u64; 6]) -> SysResult {
        let (_, id) = self.sock_of(pid, a[0] as i32)?;
        if self.sock(id)?.family == Family::Inet {
            return self.inet_setsockopt(tid, id, a);
        }
        if a[1] != SOL_SOCKET {
            return Err(ENOPROTOOPT);
        }
        match a[2] {
            16 => {
                if a[4] < 4 {
                    return Err(EINVAL);
                }
                let on = self.mm(tid)?.read_u32(a[3])? != 0;
                self.sock_mut(id)?.passcred = on;
            }
            2 | 7 | 8 | 9 | 13 | 20 | 21 | 32 | 33 | 42 => {}
            _ => return Err(ENOPROTOOPT),
        }
        Ok(Ret::Val(0))
    }

    /// `sendto(fd, buf, len, flags, addr, addrlen)`.
    pub(crate) fn sys_sendto<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        n: u64,
        a: [u64; 6],
    ) -> SysResult {
        let (_, id) = self.sock_of(pid, a[0] as i32)?;
        let fam = self.sock(id)?.family;
        let to = if a[4] != 0 { self.read_addr(tid, pid, fam, a[4], a[5])? } else { None };
        match self.sock_send(host, tid, pid, a[0] as i32, &[(a[1], a[2] as usize)], a[3], to, Vec::new())? {
            Some(k) => Ok(Ret::Val(k as i64)),
            None => Ok(Ret::Block(Pending { nr: n, deadline: None, wait: Wait::Other })),
        }
    }

    /// `recvfrom(fd, buf, len, flags, addr, addrlenp)`.
    pub(crate) fn sys_recvfrom<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        n: u64,
        a: [u64; 6],
    ) -> SysResult {
        let Some(r) = self.sock_recv(tid, pid, a[0] as i32, &[(a[1], a[2] as usize)], a[3])? else {
            return Ok(Ret::Block(Pending { nr: n, deadline: None, wait: Wait::Other }));
        };
        for f in r.fds {
            self.put_file(host, f);
        }
        let fam = self.sock_of(pid, a[0] as i32).and_then(|(_, id)| self.sock(id)).map_or(Family::Unix, |s| s.family);
        if fam == Family::Unix || r.from.is_some() {
            self.write_name(tid, a[4], a[5], fam, r.from.as_deref())?;
        } else if a[4] != 0 && a[5] != 0 {
            // A stream has no source address to report.
            self.mm(tid)?.write_u32(a[5], 0)?;
        }
        // MSG_TRUNC asked: a datagram's real length.
        Ok(Ret::Val(if a[3] & msg::TRUNC != 0 { r.full } else { r.n } as i64))
    }

    /// Read a `struct msghdr` and its iovec array.
    #[allow(clippy::type_complexity)]
    fn read_msghdr(&mut self, tid: Id, addr: u64) -> Result<([u8; 56], Vec<(u64, usize)>), Errno> {
        let mut h = [0u8; 56];
        self.mm(tid)?.copy_in(addr, &mut h)?;
        let (iov, cnt) = (rd_u64(&h, 16), rd_u64(&h, 24));
        if cnt > 1024 {
            return Err(EMSGSIZE);
        }
        let mut v = Vec::with_capacity(cnt as usize);
        for i in 0..cnt {
            let base = self.mm(tid)?.read_u64(iov + i * 16)?;
            let len = self.mm(tid)?.read_u64(iov + i * 16 + 8)?;
            if len > isize::MAX as u64 {
                return Err(EINVAL);
            }
            if len > 0 {
                v.push((base, len as usize));
            }
        }
        Ok((h, v))
    }

    /// `sendmsg(fd, msg, flags)`.
    pub(crate) fn sys_sendmsg<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        n: u64,
        a: [u64; 6],
    ) -> SysResult {
        let (h, iov) = self.read_msghdr(tid, a[1])?;
        let (name, namelen) = (rd_u64(&h, 0), u64::from(u32::from_le_bytes(h[8..12].try_into().expect("4"))));
        let (_, id) = self.sock_of(pid, a[0] as i32)?;
        let fam = self.sock(id)?.family;
        let to = if name != 0 && namelen != 0 { self.read_addr(tid, pid, fam, name, namelen)? } else { None };
        let (ctl, ctl_len) = (rd_u64(&h, 32), rd_u64(&h, 40));
        let fds = self.read_rights(tid, pid, ctl, ctl_len)?;
        if fam == Family::Inet && !fds.is_empty() {
            return Err(EINVAL);
        }
        match self.sock_send(host, tid, pid, a[0] as i32, &iov, a[2], to, fds)? {
            Some(k) => Ok(Ret::Val(k as i64)),
            None => Ok(Ret::Block(Pending { nr: n, deadline: None, wait: Wait::Other })),
        }
    }

    /// `sendmmsg`: `sendmsg` for each `mmsghdr` in turn, `msg_len` written
    /// back. Only the first message may block (a block or an error after
    /// one was sent ends the call with the count so far: a blocked call is
    /// dispatched again from the start, so nothing sent may be sent twice).
    pub(crate) fn sys_sendmmsg<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        n: u64,
        a: [u64; 6],
    ) -> SysResult {
        let (vec, vlen) = (a[1], (a[2] as u32).min(UIO_MAXIOV));
        let mut done = 0u32;
        while done < vlen {
            let at = vec + u64::from(done) * MMSGHDR;
            let flags = if done == 0 { a[3] } else { a[3] | msg::DONTWAIT };
            match self.sys_sendmsg(host, tid, pid, n, [a[0], at, flags, 0, 0, 0]) {
                Ok(Ret::Val(k)) => {
                    self.mm(tid)?.copy_out(at + MMSG_LEN_AT, &(k as u32).to_le_bytes())?;
                    done += 1;
                }
                r if done == 0 => return r,
                _ => break,
            }
        }
        Ok(Ret::Val(i64::from(done)))
    }

    /// `recvmmsg`: `recvmsg` for each `mmsghdr` in turn, `msg_len` written
    /// back. Only the first message may block (as with `MSG_WAITFORONE`,
    /// whatever the flags say: a blocked call starts over, so the messages
    /// received must be returned first). The timeout is validated, and as
    /// on Linux only consulted after a message arrived (here: never needed).
    pub(crate) fn sys_recvmmsg<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        n: u64,
        a: [u64; 6],
    ) -> SysResult {
        let (vec, vlen) = (a[1], (a[2] as u32).min(UIO_MAXIOV));
        if a[4] != 0 {
            let mut b = [0u8; 16];
            self.mm(tid)?.copy_in(a[4], &mut b)?;
            crate::syscalls::timespec(b)?;
        }
        let mut done = 0u32;
        while done < vlen {
            let at = vec + u64::from(done) * MMSGHDR;
            let flags = (if done == 0 { a[3] } else { a[3] | msg::DONTWAIT }) & !msg::WAITFORONE;
            match self.sys_recvmsg(host, tid, pid, n, [a[0], at, flags, 0, 0, 0]) {
                Ok(Ret::Val(k)) => {
                    self.mm(tid)?.copy_out(at + MMSG_LEN_AT, &(k as u32).to_le_bytes())?;
                    done += 1;
                }
                r if done == 0 => return r,
                _ => break,
            }
        }
        Ok(Ret::Val(i64::from(done)))
    }

    /// The descriptors named by `SCM_RIGHTS` messages in a control buffer
    /// (validated; no references taken yet).
    fn read_rights(&mut self, tid: Id, pid: Id, ctl: u64, len: u64) -> Result<Vec<u64>, Errno> {
        let mut files = Vec::new();
        if ctl == 0 || len == 0 {
            return Ok(files);
        }
        if len > 4096 {
            return Err(ENOBUFS);
        }
        let mut b = alloc::vec![0u8; len as usize];
        self.mm(tid)?.copy_in(ctl, &mut b)?;
        let mut at = 0usize;
        while at + CMSG_HDR <= b.len() {
            let clen = rd_u64(&b, at) as usize;
            if clen < CMSG_HDR || at + clen > b.len() {
                return Err(EINVAL);
            }
            let (level, ty) = (rd_i32(&b, at + 8), rd_i32(&b, at + 12));
            let data = &b[at + CMSG_HDR..at + clen];
            match (level as u64, ty) {
                (SOL_SOCKET, SCM_RIGHTS) => {
                    if data.len() % 4 != 0 {
                        return Err(EINVAL);
                    }
                    for c in data.as_chunks::<4>().0 {
                        let fd = i32::from_le_bytes(*c);
                        files.push(self.fd(pid, fd)?);
                    }
                    if files.len() > SCM_MAX_FD {
                        return Err(EINVAL);
                    }
                }
                (SOL_SOCKET, SCM_CREDENTIALS) if data.len() == 12 => {}
                _ => return Err(EINVAL),
            }
            at += clen.next_multiple_of(8);
        }
        Ok(files)
    }

    /// Send the bytes of `iov` (and the descriptions `fds`) on socket
    /// `fd`; `Ok(None)`: would block (waiter registered). References to
    /// `fds` are taken only when the message is queued.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sock_send<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        fd: i32,
        iov: &[(u64, usize)],
        flags: u64,
        to: Name,
        fds: Vec<u64>,
    ) -> Result<Option<usize>, Errno> {
        let (file, id) = self.sock_of(pid, fd)?;
        let nonblock = self.nonblocking(file, flags);
        let len = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1));
        let s = self.sock(id)?;
        if s.family == Family::Inet {
            if let Some(e) = self.sock_mut(id)?.error.take() {
                return Err(e);
            }
            let s = self.sock(id)?;
            if s.kind == Kind::Dgram {
                if s.shut_wr {
                    return Err(EPIPE);
                }
                let dst = match to {
                    Some(b) => b,
                    None => s.remote.clone().ok_or(EDESTADDRREQ)?,
                };
                let (ip, port) = crate::inet::parse(&dst);
                let ip = crate::inet::dest(ip);
                if crate::inet::loopback(ip) {
                    return self.inet_send(tid, id, iov, len, Some(dst));
                }
                if port == 0 {
                    return Err(EINVAL);
                }
                return self.prov_send_dgram(host, tid, pid, id, iov, len, (ip, port), nonblock);
            }
            if s.prov.is_some() {
                return self.prov_send(tid, id, iov, len, nonblock);
            }
        }
        let s = self.sock(id)?;
        if s.shut_wr {
            return Err(EPIPE);
        }
        let kind = s.kind;
        // Where it goes and how much fits.
        let (target, take) = if kind.connected_type() {
            let peer = match s.state {
                State::Connected { peer } => peer,
                _ => return Err(ENOTCONN),
            };
            if s.peer_gone {
                return Err(EPIPE);
            }
            let p = self.sock(peer)?;
            if p.shut_rd {
                return Err(EPIPE);
            }
            let room = STREAM_BUF.saturating_sub(p.rx_bytes);
            let take = if kind == Kind::Stream {
                len.min(room)
            } else {
                if len > MAX_DGRAM {
                    return Err(EMSGSIZE);
                }
                if room >= len { len } else { 0 }
            };
            if take == 0 && (len > 0 || p.rx_bytes >= STREAM_BUF) {
                if nonblock {
                    return Err(EAGAIN);
                }
                self.sock_mut(peer)?.wq.wait(tid);
                return Ok(None);
            }
            (peer, take)
        } else {
            let target = match &to {
                Some(n) => self.lookup_name(n)?,
                None => s.dgram_peer.ok_or(EDESTADDRREQ)?,
            };
            let t = self.unix.socks.get(&target).ok_or(ECONNREFUSED)?;
            if t.kind != Kind::Dgram {
                return Err(EPROTOTYPE);
            }
            if t.dgram_peer.is_some_and(|p| p != id) {
                return Err(EPERM);
            }
            if t.shut_rd {
                return Err(EPIPE);
            }
            if len > MAX_DGRAM {
                return Err(EMSGSIZE);
            }
            if t.rx.len() >= DGRAM_QUEUE {
                if nonblock {
                    return Err(EAGAIN);
                }
                self.sock_mut(target)?.wq.wait(tid);
                return Ok(None);
            }
            (target, len)
        };
        self.may_carry(target, &fds)?;
        let data = if take == 0 { Vec::new() } else { self.gather(tid, iov, take)? };
        let from = if kind == Kind::Dgram { self.sock(id)?.name.clone() } else { None };
        for &f in &fds {
            if let Some(of) = self.files.get_mut(&f) {
                of.refs += 1;
            }
        }
        self.note_flight(&fds, true);
        let n = data.len();
        let t = self.sock_mut(target)?;
        t.rx_bytes += n;
        t.rx.push_back(Msg { data, fds, from });
        self.wake_sock(target, Edge::Read);
        Ok(Some(n))
    }

    /// Receive into `iov` from socket `fd`. `Ok(None)`: would block. The
    /// data is copied out before anything is consumed; the descriptors of a
    /// consumed message are handed to the caller (one reference each).
    fn sock_recv(
        &mut self,
        tid: Id,
        pid: Id,
        fd: i32,
        iov: &[(u64, usize)],
        flags: u64,
    ) -> Result<Option<Received>, Errno> {
        let (file, id) = self.sock_of(pid, fd)?;
        let nonblock = self.nonblocking(file, flags);
        let peek = flags & msg::PEEK != 0;
        let room = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1)).min(MAX_DGRAM.max(STREAM_BUF));
        if self.sock(id)?.family == Family::Inet
            && let Some(e) = self.sock_mut(id)?.error.take()
        {
            return Err(e);
        }
        let s = self.sock(id)?;
        if s.prov.is_some() && s.rx.is_empty() {
            return self.prov_recv(tid, id, iov, peek, nonblock);
        }
        if matches!(s.state, State::Listening { .. }) {
            return Err(ENOTCONN);
        }
        if s.kind.connected_type() && matches!(s.state, State::Idle) {
            return Err(ENOTCONN);
        }
        if s.rx.is_empty() {
            if s.shut_rd || s.peer_gone || s.peer_shut_wr {
                return Ok(Some(Received::empty()));
            }
            if nonblock {
                return Err(EAGAIN);
            }
            self.sock_mut(id)?.wq.wait(tid);
            return Ok(None);
        }
        let mut out = Vec::new();
        let mut out_flags = 0;
        let (from, mut consumed_msgs, mut consumed_bytes) = (s.rx[0].from.clone(), 0usize, 0usize);
        if s.kind == Kind::Stream {
            // Bytes from consecutive segments, never past a later segment
            // that carries descriptors.
            for (i, m) in s.rx.iter().enumerate() {
                if out.len() == room || (i > 0 && !m.fds.is_empty()) {
                    break;
                }
                let k = m.data.len().min(room - out.len());
                out.extend_from_slice(&m.data[..k]);
                if k == m.data.len() {
                    consumed_msgs += 1;
                }
                consumed_bytes += k;
            }
        } else {
            let m = &s.rx[0];
            let k = m.data.len().min(room);
            out.extend_from_slice(&m.data[..k]);
            if k < m.data.len() {
                out_flags |= msg::TRUNC;
            }
            consumed_msgs = 1;
            consumed_bytes = m.data.len();
        }
        // Copy out first: a bad buffer consumes nothing.
        let n = if out.is_empty() { 0 } else { self.scatter(tid, iov, &out)? };
        if peek {
            return Ok(Some(Received { n, full: consumed_bytes.max(n), flags: out_flags, from, fds: Vec::new() }));
        }
        let stream = self.sock(id)?.kind == Kind::Stream;
        let s = self.sock_mut(id)?;
        let mut fds = Vec::new();
        if stream {
            // Consume exactly the `n` bytes copied.
            let mut left = n;
            let mut first = true;
            while left > 0 || (first && s.rx.front().is_some_and(|m| m.data.is_empty())) {
                let Some(m) = s.rx.front_mut() else { break };
                if first {
                    fds.append(&mut m.fds);
                    first = false;
                }
                let k = left.min(m.data.len());
                m.data.drain(..k);
                left -= k;
                s.rx_bytes -= k;
                if m.data.is_empty() {
                    s.rx.pop_front();
                }
            }
            let _ = consumed_msgs;
        } else if let Some(mut m) = s.rx.pop_front() {
            s.rx_bytes -= m.data.len();
            fds.append(&mut m.fds);
        }
        self.note_flight(&fds, false);
        // Writers blocked on this queue may go on.
        self.wake_sock(id, Edge::Write);
        Ok(Some(Received { n, full: if stream { n } else { consumed_bytes }, flags: out_flags, from, fds }))
    }

    /// `recvmsg(fd, msg, flags)`.
    pub(crate) fn sys_recvmsg<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        n: u64,
        a: [u64; 6],
    ) -> SysResult {
        let (h, iov) = self.read_msghdr(tid, a[1])?;
        let Some(r) = self.sock_recv(tid, pid, a[0] as i32, &iov, a[2])? else {
            return Ok(Ret::Block(Pending { nr: n, deadline: None, wait: Wait::Other }));
        };
        let mut flags = r.flags;
        // Install the descriptors that fit the control buffer.
        let (ctl, ctl_len) = (rd_u64(&h, 32), rd_u64(&h, 40) as usize);
        let fit = if ctl == 0 { 0 } else { ctl_len.saturating_sub(CMSG_HDR) / 4 };
        let cloexec = a[2] & msg::CMSG_CLOEXEC != 0;
        let mut installed = Vec::new();
        for (i, f) in r.fds.into_iter().enumerate() {
            if i >= fit {
                flags |= msg::CTRUNC;
                self.put_file(host, f);
                continue;
            }
            match self.install(pid, f, cloexec, 0) {
                Ok(fd) => installed.push(fd),
                Err(_) => {
                    flags |= msg::CTRUNC;
                    self.put_file(host, f);
                }
            }
        }
        let mut ctl_out = 0u64;
        if !installed.is_empty() {
            let mut c = Vec::with_capacity(CMSG_HDR + 4 * installed.len());
            c.extend_from_slice(&((CMSG_HDR + 4 * installed.len()) as u64).to_le_bytes());
            c.extend_from_slice(&(SOL_SOCKET as i32).to_le_bytes());
            c.extend_from_slice(&SCM_RIGHTS.to_le_bytes());
            for fd in &installed {
                c.extend_from_slice(&fd.to_le_bytes());
            }
            ctl_out = (c.len().next_multiple_of(8) as u64).min(ctl_len as u64);
            self.mm(tid)?.copy_out(ctl, &c)?;
        }
        // msg_name / msg_namelen, msg_controllen, msg_flags.
        let (name, namelen) = (rd_u64(&h, 0), u32::from_le_bytes(h[8..12].try_into().expect("4")));
        let fam = self.sock_of(pid, a[0] as i32).and_then(|(_, id)| self.sock(id)).map_or(Family::Unix, |s| s.family);
        if name != 0 && (fam == Family::Unix || r.from.is_some()) {
            let b = encode_addr(fam, r.from.as_deref());
            let k = b.len().min(namelen as usize);
            self.mm(tid)?.copy_out(name, &b[..k])?;
            self.mm(tid)?.write_u32(a[1] + 8, b.len() as u32)?;
        } else {
            self.mm(tid)?.write_u32(a[1] + 8, 0)?;
        }
        self.mm(tid)?.write_u64(a[1] + 40, ctl_out)?;
        self.mm(tid)?.write_u32(a[1] + 48, flags as u32)?;
        Ok(Ret::Val(if a[2] & msg::TRUNC != 0 { r.full } else { r.n } as i64))
    }

    /// `read`/`readv` of a socket.
    pub(crate) fn sock_read<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        fd: i32,
        iov: &[(u64, usize)],
    ) -> Result<Option<usize>, Errno> {
        let pid = self.pid_of(tid)?;
        let Some(r) = self.sock_recv(tid, pid, fd, iov, 0)? else { return Ok(None) };
        // Descriptors received by a plain read are closed (as on Linux).
        for f in r.fds {
            self.put_file(host, f);
        }
        Ok(Some(r.n))
    }

    // ---- lifetime, readiness -----------------------------------------------

    /// The last description of socket `id` is gone.
    pub(crate) fn close_sock<H: Host<Space = S>>(&mut self, host: &mut H, id: u64) {
        let Some(s) = self.unix.socks.remove(&id) else { return };
        if s.family == Family::Inet {
            self.inet_unbind(id, &s);
            if let Some(r) = s.prov {
                self.prov_close(r);
            }
        } else if let Some(n) = &s.name
            && self.unix.names.get(n) == Some(&id)
        {
            // A path stays (stale) until unlinked; an abstract name goes.
            if is_path(n) {
                self.unix.names.insert(n.clone(), STALE);
            } else {
                self.unix.names.remove(n);
            }
        }
        let mut doomed = Vec::new();
        match s.state {
            State::Listening { queue, .. } => doomed.extend(queue),
            State::Connected { peer } => {
                if let Some(p) = self.unix.socks.get_mut(&peer) {
                    p.peer_gone = true;
                    p.peer_shut_wr = true;
                }
                self.wake_sock(peer, Edge::Both);
            }
            State::Idle => {}
        }
        // Datagram sockets connected to this one now get ECONNREFUSED.
        // In-flight descriptions go back (by the cycle-free rule, a socket
        // among them holds no socket itself: this recursion is one level).
        for m in s.rx {
            self.note_flight(&m.fds, false);
            for f in m.fds {
                self.put_file(host, f);
            }
        }
        let w = s.wq.into_waiters();
        self.wake_all(w);
        // Connections never accepted: their clients see the peer gone.
        for q in doomed {
            self.close_sock(host, q);
        }
    }

    /// Readiness bits of socket `id`.
    pub(crate) fn sock_readiness(&self, id: u64) -> u32 {
        let Some(s) = self.unix.socks.get(&id) else { return ev::NVAL };
        if let Some(r) = s.prov {
            return self.prov_readiness(id, r);
        }
        match &s.state {
            State::Listening { queue, .. } => {
                if queue.is_empty() {
                    0
                } else {
                    ev::IN
                }
            }
            State::Idle if s.kind.connected_type() => {
                if s.family == Family::Inet {
                    // A fresh or refused TCP socket: writable, hung up.
                    ev::OUT | ev::HUP | if s.error.is_some() { ev::ERR } else { 0 }
                } else {
                    ev::HUP
                }
            }
            _ => {
                let mut r = if s.error.is_some() { ev::ERR } else { 0 };
                if !s.rx.is_empty() || s.shut_rd {
                    r |= ev::IN;
                }
                if s.peer_shut_wr || s.peer_gone {
                    r |= ev::IN | ev::RDHUP;
                }
                if s.peer_gone || (s.shut_rd && s.shut_wr) {
                    r |= ev::HUP;
                }
                let room = match (s.kind, s.peer(), s.dgram_peer) {
                    (Kind::Dgram, _, Some(p)) => self.unix.socks.get(&p).is_some_and(|t| t.rx.len() < DGRAM_QUEUE),
                    (Kind::Dgram, _, None) => true,
                    (_, Some(p), _) => self.unix.socks.get(&p).is_some_and(|t| t.rx_bytes < STREAM_BUF),
                    _ => false,
                };
                if room && !s.shut_wr {
                    r |= ev::OUT;
                }
                r
            }
        }
    }

    /// Read and write edges of socket `id` (`EPOLLET`): its own, plus the
    /// write edges of the queue it writes into (its peer's).
    pub(crate) fn sock_edges(&self, id: u64) -> (u64, u64) {
        let Some(s) = self.unix.socks.get(&id) else { return (0, 0) };
        let (r, w) = s.wq.seq();
        let peer = s.peer().or(s.dgram_peer).and_then(|p| self.unix.socks.get(&p)).map_or(0, |p| p.wq.seq().1);
        (r, w.wrapping_add(peer))
    }

    /// Register `tid` on socket `id` (and its peer, whose queue it writes).
    pub(crate) fn sock_wait(&mut self, tid: Id, id: u64) {
        let peer = self.unix.socks.get(&id).and_then(|s| s.peer().or(s.dgram_peer));
        for x in [Some(id), peer].into_iter().flatten() {
            if let Some(s) = self.unix.socks.get_mut(&x) {
                s.wq.wait(tid);
            }
        }
    }

    /// `unlink` of a bound socket path: release the name.
    pub(crate) fn unbind_path(&mut self, path: &str) -> bool {
        // The socket keeps its name (`getsockname`), as on Linux.
        self.unix.names.remove(path.as_bytes()).is_some()
    }

    /// Sockets (and in-flight socket counts) and names and bound `AF_INET`
    /// ports (leak accounting):
    /// `(0, 0)` once every process is gone.
    pub fn socket_residue(&self) -> (usize, usize) {
        (self.unix.socks.len() + self.unix.inflight.len(), self.unix.names.len() + self.unix.ports.len())
    }

    /// `/proc/<pid>/fd` link text of socket `id`.
    pub(crate) fn sock_link(id: u64) -> alloc::string::String {
        alloc::format!("socket:[{id}]")
    }
}
