//! `nt-test provider`: a user-space network service that carries the
//! `AF_INET` sockets of other processes beyond loopback, as
//! `docs/abi/aetherion-inet.md` describes. It brings NIC 0's raw lane up as
//! `nt-test net` does (DHCP lease, gateway ARP, `SET_IPV4`), registers on
//! `/dev/aetherion-inet` and serves a small TCP/UDP stack between the
//! sockets' byte rings and the lane:
//!
//! * `nt-test inet-remote DNS` (a child, unmodified std networking): a TCP
//!   echo with the `guestfwd` target 10.0.2.100:7 through
//!   `TcpStream::connect_timeout` (a non-blocking connect, `poll`,
//!   `SO_ERROR`), `shutdown(Write)` answered by the peer's FIN, and a UDP
//!   DNS query for `localhost` to slirp's resolver;
//! * `nt-test inet-remote ro` (a child whose mesh capability the provider's
//!   child scope narrowed to READ): `EACCES` for TCP and UDP beyond
//!   loopback, while its loopback still works;
//! * the provider itself: a second registration is `EBUSY`, its own sockets
//!   reach loopback (a TCP round trip with itself) and nothing beyond it
//!   (`ENETUNREACH`).

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Child, Command};

use super::*;

const RING_SPAN: u64 = 1 << 20;
const RING_PAGES: usize = 33;
const RING_BYTES: u64 = 64 << 10;
const TX_AT: u64 = 4096;
const RX_AT: u64 = 4096 + RING_BYTES;
const RECORD: usize = 32;

const EV_CONNECT: u32 = 1;
const EV_OPEN: u32 = 2;
const EV_TX: u32 = 3;
const EV_RX_ROOM: u32 = 4;
const EV_SHUTDOWN: u32 = 5;
const EV_CLOSE: u32 = 6;

const CMD_CONNECTED: u32 = 1;
const CMD_WAKE: u32 = 2;
const CMD_EOF: u32 = 3;
const CMD_RESET: u32 = 4;
const CMD_RELEASE: u32 = 5;

const RST: u8 = 0x04;
const MSS: usize = 1400;
const ECONNREFUSED: u32 = 111;
const ECONNRESET: u32 = 104;
const EBUSY: i32 = 16;
const EACCES_IO: i32 = 13;
const ENETUNREACH: i32 = 101;
const O_NONBLOCK: i32 = 0o4000;
const SET_CHILD_SCOPE: u64 = 3;
const KIND_NET: u64 = 8;
const MSG: &[u8] = b"aetherion inet provider: hello through a Ring-3 stack\n";

fn fail<E: std::fmt::Debug>(what: &str) -> impl Fn(E) {
    move |e| println!("nt-test: FAIL {what}: {e:?}")
}

/// Byte `o` of a shared mapping.
fn byte_at(m: &Mapping, o: u64) -> u8 {
    m.words()[(o / 8) as usize].load(Ordering::Acquire).to_le_bytes()[(o % 8) as usize]
}

/// Store byte `o` of a shared mapping (the kernel only reads the words the
/// provider writes, so a load-modify-store loses nothing).
fn set_byte(m: &Mapping, o: u64, b: u8) {
    let w = &m.words()[(o / 8) as usize];
    let mut v = w.load(Ordering::Relaxed).to_le_bytes();
    v[(o % 8) as usize] = b;
    w.store(u64::from_le_bytes(v), Ordering::Release);
}

fn command(op: u32, sock: u32, err: u32, local: Option<([u8; 4], u16)>) -> [u8; RECORD] {
    let mut b = [0u8; RECORD];
    b[..4].copy_from_slice(&op.to_le_bytes());
    b[4..8].copy_from_slice(&sock.to_le_bytes());
    b[8..12].copy_from_slice(&err.to_le_bytes());
    if let Some((ip, port)) = local {
        b[12..16].copy_from_slice(&ip);
        b[16..18].copy_from_slice(&port.to_be_bytes());
    }
    b
}

#[derive(Debug, PartialEq, Eq)]
enum Tcp {
    SynSent,
    Established,
    /// Reset or refused: nothing more is sent.
    Gone,
}

/// One provided socket.
struct Conn {
    n: u32,
    ring: Mapping,
    stream: bool,
    local: u16,
    remote: ([u8; 4], u16),
    /// Our copy of the receive ring's head (ours to move).
    rx_head: u64,
    // TCP
    state: Tcp,
    isn: u32,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    unacked: Vec<u8>,
    pending: VecDeque<u8>,
    want_fin: bool,
    fin_sent: bool,
    fin_acked: bool,
    peer_fin: bool,
    /// Its last descriptor closed (`CLOSE`).
    closed: bool,
    last_tx: Instant,
}

impl Conn {
    /// Bytes the receive ring can take.
    fn rx_room(&self) -> u64 {
        let tail = self.ring.words()[3].load(Ordering::Acquire);
        RING_BYTES - self.rx_head.wrapping_sub(tail).min(RING_BYTES)
    }

    fn give(&mut self, data: &[u8]) {
        for (i, b) in data.iter().enumerate() {
            set_byte(&self.ring, RX_AT + (self.rx_head + i as u64) % RING_BYTES, *b);
        }
        self.rx_head += data.len() as u64;
        self.ring.words()[2].store(self.rx_head, Ordering::Release);
    }

    /// Everything the socket queued since the last call.
    fn take(&mut self) -> Vec<u8> {
        let w = self.ring.words();
        let (head, tail) = (w[0].load(Ordering::Acquire), w[1].load(Ordering::Acquire));
        let out: Vec<u8> = (tail..head).map(|i| byte_at(&self.ring, TX_AT + i % RING_BYTES)).collect();
        w[1].store(head, Ordering::Release);
        out
    }
}

struct Stack {
    raw: Raw,
    dev: File,
    lease: Lease,
    gw: [u8; 6],
    conns: Vec<Conn>,
    cmds: Vec<u8>,
    tcp_bytes: usize,
    datagrams: usize,
    served: usize,
}

impl Stack {
    fn cmd(&mut self, op: u32, n: u32, err: u32, local: Option<([u8; 4], u16)>) {
        self.cmds.extend_from_slice(&command(op, n, err, local));
    }

    fn flush(&mut self) -> Result<(), ()> {
        if self.cmds.is_empty() {
            return Ok(());
        }
        let b = std::mem::take(&mut self.cmds);
        self.dev.write_all(&b).map_err(fail("command write"))
    }

    fn segment(&mut self, i: usize, seq: u32, flags: u8, payload: &[u8]) {
        let c = &self.conns[i];
        let l4 = tcp((self.lease.ip, c.local), c.remote, seq, c.rcv_nxt, flags, payload);
        let f = self.raw.ip_frame(self.gw, c.remote.0, 6, &l4);
        self.raw.send(&f);
        self.conns[i].last_tx = Instant::now();
    }

    /// New events: sockets announced, rings moved, sockets closed.
    fn events(&mut self) -> Result<(), ()> {
        let mut buf = [0u8; RECORD * 16];
        let n = match self.dev.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
            Err(e) => {
                println!("nt-test: FAIL event read: {e}");
                return Err(());
            }
        };
        ensure!(n > 0 && n % RECORD == 0, "event read of {n} bytes");
        for e in buf[..n].chunks(RECORD) {
            let (op, id) = (le32(e, 0), le32(e, 4));
            let to = ([e[16], e[17], e[18], e[19]], u16::from_be_bytes([e[20], e[21]]));
            match op {
                EV_CONNECT | EV_OPEN => {
                    let ring = Mapping::new(&self.dev, u64::from(id) * RING_SPAN, RING_PAGES * 4096)
                        .map_err(fail("ring mmap"))?;
                    let isn = 0x2000_0000 ^ (id << 16) ^ std::process::id();
                    self.served += 1;
                    self.conns.push(Conn {
                        n: id,
                        ring,
                        stream: op == EV_CONNECT,
                        local: 45000 + (id % 1000) as u16,
                        remote: to,
                        rx_head: 0,
                        state: Tcp::SynSent,
                        isn,
                        snd_una: isn,
                        snd_nxt: isn.wrapping_add(1),
                        rcv_nxt: 0,
                        unacked: Vec::new(),
                        pending: VecDeque::new(),
                        want_fin: false,
                        fin_sent: false,
                        fin_acked: false,
                        peer_fin: false,
                        closed: false,
                        last_tx: Instant::now(),
                    });
                    if op == EV_CONNECT {
                        let i = self.conns.len() - 1;
                        self.segment(i, isn, SYN, &[]);
                    }
                }
                EV_TX | EV_RX_ROOM => {}
                EV_SHUTDOWN => {
                    if let Some(c) = self.conns.iter_mut().find(|c| c.n == id)
                        && e[14] != 0
                    {
                        c.want_fin = true;
                    }
                }
                EV_CLOSE => {
                    if let Some(c) = self.conns.iter_mut().find(|c| c.n == id) {
                        c.closed = true;
                        c.want_fin = true;
                    }
                }
                _ => {
                    println!("nt-test: FAIL unknown event {op}");
                    return Err(());
                }
            }
        }
        Ok(())
    }

    /// Move every socket's queued bytes and datagrams out, retransmit, and
    /// release finished sockets.
    fn transmit(&mut self) {
        for i in 0..self.conns.len() {
            if !self.conns[i].stream {
                let rec = self.conns[i].take();
                let mut at = 0;
                while at + 8 <= rec.len() {
                    let len = usize::from(u16::from_le_bytes([rec[at], rec[at + 1]]));
                    let port = u16::from_be_bytes([rec[at + 2], rec[at + 3]]);
                    let ip = [rec[at + 4], rec[at + 5], rec[at + 6], rec[at + 7]];
                    let body = &rec[at + 8..(at + 8 + len).min(rec.len())];
                    let l4 = udp((self.lease.ip, self.conns[i].local), (ip, port), body);
                    let f = self.raw.ip_frame(self.gw, ip, 17, &l4);
                    self.raw.send(&f);
                    self.datagrams += 1;
                    at += 8 + len.next_multiple_of(8);
                }
                if !rec.is_empty() {
                    let n = self.conns[i].n;
                    self.cmd(CMD_WAKE, n, 0, None);
                }
                continue;
            }
            if self.conns[i].state != Tcp::Established {
                if self.conns[i].state == Tcp::SynSent && self.conns[i].last_tx.elapsed() > Duration::from_millis(500) {
                    let isn = self.conns[i].isn;
                    self.segment(i, isn, SYN, &[]);
                }
                continue;
            }
            let fresh = self.conns[i].take();
            if !fresh.is_empty() {
                self.conns[i].pending.extend(fresh);
                let n = self.conns[i].n;
                self.cmd(CMD_WAKE, n, 0, None);
            }
            while !self.conns[i].pending.is_empty() && self.conns[i].unacked.len() < 16 * MSS {
                let c = &mut self.conns[i];
                let k = c.pending.len().min(MSS);
                let chunk: Vec<u8> = c.pending.drain(..k).collect();
                let seq = c.snd_nxt;
                c.snd_nxt = c.snd_nxt.wrapping_add(k as u32);
                c.unacked.extend_from_slice(&chunk);
                self.tcp_bytes += k;
                self.segment(i, seq, PSH | ACK, &chunk);
            }
            let c = &self.conns[i];
            if c.want_fin && !c.fin_sent && c.pending.is_empty() && c.unacked.is_empty() {
                let seq = c.snd_nxt;
                self.conns[i].snd_nxt = seq.wrapping_add(1);
                self.conns[i].fin_sent = true;
                self.segment(i, seq, FIN | ACK, &[]);
            }
            // Retransmit the oldest unacknowledged data (or the FIN).
            let c = &self.conns[i];
            if c.last_tx.elapsed() > Duration::from_millis(500) {
                if !c.unacked.is_empty() {
                    let chunk = c.unacked[..c.unacked.len().min(MSS)].to_vec();
                    let seq = c.snd_una;
                    self.segment(i, seq, PSH | ACK, &chunk);
                } else if c.fin_sent && !c.fin_acked {
                    let seq = c.snd_nxt.wrapping_sub(1);
                    self.segment(i, seq, FIN | ACK, &[]);
                }
            }
        }
        // Closed and finished (both FINs, or gone): the region goes.
        let mut k = 0;
        while k < self.conns.len() {
            let c = &self.conns[k];
            let done = c.closed && (!c.stream || c.state == Tcp::Gone || (c.fin_acked && c.peer_fin));
            if done {
                let n = c.n;
                self.conns.remove(k);
                self.cmd(CMD_RELEASE, n, 0, None);
            } else {
                k += 1;
            }
        }
    }

    /// A frame from the lane: a segment or datagram for one of the sockets.
    fn receive(&mut self, f: &[u8]) {
        let Some((src, dst, proto, l4)) = parse_ip(f) else { return };
        if dst != self.lease.ip {
            return;
        }
        if proto == 17 {
            let Some((sp, dp, body)) = parse_udp(l4) else { return };
            let Some(c) = self.conns.iter_mut().find(|c| !c.stream && c.local == dp) else { return };
            let need = 8 + body.len().next_multiple_of(8) as u64;
            if c.rx_room() < need {
                return;
            }
            let mut rec = (body.len() as u16).to_le_bytes().to_vec();
            rec.extend_from_slice(&sp.to_be_bytes());
            rec.extend_from_slice(&src);
            rec.extend_from_slice(body);
            rec.resize(need as usize, 0);
            c.give(&rec);
            let n = c.n;
            self.cmd(CMD_WAKE, n, 0, None);
            return;
        }
        if proto != 6 {
            return;
        }
        let Some(s) = parse_tcp(l4) else { return };
        let Some(i) = self.conns.iter().position(|c| c.stream && c.local == s.dport && c.remote == (src, s.sport))
        else {
            return;
        };
        let n = self.conns[i].n;
        if s.flags & RST != 0 {
            let c = &mut self.conns[i];
            let refused = c.state == Tcp::SynSent;
            c.state = Tcp::Gone;
            if refused {
                self.cmd(CMD_CONNECTED, n, ECONNREFUSED, None);
            } else {
                self.cmd(CMD_RESET, n, ECONNRESET, None);
            }
            return;
        }
        if self.conns[i].state == Tcp::SynSent {
            let c = &mut self.conns[i];
            if s.flags & (SYN | ACK) == SYN | ACK && s.ack == c.isn.wrapping_add(1) {
                c.state = Tcp::Established;
                c.rcv_nxt = s.seq.wrapping_add(1);
                c.snd_una = s.ack;
                let (seq, local) = (c.snd_nxt, c.local);
                self.segment(i, seq, ACK, &[]);
                let ip = self.lease.ip;
                self.cmd(CMD_CONNECTED, n, 0, Some((ip, local)));
            }
            return;
        }
        if self.conns[i].state != Tcp::Established {
            return;
        }
        let c = &mut self.conns[i];
        if s.flags & ACK != 0 {
            let acked = s.ack.wrapping_sub(c.snd_una) as usize;
            let inflight = c.snd_nxt.wrapping_sub(c.snd_una) as usize;
            if acked > 0 && acked <= inflight {
                let data = acked.min(c.unacked.len());
                c.unacked.drain(..data);
                c.snd_una = s.ack;
                if c.fin_sent && s.ack == c.snd_nxt {
                    c.fin_acked = true;
                }
            }
        }
        let mut ack = false;
        if !s.payload.is_empty() {
            if s.seq == c.rcv_nxt && c.rx_room() >= s.payload.len() as u64 {
                c.give(s.payload);
                c.rcv_nxt = c.rcv_nxt.wrapping_add(s.payload.len() as u32);
                self.cmds.extend_from_slice(&command(CMD_WAKE, n, 0, None));
            }
            ack = true;
        }
        let c = &mut self.conns[i];
        if s.flags & FIN != 0 && s.seq.wrapping_add(s.payload.len() as u32) == c.rcv_nxt && !c.peer_fin {
            c.peer_fin = true;
            c.rcv_nxt = c.rcv_nxt.wrapping_add(1);
            self.cmds.extend_from_slice(&command(CMD_EOF, n, 0, None));
            ack = true;
        }
        if ack {
            let seq = self.conns[i].snd_nxt;
            self.segment(i, seq, ACK, &[]);
        }
    }

    fn round(&mut self) -> Result<(), ()> {
        self.events()?;
        self.raw.pump();
        self.raw.done.clear();
        while let Some(f) = self.raw.inbox.pop_front() {
            if !self.raw.answer_arp(&f) {
                self.receive(&f);
            }
        }
        self.transmit();
        self.flush()
    }
}

/// The provider's own sockets: loopback works, nothing beyond it.
fn own_sockets() -> Result<(), ()> {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(fail("bind"))?;
    let to = l.local_addr().map_err(fail("getsockname"))?;
    let mut a = TcpStream::connect(to).map_err(fail("loopback connect"))?;
    let (mut b, _) = l.accept().map_err(fail("accept"))?;
    a.write_all(b"ping").map_err(fail("loopback write"))?;
    let mut got = [0u8; 4];
    b.read_exact(&mut got).map_err(fail("loopback read"))?;
    ensure!(&got == b"ping", "loopback: {got:?}");
    let beyond = TcpStream::connect(SocketAddr::from((ECHO.0, ECHO.1)));
    ensure!(
        beyond.as_ref().err().and_then(std::io::Error::raw_os_error) == Some(ENETUNREACH),
        "the provider reached beyond loopback itself: {beyond:?}"
    );
    Ok(())
}

fn spawn(args: &[&str]) -> Result<Child, ()> {
    Command::new("/bin/nt-test").args(args).spawn().map_err(fail("spawn"))
}

/// `nt-test provider`.
pub fn provider() -> Result<(), ()> {
    let net = open_dev(true)?;
    let (raw, lease, gw) = bring_up(&net)?;
    let open =
        || std::fs::OpenOptions::new().read(true).write(true).custom_flags(O_NONBLOCK).open("/dev/aetherion-inet");
    let dev = open().map_err(fail("open /dev/aetherion-inet"))?;
    let again = open();
    ensure!(again.as_ref().err().and_then(std::io::Error::raw_os_error) == Some(EBUSY), "a second provider: {again:?}");
    own_sockets()?;
    let mut st =
        Stack { raw, dev, lease, gw, conns: Vec::new(), cmds: Vec::new(), tcp_bytes: 0, datagrams: 0, served: 0 };

    let mut remote = spawn(&["inet-remote", &ip_text(lease.dns)])?;
    // A child whose mesh capability is READ only.
    ensure!(sys::caps_op(SET_CHILD_SCOPE, KIND_NET, 1).is_ok(), "SET_CHILD_SCOPE net READ");
    let ro = spawn(&["inet-remote", "ro"]);
    ensure!(sys::caps_op(SET_CHILD_SCOPE, 0, 7).is_ok(), "scope back to everything");
    let mut ro = ro?;
    let (mut a, mut b) = (None, None);
    let end = Instant::now() + Duration::from_secs(30);
    while a.is_none() || b.is_none() || !st.conns.is_empty() {
        st.round()?;
        if a.is_none() {
            a = remote.try_wait().map_err(fail("wait"))?;
        }
        if b.is_none() {
            b = ro.try_wait().map_err(fail("wait"))?;
        }
        if Instant::now() > end {
            println!("nt-test: FAIL provider: children {a:?} {b:?}, {} sockets still open", st.conns.len());
            return Err(());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    ensure!(a.is_some_and(|s| s.success()) && b.is_some_and(|s| s.success()), "children: {a:?} {b:?}");
    ensure!(st.served >= 2, "sockets served: {}", st.served);
    println!(
        "nt-test: provider: {} sockets carried ({} TCP bytes sent, {} datagrams) on NIC 0's raw lane as {}; second registration EBUSY; own sockets loopback only",
        st.served,
        st.tcp_bytes,
        st.datagrams,
        ip_text(lease.ip)
    );
    Ok(())
}

/// `nt-test inet-remote DNS` / `nt-test inet-remote ro`: a client.
pub fn remote(arg: &str) -> Result<(), ()> {
    let echo = SocketAddr::from((ECHO.0, ECHO.1));
    if arg == "ro" {
        let t = TcpStream::connect(echo);
        ensure!(t.as_ref().err().and_then(std::io::Error::raw_os_error) == Some(EACCES_IO), "TCP as a reader: {t:?}");
        let u = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(fail("udp bind"))?;
        let r = u.send_to(b"q", (Ipv4Addr::new(10, 0, 2, 3), 53));
        ensure!(r.as_ref().err().and_then(std::io::Error::raw_os_error) == Some(EACCES_IO), "UDP as a reader: {r:?}");
        let me = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(fail("loopback bind"))?;
        let at = me.local_addr().map_err(fail("name"))?;
        u.send_to(b"self", at).map_err(fail("loopback send"))?;
        let mut b = [0u8; 8];
        let (k, _) = me.recv_from(&mut b).map_err(fail("loopback recv"))?;
        ensure!(&b[..k] == b"self", "loopback datagram {:?}", &b[..k]);
        println!("nt-test: inet-remote ro: beyond loopback EACCES (mesh READ only), loopback works");
        return Ok(());
    }
    let dns: Ipv4Addr = arg.parse().map_err(fail("dns address"))?;
    // TCP: a non-blocking connect under the hood, data both ways, our FIN
    // answered by the peer's.
    let mut s = TcpStream::connect_timeout(&echo, Duration::from_secs(10)).map_err(fail("connect 10.0.2.100:7"))?;
    let local = s.local_addr().map_err(fail("getsockname"))?;
    ensure!(!local.ip().is_loopback() && local.port() != 0, "local end {local}");
    ensure!(s.peer_addr().ok() == Some(echo), "peer {:?}", s.peer_addr());
    s.write_all(MSG).map_err(fail("write"))?;
    let mut got = vec![0u8; MSG.len()];
    s.read_exact(&mut got).map_err(fail("read echo"))?;
    ensure!(got == MSG, "echo {:?}", String::from_utf8_lossy(&got));
    s.shutdown(Shutdown::Write).map_err(fail("shutdown"))?;
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).map_err(fail("read to EOF"))?;
    ensure!(rest.is_empty(), "after EOF: {rest:?}");
    drop(s);
    // UDP: slirp's resolver answers `localhost`.
    let u = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(fail("udp bind"))?;
    u.set_nonblocking(true).map_err(fail("O_NONBLOCK"))?;
    let q = dns_query(0x4242, "localhost");
    let end = Instant::now() + Duration::from_secs(10);
    let mut next = Instant::now();
    let answer = loop {
        if Instant::now() >= next {
            u.send_to(&q, (dns, 53)).map_err(fail("sendto"))?;
            next = Instant::now() + Duration::from_millis(500);
        }
        let mut b = [0u8; 512];
        match u.recv_from(&mut b) {
            Ok((k, from)) => {
                ensure!(from == SocketAddr::from((dns, 53)), "answer from {from}");
                if let Some(a) = parse_dns(&b[..k], 0x4242) {
                    break a;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => {
                println!("nt-test: FAIL recvfrom: {e}");
                return Err(());
            }
        }
        if Instant::now() > end {
            println!("nt-test: FAIL no DNS answer");
            return Err(());
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    ensure!(answer == Ok([127, 0, 0, 1]), "localhost -> {answer:?}");
    println!(
        "nt-test: inet-remote: TCP echo with {echo} from {local} ({} bytes, FIN both ways), DNS localhost -> 127.0.0.1 via {dns}:53, all through the provider",
        MSG.len()
    );
    Ok(())
}
