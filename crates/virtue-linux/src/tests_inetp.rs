//! `/dev/aetherion-inet`: a Ring-3 provider carrying `AF_INET` beyond
//! loopback (registration, the event and command records, the byte rings,
//! datagrams, refusals, the provider going away).

use super::*;
use crate::inetp::{RECORD, RING_BYTES, RING_PAGES, RING_SPAN, RX_AT, TX_AT, cmd, event};

const PAGE: u64 = 4096;
const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOL_SOCKET: u64 = 1;
const SO_ERROR: u64 = 4;
const PROT_RW: u64 = 3;
const MAP_SHARED: u64 = 1;

fn sin(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b[..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip);
    b
}

/// A provider command record.
fn command(op: u32, sock: u32, err: u32, local: Option<([u8; 4], u16)>) -> Vec<u8> {
    let mut b = vec![0u8; RECORD];
    b[..4].copy_from_slice(&op.to_le_bytes());
    b[4..8].copy_from_slice(&sock.to_le_bytes());
    b[8..12].copy_from_slice(&err.to_le_bytes());
    if let Some((ip, port)) = local {
        b[12..16].copy_from_slice(&ip);
        b[16..18].copy_from_slice(&port.to_be_bytes());
    }
    b
}

/// A decoded event: (op, socket, pid, type, how, addr, port).
type Event = (u32, u32, u32, u16, u16, [u8; 4], u16);

impl World {
    fn p_sin(&mut self, tid: Id, ip: [u8; 4], port: u16) -> u64 {
        let a = self.scratch(tid, PAGE);
        self.poke(tid, a, &sin(ip, port));
        a
    }

    /// Every queued event of the provider's descriptor (non-blocking).
    fn p_events(&mut self, tid: Id, fd: u64) -> Vec<Event> {
        let buf = self.scratch(tid, PAGE);
        let n = self.call(tid, nr::READ, &[fd, buf, PAGE]);
        if n == -EAGAIN {
            return Vec::new();
        }
        assert!(n > 0 && (n as usize).is_multiple_of(RECORD), "event read: {n}");
        let b = self.peek(tid, buf, n as usize);
        b.chunks(RECORD)
            .map(|e| {
                (
                    g32(e, 0),
                    g32(e, 4),
                    g32(e, 8),
                    u16::from_le_bytes([e[12], e[13]]),
                    u16::from_le_bytes([e[14], e[15]]),
                    [e[16], e[17], e[18], e[19]],
                    u16::from_be_bytes([e[20], e[21]]),
                )
            })
            .collect()
    }

    fn p_cmd(&mut self, tid: Id, fd: u64, recs: &[Vec<u8>]) -> i64 {
        let b: Vec<u8> = recs.concat();
        let a = self.scratch(tid, PAGE);
        self.poke(tid, a, &b);
        self.call(tid, nr::WRITE, &[fd, a, b.len() as u64])
    }

    /// Map socket `n`'s region into the provider.
    fn p_map(&mut self, tid: Id, fd: u64, n: u32) -> u64 {
        let len = RING_PAGES as u64 * PAGE;
        let a = self.call(tid, nr::MMAP, &[0, len, PROT_RW, MAP_SHARED, fd, u64::from(n) * RING_SPAN]);
        assert!(a > 0, "ring mmap: {a}");
        a as u64
    }

    /// The provider takes everything from a stream's transmit ring.
    fn p_take_tx(&mut self, tid: Id, ring: u64) -> Vec<u8> {
        let head = self.u64_at(tid, ring);
        let tail = self.u64_at(tid, ring + 8);
        let mut out = Vec::new();
        for i in tail..head {
            out.extend(self.peek(tid, ring + TX_AT + i % RING_BYTES, 1));
        }
        self.poke(tid, ring + 8, &head.to_le_bytes());
        out
    }

    /// The provider puts `data` in the receive ring.
    fn p_give_rx(&mut self, tid: Id, ring: u64, data: &[u8]) {
        let head = self.u64_at(tid, ring + 16);
        for (i, b) in data.iter().enumerate() {
            self.poke(tid, ring + RX_AT + (head + i as u64) % RING_BYTES, &[*b]);
        }
        self.poke(tid, ring + 16, &(head + data.len() as u64).to_le_bytes());
    }

    fn p_sockopt(&mut self, tid: Id, fd: u64, level: u64, name: u64) -> i64 {
        let buf = self.scratch(tid, PAGE);
        self.poke(tid, buf + 8, &4u32.to_le_bytes());
        let r = self.call(tid, nr::GETSOCKOPT, &[fd, level, name, buf, buf + 8]);
        if r < 0 { r } else { i64::from(g32(&self.peek(tid, buf, 4), 0)) }
    }

    fn p_name(&mut self, tid: Id, fd: u64, peer: bool) -> ([u8; 4], u16) {
        let buf = self.scratch(tid, PAGE);
        self.poke(tid, buf + 64, &64u32.to_le_bytes());
        let n = if peer { nr::GETPEERNAME } else { nr::GETSOCKNAME };
        assert_eq!(self.call(tid, n, &[fd, buf, buf + 64]), 0);
        let b = self.peek(tid, buf, 16);
        ([b[4], b[5], b[6], b[7]], u16::from_be_bytes([b[2], b[3]]))
    }

    fn p_poll(&mut self, tid: Id, fd: u64) -> u16 {
        let p = self.scratch(tid, PAGE);
        let mut b = (fd as i32).to_le_bytes().to_vec();
        b.extend_from_slice(&(1u16 | 4).to_le_bytes());
        b.extend_from_slice(&[0, 0]);
        self.poke(tid, p, &b);
        assert!(self.call(tid, nr::POLL, &[p, 1, 0]) >= 0);
        u16::from_le_bytes(self.peek(tid, p + 6, 2).try_into().unwrap())
    }
}

#[test]
fn provider_carries_a_tcp_connection_through_byte_rings() {
    let mut w = world();
    let prov = w.start("/bin/prog", &["provider"], rw());
    let pfd = w.open(prov, "/dev/aetherion-inet", O_RDWR | 0o4000) as u64;
    assert!((pfd as i64) >= 0, "open: {}", pfd as i64);
    // One provider at a time; a reader may not be one.
    let other = w.start("/bin/prog", &["other"], rw());
    assert_eq!(w.open(other, "/dev/aetherion-inet", O_RDWR), -EBUSY);
    let ro = w.start("/bin/prog", &["ro"], Rights::READ);
    assert_eq!(w.open(ro, "/dev/aetherion-inet", O_RDWR), -EACCES);
    assert!(w.p_events(prov, pfd).is_empty());

    // A client connects to 10.0.2.100:7 (blocking).
    let c = w.start("/bin/prog", &["client"], rw());
    let s = w.call(c, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    let to = w.p_sin(c, [10, 0, 2, 100], 7);
    assert!(matches!(w.sys(c, nr::CONNECT, &[s, to, 16]), Out::Blocked(_)));
    let ev = w.p_events(prov, pfd);
    assert_eq!(ev.len(), 1);
    let (op, n, pid, ty, _, addr, port) = ev[0];
    assert_eq!((op, pid as Id, ty, addr, port), (event::CONNECT, c, 1, [10, 0, 2, 100], 7));
    let ring = w.p_map(prov, pfd, n);
    // Never executable; an unknown socket's region does not exist.
    let len = RING_PAGES as u64 * PAGE;
    assert_eq!(w.call(prov, nr::MMAP, &[0, len, 7, MAP_SHARED, pfd, u64::from(n) * RING_SPAN]), -EACCES);
    assert_eq!(w.call(prov, nr::MMAP, &[0, len, PROT_RW, MAP_SHARED, pfd, 99 * RING_SPAN]), -ENOENT);

    // Bad commands change nothing.
    assert_eq!(w.p_cmd(prov, pfd, &[command(77, n, 0, None)]), -EINVAL);
    assert_eq!(w.p_cmd(prov, pfd, &[command(cmd::WAKE, 999, 0, None)]), -ENOENT);
    assert_eq!(w.p_cmd(prov, pfd, &[command(cmd::RELEASE, n, 0, None)]), -EINVAL, "still open");
    assert_eq!(w.p_cmd(prov, pfd, &[command(cmd::CONNECTED, n, 0, None), command(9, n, 0, None)]), -EINVAL);
    assert!(!w.take_woken(c));

    // Connected: the client's connect returns 0 with the provider's names.
    let up = command(cmd::CONNECTED, n, 0, Some(([10, 0, 2, 15], 40000)));
    assert_eq!(w.p_cmd(prov, pfd, std::slice::from_ref(&up)), RECORD as i64);
    assert!(w.take_woken(c));
    assert!(matches!(w.resume(c), Out::Val(0)));
    assert_eq!(w.p_name(c, s, false), ([10, 0, 2, 15], 40000));
    assert_eq!(w.p_name(c, s, true), ([10, 0, 2, 100], 7));
    assert_eq!(w.p_cmd(prov, pfd, &[up]), -EINVAL, "connected once");
    assert_eq!(w.p_poll(c, s) & 4, 4, "writable");
    assert_eq!(w.p_poll(c, s) & 1, 0, "nothing to read");

    // Client -> ring -> provider, coalesced TX events.
    assert_eq!(w.write_str(c, s as i64, b"hello"), 5);
    assert_eq!(w.write_str(c, s as i64, b" world"), 6);
    let ev = w.p_events(prov, pfd);
    assert_eq!(ev.iter().map(|e| (e.0, e.1)).collect::<Vec<_>>(), vec![(event::TX, n)]);
    assert_eq!(w.p_take_tx(prov, ring), b"hello world");

    // Provider -> ring -> client; a blocked reader is woken by WAKE.
    let buf = w.scratch(c, PAGE);
    assert!(matches!(w.sys(c, nr::READ, &[s, buf, 64]), Out::Blocked(_)));
    w.p_give_rx(prov, ring, b"dlrow olleh");
    assert_eq!(w.p_cmd(prov, pfd, &[command(cmd::WAKE, n, 0, None)]), RECORD as i64);
    assert!(w.take_woken(c));
    assert!(matches!(w.resume(c), Out::Val(11)));
    assert_eq!(w.peek(c, buf, 11), b"dlrow olleh");
    let ev = w.p_events(prov, pfd);
    assert_eq!(ev.iter().map(|e| (e.0, e.1)).collect::<Vec<_>>(), vec![(event::RX_ROOM, n)]);
    // FIONREAD counts the ring.
    w.p_give_rx(prov, ring, b"abc");
    let nb = w.scratch(c, PAGE);
    assert_eq!(w.call(c, nr::IOCTL, &[s, 0x541b, nb]), 0);
    assert_eq!(g32(&w.peek(c, nb, 4), 0), 3);
    assert_eq!(w.call(c, nr::READ, &[s, buf, 64]), 3);

    // A full transmit ring blocks a writer until the provider drains it.
    let big = w.scratch(c, RING_BYTES + PAGE);
    assert_eq!(w.call(c, nr::WRITE, &[s, big, RING_BYTES + PAGE]), RING_BYTES as i64);
    assert!(matches!(w.sys(c, nr::WRITE, &[s, big, 10]), Out::Blocked(_)));
    assert_eq!(w.p_take_tx(prov, ring).len(), RING_BYTES as usize);
    assert_eq!(w.p_cmd(prov, pfd, &[command(cmd::WAKE, n, 0, None)]), RECORD as i64);
    assert!(w.take_woken(c));
    assert!(matches!(w.resume(c), Out::Val(10)));
    w.p_take_tx(prov, ring);

    // shutdown(WR) is an event; the remote end's EOF ends reads.
    assert_eq!(w.call(c, nr::SHUTDOWN, &[s, 1]), 0);
    assert_eq!(w.call(c, nr::WRITE, &[s, buf, 1]), -EPIPE);
    assert_eq!(w.p_cmd(prov, pfd, &[command(cmd::EOF, n, 0, None)]), RECORD as i64);
    assert_eq!(w.call(c, nr::READ, &[s, buf, 64]), 0);
    let ops: Vec<u32> = w.p_events(prov, pfd).iter().map(|e| e.0).collect();
    assert!(ops.contains(&event::SHUTDOWN), "{ops:?}");

    // Close: CLOSE, then the provider releases the region.
    assert_eq!(w.call(c, nr::CLOSE, &[s]), 0);
    let ev = w.p_events(prov, pfd);
    assert_eq!(ev.iter().map(|e| (e.0, e.1)).collect::<Vec<_>>(), vec![(event::CLOSE, n)]);
    assert_eq!(w.l.inet_residue(), (true, 1, 0));
    assert_eq!(w.p_cmd(prov, pfd, &[command(cmd::RELEASE, n, 0, None)]), RECORD as i64);
    assert_eq!(w.l.inet_residue(), (true, 0, 0));

    // A broken ring: EIO.
    let s2 = w.call(c, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    assert!(matches!(w.sys(c, nr::CONNECT, &[s2, to, 16]), Out::Blocked(_)));
    let n2 = w.p_events(prov, pfd)[0].1;
    let r2 = w.p_map(prov, pfd, n2);
    assert_eq!(w.p_cmd(prov, pfd, &[command(cmd::CONNECTED, n2, 0, Some(([10, 0, 2, 15], 40001)))]), RECORD as i64);
    assert!(w.take_woken(c));
    assert!(matches!(w.resume(c), Out::Val(0)));
    w.poke(prov, r2 + 16, &(RING_BYTES + 1).to_le_bytes());
    assert_eq!(w.call(c, nr::READ, &[s2, buf, 64]), -EIO);
    assert_eq!(w.call(c, nr::WRITE, &[s2, buf, 1]), -EPIPE);

    // The provider goes away: connections are reset, the client's next
    // connect is unreachable again.
    let s3 = w.call(c, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    assert!(matches!(w.sys(c, nr::CONNECT, &[s3, to, 16]), Out::Blocked(_)));
    w.exit(prov, 0);
    w.l.reap(prov);
    assert!(w.take_woken(c));
    assert!(matches!(w.resume(c), Out::Val(e) if e == -ENETUNREACH));
    let s4 = w.call(c, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    assert_eq!(w.call(c, nr::CONNECT, &[s4, to, 16]), -ENETUNREACH);
    for p in [c, other, ro] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}

#[test]
fn provider_refusals_nonblocking_connect_and_datagrams() {
    let mut w = world();
    let prov = w.start("/bin/prog", &["provider"], rw());
    let pfd = w.open(prov, "/dev/aetherion-inet", O_RDWR | 0o4000) as u64;
    let c = w.start("/bin/prog", &["client"], rw());

    // Non-blocking connect: EINPROGRESS, EALREADY, refused -> SO_ERROR.
    let s = w.call(c, nr::SOCKET, &[AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0]) as u64;
    let to = w.p_sin(c, [93, 184, 216, 34], 80);
    assert_eq!(w.call(c, nr::CONNECT, &[s, to, 16]), -crate::errno::EINPROGRESS);
    assert_eq!(w.call(c, nr::CONNECT, &[s, to, 16]), -crate::errno::EALREADY);
    assert_eq!(w.p_poll(c, s), 0, "not yet writable");
    let buf = w.scratch(c, PAGE);
    assert_eq!(w.call(c, nr::WRITE, &[s, buf, 1]), -EAGAIN);
    let n = w.p_events(prov, pfd)[0].1;
    assert_eq!(w.p_cmd(prov, pfd, &[command(cmd::CONNECTED, n, ECONNREFUSED as u32, None)]), RECORD as i64);
    assert_eq!(w.p_sockopt(c, s, SOL_SOCKET, SO_ERROR), ECONNREFUSED);
    assert_eq!(w.call(c, nr::CONNECT, &[s, to, 16]), -crate::errno::ECONNABORTED);
    assert_eq!(w.l.inet_residue(), (true, 0, 0), "a refused socket's region goes at once");
    assert_eq!(w.call(c, nr::CLOSE, &[s]), 0);

    // Accepted later: EINPROGRESS, writable, then connect answers 0 once.
    let s = w.call(c, nr::SOCKET, &[AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0]) as u64;
    assert_eq!(w.call(c, nr::CONNECT, &[s, to, 16]), -crate::errno::EINPROGRESS);
    let n = w.p_events(prov, pfd)[0].1;
    assert_eq!(w.p_cmd(prov, pfd, &[command(cmd::CONNECTED, n, 0, Some(([10, 0, 2, 15], 50000)))]), RECORD as i64);
    assert_eq!(w.p_poll(c, s) & 4, 4);
    assert_eq!(w.call(c, nr::CONNECT, &[s, to, 16]), 0);
    assert_eq!(w.call(c, nr::CONNECT, &[s, to, 16]), -EISCONN);
    // RESET: the error once, then EPIPE.
    assert_eq!(w.p_cmd(prov, pfd, &[command(cmd::RESET, n, ECONNRESET as u32, None)]), RECORD as i64);
    assert_eq!(w.call(c, nr::READ, &[s, buf, 8]), -ECONNRESET);
    assert_eq!(w.call(c, nr::WRITE, &[s, buf, 1]), -EPIPE);
    assert_eq!(w.call(c, nr::CLOSE, &[s]), 0);
    let ev = w.p_events(prov, pfd);
    assert!(ev.iter().any(|e| e.0 == event::CLOSE));
    let rel: Vec<Vec<u8>> =
        ev.iter().filter(|e| e.0 == event::CLOSE).map(|e| command(cmd::RELEASE, e.1, 0, None)).collect();
    assert_eq!(w.p_cmd(prov, pfd, &rel), (rel.len() * RECORD) as i64);

    // UDP: OPEN on the first send, one record per datagram, sources kept.
    let u = w.call(c, nr::SOCKET, &[AF_INET, SOCK_DGRAM, 0]) as u64;
    let dns = w.p_sin(c, [10, 0, 2, 3], 53);
    let q = w.scratch(c, PAGE);
    w.poke(c, q, b"query");
    assert_eq!(w.call(c, nr::SENDTO, &[u, q, 5, 0, dns, 16]), 5);
    let ev = w.p_events(prov, pfd);
    let ops: Vec<(u32, u16)> = ev.iter().map(|e| (e.0, e.3)).collect();
    assert_eq!(ops, vec![(event::OPEN, 2), (event::TX, 2)]);
    let un = ev[0].1;
    let ring = w.p_map(prov, pfd, un);
    let rec = w.p_take_tx(prov, ring);
    assert_eq!(rec.len(), 16, "8-byte header + 5 bytes padded to 8");
    assert_eq!(u16::from_le_bytes([rec[0], rec[1]]), 5);
    assert_eq!(u16::from_be_bytes([rec[2], rec[3]]), 53);
    assert_eq!(&rec[4..8], &[10, 0, 2, 3]);
    assert_eq!(&rec[8..13], b"query");
    // A reply from the DNS server.
    let mut reply = 6u16.to_le_bytes().to_vec();
    reply.extend_from_slice(&53u16.to_be_bytes());
    reply.extend_from_slice(&[10, 0, 2, 3]);
    reply.extend_from_slice(b"answer\0\0");
    w.p_give_rx(prov, ring, &reply);
    assert_eq!(w.p_cmd(prov, pfd, &[command(cmd::WAKE, un, 0, None)]), RECORD as i64);
    let from = w.scratch(c, PAGE);
    w.poke(c, from + 64, &16u32.to_le_bytes());
    assert_eq!(w.call(c, nr::RECVFROM, &[u, buf, 64, 0, from, from + 64]), 6);
    assert_eq!(w.peek(c, buf, 6), b"answer");
    assert_eq!(w.peek(c, from, 16), sin([10, 0, 2, 3], 53));
    // Loopback still works on the same socket.
    let lo = w.call(c, nr::SOCKET, &[AF_INET, SOCK_DGRAM, 0]) as u64;
    let lo_at = w.p_sin(c, [127, 0, 0, 1], 5353);
    assert_eq!(w.call(c, nr::BIND, &[lo, lo_at, 16]), 0);
    assert_eq!(w.call(c, nr::SENDTO, &[u, q, 5, 0, lo_at, 16]), 5);
    assert_eq!(w.call(c, nr::READ, &[lo, buf, 64]), 5);
    // A connected socket hears only its peer.
    assert_eq!(w.call(c, nr::CONNECT, &[u, dns, 16]), 0);
    let mut stray = 2u16.to_le_bytes().to_vec();
    stray.extend_from_slice(&99u16.to_be_bytes());
    stray.extend_from_slice(&[10, 0, 2, 9]);
    stray.extend_from_slice(b"no\0\0\0\0\0\0");
    w.p_give_rx(prov, ring, &stray);
    w.p_give_rx(prov, ring, &reply);
    assert_eq!(w.call(c, nr::READ, &[u, buf, 64]), 6);
    let send0 = w.call(c, nr::SENDTO, &[u, q, 0, 0, 0, 0]);
    assert_eq!(send0, 0, "an empty datagram to the peer");
    assert_eq!(w.call(c, nr::CLOSE, &[u]), 0);
    assert_eq!(w.call(c, nr::CLOSE, &[lo]), 0);

    // Refusals: the provider itself, a reader, and a process without Net.
    let ps = w.call(prov, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    let pto = w.p_sin(prov, [10, 0, 2, 100], 7);
    assert_eq!(w.call(prov, nr::CONNECT, &[ps, pto, 16]), -ENETUNREACH, "the provider is not its own client");
    let ro = w.start("/bin/prog", &["ro"], Rights::READ);
    let rs = w.call(ro, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    let rto = w.p_sin(ro, [10, 0, 2, 100], 7);
    assert_eq!(w.call(ro, nr::CONNECT, &[rs, rto, 16]), -EACCES, "Net READ only");
    let ru = w.call(ro, nr::SOCKET, &[AF_INET, SOCK_DGRAM, 0]) as u64;
    let rq = w.p_sin(ro, [10, 0, 2, 3], 53);
    assert_eq!(w.call(ro, nr::SENDTO, &[ru, rq, 0, 0, rq, 16]), -EACCES);
    // ... while its loopback works.
    let rl = w.call(ro, nr::SOCKET, &[AF_INET, SOCK_DGRAM, 0]) as u64;
    let rla = w.p_sin(ro, [127, 0, 0, 1], 0);
    assert_eq!(w.call(ro, nr::BIND, &[rl, rla, 16]), 0);
    let cfg = w.l.config();
    w.l.set_net(None, cfg.netpolicy);
    let none = w.start("/bin/prog", &["none"], rw());
    let ns = w.call(none, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    let nto = w.p_sin(none, [10, 0, 2, 100], 7);
    assert_eq!(w.call(none, nr::CONNECT, &[ns, nto, 16]), -EACCES, "no Net capability");
    w.l.set_net(cfg.net, cfg.netpolicy);
    // Bad command buffers.
    let half = w.scratch(prov, PAGE);
    assert_eq!(w.call(prov, nr::WRITE, &[pfd, half, 16]), -EINVAL);
    for p in [prov, c, ro, none] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}
