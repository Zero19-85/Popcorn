//! `AF_INET` loopback: TCP and UDP between processes, ephemeral ports,
//! non-blocking `connect`, readiness and the refusals.

use super::*;

const PAGE: u64 = 4096;
const AF_INET: u64 = 2;
const AF_INET6: u64 = 10;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOL_SOCKET: u64 = 1;
const SO_REUSEADDR: u64 = 2;
const SO_ERROR: u64 = 4;
const SO_PROTOCOL: u64 = 38;
const SO_DOMAIN: u64 = 39;
const IPPROTO_TCP: u64 = 6;
const TCP_NODELAY: u64 = 1;
const POLLIN: u16 = 1;
const POLLOUT: u16 = 4;
const POLLERR: u16 = 8;
const POLLHUP: u16 = 0x10;
const EINPROGRESS: i64 = crate::errno::EINPROGRESS;

fn sin(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b[..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip);
    b
}

impl World {
    /// A `sockaddr_in` in fresh memory.
    fn sin_at(&mut self, tid: Id, ip: [u8; 4], port: u16) -> u64 {
        let a = self.scratch(tid, PAGE);
        self.poke(tid, a, &sin(ip, port));
        a
    }

    /// `getsockname` / `getpeername`: (address, port).
    fn name_of(&mut self, tid: Id, fd: u64, peer: bool) -> ([u8; 4], u16) {
        let buf = self.scratch(tid, PAGE);
        self.poke(tid, buf + 64, &64u32.to_le_bytes());
        let n = if peer { nr::GETPEERNAME } else { nr::GETSOCKNAME };
        assert_eq!(self.call(tid, n, &[fd, buf, buf + 64]), 0);
        let b = self.peek(tid, buf, 16);
        assert_eq!(g32(&self.peek(tid, buf + 64, 4), 0), 16);
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), AF_INET as u16);
        ([b[4], b[5], b[6], b[7]], u16::from_be_bytes([b[2], b[3]]))
    }

    fn sockopt(&mut self, tid: Id, fd: u64, level: u64, name: u64) -> i64 {
        let buf = self.scratch(tid, PAGE);
        self.poke(tid, buf + 8, &4u32.to_le_bytes());
        let r = self.call(tid, nr::GETSOCKOPT, &[fd, level, name, buf, buf + 8]);
        if r < 0 { r } else { i64::from(g32(&self.peek(tid, buf, 4), 0)) }
    }

    /// `poll` of one descriptor, no wait: its revents.
    fn revents(&mut self, tid: Id, fd: u64, events: u16) -> u16 {
        let p = self.scratch(tid, PAGE);
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&(fd as i32).to_le_bytes());
        b[4..6].copy_from_slice(&events.to_le_bytes());
        self.poke(tid, p, &b);
        assert!(self.call(tid, nr::POLL, &[p, 1, 0]) >= 0);
        let r = self.peek(tid, p + 6, 2);
        u16::from_le_bytes([r[0], r[1]])
    }
}

#[test]
fn loopback_tcp_echo_between_processes_with_an_ephemeral_port() {
    let mut w = world();
    let srv = w.start("/bin/prog", &["server"], rw());
    let cli = w.start("/bin/prog", &["client"], rw());
    // The sign-in shape: bind 127.0.0.1 port 0, listen(512).
    let l = w.call(srv, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    let any = w.sin_at(srv, [127, 0, 0, 1], 0);
    assert_eq!(w.call(srv, nr::BIND, &[l, any, 16]), 0);
    let (ip, port) = w.name_of(srv, l, false);
    assert_eq!(ip, [127, 0, 0, 1]);
    assert!((32768..=60999).contains(&port), "ephemeral: {port}");
    assert_eq!(w.call(srv, nr::LISTEN, &[l, 512]), 0);
    // A blocking accept waits for the client.
    assert_eq!(w.sys(srv, nr::ACCEPT4, &[l, 0, 0, 0]), Out::Blocked(None));
    let c = w.call(cli, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    let to = w.sin_at(cli, [127, 0, 0, 1], port);
    assert_eq!(w.call(cli, nr::CONNECT, &[c, to, 16]), 0);
    assert!(w.take_woken(srv));
    let Out::Val(conn) = w.resume(srv) else { panic!("accept did not finish") };
    let conn = conn as u64;
    let (cip, cport) = w.name_of(cli, c, false);
    assert_eq!(cip, [127, 0, 0, 1], "a client speaks as 127.0.0.1");
    assert_eq!(w.name_of(srv, conn, true), (cip, cport), "the server sees the client's address");
    assert_eq!(w.name_of(cli, c, true), ([127, 0, 0, 1], port));
    assert_eq!(w.name_of(srv, conn, false), ([127, 0, 0, 1], port), "the connection shares the port");
    // Echo, both ways, then end of file.
    assert_eq!(w.write_str(cli as Id, c as i64, b"GET /callback?code=1"), 20);
    let buf = w.scratch(srv, PAGE);
    assert_eq!(w.call(srv, nr::READ, &[conn, buf, 64]), 20);
    let got = w.peek(srv, buf, 20);
    w.poke(srv, buf, &got);
    assert_eq!(w.call(srv, nr::WRITE, &[conn, buf, 20]), 20);
    let back = w.scratch(cli, PAGE);
    assert_eq!(w.call(cli, nr::RECVFROM, &[c, back, 64, 0, 0, 0]), 20);
    assert_eq!(w.peek(cli, back, 20), b"GET /callback?code=1");
    assert_eq!(w.call(cli, nr::SHUTDOWN, &[c, 1]), 0);
    assert_eq!(w.call(srv, nr::READ, &[conn, buf, 64]), 0, "end of file");
    // The port is the listener's: a second bind is refused until it closes.
    let again = w.call(cli, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    let same = w.sin_at(cli, [0, 0, 0, 0], port);
    assert_eq!(w.call(cli, nr::BIND, &[again, same, 16]), -EADDRINUSE);
    for fd in [conn, l] {
        assert_eq!(w.call(srv, nr::CLOSE, &[fd]), 0);
    }
    assert_eq!(w.call(cli, nr::BIND, &[again, same, 16]), 0, "free again at once (no TIME_WAIT)");
    assert_eq!(w.call(cli, nr::CONNECT, &[c, to, 16]), -EISCONN);
    for (p, fd) in [(cli, again), (cli, c)] {
        assert_eq!(w.call(p, nr::CLOSE, &[fd]), 0);
    }
    for p in [srv, cli] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}

#[test]
fn nonblocking_connect_answers_einprogress_then_so_error() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let l = w.call(pid, nr::SOCKET, &[AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0]) as u64;
    // listen on an unbound socket binds an ephemeral port on any address.
    assert_eq!(w.call(pid, nr::LISTEN, &[l, 8]), 0);
    let (ip, port) = w.name_of(pid, l, false);
    assert_eq!(ip, [0, 0, 0, 0]);
    assert_eq!(w.revents(pid, l, POLLIN), 0, "nothing pending");
    assert_eq!(w.call(pid, nr::ACCEPT4, &[l, 0, 0, 0]), -EAGAIN);
    // Connected: EINPROGRESS, writable, SO_ERROR 0, a second connect 0, then EISCONN.
    let c = w.call(pid, nr::SOCKET, &[AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0]) as u64;
    let to = w.sin_at(pid, [0, 0, 0, 0], port);
    assert_eq!(w.call(pid, nr::CONNECT, &[c, to, 16]), -EINPROGRESS);
    assert_eq!(w.revents(pid, l, POLLIN), POLLIN, "the listener has a connection");
    assert_eq!(w.revents(pid, c, POLLOUT), POLLOUT);
    assert_eq!(w.sockopt(pid, c, SOL_SOCKET, SO_ERROR), 0);
    assert_eq!(w.call(pid, nr::CONNECT, &[c, to, 16]), 0);
    assert_eq!(w.call(pid, nr::CONNECT, &[c, to, 16]), -EISCONN);
    let conn = w.call(pid, nr::ACCEPT4, &[l, 0, 0, 0]);
    assert!(conn > 0);
    // Refused: EINPROGRESS, POLLERR until SO_ERROR is read.
    let r = w.call(pid, nr::SOCKET, &[AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0]) as u64;
    let closed = w.sin_at(pid, [127, 0, 0, 1], 9);
    assert_eq!(w.call(pid, nr::CONNECT, &[r, closed, 16]), -EINPROGRESS);
    assert_eq!(w.revents(pid, r, POLLOUT), POLLOUT | POLLERR | POLLHUP);
    assert_eq!(w.sockopt(pid, r, SOL_SOCKET, SO_ERROR), ECONNREFUSED);
    assert_eq!(w.sockopt(pid, r, SOL_SOCKET, SO_ERROR), 0, "read once");
    assert_eq!(w.revents(pid, r, POLLOUT), POLLOUT | POLLHUP);
    // A blocking caller is refused at once.
    let b = w.call(pid, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    assert_eq!(w.call(pid, nr::CONNECT, &[b, closed, 16]), -ECONNREFUSED);
    // The outcome once: SO_ERROR took it, so (as on Linux) ECONNABORTED;
    // a new attempt's second connect reports the refusal itself.
    assert_eq!(w.call(pid, nr::CONNECT, &[r, closed, 16]), -crate::errno::ECONNABORTED);
    assert_eq!(w.call(pid, nr::CONNECT, &[r, closed, 16]), -EINPROGRESS);
    assert_eq!(w.call(pid, nr::CONNECT, &[r, closed, 16]), -ECONNREFUSED);
    for fd in [conn as u64, c, l, r, b] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn loopback_udp_datagrams_carry_their_source() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let a = w.call(pid, nr::SOCKET, &[AF_INET, SOCK_DGRAM, 0]) as u64;
    let b = w.call(pid, nr::SOCKET, &[AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 17]) as u64;
    let at = w.sin_at(pid, [127, 0, 0, 1], 5353);
    assert_eq!(w.call(pid, nr::BIND, &[b, at, 16]), 0);
    let data = w.scratch(pid, PAGE);
    w.poke(pid, data, b"query");
    // An unbound sender gets an ephemeral port.
    assert_eq!(w.call(pid, nr::SENDTO, &[a, data, 5, 0, at, 16]), 5);
    let (_, aport) = w.name_of(pid, a, false);
    assert!((32768..=60999).contains(&aport));
    let buf = w.scratch(pid, PAGE);
    let from = buf + 1024;
    w.poke(pid, buf + 2048, &16u32.to_le_bytes());
    assert_eq!(w.call(pid, nr::RECVFROM, &[b, buf, 2, crate::unix::msg::TRUNC, from, buf + 2048]), 5, "MSG_TRUNC");
    assert_eq!(w.peek(pid, from, 16), sin([127, 0, 0, 1], aport));
    assert_eq!(w.call(pid, nr::RECVFROM, &[b, buf, 64, 0, 0, 0]), -EAGAIN, "the datagram is gone");
    // A datagram to a port nobody bound is dropped; a connected sender hears
    // of it on its next call.
    let nobody = w.sin_at(pid, [127, 0, 0, 1], 9999);
    assert_eq!(w.call(pid, nr::SENDTO, &[a, data, 5, 0, nobody, 16]), 5);
    assert_eq!(w.call(pid, nr::CONNECT, &[a, nobody, 16]), 0);
    assert_eq!(w.call(pid, nr::SENDTO, &[a, data, 5, 0, 0, 0]), 5);
    assert_eq!(w.call(pid, nr::SENDTO, &[a, data, 5, 0, 0, 0]), -ECONNREFUSED);
    assert_eq!(w.name_of(pid, a, true), ([127, 0, 0, 1], 9999));
    // AF_UNSPEC dissolves the association.
    let unspec = w.scratch(pid, PAGE);
    assert_eq!(w.call(pid, nr::CONNECT, &[a, unspec, 16]), 0);
    assert_eq!(w.call(pid, nr::SENDTO, &[a, data, 5, 0, 0, 0]), -EDESTADDRREQ);
    // b connected to someone else takes nothing from a.
    assert_eq!(w.call(pid, nr::CONNECT, &[b, nobody, 16]), 0);
    assert_eq!(w.call(pid, nr::SENDTO, &[a, data, 5, 0, at, 16]), 5);
    assert_eq!(w.call(pid, nr::RECVFROM, &[b, buf, 64, 0, 0, 0]), -EAGAIN);
    // Too large, no descriptors, port 0.
    let big = w.scratch(pid, 16 * PAGE);
    assert_eq!(w.call(pid, nr::SENDTO, &[a, big, 65508, 0, at, 16]), -EMSGSIZE);
    let zero = w.sin_at(pid, [127, 0, 0, 1], 0);
    assert_eq!(w.call(pid, nr::SENDTO, &[a, data, 5, 0, zero, 16]), -EINVAL);
    for fd in [a, b] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn inet_refusals_and_options() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.call(pid, nr::SOCKET, &[AF_INET6, SOCK_DGRAM, 0]), -EAFNOSUPPORT, "musl's IPv6 probe");
    assert_eq!(w.call(pid, nr::SOCKET, &[AF_INET, 3, 0]), -ESOCKTNOSUPPORT, "no raw sockets");
    assert_eq!(w.call(pid, nr::SOCKET, &[AF_INET, SOCK_STREAM, 17]), -EPROTONOSUPPORT);
    assert_eq!(w.call(pid, nr::SOCKET, &[AF_INET, SOCK_DGRAM, 1]), -EACCES, "ping sockets");
    let sv = w.scratch(pid, PAGE);
    assert_eq!(w.call(pid, nr::SOCKETPAIR, &[AF_INET, SOCK_STREAM, 0, sv]), -EOPNOTSUPP);
    let t = w.call(pid, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    let u = w.call(pid, nr::SOCKET, &[AF_INET, SOCK_DGRAM, 0]) as u64;
    // Everything outside 127.0.0.0/8 is another network: no provider here.
    let far = w.sin_at(pid, [10, 0, 2, 2], 443);
    assert_eq!(w.call(pid, nr::BIND, &[t, far, 16]), -EADDRNOTAVAIL);
    assert_eq!(w.call(pid, nr::CONNECT, &[t, far, 16]), -ENETUNREACH);
    let dns = w.sin_at(pid, [8, 8, 8, 8], 53);
    let data = w.scratch(pid, PAGE);
    assert_eq!(w.call(pid, nr::SENDTO, &[u, data, 4, 0, dns, 16]), -ENETUNREACH);
    assert_eq!(w.call(pid, nr::CONNECT, &[u, dns, 16]), -ENETUNREACH);
    // Short and foreign addresses.
    assert_eq!(w.call(pid, nr::BIND, &[t, far, 8]), -EINVAL);
    let un = w.scratch(pid, PAGE);
    w.poke(pid, un, &1u16.to_le_bytes());
    assert_eq!(w.call(pid, nr::BIND, &[t, un, 16]), -EAFNOSUPPORT);
    // Options: kept and reported.
    let one = w.scratch(pid, PAGE);
    w.poke(pid, one, &1u32.to_le_bytes());
    assert_eq!(w.call(pid, nr::SETSOCKOPT, &[t, SOL_SOCKET, SO_REUSEADDR, one, 4]), 0);
    assert_eq!(w.call(pid, nr::SETSOCKOPT, &[t, IPPROTO_TCP, TCP_NODELAY, one, 4]), 0);
    assert_eq!(w.call(pid, nr::SETSOCKOPT, &[t, SOL_SOCKET, 9, one, 4]), 0, "SO_KEEPALIVE");
    assert_eq!(w.sockopt(pid, t, SOL_SOCKET, SO_REUSEADDR), 1);
    assert_eq!(w.sockopt(pid, t, IPPROTO_TCP, TCP_NODELAY), 1);
    assert_eq!(w.sockopt(pid, t, SOL_SOCKET, SO_DOMAIN), AF_INET as i64);
    assert_eq!(w.sockopt(pid, t, SOL_SOCKET, SO_PROTOCOL), 6);
    assert_eq!(w.sockopt(pid, u, SOL_SOCKET, SO_PROTOCOL), 17);
    assert_eq!(w.call(pid, nr::SETSOCKOPT, &[u, IPPROTO_TCP, TCP_NODELAY, one, 4]), -EOPNOTSUPP);
    assert_eq!(w.call(pid, nr::SETSOCKOPT, &[t, SOL_SOCKET, SO_REUSEADDR, one, 2]), -EINVAL);
    // SCM_RIGHTS over TCP.
    let l = w.call(pid, nr::SOCKET, &[AF_INET, SOCK_STREAM, 0]) as u64;
    assert_eq!(w.call(pid, nr::LISTEN, &[l, 1]), 0);
    let (_, port) = w.name_of(pid, l, false);
    let to = w.sin_at(pid, [127, 0, 0, 1], port);
    assert_eq!(w.call(pid, nr::CONNECT, &[t, to, 16]), 0);
    // msghdr: one iovec, a control buffer with SCM_RIGHTS for fd 0.
    let m = w.scratch(pid, PAGE);
    let mut h = [0u8; 56];
    p64(&mut h, 16, m + 256);
    p64(&mut h, 24, 1);
    p64(&mut h, 32, m + 512);
    p64(&mut h, 40, 24);
    w.poke(pid, m, &h);
    w.poke(pid, m + 256, &[data.to_le_bytes(), 1u64.to_le_bytes()].concat());
    w.poke(
        pid,
        m + 512,
        &[20u64.to_le_bytes().as_slice(), &1i32.to_le_bytes(), &1i32.to_le_bytes(), &0i32.to_le_bytes()].concat(),
    );
    assert_eq!(w.call(pid, nr::SENDMSG, &[t, m, 0]), -EINVAL);
    for fd in [t, u, l] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
