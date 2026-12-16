//! `nt-test inet`: `AF_INET` loopback from Ring 3, as an unmodified program
//! uses it (std's `TcpListener` / `TcpStream` / `UdpSocket`, musl's resolver):
//!
//! * a TCP echo with a child process (`nt-test inet-peer PORT`) on an
//!   ephemeral `127.0.0.1` port that `getsockname` reports, the accept
//!   woken through `epoll`;
//! * a non-blocking `connect`: `EINPROGRESS`, writable, `SO_ERROR` 0; to a
//!   closed port `EINPROGRESS` then `SO_ERROR` `ECONNREFUSED`, and a
//!   blocking one refused at once;
//! * UDP datagrams with `sendmmsg` / `recvmmsg` and their source address;
//! * `localhost` resolved through `/etc/hosts`;
//! * without a network provider: `ENETUNREACH` for any other address, and no
//!   IPv6 (`EAFNOSUPPORT`).

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::Command;

use crate::R;
use crate::sys;

const EINPROGRESS: i32 = 115;
const ECONNREFUSED: i32 = 111;
const ENETUNREACH: i32 = 101;
const EAFNOSUPPORT: i32 = 97;
const EPOLLIN: u32 = 1;
const EPOLLOUT: u32 = 4;
const SOCK_STREAM: u64 = 1;
const SOCK_NONBLOCK: u64 = 0o4000;
const LOCALHOST: Ipv4Addr = Ipv4Addr::LOCALHOST;

fn fail<E: std::fmt::Debug>(what: &str) -> impl Fn(E) {
    move |e| println!("nt-test: FAIL {what}: {e:?}")
}

pub fn run() -> R {
    echo()?;
    nonblocking()?;
    udp()?;
    refusals()?;
    println!(
        "nt-test: inet: TCP echo with a child on an ephemeral 127.0.0.1 port (epoll), non-blocking connect EINPROGRESS + SO_ERROR, ECONNREFUSED, UDP sendmmsg/recvmmsg with sources, localhost from /etc/hosts, ENETUNREACH without a provider, no IPv6"
    );
    Ok(())
}

/// The child of the echo test: connect, say hello, expect it back in
/// capitals, close.
pub fn peer(port: &str) -> R {
    let port: u16 = port.parse().map_err(fail("port"))?;
    let mut s = TcpStream::connect((LOCALHOST, port)).map_err(fail("connect"))?;
    s.set_nodelay(true).map_err(fail("TCP_NODELAY"))?;
    s.write_all(b"hello over loopback\n").map_err(fail("write"))?;
    let mut line = String::new();
    BufReader::new(&s).read_line(&mut line).map_err(fail("read"))?;
    check!(line == "HELLO OVER LOOPBACK\n", "echo: {line:?}");
    s.shutdown(std::net::Shutdown::Write).map_err(fail("shutdown"))?;
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).map_err(fail("read to end"))?;
    check!(rest.is_empty(), "end of file: {rest:?}");
    Ok(())
}

fn echo() -> R {
    let l = TcpListener::bind((LOCALHOST, 0)).map_err(fail("bind 127.0.0.1:0"))?;
    let port = l.local_addr().map_err(fail("getsockname"))?.port();
    check!((32768..=60999).contains(&port), "ephemeral port {port}");
    l.set_nonblocking(true).map_err(fail("O_NONBLOCK"))?;
    let ep = sys::epoll_create().map_err(fail("epoll_create1"))?;
    sys::epoll_add(&ep, &l, EPOLLIN, 7).map_err(fail("epoll_ctl"))?;
    let mut child =
        Command::new("/bin/nt-test").args(["inet-peer", &port.to_string()]).spawn().map_err(fail("spawn"))?;
    let ready = sys::epoll_pwait2(&ep, 4, Some((10, 0))).map_err(fail("epoll_pwait2"))?;
    check!(ready == [(EPOLLIN, 7)], "the listener's readiness: {ready:?}");
    let (s, from) = l.accept().map_err(fail("accept"))?;
    check!(from.ip() == LOCALHOST && from != l.local_addr().map_err(fail("name"))?, "the client's address {from}");
    check!(s.peer_addr().ok() == Some(from), "getpeername");
    check!(s.local_addr().ok() == Some(SocketAddr::from((LOCALHOST, port))), "the connection shares the port");
    s.set_nonblocking(false).map_err(fail("blocking"))?;
    let mut line = String::new();
    let mut r = BufReader::new(&s);
    r.read_line(&mut line).map_err(fail("read"))?;
    check!(line == "hello over loopback\n", "received {line:?}");
    (&s).write_all(line.to_uppercase().as_bytes()).map_err(fail("write"))?;
    let mut rest = Vec::new();
    r.read_to_end(&mut rest).map_err(fail("read to end"))?;
    check!(rest.is_empty(), "the client shut its side");
    // Closing ends the child's wait for end of file.
    drop(r);
    drop(s);
    let st = child.wait().map_err(fail("wait"))?;
    check!(st.success(), "inet-peer: {st}");
    Ok(())
}

fn nonblocking() -> R {
    let l = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(fail("bind 0.0.0.0:0"))?;
    let port = l.local_addr().map_err(fail("getsockname"))?.port();
    let c = sys::inet_socket(SOCK_STREAM | SOCK_NONBLOCK).map_err(fail("socket"))?;
    check!(sys::connect_in(&c, [127, 0, 0, 1], port) == Err(EINPROGRESS), "non-blocking connect");
    let ep = sys::epoll_create().map_err(fail("epoll_create1"))?;
    sys::epoll_add(&ep, &c, EPOLLOUT, 1).map_err(fail("epoll_ctl"))?;
    let ready = sys::epoll_pwait2(&ep, 4, Some((10, 0))).map_err(fail("epoll_pwait2"))?;
    check!(ready == [(EPOLLOUT, 1)], "writable once connected: {ready:?}");
    check!(sys::so_error(&c) == Ok(0), "SO_ERROR after a connection");
    let (_s, _) = l.accept().map_err(fail("accept"))?;
    // A port nobody listens on (just freed: no TIME_WAIT).
    let gone = TcpListener::bind((LOCALHOST, 0)).map_err(fail("bind"))?;
    let closed = gone.local_addr().map_err(fail("name"))?.port();
    drop(gone);
    let r = sys::inet_socket(SOCK_STREAM | SOCK_NONBLOCK).map_err(fail("socket"))?;
    check!(sys::connect_in(&r, [127, 0, 0, 1], closed) == Err(EINPROGRESS), "non-blocking connect to {closed}");
    check!(sys::so_error(&r) == Ok(ECONNREFUSED), "SO_ERROR after a refusal");
    let e = TcpStream::connect((LOCALHOST, closed)).map(drop);
    check!(e.as_ref().map_err(std::io::Error::kind) == Err(ErrorKind::ConnectionRefused), "blocking: {e:?}");
    Ok(())
}

fn udp() -> R {
    let a = UdpSocket::bind((LOCALHOST, 0)).map_err(fail("bind a"))?;
    let b = UdpSocket::bind((LOCALHOST, 0)).map_err(fail("bind b"))?;
    let (aa, ba) = (a.local_addr().map_err(fail("a"))?, b.local_addr().map_err(fail("b"))?);
    a.connect(ba).map_err(fail("connect"))?;
    check!(sys::sendmmsg(&a, &[b"one", b"two", b"three"], 0) == Ok(vec![3, 3, 5]), "sendmmsg");
    let mut bufs = vec![vec![0u8; 16]; 2];
    check!(sys::recvmmsg(&b, &mut bufs, 0, None) == Ok(vec![3, 3]), "recvmmsg");
    check!(&bufs[0][..3] == b"one" && &bufs[1][..3] == b"two", "payloads");
    let mut buf = [0u8; 16];
    let (n, from) = b.recv_from(&mut buf).map_err(fail("recv_from"))?;
    check!(&buf[..n] == b"three" && from == aa, "the third from {from}");
    b.send_to(b"back", aa).map_err(fail("send_to"))?;
    let n = a.recv(&mut buf).map_err(fail("recv"))?;
    check!(&buf[..n] == b"back", "the answer");
    // musl's resolver reads /etc/hosts.
    let addrs: Vec<SocketAddr> = ("localhost", 80).to_socket_addrs().map_err(fail("localhost"))?.collect();
    check!(addrs.contains(&SocketAddr::from((LOCALHOST, 80))), "localhost: {addrs:?}");
    Ok(())
}

fn refusals() -> R {
    let e = TcpStream::connect(("10.0.2.2", 443)).map(drop);
    check!(e.as_ref().map_err(std::io::Error::raw_os_error) == Err(Some(ENETUNREACH)), "10.0.2.2:443: {e:?}");
    let u = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(fail("bind"))?;
    let e = u.send_to(b"q", ("8.8.8.8", 53)).map(drop);
    check!(e.as_ref().map_err(std::io::Error::raw_os_error) == Err(Some(ENETUNREACH)), "8.8.8.8:53: {e:?}");
    let e = UdpSocket::bind("[::1]:0").map(drop);
    check!(e.as_ref().map_err(std::io::Error::raw_os_error) == Err(Some(EAFNOSUPPORT)), "IPv6: {e:?}");
    Ok(())
}
