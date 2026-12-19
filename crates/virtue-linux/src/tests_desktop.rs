//! Phase 6.3 personality tests: dynamic programs, `AF_UNIX` with
//! `SCM_RIGHTS`, memfd and `MAP_SHARED` files, `rename`, DRM page flips and
//! vblanks, evdev and the terminal, `reboot` and Ring-3 mesh lanes.

use super::*;

const AF_UNIX: u64 = 1;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOCK_CLOEXEC: u64 = 0o2000000;
const MSG_TRUNC: u64 = 0x20;
const MSG_CTRUNC: u32 = 0x8;
const PROT_RW: u64 = 3;
const O_NONBLOCK: u64 = 0o4000;

fn i32s(b: &[u8]) -> Vec<i32> {
    b.as_chunks::<4>().0.iter().map(|c| i32::from_le_bytes(*c)).collect()
}

/// `struct sockaddr_un` for `path` (a leading NUL: abstract), and its length.
fn sun(path: &[u8]) -> Vec<u8> {
    let mut b = (AF_UNIX as u16).to_le_bytes().to_vec();
    b.extend_from_slice(path);
    if path.first() != Some(&0) {
        b.push(0);
    }
    b
}

impl World {
    pub(super) fn socketpair(&mut self, tid: Id, ty: u64) -> (u64, u64) {
        let sv = self.scratch(tid, 4096);
        assert_eq!(self.call(tid, nr::SOCKETPAIR, &[AF_UNIX, ty, 0, sv]), 0);
        let fds = i32s(&self.peek(tid, sv, 8));
        (fds[0] as u64, fds[1] as u64)
    }

    /// A `sockaddr_un` in fresh memory: (address, length).
    fn addr(&mut self, tid: Id, path: &[u8]) -> (u64, u64) {
        let b = sun(path);
        let a = self.scratch(tid, 4096);
        self.poke(tid, a, &b);
        (a, b.len() as u64)
    }

    /// A `struct msghdr` with one buffer `(base, len)` and a control buffer
    /// of `ctl_len` bytes holding `rights` (an `SCM_RIGHTS` message if any).
    pub(super) fn msghdr(&mut self, tid: Id, base: u64, len: u64, rights: &[i32], ctl_len: u64) -> (u64, u64) {
        let m = self.scratch(tid, 4096);
        let iov = m + 256;
        let ctl = m + 512;
        let mut h = [0u8; 56];
        p64(&mut h, 16, iov);
        p64(&mut h, 24, 1);
        if ctl_len > 0 {
            p64(&mut h, 32, ctl);
            p64(&mut h, 40, ctl_len);
        }
        self.poke(tid, m, &h);
        let mut v = [0u8; 16];
        p64(&mut v, 0, base);
        p64(&mut v, 8, len);
        self.poke(tid, iov, &v);
        if !rights.is_empty() {
            let mut c = Vec::new();
            c.extend_from_slice(&(16 + 4 * rights.len() as u64).to_le_bytes());
            c.extend_from_slice(&1i32.to_le_bytes());
            c.extend_from_slice(&1i32.to_le_bytes());
            for fd in rights {
                c.extend_from_slice(&fd.to_le_bytes());
            }
            self.poke(tid, ctl, &c);
        }
        (m, ctl)
    }

    /// A program image written to the volume.
    fn install(&mut self, path: &str, data: &[u8]) {
        let (me, root) = (self.me, self.l.config().vol.unwrap());
        let TestHost { vol, reg, .. } = &mut self.h;
        if let Some((dir, _)) = crate::vfs::split(path) {
            let _ = vol.as_mut().unwrap().mkdir(reg, me, root, dir);
        }
        put_file(vol.as_mut().unwrap(), reg, me, root, path, data);
        vol.as_mut().unwrap().sync(reg, me, root).unwrap();
    }

    fn auxv(&mut self, pid: Id) -> BTreeMap<u64, u64> {
        let sp = self.ctx[&pid].regs.rsp;
        let argc = self.u64_at(pid, sp);
        let mut p = sp + 8 * (argc + 2);
        while self.u64_at(pid, p) != 0 {
            p += 8;
        }
        p += 8;
        let mut aux = BTreeMap::new();
        loop {
            let (k, v) = (self.u64_at(pid, p), self.u64_at(pid, p + 8));
            if k == at::NULL {
                return aux;
            }
            aux.insert(k, v);
            p += 16;
        }
    }
}

#[test]
fn dynamic_pie_programs_start_in_their_interpreter() {
    use crate::elf::{DYN_BASE, INTERP_BASE, build, build_dynamic};
    let mut w = world();
    // The "interpreter": a position-independent image entered at 0x100.
    let ld = build(3, 0x100, &[(1, 5, 0, 0, 0x400, 0x400), (1, 6, 0x1000, 0x1000, 0x10, 0x2000)]);
    w.install("/lib/ld-test.so.1", &ld);
    // A PIE that names it, entry 0x1000.
    let pie = build_dynamic(
        3,
        0x1000,
        &[(1, 4, 0, 0, 0x300, 0x300), (1, 5, 0x1000, 0x1000, 0x200, 0x200), (1, 6, 0x2000, 0x2000, 0x10, 0x1000)],
        "/lib/ld-test.so.1",
        0x200,
    );
    w.install("/bin/pie", &pie);
    let pid = w.start("/bin/pie", &["pie"], rw());
    assert_eq!(w.ctx[&pid].regs.rip, INTERP_BASE + 0x100, "the interpreter runs first");
    // Both images are small: their read-only pages are in at exec, from the
    // bytes measured (the interpreter's text, the program's headers + text).
    let m = w.l.mm(pid).unwrap();
    assert_eq!((m.clean_pages(), m.unfilled_pages()), (3, 0));
    assert_eq!((w.l.stats().prefilled_pages, w.l.stats().file_fills), (3, 0));
    let aux = w.auxv(pid);
    assert_eq!(aux[&at::BASE], INTERP_BASE, "AT_BASE: where the interpreter is");
    assert_eq!(aux[&at::ENTRY], DYN_BASE + 0x1000, "AT_ENTRY: the program's own entry");
    assert_eq!(aux[&at::PHDR], DYN_BASE + 64);
    assert_eq!((aux[&at::PHENT], aux[&at::PHNUM]), (56, 4));
    assert_eq!(aux[&at::PAGESZ], 4096);
    assert!(w.peek(pid, aux[&at::RANDOM], 16).iter().any(|&b| b != 0));
    let maps = String::from_utf8(w.slurp(pid, "/proc/self/maps")).unwrap();
    assert!(maps.contains("7f0000000000-7f0000001000 r-xp"), "{maps}");
    assert!(maps.contains("555555551000-555555552000 r-xp"), "{maps}");
    assert!(!maps.contains("wx"), "W^X holds for both images: {maps}");
    // The interpreter's data page is writable, its text never.
    assert_eq!(w.call(pid, nr::MPROTECT, &[INTERP_BASE, 4096, 7]), -EACCES);
    w.exit(pid, 0);
    w.l.reap(pid);
    // A program whose interpreter is missing does not start.
    let gone = build_dynamic(3, 0x100, &[(1, 5, 0, 0, 0x300, 0x300)], "/lib/missing.so", 0x200);
    w.install("/bin/orphan", &gone);
    assert_eq!(w.l.spawn_now(&mut w.h, "/bin/orphan", &["orphan"], &[], rw()), Err(ENOENT));
    w.pump();
    w.assert_no_leaks();
}

#[test]
fn socketpairs_pass_descriptors_and_memfd_pages_between_processes() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let (a, b) = w.socketpair(pid, SOCK_STREAM | SOCK_CLOEXEC);
    assert_eq!(w.write_str(pid, a as i64, b"hello"), 5);
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::READ, &[b, buf, 64]), 5);
    assert_eq!(w.peek(pid, buf, 5), b"hello");
    // A Wayland-style shared-memory pool.
    let name = w.cstr(pid, "wl_shm");
    let m = w.call(pid, nr::MEMFD_CREATE, &[name, 3]) as u64;
    assert_eq!(w.call(pid, nr::FTRUNCATE, &[m, 8192]), 0);
    let pool = w.call(pid, nr::MMAP, &[0, 8192, PROT_RW, MAP_SHARED, m, 0]) as u64;
    assert_eq!(w.call(pid, nr::MMAP, &[0, 8192, 7, MAP_SHARED, m, 0]), -EACCES, "never W+X");
    assert_eq!(w.call(pid, nr::MMAP, &[0, 8192, 5, MAP_SHARED, m, 0]), -EACCES, "never executable");
    w.poke(pid, pool, b"client pixels");
    let child = w.call(pid, nr::FORK, &[]) as Id;
    // Parent -> child: one byte and the memfd.
    w.poke(pid, buf, b"x");
    let (msg, _) = w.msghdr(pid, buf, 1, &[m as i32], 24);
    assert_eq!(w.call(pid, nr::SENDMSG, &[a, msg, 0]), 1);
    let cbuf = w.scratch(child, 4096);
    let (cmsg, cctl) = w.msghdr(child, cbuf, 64, &[], 24);
    assert_eq!(w.call(child, nr::RECVMSG, &[b, cmsg, 0x4000_0000]), 1);
    let ctl = w.peek(child, cctl, 20);
    assert_eq!((g64(&ctl, 0), g32(&ctl, 8), g32(&ctl, 12)), (20, 1, 1), "one SCM_RIGHTS message");
    let got = g32(&ctl, 16) as u64;
    assert_eq!(w.call(child, nr::FCNTL, &[got, 1]), 1, "MSG_CMSG_CLOEXEC");
    let theirs = w.call(child, nr::MMAP, &[0, 8192, PROT_RW, MAP_SHARED, got, 0]) as u64;
    assert_eq!(w.peek(child, theirs, 13), b"client pixels", "the same pages");
    w.poke(child, theirs + 4096, b"compositor");
    assert_eq!(w.peek(pid, pool + 4096, 10), b"compositor", "and back");
    // read() of the memfd sees the stores; write() lands in the mappings.
    assert_eq!(w.call(child, nr::PREAD64, &[got, cbuf, 13, 0]), 13);
    assert_eq!(w.peek(child, cbuf, 13), b"client pixels");
    w.poke(child, cbuf, b"PIX");
    assert_eq!(w.call(child, nr::PWRITE64, &[got, cbuf, 3, 7]), 3);
    assert_eq!(w.peek(pid, pool, 13), b"client PIXels");
    // A kernel copy straight out of a shared mapping (write from the pool).
    assert_eq!(w.call(pid, nr::WRITE, &[a, pool, 6]), 6);
    assert_eq!(w.call(child, nr::READ, &[b, cbuf, 64]), 6);
    assert_eq!(w.peek(child, cbuf, 6), b"client");
    // Seals: no write seal while writable mappings exist; shrink/grow seals hold.
    assert_eq!(w.call(pid, nr::FCNTL, &[m, 1033, 8]), -EBUSY);
    assert_eq!(w.call(pid, nr::FCNTL, &[m, 1033, 2 | 4]), 0);
    assert_eq!(w.call(pid, nr::FTRUNCATE, &[m, 100]), -EPERM);
    assert_eq!(w.call(pid, nr::FCNTL, &[m, 1034]), 6);
    let link = w.cstr(pid, &std::format!("/proc/self/fd/{m}"));
    let n = w.call(pid, nr::READLINK, &[link, buf, 64]);
    assert_eq!(w.peek(pid, buf, n as usize), b"/memfd:wl_shm (deleted)");
    // Two descriptors, room for one: the second is closed, MSG_CTRUNC.
    let (msg, _) = w.msghdr(pid, buf, 1, &[m as i32, 0], 24);
    assert_eq!(w.call(pid, nr::SENDMSG, &[a, msg, 0]), 1);
    let (cmsg, _) = w.msghdr(child, cbuf, 64, &[], 20);
    assert_eq!(w.call(child, nr::RECVMSG, &[b, cmsg, 0]), 1);
    assert_eq!(g32(&w.peek(child, cmsg + 48, 4), 0) & MSG_CTRUNC, MSG_CTRUNC);
    // The peer going away: end of file, then EPIPE for the writer.
    w.exit(child, 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[b]), 0);
    assert_eq!(w.write_str(pid, a as i64, b"anyone?"), -EPIPE);
    w.exit(pid, 0);
    w.l.reap(child);
    w.l.reap(pid);
    w.assert_no_leaks();
}

impl World {
    /// `sendmsg` of one byte on `sock` carrying `fds`.
    pub(super) fn send_fds(&mut self, pid: Id, sock: u64, fds: &[u64]) -> i64 {
        let buf = self.scratch(pid, 4096);
        self.poke(pid, buf, b"!");
        let fds: Vec<i32> = fds.iter().map(|&f| f as i32).collect();
        let (msg, _) = self.msghdr(pid, buf, 1, &fds, 16 + 4 * fds.len() as u64);
        self.call(pid, nr::SENDMSG, &[sock, msg, 0])
    }

    /// `recvmsg` of one message on `sock`: the descriptor it carried.
    pub(super) fn recv_fd(&mut self, pid: Id, sock: u64) -> u64 {
        let buf = self.scratch(pid, 4096);
        let (msg, ctl) = self.msghdr(pid, buf, 1, &[], 24);
        assert_eq!(self.call(pid, nr::RECVMSG, &[sock, msg, 0]), 1);
        let c = self.peek(pid, ctl, 20);
        assert_eq!((g64(&c, 0), g32(&c, 8), g32(&c, 12)), (20, 1, 1), "one descriptor");
        u64::from(g32(&c, 16))
    }

    /// The socket inode behind descriptor `fd` (`fstat`).
    fn sock_ino(&mut self, pid: Id, fd: u64) -> u64 {
        let st = self.scratch(pid, 4096);
        assert_eq!(self.call(pid, nr::FSTAT, &[fd, st]), 0);
        let b = self.peek(pid, st, 32);
        assert_eq!(g32(&b, 24) & 0o170000, 0o140000, "S_IFSOCK");
        g64(&b, 8)
    }
}

#[test]
fn unix_sockets_pass_over_scm_rights_without_cycles() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let (a, b) = w.socketpair(pid, SOCK_STREAM);
    // A connected socket travels and still talks to its peer.
    let (x, y) = w.socketpair(pid, SOCK_STREAM);
    let ino = w.sock_ino(pid, x);
    assert_eq!(w.send_fds(pid, a, &[x]), 1);
    assert_eq!(w.call(pid, nr::CLOSE, &[x]), 0, "only the queued reference keeps it");
    let x2 = w.recv_fd(pid, b);
    assert_eq!(w.sock_ino(pid, x2), ino, "the same socket");
    assert_eq!(w.write_str(pid, x2 as i64, b"through"), 7);
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::READ, &[y, buf, 64]), 7);
    assert_eq!(w.peek(pid, buf, 7), b"through");
    // A listener travels too (socket activation): the copy accepts.
    let l = w.call(pid, nr::SOCKET, &[AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0]) as u64;
    let (sa, sl) = w.addr(pid, b"/tmp/svc");
    assert_eq!(w.call(pid, nr::BIND, &[l, sa, sl]), 0);
    assert_eq!(w.call(pid, nr::LISTEN, &[l, 4]), 0);
    assert_eq!(w.send_fds(pid, a, &[l]), 1);
    let l2 = w.recv_fd(pid, b);
    let c = w.call(pid, nr::SOCKET, &[AF_UNIX, SOCK_STREAM, 0]) as u64;
    assert_eq!(w.call(pid, nr::CONNECT, &[c, sa, sl]), 0);
    let conn = w.call(pid, nr::ACCEPT4, &[l2, 0, 0, 0]);
    assert!(conn > 0, "accepted through the passed listener: {conn}");
    assert_eq!(w.call(pid, nr::CLOSE, &[conn as u64]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[c]), 0);
    let pool = w.cstr(pid, "pool");
    let m = w.call(pid, nr::MEMFD_CREATE, &[pool, 0]) as u64;

    // The cycle-free rule.
    // 1. Never into its own receive queue (`b` over `a` lands in `b`).
    assert_eq!(w.send_fds(pid, a, &[b]), -ETOOMANYREFS);
    // 2. Nothing socket-shaped into a socket that is in flight ...
    assert_eq!(w.send_fds(pid, a, &[x2]), 1, "x2 waits in b's queue");
    let (z, z2) = w.socketpair(pid, SOCK_STREAM);
    assert_eq!(w.send_fds(pid, y, &[z]), -ETOOMANYREFS, "y writes into x2's queue");
    assert_eq!(w.send_fds(pid, y, &[m]), 1, "other descriptions may still go there");
    // ... and back out of flight, it may hold one.
    let x3 = w.recv_fd(pid, b);
    assert_eq!(w.send_fds(pid, y, &[z]), 1, "x3 now holds z");
    // 3. A socket that holds one never goes into flight.
    assert_eq!(w.send_fds(pid, a, &[x3]), -ETOOMANYREFS);
    // 4. A listener whose waiting connection holds one never goes either.
    let c = w.call(pid, nr::SOCKET, &[AF_UNIX, SOCK_STREAM, 0]) as u64;
    assert_eq!(w.call(pid, nr::CONNECT, &[c, sa, sl]), 0);
    assert_eq!(w.send_fds(pid, c, &[z2]), 1, "into the unaccepted server end");
    assert_eq!(w.send_fds(pid, a, &[l2]), -ETOOMANYREFS);
    // 5. A waiting connection may not carry its own listener (the backlog
    //    would hold it in flight).
    let c2 = w.call(pid, nr::SOCKET, &[AF_UNIX, SOCK_STREAM, 0]) as u64;
    assert_eq!(w.call(pid, nr::CONNECT, &[c2, sa, sl]), 0);
    assert_eq!(w.send_fds(pid, c2, &[l2]), -ETOOMANYREFS);
    // Accepting and closing the first connection releases z2 ...
    let first = w.call(pid, nr::ACCEPT4, &[l2, 0, 0, 0]);
    assert!(first > 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[first as u64]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[c]), 0);
    // 6. ... so the listener may travel, and while it is in flight its
    //    waiting connection takes no socket (other descriptions it does).
    assert_eq!(w.send_fds(pid, a, &[l2]), 1);
    assert_eq!(w.send_fds(pid, c2, &[z2]), -ETOOMANYREFS);
    assert_eq!(w.send_fds(pid, c2, &[m]), 1);
    // Teardown with sockets, a listener and a memfd still in flight: every
    // queued reference goes with its holder, nothing is left.
    assert_eq!(w.call(pid, nr::UNLINK, &[sa + 2]), 0, "the path outlives the socket");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn named_stream_and_datagram_sockets_connect_processes() {
    let mut w = world();
    let srv = w.start("/bin/prog", &["server"], rw());
    let cli = w.start("/bin/prog", &["client"], rw());
    let s = w.call(srv, nr::SOCKET, &[AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0]) as u64;
    let (sa, sl) = w.addr(srv, b"/tmp/wayland-0");
    assert_eq!(w.call(srv, nr::BIND, &[s, sa, sl]), 0);
    assert_eq!(w.call(srv, nr::LISTEN, &[s, 4]), 0);
    let st = w.scratch(srv, 4096);
    assert_eq!(w.call(srv, nr::STAT, &[sa + 2, st]), 0);
    assert_eq!(g32(&w.peek(srv, st, 32), 24) & 0o170000, 0o140000, "S_IFSOCK");
    let s2 = w.call(srv, nr::SOCKET, &[AF_UNIX, SOCK_STREAM, 0]) as u64;
    assert_eq!(w.call(srv, nr::BIND, &[s2, sa, sl]), -EADDRINUSE);
    let buf = w.scratch(srv, 4096);
    assert_eq!(w.call(srv, nr::ACCEPT4, &[s, 0, 0, 0]), -EAGAIN, "nothing pending");
    // The client connects (it completes at once: the server end waits).
    let c = w.call(cli, nr::SOCKET, &[AF_UNIX, SOCK_STREAM, 0]) as u64;
    let (ca, cl) = w.addr(cli, b"/tmp/wayland-0");
    let (missing, ml) = w.addr(cli, b"/tmp/nobody");
    assert_eq!(w.call(cli, nr::CONNECT, &[c, missing, ml]), -ENOENT);
    assert_eq!(w.call(cli, nr::CONNECT, &[c, ca, cl]), 0);
    assert_eq!(w.call(cli, nr::CONNECT, &[c, ca, cl]), -EISCONN);
    let lenp = w.scratch(srv, 4096);
    w.poke(srv, lenp, &110u32.to_le_bytes());
    let conn = w.call(srv, nr::ACCEPT4, &[s, buf, lenp, SOCK_CLOEXEC]) as u64;
    assert!(conn as i64 > 0);
    // SO_PEERCRED names the client.
    let cred = w.scratch(srv, 4096);
    w.poke(srv, cred + 64, &12u32.to_le_bytes());
    assert_eq!(w.call(srv, nr::GETSOCKOPT, &[conn, 1, 17, cred, cred + 64]), 0);
    assert_eq!(g32(&w.peek(srv, cred, 4), 0), cli as u32);
    // A blocking read wakes when the client writes.
    assert_eq!(w.sys(srv, nr::READ, &[conn, buf, 64]), Out::Blocked(None));
    assert_eq!(w.write_str(cli, c as i64, b"wl_display.sync"), 15);
    assert!(w.take_woken(srv));
    assert_eq!(w.resume(srv), Out::Val(15));
    assert_eq!(w.peek(srv, buf, 15), b"wl_display.sync");
    // poll: the client's socket is writable, not readable.
    let pfd = w.scratch(cli, 4096);
    w.poke(cli, pfd, &[(c as i32).to_le_bytes(), [5, 0, 0, 0]].concat());
    assert_eq!(w.call(cli, nr::POLL, &[pfd, 1, 0]), 1);
    assert_eq!(w.peek(cli, pfd + 6, 2), [4, 0], "POLLOUT only");
    // The client hangs up: end of file, then EPIPE.
    assert_eq!(w.call(cli, nr::CLOSE, &[c]), 0);
    assert_eq!(w.call(srv, nr::READ, &[conn, buf, 64]), 0);
    assert_eq!(w.write_str(srv, conn as i64, b"bye"), -EPIPE);
    // Datagrams to an abstract name, truncated reads report the length.
    let d = w.call(srv, nr::SOCKET, &[AF_UNIX, SOCK_DGRAM, 0]) as u64;
    let (da, dl) = w.addr(srv, b"\0aetherion-dg");
    assert_eq!(w.call(srv, nr::BIND, &[d, da, dl]), 0);
    let e = w.call(cli, nr::SOCKET, &[AF_UNIX, SOCK_DGRAM, 0]) as u64;
    let (ea, el) = w.addr(cli, b"\0aetherion-dg");
    let cbuf = w.scratch(cli, 4096);
    w.poke(cli, cbuf, b"dgram!");
    assert_eq!(w.call(cli, nr::SENDTO, &[e, cbuf, 6, 0, ea, el]), 6);
    assert_eq!(w.call(srv, nr::RECVFROM, &[d, buf, 3, MSG_TRUNC, 0, 0]), 6);
    assert_eq!(w.peek(srv, buf, 3), b"dgr");
    // unlink releases the name.
    assert_eq!(w.call(srv, nr::UNLINK, &[sa + 2]), 0);
    let c3 = w.call(cli, nr::SOCKET, &[AF_UNIX, SOCK_STREAM, 0]) as u64;
    assert_eq!(w.call(cli, nr::CONNECT, &[c3, ca, cl]), -ENOENT);
    // Closing a bound socket leaves its path (stale, as on Linux) until it
    // is unlinked: connect is refused, bind finds it in use.
    let t = w.call(srv, nr::SOCKET, &[AF_UNIX, SOCK_STREAM, 0]) as u64;
    let (ta, tl) = w.addr(srv, b"/tmp/stale-sock");
    assert_eq!(w.call(srv, nr::BIND, &[t, ta, tl]), 0);
    assert_eq!(w.call(srv, nr::CLOSE, &[t]), 0);
    let (cta, ctl) = w.addr(cli, b"/tmp/stale-sock");
    assert_eq!(w.call(cli, nr::CONNECT, &[c3, cta, ctl]), -crate::errno::ECONNREFUSED);
    let t2 = w.call(srv, nr::SOCKET, &[AF_UNIX, SOCK_STREAM, 0]) as u64;
    assert_eq!(w.call(srv, nr::BIND, &[t2, ta, tl]), -crate::errno::EADDRINUSE);
    assert_eq!(w.l.unix.names.get(&b"/tmp/stale-sock"[..]), Some(&crate::unix::STALE), "the stale name is still there");
    assert_eq!(w.call(srv, nr::UNLINK, &[ta + 2]), 0);
    assert_eq!(w.call(srv, nr::BIND, &[t2, ta, tl]), 0, "free again after unlink");
    assert_eq!(w.call(srv, nr::CLOSE, &[t2]), 0);
    assert_eq!(w.call(srv, nr::UNLINK, &[ta + 2]), 0);
    // A process that may not write cannot bind a path.
    let ro = w.start("/bin/prog", &["ro"], Rights::READ);
    let r = w.call(ro, nr::SOCKET, &[AF_UNIX, SOCK_STREAM, 0]) as u64;
    let (ra, rl) = w.addr(ro, b"/tmp/ro-sock");
    assert_eq!(w.call(ro, nr::BIND, &[r, ra, rl]), -EACCES);
    for p in [srv, cli, ro] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}

#[test]
fn shared_file_mappings_stay_coherent_and_are_written_back() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/tmp/state", O_RDWR | O_CREAT) as u64;
    assert_eq!(w.write_str(pid, fd as i64, b"0123456789"), 10);
    let a = w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, fd, 0]) as u64;
    assert_eq!(w.peek(pid, a, 10), b"0123456789");
    w.poke(pid, a + 2, b"AB");
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::PREAD64, &[fd, buf, 64, 0]), 10, "size stays the file's");
    assert_eq!(w.peek(pid, buf, 10), b"01AB456789", "read sees the mapping");
    w.poke(pid, buf, b"Z");
    assert_eq!(w.call(pid, nr::PWRITE64, &[fd, buf, 1, 0]), 1);
    assert_eq!(w.peek(pid, a, 1), b"Z", "the mapping sees write");
    // A second process maps the same file: the same pages.
    let other = w.start("/bin/prog", &["other"], rw());
    let fd2 = w.open(other, "/tmp/state", O_RDWR) as u64;
    let b = w.call(other, nr::MMAP, &[0, 4096, 1, MAP_SHARED, fd2, 0]) as u64;
    assert_eq!(w.peek(other, b, 10), b"Z1AB456789");
    assert_eq!(w.call(other, nr::CLOSE, &[fd2]), 0);
    // msync writes back: the volume has it even before anything closes.
    assert_eq!(w.call(pid, nr::MSYNC, &[a, 4096, 4]), 0);
    let (me, root) = (w.me, w.l.config().vol.unwrap());
    let on_disk = |w: &mut World| {
        let TestHost { vol, reg, .. } = &mut w.h;
        let v = vol.as_mut().unwrap();
        let f = v.open(reg, me, root, "/tmp/state", open::READ).unwrap();
        let mut d = vec![0u8; 64];
        let n = v.read(reg, me, f, 0, &mut d).unwrap();
        reg.delete(me, f).unwrap();
        d.truncate(n);
        d
    };
    assert_eq!(on_disk(&mut w), b"Z1AB456789");
    // A store after the last close, then the last unmap: written back.
    assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    w.poke(pid, a + 5, b"!");
    assert_eq!(w.call(pid, nr::MUNMAP, &[a, 4096]), 0);
    assert_eq!(w.l.shm_residue().0, 1, "the other process still maps it");
    w.exit(other, 0);
    w.l.reap(other);
    w.pump();
    assert_eq!(w.l.shm_residue(), (0, 0), "dropped with the last mapping");
    assert_eq!(on_disk(&mut w), b"Z1AB4!6789");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn rename_moves_files_directories_and_open_descriptions() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let d = w.cstr(pid, "/tmp/a");
    assert_eq!(w.call(pid, nr::MKDIR, &[d, 0o755]), 0);
    let fd = w.open(pid, "/tmp/a/f", O_RDWR | O_CREAT) as u64;
    assert_eq!(w.write_str(pid, fd as i64, b"payload"), 7);
    assert_eq!(w.call(pid, nr::CHDIR, &[d]), 0);
    let (from, to) = (w.cstr(pid, "/tmp/a"), w.cstr(pid, "/tmp/b"));
    assert_eq!(w.call(pid, nr::RENAME, &[from, to]), 0);
    let buf = w.scratch(pid, 4096);
    let n = w.call(pid, nr::GETCWD, &[buf, 64]);
    assert_eq!(w.peek(pid, buf, n as usize - 1), b"/tmp/b", "the working directory moved along");
    let link = w.cstr(pid, &std::format!("/proc/self/fd/{fd}"));
    let n = w.call(pid, nr::READLINK, &[link, buf, 64]);
    assert_eq!(w.peek(pid, buf, n as usize), b"/tmp/b/f", "so did the open file");
    assert_eq!(w.slurp(pid, "/tmp/b/f"), b"payload");
    assert_eq!(w.open(pid, "/tmp/a/f", 0), -ENOENT);
    // renameat2: NOREPLACE refuses an existing target; EXCHANGE swaps.
    let (motd, f) = (w.cstr(pid, "/etc/motd"), w.cstr(pid, "f"));
    let fdcwd = (-100i64) as u64;
    assert_eq!(w.call(pid, nr::RENAMEAT2, &[fdcwd, motd, fdcwd, f, 1]), -EEXIST);
    assert_eq!(w.call(pid, nr::RENAMEAT2, &[fdcwd, motd, fdcwd, f, 2]), 0);
    assert_eq!(w.slurp(pid, "/etc/motd"), b"payload");
    assert_eq!(w.slurp(pid, "/tmp/b/f"), b"hello aetherion\n");
    assert_eq!(w.call(pid, nr::RENAMEAT2, &[fdcwd, motd, fdcwd, f, 3]), -EINVAL);
    // A directory cannot move below itself; renaming needs WRITE.
    let inner = w.cstr(pid, "/tmp/b/inner");
    assert_eq!(w.call(pid, nr::RENAME, &[to, inner]), -EINVAL);
    let ro = w.start("/bin/prog", &["ro"], Rights::READ);
    let (x, y) = (w.cstr(ro, "/etc/motd"), w.cstr(ro, "/etc/stolen"));
    assert_eq!(w.call(ro, nr::RENAME, &[x, y]), -EACCES);
    for p in [pid, ro] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}

#[test]
fn drm_page_flips_complete_on_the_vblank_clock() {
    const PAGE_FLIP: u32 = 0xb0;
    const WAIT_VBLANK: u32 = 0x3a;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let (wd, ht) = SCREEN;
    let fd = w.open(pid, "/dev/dri/card0", O_RDWR);
    let pipe = w.pipe(pid, fd);
    let d1 = w.create_dumb(pid, fd, wd, ht).unwrap();
    let d2 = w.create_dumb(pid, fd, wd, ht).unwrap();
    let (fb1, fb2) = (w.add_fb(pid, fd, &d1, wd, ht), w.add_fb(pid, fd, &d2, wd, ht));
    assert_eq!(w.set_crtc(pid, fd, &pipe, Some(fb1)), 0);
    let mut q = [0u8; 24];
    p32(&mut q, 0, pipe.crtc);
    p32(&mut q, 4, fb2);
    p32(&mut q, 8, 1); // DRM_MODE_PAGE_FLIP_EVENT
    p64(&mut q, 16, 0xabc);
    assert_eq!(w.ioctl(pid, fd, PAGE_FLIP, &q).0, 0);
    assert_eq!(w.kms().stats().flips, 1, "shown at once");
    assert_eq!(w.ioctl(pid, fd, PAGE_FLIP, &q).0, -EBUSY, "one flip per vblank");
    // Nothing to read until the vblank; read blocks until then.
    let pfd = w.scratch(pid, 4096);
    w.poke(pid, pfd, &[(fd as i32).to_le_bytes(), [1, 0, 0, 0]].concat());
    assert_eq!(w.call(pid, nr::POLL, &[pfd, 1, 0]), 0);
    let buf = w.scratch(pid, 4096);
    let period = 1_000_000_000 / 60;
    let boot = 1_000_000u64;
    let due = match w.sys(pid, nr::READ, &[fd as u64, buf, 64]) {
        Out::Blocked(Some(t)) => t,
        o => panic!("read: {o:?}"),
    };
    assert_eq!((due - boot) % period, 0, "on a vblank boundary");
    assert!(due > w.h.now && due - w.h.now <= period);
    w.h.now = due;
    assert_eq!(w.resume(pid), Out::Val(32));
    let e = w.peek(pid, buf, 32);
    assert_eq!((g32(&e, 0), g32(&e, 4), g64(&e, 8)), (2, 32, 0xabc), "FLIP_COMPLETE with the user data");
    assert_eq!(u64::from(g32(&e, 24)), (due - boot) / period, "the vblank sequence");
    assert_eq!(g32(&e, 28), pipe.crtc);
    // WAIT_VBLANK: relative, blocking until the boundary.
    let v = w.scratch(pid, 4096);
    let mut q = [0u8; 24];
    p32(&mut q, 0, 1); // _DRM_VBLANK_RELATIVE
    p32(&mut q, 4, 2);
    w.poke(pid, v, &q);
    let req = iowr(WAIT_VBLANK, 24);
    let until = match w.sys(pid, nr::IOCTL, &[fd as u64, req, v]) {
        Out::Blocked(Some(t)) => t,
        o => panic!("wait_vblank: {o:?}"),
    };
    assert_eq!(until, due + 2 * period);
    w.h.now = until;
    assert_eq!(w.resume(pid), Out::Val(0));
    assert_eq!(u64::from(g32(&w.peek(pid, v, 8), 4)), (until - boot) / period);
    // WAIT_VBLANK with EVENT: returns at once, the event comes through epoll.
    p32(&mut q, 0, 1 | 0x400_0000);
    p32(&mut q, 4, 1);
    p64(&mut q, 8, 0x77);
    w.poke(pid, v, &q);
    assert_eq!(w.call(pid, nr::IOCTL, &[fd as u64, req, v]), 0);
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    let ev = w.scratch(pid, 4096);
    w.poke(pid, ev, &[1u32.to_le_bytes().as_slice(), &7u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 1, fd as u64, ev]), 0);
    let next = until + period;
    assert_eq!(
        w.sys(pid, nr::EPOLL_WAIT, &[ep, ev + 64, 4, u64::MAX]),
        Out::Blocked(Some(next)),
        "wakes at the vblank"
    );
    w.h.now = next;
    assert_eq!(w.resume(pid), Out::Val(1));
    assert_eq!(w.call(pid, nr::READ, &[fd as u64, buf, 64]), 32);
    assert_eq!((g32(&w.peek(pid, buf, 32), 0), g64(&w.peek(pid, buf, 32), 8)), (1, 0x77), "DRM_EVENT_VBLANK");
    // No vblanks once the CRTC is off.
    assert_eq!(w.set_crtc(pid, fd, &pipe, None), 0);
    assert_eq!(w.call(pid, nr::IOCTL, &[fd as u64, req, v]), -EINVAL);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn evdev_nodes_and_the_terminal_carry_keyboard_and_mouse_input() {
    use crate::input::{KEYBOARD, MOUSE};
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let kbd = w.open(pid, "/dev/input/event0", O_NONBLOCK) as u64;
    let mouse = w.open(pid, "/dev/input/event1", 0) as u64;
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::READ, &[kbd, buf, 72]), -EAGAIN);
    assert_eq!(w.call(pid, nr::READ, &[kbd, buf, 8]), -EINVAL, "smaller than one event");
    // A key press (KEY_A) and its report.
    w.l.input_event(&mut w.h, KEYBOARD, 1, 30, 1);
    w.pump();
    w.l.input_event(&mut w.h, KEYBOARD, 0, 0, 0);
    w.pump();
    assert_eq!(w.call(pid, nr::READ, &[kbd, buf, 72]), 48);
    let e = w.peek(pid, buf, 48);
    assert_eq!((g16(&e, 16), g16(&e, 18), g32(&e, 20)), (1, 30, 1), "EV_KEY KEY_A pressed");
    assert_eq!((g16(&e, 40), g16(&e, 42)), (0, 0), "SYN_REPORT");
    // The mouse saw none of it; it blocks until it moves.
    assert_eq!(w.sys(pid, nr::READ, &[mouse, buf, 24]), Out::Blocked(None));
    w.l.input_event(&mut w.h, MOUSE, 2, 0, -5);
    w.pump();
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(24));
    let e = w.peek(pid, buf, 24);
    assert_eq!((g16(&e, 16), g16(&e, 18), g32(&e, 20) as i32), (2, 0, -5), "EV_REL REL_X");
    // Identity and capabilities.
    let ioc = |dir: u64, nr: u64, size: u64| dir << 30 | size << 16 | u64::from(b'E') << 8 | nr;
    let n = w.call(pid, nr::IOCTL, &[kbd, ioc(2, 0x06, 64), buf]);
    assert_eq!(w.peek(pid, buf, n as usize), b"Aetherion USB HID Keyboard\0");
    assert_eq!(w.call(pid, nr::IOCTL, &[kbd, ioc(2, 0x21, 96), buf]), 96, "EVIOCGBIT(EV_KEY)");
    assert_eq!(w.peek(pid, buf + 3, 1)[0] & (1 << 6), 1 << 6, "KEY_A (30) is a key it has");
    assert_eq!(w.call(pid, nr::IOCTL, &[kbd, ioc(2, 0x18, 96), buf]), 96, "EVIOCGKEY");
    assert_eq!(w.peek(pid, buf + 3, 1)[0] & (1 << 6), 1 << 6, "KEY_A is held");
    assert_eq!(w.call(pid, nr::IOCTL, &[mouse, ioc(2, 0x22, 2), buf]), 2, "EVIOCGBIT(EV_REL)");
    assert_eq!(w.peek(pid, buf, 1)[0] & 3, 3, "REL_X | REL_Y");
    // A grab takes the device's events from every other reader.
    let kbd2 = w.open(pid, "/dev/input/event0", O_NONBLOCK) as u64;
    assert_eq!(w.call(pid, nr::IOCTL, &[kbd2, ioc(1, 0x90, 4), 1]), 0);
    assert_eq!(w.call(pid, nr::IOCTL, &[kbd, ioc(1, 0x90, 4), 1]), -EBUSY);
    w.l.input_event(&mut w.h, KEYBOARD, 1, 30, 0);
    w.pump();
    assert_eq!(w.call(pid, nr::READ, &[kbd, buf, 72]), -EAGAIN);
    assert_eq!(w.call(pid, nr::READ, &[kbd2, buf, 72]), 24);
    assert_eq!(w.call(pid, nr::CLOSE, &[kbd2]), 0);

    // The terminal: end of file until a keyboard is attached.
    assert_eq!(w.call(pid, nr::READ, &[0, buf, 64]), 0);
    w.l.attach_tty();
    w.l.tty_input(&mut w.h, "ab\x7fé\r".as_bytes());
    w.pump();
    assert_eq!(w.call(pid, nr::READ, &[0, buf, 64]), 4, "the edited line");
    assert_eq!(w.peek(pid, buf, 4), "aé\n".as_bytes());
    assert!(w.h.console.ends_with("ab\x08 \x08é\n".as_bytes()), "echoed");
    assert_eq!(w.sys(pid, nr::READ, &[0, buf, 64]), Out::Blocked(None));
    w.l.tty_input(&mut w.h, b"ls");
    w.pump();
    assert!(!w.take_woken(pid), "a partial line wakes nobody");
    w.l.tty_input(&mut w.h, b"\n");
    w.pump();
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(3));
    // Raw mode: every byte at once.
    let t = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::IOCTL, &[0, 0x5401, t]), 0);
    let mut tio = w.peek(pid, t, 36);
    let lflag = g32(&tio, 12) & !0x2 & !0x8;
    p32(&mut tio, 12, lflag);
    w.poke(pid, t, &tio);
    assert_eq!(w.call(pid, nr::IOCTL, &[0, 0x5402, t]), 0);
    w.l.tty_input(&mut w.h, b"q");
    w.pump();
    assert_eq!(w.call(pid, nr::READ, &[0, buf, 64]), 1);
    // ^C ends the foreground process group (a child in a group of its own).
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(child, nr::SETPGID, &[0, 0]), 0);
    let g = w.scratch(pid, 4096);
    w.poke(pid, g, &(child as u32).to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[0, 0x5410, g]), 0);
    p32(&mut tio, 12, lflag | 0x1 | 0x2);
    w.poke(pid, t, &tio);
    assert_eq!(w.call(pid, nr::IOCTL, &[0, 0x5402, t]), 0);
    w.l.tty_input(&mut w.h, &[3]);
    w.pump();
    assert_eq!(w.sys(child, nr::GETPID, &[]), Out::Exit, "its thread ends at its next entry");
    assert_eq!(w.l.exit_status(child), Some(ExitStatus::Signal(2)), "SIGINT");
    w.l.reap(child);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn control_characters_from_the_keyboard_drive_the_line_discipline() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let buf = w.scratch(pid, 4096);
    w.l.attach_tty();
    // ESC on a line is echoed as ^[ (ECHOCTL), never as a raw escape.
    w.h.console.clear();
    w.l.tty_input(&mut w.h, b"a\x1bb");
    assert_eq!(w.h.console, b"a^[b");
    // ^U kills the line; the next one is read alone.
    w.l.tty_input(&mut w.h, b"\x15ok\n");
    w.pump();
    assert_eq!(w.call(pid, nr::READ, &[0, buf, 64]), 3);
    assert_eq!(w.peek(pid, buf, 3), b"ok\n");
    // ^D on an empty line: end of file for the reader (not echoed).
    w.h.console.clear();
    w.l.tty_input(&mut w.h, &[4]);
    w.pump();
    assert_eq!(w.call(pid, nr::READ, &[0, buf, 64]), 0, "EOF");
    assert!(w.h.console.is_empty());
    // ^D after text hands the partial line over without a newline.
    w.l.tty_input(&mut w.h, b"hi\x04");
    w.pump();
    assert_eq!(w.call(pid, nr::READ, &[0, buf, 64]), 2);
    // ^C in canonical mode with ECHO: echoed as ^C, the foreground child
    // ends with SIGINT, the half-typed line is gone.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(child, nr::SETPGID, &[0, 0]), 0);
    let g = w.scratch(pid, 4096);
    w.poke(pid, g, &(child as u32).to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[0, 0x5410, g]), 0);
    w.h.console.clear();
    w.l.tty_input(&mut w.h, b"zz\x03");
    w.pump();
    assert!(w.h.console.ends_with(b"zz^C\n"), "echo {:?}", String::from_utf8_lossy(&w.h.console));
    assert_eq!(w.sys(child, nr::GETPID, &[]), Out::Exit);
    assert_eq!(w.l.exit_status(child), Some(ExitStatus::Signal(2)), "SIGINT");
    w.l.reap(child);
    assert_eq!(w.call(pid, nr::IOCTL, &[0, 0x541b, buf]), 0, "FIONREAD");
    assert_eq!(w.peek(pid, buf, 4), [0; 4], "the interrupted line was discarded");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn a_keyboard_grab_keeps_typed_text_from_the_console_terminal() {
    use crate::input::KEYBOARD;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let buf = w.scratch(pid, 4096);
    let ioc = |dir: u64, nr: u64, size: u64| dir << 30 | size << 16 | u64::from(b'E') << 8 | nr;
    let grab = ioc(1, 0x90, 4);
    w.l.attach_tty();
    // The terminal's foreground group: a child (in a group of its own) that
    // ^C would end.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(child, nr::SETPGID, &[0, 0]), 0);
    let g = w.scratch(pid, 4096);
    w.poke(pid, g, &(child as u32).to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[0, 0x5410, g]), 0);
    let fionread = |w: &mut World| {
        assert_eq!(w.call(pid, nr::IOCTL, &[0, 0x541b, buf]), 0);
        u32::from_le_bytes(w.peek(pid, buf, 4).try_into().unwrap())
    };

    // Half a line typed before the grab: discarded when it starts.
    w.l.tty_input(&mut w.h, b"rm -rf");
    let kbd = w.open(pid, "/dev/input/event0", O_NONBLOCK) as u64;
    assert!(!w.l.keyboard_grabbed());
    assert_eq!(w.call(pid, nr::IOCTL, &[kbd, grab, 1]), 0);
    assert!(w.l.keyboard_grabbed());

    // While grabbed: the key reaches the grabber, the terminal gets nothing:
    // no echo, no line, no ^C to its foreground group, no ^D end of file.
    w.h.console.clear();
    w.l.input_event(&mut w.h, KEYBOARD, 1, 46, 1);
    w.l.tty_input(&mut w.h, b"secret\n\x03\x04");
    w.pump();
    assert!(w.h.console.is_empty(), "echoed {:?}", String::from_utf8_lossy(&w.h.console));
    assert_eq!(fionread(&mut w), 0, "the terminal holds nothing");
    assert_eq!(w.sys(child, nr::GETPID, &[]), Out::Val(i64::from(child)), "^C reached the foreground group");
    assert_eq!(w.call(pid, nr::READ, &[kbd, buf, 72]), 24, "the grabber has the key");

    // Released: typed text reaches the terminal again, without what was
    // half-typed before the grab or typed during it.
    assert_eq!(w.call(pid, nr::IOCTL, &[kbd, grab, 0]), 0);
    assert!(!w.l.keyboard_grabbed());
    w.l.tty_input(&mut w.h, b"ls\n");
    w.pump();
    assert_eq!(w.call(pid, nr::READ, &[0, buf, 64]), 3);
    assert_eq!(w.peek(pid, buf, 3), b"ls\n");

    // A grab ends when its description closes...
    assert_eq!(w.call(pid, nr::IOCTL, &[kbd, grab, 1]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[kbd]), 0);
    assert!(!w.l.keyboard_grabbed());
    // ...including when the grabbing process dies.
    let grabber = w.call(pid, nr::FORK, &[]) as Id;
    let k2 = w.open(grabber, "/dev/input/event0", O_NONBLOCK) as u64;
    assert_eq!(w.call(grabber, nr::IOCTL, &[k2, grab, 1]), 0);
    assert!(w.l.keyboard_grabbed());
    w.exit(grabber, 139);
    assert!(!w.l.keyboard_grabbed(), "a crashed grabber keeps no grab");
    w.l.reap(grabber);

    // ^C reaches the foreground group again.
    w.l.tty_input(&mut w.h, &[3]);
    w.pump();
    assert_eq!(w.sys(child, nr::GETPID, &[]), Out::Exit);
    assert_eq!(w.l.exit_status(child), Some(ExitStatus::Signal(2)), "SIGINT");
    w.l.reap(child);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn the_terminal_reports_the_console_grid_as_its_window_size() {
    const TIOCGWINSZ: u64 = 0x5413;
    const TIOCSWINSZ: u64 = 0x5414;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let ws = w.scratch(pid, 4096);
    let size = |w: &mut World, pid: Id| {
        assert_eq!(w.call(pid, nr::IOCTL, &[0, TIOCGWINSZ, ws]), 0);
        let b = w.peek(pid, ws, 8);
        (g16(&b, 0), g16(&b, 2), g16(&b, 4), g16(&b, 6))
    };
    assert_eq!(size(&mut w, pid), (25, 80, 0, 0), "serial-only boot: 80x25");
    // A 2560x1440 GOP framebuffer with the 8x16 font: 320x90 cells.
    w.l.set_console_size(90, 320, 2560, 1440);
    assert_eq!(size(&mut w, pid), (90, 320, 2560, 1440), "the framebuffer console's grid");
    // A program may set its own size; it is reported back.
    let mut b = [0u8; 8];
    b[0..2].copy_from_slice(&40u16.to_le_bytes());
    b[2..4].copy_from_slice(&132u16.to_le_bytes());
    w.poke(pid, ws, &b);
    assert_eq!(w.call(pid, nr::IOCTL, &[0, TIOCSWINSZ, ws]), 0);
    assert_eq!(size(&mut w, pid), (40, 132, 0, 0));
    assert_eq!(w.call(pid, nr::IOCTL, &[0, TIOCSWINSZ, 8]), -EFAULT, "unmapped argument");
    assert_eq!(size(&mut w, pid), (40, 132, 0, 0), "a failed TIOCSWINSZ changes nothing");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn reboot_needs_the_power_capability_and_the_magic() {
    use crate::power::{MAGIC1, MAGIC2, PowerCmd, cmd};
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.call(pid, nr::REBOOT, &[1, MAGIC2[0], u64::from(cmd::RESTART), 0]), -EINVAL);
    assert_eq!(w.call(pid, nr::REBOOT, &[MAGIC1, MAGIC2[0], 0x1234, 0]), -EINVAL);
    assert_eq!(w.call(pid, nr::REBOOT, &[MAGIC1, MAGIC2[0], u64::from(cmd::CAD_OFF), 0]), 0);
    assert!(w.h.power.is_empty());
    assert_eq!(w.call(pid, nr::REBOOT, &[MAGIC1, MAGIC2[1], u64::from(cmd::POWER_OFF), 0]), 0);
    assert_eq!(w.call(pid, nr::REBOOT, &[MAGIC1, MAGIC2[0], u64::from(cmd::RESTART), 0]), 0);
    assert_eq!(w.h.power, [PowerCmd::PowerOff, PowerCmd::Restart]);
    // Read-only processes get no power capability at all.
    let ro = w.start("/bin/prog", &["ro"], Rights::READ);
    assert_eq!(w.call(ro, nr::REBOOT, &[MAGIC1, MAGIC2[0], u64::from(cmd::HALT), 0]), -EPERM);
    assert_eq!(w.h.power.len(), 2);
    for p in [pid, ro] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}

#[test]
fn ring3_mesh_lanes_are_mapped_polled_and_closed() {
    use crate::netdev::{RING_OFFSET, RX_OFFSET, TX_OFFSET, ioc};
    let mut w = world();
    let pid = w.start("/bin/prog", &["net-keeper"], rw());
    let dev = w.open(pid, "/dev/aetherion-net", O_RDWR) as u64;
    assert!(dev as i64 >= 0);
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::STATUS), st]), 0);
    assert_eq!(w.peek(pid, st, 8), 1u64.to_le_bytes(), "one NIC");
    // Open a receiving stream on NIC 0: a lane descriptor (close-on-exec).
    let mut spec = [0u8; 64];
    spec[4..6].copy_from_slice(&4000u16.to_le_bytes());
    spec[6..8].copy_from_slice(&5000u16.to_le_bytes());
    spec[8..12].copy_from_slice(&[10, 0, 0, 2]);
    spec[12] = 1;
    w.poke(pid, st, &spec);
    let lane = w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::OPEN), st]) as u64;
    assert!(lane as i64 > 0, "{}", lane as i64);
    assert_eq!(w.call(pid, nr::FCNTL, &[lane, 1]), 1);
    assert_eq!(w.h.net.len(), 1);
    assert_eq!(w.call(pid, nr::IOCTL, &[lane, u64::from(ioc::INFO), st]), 0);
    let info = w.peek(pid, st, 48);
    assert_eq!((g32(&info, 0), g32(&info, 4)), (16, 16), "SQ / CQ entries");
    // Mappings: ring and transmit rw-, receive r-- only, nothing executable.
    let ring = w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, lane, RING_OFFSET]) as u64;
    assert!(ring as i64 > 0);
    assert!(w.call(pid, nr::MMAP, &[0, 16384, PROT_RW, MAP_SHARED, lane, TX_OFFSET]) > 0);
    assert_eq!(w.call(pid, nr::MMAP, &[0, 16384, PROT_RW, MAP_SHARED, lane, RX_OFFSET]), -EACCES);
    assert!(w.call(pid, nr::MMAP, &[0, 16384, 1, MAP_SHARED, lane, RX_OFFSET]) > 0);
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, 5, MAP_SHARED, lane, RING_OFFSET]), -EACCES);
    // poll: room to submit, nothing completed; then the mesh completes one.
    let pfd = w.scratch(pid, 4096);
    w.poke(pid, pfd, &[(lane as i32).to_le_bytes(), [1, 0, 0, 0]].concat());
    assert_eq!(w.sys(pid, nr::POLL, &[pfd, 1, u64::MAX]), Out::Blocked(None));
    let (mem, _) = w.device_memory(ring)[0].clone();
    {
        let words = seraph_gpu::Memory::words(&mem);
        let cfg = dominion_ring::RingConfig::new(16, Some(16), false).unwrap();
        let cq = dominion_ring::RingView::new(&words[cfg.cq_offset()..], cfg.cq.unwrap()).unwrap();
        let mut p = dominion_ring::Producer::attach(&cq).unwrap();
        p.push(&cq, &dominion_ring::Cqe { user_data: 9, result: 64 }).unwrap();
    }
    w.l.net_wake();
    w.pump();
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(1));
    assert_eq!(w.peek(pid, pfd + 6, 2), [1, 0], "POLLIN");
    assert_eq!(w.call(pid, nr::IOCTL, &[lane, u64::from(ioc::ENTER), 0]), 0);
    assert_eq!(w.h.net_kicks, 1);
    // A read-only process may ask for status, not open streams.
    let ro = w.start("/bin/prog", &["ro"], Rights::READ);
    let rdev = w.open(ro, "/dev/aetherion-net", 0) as u64;
    let rs = w.scratch(ro, 4096);
    assert_eq!(w.call(ro, nr::IOCTL, &[rdev, u64::from(ioc::STATUS), rs]), 0);
    w.poke(ro, rs, &spec);
    assert_eq!(w.call(ro, nr::IOCTL, &[rdev, u64::from(ioc::OPEN), rs]), -EACCES);
    // Closing the lane closes the stream (its mappings stay until unmapped).
    assert_eq!(w.call(pid, nr::CLOSE, &[lane]), 0);
    assert!(w.h.net.is_empty());
    for p in [pid, ro] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}

/// Raw lanes, NIC facts and the blackhole policy from Ring 3: a raw lane
/// opens only with the raw shape, `SET_IPV4` works on raw lanes only, the
/// policy ioctls need the process's `Object::NetPolicy` (WRITE to add block
/// rules and remove its own, READ to list; none at all -> `EACCES`).
#[test]
fn ring3_raw_lanes_nic_info_and_policy() {
    use crate::netdev::{RX_OFFSET, ioc, rule_flags};
    let mut w = world();
    let pid = w.start("/bin/prog", &["net-keeper"], rw());
    let dev = w.open(pid, "/dev/aetherion-net", O_RDWR) as u64;
    let st = w.scratch(pid, 8192);
    // NIC_INFO.
    w.poke(pid, st, &[0u8; 48]);
    assert_eq!(w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::NIC_INFO), st]), 0);
    let info = w.peek(pid, st, 48);
    assert_eq!((g32(&info, 0), g32(&info, 4)), (0, 1), "NIC 0, link up");
    assert_eq!(&info[8..14], [0x52, 0x54, 0, 0x12, 0x34, 0x56]);
    assert_eq!(u16::from_le_bytes([info[14], info[15]]), 1500);
    assert_eq!((&info[20..24], &info[24..35]), (&[10, 77, 0, 1][..], &b"virtio-net\0"[..]));
    w.poke(pid, st, &7u32.to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::NIC_INFO), st]), -ENODEV);
    // A raw lane: mode 1, receive 1, nothing else.
    let mut raw = [0u8; 64];
    raw[12] = 1;
    raw[48] = 1;
    for (off, v) in [(4, 53u8), (8, 10), (13, 1), (48, 2), (60, 1)] {
        let mut bad = raw;
        bad[off] = v;
        w.poke(pid, st, &bad);
        assert_eq!(w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::OPEN), st]), -EINVAL, "byte {off} = {v}");
    }
    let mut no_rx = raw;
    no_rx[12] = 0;
    w.poke(pid, st, &no_rx);
    assert_eq!(w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::OPEN), st]), -EINVAL);
    w.poke(pid, st, &raw);
    let lane = w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::OPEN), st]) as u64;
    assert!(lane as i64 > 0);
    assert!(w.call(pid, nr::MMAP, &[0, 16384, 1, MAP_SHARED, lane, RX_OFFSET]) > 0, "its receive area, r--");
    // SET_IPV4 on the raw lane; a stream lane or a reserved byte: EINVAL.
    let mut v4 = [0u8; 16];
    v4[..4].copy_from_slice(&[10, 0, 2, 15]);
    v4[4..10].copy_from_slice(&[0x52, 0x55, 10, 0, 2, 2]);
    w.poke(pid, st, &v4);
    assert_eq!(w.call(pid, nr::IOCTL, &[lane, u64::from(ioc::SET_IPV4), st]), 0);
    assert_eq!(w.h.net_ipv4, ([10, 0, 2, 15], Some([0x52, 0x55, 10, 0, 2, 2])));
    let mut bad = v4;
    bad[12] = 1;
    w.poke(pid, st, &bad);
    assert_eq!(w.call(pid, nr::IOCTL, &[lane, u64::from(ioc::SET_IPV4), st]), -EINVAL);
    let mut stream = [0u8; 64];
    stream[4..6].copy_from_slice(&4000u16.to_le_bytes());
    stream[6..8].copy_from_slice(&5000u16.to_le_bytes());
    stream[8..12].copy_from_slice(&[10, 0, 0, 2]);
    w.poke(pid, st, &stream);
    let slane = w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::OPEN), st]) as u64;
    w.poke(pid, st, &v4);
    assert_eq!(w.call(pid, nr::IOCTL, &[slane, u64::from(ioc::SET_IPV4), st]), -EINVAL);
    // Policy: list (one built-in rule), add a block rule (id + USER written
    // back), an allow rule is refused, built-ins stay, own rules go.
    let list = |w: &mut World, p: Id, fd: u64, s: u64, cap: u32| {
        let mut q = [0u8; 16];
        q[..8].copy_from_slice(&(s + 1024).to_le_bytes());
        q[8..12].copy_from_slice(&cap.to_le_bytes());
        w.poke(p, s, &q);
        let r = w.call(p, nr::IOCTL, &[fd, u64::from(ioc::POLICY_LIST), s]);
        (r, g32(&w.peek(p, s, 16), 12))
    };
    assert_eq!(list(&mut w, pid, dev, st, 8), (0, 1));
    assert_eq!(&w.peek(pid, st + 1024, 16)[..4], 1u32.to_le_bytes());
    let mut rule = [0u8; 96];
    rule[4] = 0; // out
    rule[5] = 1; // block
    rule[6] = 17;
    rule[7] = 32;
    rule[8..12].copy_from_slice(&[10, 0, 2, 2]);
    rule[12..14].copy_from_slice(&9u16.to_le_bytes());
    rule[14..16].copy_from_slice(&9u16.to_le_bytes());
    rule[16..20].copy_from_slice(&rule_flags::FIRST.to_le_bytes());
    rule[20..24].copy_from_slice(&6u32.to_le_bytes());
    rule[32..38].copy_from_slice(b"beacon");
    w.poke(pid, st, &rule);
    assert_eq!(w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::POLICY_ADD), st]), 0);
    let added = w.peek(pid, st, 96);
    let id = g32(&added, 0);
    assert_eq!((id, g32(&added, 16)), (2, rule_flags::USER));
    let mut allow = rule;
    allow[5] = 0;
    w.poke(pid, st, &allow);
    assert_eq!(w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::POLICY_ADD), st]), -EPERM, "never an allow rule");
    let mut long = rule;
    long[20..24].copy_from_slice(&65u32.to_le_bytes());
    w.poke(pid, st, &long);
    assert_eq!(w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::POLICY_ADD), st]), -EINVAL);
    assert_eq!(list(&mut w, pid, dev, st, 8), (0, 2));
    let first = w.peek(pid, st + 1024, 96);
    assert_eq!((g32(&first, 0), &first[32..38]), (id, &b"beacon"[..]), "in front");
    assert_eq!(list(&mut w, pid, dev, st, 0), (0, 2), "count only");
    assert_eq!(list(&mut w, pid, dev, st, 65).0, -EINVAL);
    w.poke(pid, st, &1u64.to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::POLICY_DEL), st]), -EPERM, "built-in");
    w.poke(pid, st, &u64::from(id).to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::POLICY_DEL), st]), 0);
    assert_eq!(w.call(pid, nr::IOCTL, &[dev, u64::from(ioc::POLICY_DEL), st]), -ENOENT);
    // A reader lists but cannot add; a process without the capability gets EACCES.
    let ro = w.start("/bin/prog", &["ro"], Rights::READ);
    let rdev = w.open(ro, "/dev/aetherion-net", 0) as u64;
    let rs = w.scratch(ro, 8192);
    assert_eq!(list(&mut w, ro, rdev, rs, 8), (0, 1));
    w.poke(ro, rs, &rule);
    assert_eq!(w.call(ro, nr::IOCTL, &[rdev, u64::from(ioc::POLICY_ADD), rs]), -EACCES);
    let cfg = w.l.config();
    w.l.set_net(cfg.net, None);
    let none = w.start("/bin/prog", &["none"], rw());
    let ndev = w.open(none, "/dev/aetherion-net", O_RDWR) as u64;
    let ns = w.scratch(none, 8192);
    assert_eq!(list(&mut w, none, ndev, ns, 8).0, -EACCES);
    w.poke(none, ns, &rule);
    assert_eq!(w.call(none, nr::IOCTL, &[ndev, u64::from(ioc::POLICY_ADD), ns]), -EACCES);
    w.l.set_net(cfg.net, cfg.netpolicy);
    for p in [pid, ro, none] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    assert!(w.h.net.is_empty());
    w.assert_no_leaks();
}

/// The Consumer-page keys a USB keyboard's report interface sends (the six
/// media keys and KEY_ASSISTANT = 583, past the 1..=248 keyboard range) are
/// keys event0 has: `EVIOCGBIT(EV_KEY)` lists them, they read back as typed
/// and `EVIOCGKEY` shows KEY_ASSISTANT while it is held.
#[test]
fn evdev_keyboard_has_consumer_keys() {
    use crate::input::KEYBOARD;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let kbd = w.open(pid, "/dev/input/event0", O_NONBLOCK) as u64;
    let buf = w.scratch(pid, 4096);
    let ioc = |dir: u64, nr: u64, size: u64| dir << 30 | size << 16 | u64::from(b'E') << 8 | nr;
    assert_eq!(w.call(pid, nr::IOCTL, &[kbd, ioc(2, 0x21, 96), buf]), 96, "EVIOCGBIT(EV_KEY)");
    let bits = w.peek(pid, buf, 96);
    let has = |code: u16| bits[usize::from(code / 8)] & (1 << (code % 8)) != 0;
    for code in [113, 114, 115, 163, 164, 165, 583] {
        assert!(has(code), "event0 lacks key {code}");
    }
    assert!(!has(582) && !has(584), "only KEY_ASSISTANT past 248");
    w.l.input_event(&mut w.h, KEYBOARD, 1, 583, 1);
    w.l.input_event(&mut w.h, KEYBOARD, 0, 0, 0);
    w.pump();
    assert_eq!(w.call(pid, nr::IOCTL, &[kbd, ioc(2, 0x18, 96), buf]), 96, "EVIOCGKEY");
    let held = w.peek(pid, buf, 96);
    assert_eq!(held[72], 1 << 7, "KEY_ASSISTANT held");
    let typed = [(583, 0), (115, 1), (115, 0), (164, 1), (164, 0)];
    for (code, value) in typed {
        w.l.input_event(&mut w.h, KEYBOARD, 1, code, value);
        w.l.input_event(&mut w.h, KEYBOARD, 0, 0, 0);
        w.pump();
    }
    assert_eq!(w.call(pid, nr::READ, &[kbd, buf, 24 * 12]), 24 * 12);
    let e = w.peek(pid, buf, 24 * 12);
    let keys: Vec<(u16, i32)> =
        e.chunks(24).filter(|c| g16(c, 16) == 1).map(|c| (g16(c, 18), g32(c, 20) as i32)).collect();
    assert_eq!(keys, [(583, 1), (583, 0), (115, 1), (115, 0), (164, 1), (164, 0)]);
    assert_eq!(w.call(pid, nr::IOCTL, &[kbd, ioc(2, 0x18, 96), buf]), 96, "EVIOCGKEY");
    assert!(w.peek(pid, buf, 96).iter().all(|&b| b == 0), "nothing held");
    assert_eq!(w.call(pid, nr::CLOSE, &[kbd]), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

/// F13..F24 (and Power, KP=) are keys event0 has: `EVIOCGBIT(EV_KEY)` lists
/// them and the "Copilot" chord (LMeta + LShift + F23) reads back as is.
#[test]
fn evdev_keyboard_has_f13_to_f24() {
    use crate::input::KEYBOARD;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let kbd = w.open(pid, "/dev/input/event0", O_NONBLOCK) as u64;
    let buf = w.scratch(pid, 4096);
    let ioc = |dir: u64, nr: u64, size: u64| dir << 30 | size << 16 | u64::from(b'E') << 8 | nr;
    assert_eq!(w.call(pid, nr::IOCTL, &[kbd, ioc(2, 0x21, 96), buf]), 96, "EVIOCGBIT(EV_KEY)");
    let bits = w.peek(pid, buf, 96);
    let has = |code: u16| bits[usize::from(code / 8)] & (1 << (code % 8)) != 0;
    for code in [116, 117, 125, 42].into_iter().chain(183..=194) {
        assert!(has(code), "event0 lacks key {code}");
    }
    for (code, value) in [(125, 1), (42, 1), (193, 1), (193, 0), (42, 0), (125, 0)] {
        w.l.input_event(&mut w.h, KEYBOARD, 1, code, value);
        w.pump();
        w.l.input_event(&mut w.h, KEYBOARD, 0, 0, 0);
        w.pump();
    }
    assert_eq!(w.call(pid, nr::READ, &[kbd, buf, 24 * 12]), 24 * 12);
    let e = w.peek(pid, buf, 24 * 12);
    let keys: Vec<(u16, i32)> =
        e.chunks(24).filter(|c| g16(c, 16) == 1).map(|c| (g16(c, 18), g32(c, 20) as i32)).collect();
    assert_eq!(keys, [(125, 1), (42, 1), (193, 1), (193, 0), (42, 0), (125, 0)]);
    assert_eq!(w.call(pid, nr::CLOSE, &[kbd]), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
