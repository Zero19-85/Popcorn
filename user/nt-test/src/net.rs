//! `nt-test net`: a user-space network stack on a raw lane of
//! `/dev/aetherion-net` (the ABI of `docs/abi/aetherion-net.md`), against QEMU's
//! user-mode network (slirp: gateway 10.0.2.2, DNS 10.0.2.3, DHCP pool from
//! 10.0.2.15, `guestfwd` 10.0.2.100:7 = a `cat` per connection).
//!
//! It takes a DHCP lease, tells the mesh its address (`SET_IPV4`), resolves
//! the gateway's MAC with ARP (and answers ARP for its own address), resolves
//! `localhost` through slirp's DNS, and runs a TCP connection to the echo
//! target (handshake, data both ways, FIN both ways). Then the Ring-0 policy:
//! a SYN to an OTLP port (4317) is blackholed by a built-in rule (`-EPERM`
//! completion, never sent), a block rule added through `POLICY_ADD` stops
//! the next DNS query, `POLICY_DEL` removes it again, and the built-in rule 1
//! cannot be removed.
//!
//! `nt-test net ro` (a read-only process): `NIC_INFO` works, a raw lane and
//! a policy edit are refused (`EACCES`).

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::os::fd::OwnedFd;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::sys::{self, Errno, Mapping, RoMapping};

const fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | ((b'N' as u32) << 8) | nr
}
const STATUS: u32 = ioc(2, 1, 24);
const OPEN: u32 = ioc(1, 2, 64);
const INFO: u32 = ioc(2, 3, 48);
const ENTER: u32 = ioc(0, 4, 0);
const NIC_INFO: u32 = ioc(3, 5, 48);
const POLICY_ADD: u32 = ioc(3, 6, 96);
const POLICY_DEL: u32 = ioc(1, 7, 8);
const SET_IPV4: u32 = ioc(1, 9, 16);

const TX_OFFSET: u64 = 1 << 32;
const RX_OFFSET: u64 = 2 << 32;
const SLOT: usize = 2048;
const TX_SLOTS: u64 = 32;
const RX_FRAME: usize = 16;
const RECV_TAG: u64 = 1 << 63;
const OP_SEND: u64 = 1;
const OP_RECYCLE: u64 = 2;

const EPERM: Errno = 1;
const ENOENT: Errno = 2;
const EACCES: Errno = 13;

const BROADCAST: [u8; 6] = [0xff; 6];
const GATEWAY: [u8; 4] = [10, 0, 2, 2];
const ECHO: ([u8; 4], u16) = ([10, 0, 2, 100], 7);

macro_rules! ensure {
    ($cond:expr, $($fmt:tt)*) => {
        if !$cond {
            println!("nt-test: FAIL {}:{}: {}", file!(), line!(), format!($($fmt)*));
            return Err(());
        }
    };
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn ip_text(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

fn mac_text(m: [u8; 6]) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
}

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------

fn checksum(mut sum: u32, data: &[u8]) -> u16 {
    let (pairs, rest) = data.as_chunks::<2>();
    for c in pairs {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let [b] = rest {
        sum += u32::from(*b) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo(src: [u8; 4], dst: [u8; 4], proto: u8, len: usize) -> u32 {
    let w = |b: [u8; 4]| u32::from(u16::from_be_bytes([b[0], b[1]])) + u32::from(u16::from_be_bytes([b[2], b[3]]));
    w(src) + w(dst) + u32::from(proto) + len as u32
}

fn eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + payload.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, ident: u16, l4: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, proto, 0, 0];
    h[2..4].copy_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
    h[4..6].copy_from_slice(&ident.to_be_bytes());
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    let c = checksum(0, &h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h.extend_from_slice(l4);
    h
}

fn udp(src: ([u8; 4], u16), dst: ([u8; 4], u16), payload: &[u8]) -> Vec<u8> {
    let len = 8 + payload.len();
    let mut u = Vec::with_capacity(len);
    u.extend_from_slice(&src.1.to_be_bytes());
    u.extend_from_slice(&dst.1.to_be_bytes());
    u.extend_from_slice(&(len as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    let mut c = checksum(pseudo(src.0, dst.0, 17, len), &u);
    if c == 0 {
        c = 0xffff;
    }
    u[6..8].copy_from_slice(&c.to_be_bytes());
    u
}

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

fn tcp(src: ([u8; 4], u16), dst: ([u8; 4], u16), seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    // SYNs carry an MSS option (data offset 6), the rest none (5).
    let opts: &[u8] = if flags & SYN != 0 { &[2, 4, 0x05, 0xb4] } else { &[] };
    let hlen = 20 + opts.len();
    let mut t = Vec::with_capacity(hlen + payload.len());
    t.extend_from_slice(&src.1.to_be_bytes());
    t.extend_from_slice(&dst.1.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&ack.to_be_bytes());
    t.push(((hlen / 4) as u8) << 4);
    t.push(flags);
    t.extend_from_slice(&16384u16.to_be_bytes());
    t.extend_from_slice(&[0, 0, 0, 0]);
    t.extend_from_slice(opts);
    t.extend_from_slice(payload);
    let c = checksum(pseudo(src.0, dst.0, 6, t.len()), &t);
    t[16..18].copy_from_slice(&c.to_be_bytes());
    t
}

/// `(src, dst, proto, layer-4 bytes)` of an IPv4 frame.
type Ip<'a> = ([u8; 4], [u8; 4], u8, &'a [u8]);

fn parse_ip(f: &[u8]) -> Option<Ip<'_>> {
    if f.len() < 34 || u16_at(f, 12) != 0x0800 || f[14] >> 4 != 4 {
        return None;
    }
    let ip = &f[14..];
    let ihl = usize::from(ip[0] & 0xf) * 4;
    let total = usize::from(u16_at(ip, 2));
    if ihl < 20 || total < ihl || total > ip.len() {
        return None;
    }
    let addr = |o: usize| [ip[o], ip[o + 1], ip[o + 2], ip[o + 3]];
    Some((addr(12), addr(16), ip[9], &ip[ihl..total]))
}

/// `(src port, dst port, payload)` of a UDP datagram.
fn parse_udp(l4: &[u8]) -> Option<(u16, u16, &[u8])> {
    (l4.len() >= 8).then(|| (u16_at(l4, 0), u16_at(l4, 2), &l4[8..]))
}

struct Segment<'a> {
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &'a [u8],
}

fn parse_tcp(l4: &[u8]) -> Option<Segment<'_>> {
    if l4.len() < 20 {
        return None;
    }
    let off = usize::from(l4[12] >> 4) * 4;
    (off >= 20 && off <= l4.len()).then(|| Segment {
        sport: u16_at(l4, 0),
        dport: u16_at(l4, 2),
        seq: u32_at(l4, 4),
        ack: u32_at(l4, 8),
        flags: l4[13],
        payload: &l4[off..],
    })
}

fn arp(op: u16, src_mac: [u8; 6], dst_mac: [u8; 6], sender: [u8; 4], target_mac: [u8; 6], target: [u8; 4]) -> Vec<u8> {
    let mut a = vec![0, 1, 8, 0, 6, 4];
    a.extend_from_slice(&op.to_be_bytes());
    a.extend_from_slice(&src_mac);
    a.extend_from_slice(&sender);
    a.extend_from_slice(&target_mac);
    a.extend_from_slice(&target);
    eth(dst_mac, src_mac, 0x0806, &a)
}

// ---------------------------------------------------------------------------
// The raw lane
// ---------------------------------------------------------------------------

struct Raw {
    fd: OwnedFd,
    ring: Mapping,
    tx: Mapping,
    rx: RoMapping,
    sq: u64,
    cq: u64,
    cq_base: usize,
    sq_tail: u64,
    cq_head: u64,
    next: u64,
    /// Send completions reaped so far.
    completed: u64,
    /// Send completions not yet claimed: (user_data, result).
    done: Vec<(u64, i64)>,
    /// Received frames not yet consumed.
    inbox: VecDeque<Vec<u8>>,
    mac: [u8; 6],
    ip: [u8; 4],
    ident: u16,
    received: u64,
}

impl Raw {
    fn open(dev: &OwnedFd, mac: [u8; 6]) -> Result<Self, Errno> {
        let mut spec = [0u8; 64];
        spec[12] = 1; // receive
        spec[48] = 1; // mode: raw
        let fd = sys::adopt(sys::ioctl(dev, OPEN, &mut spec)?);
        let mut info = [0u8; 48];
        sys::ioctl(&fd, INFO, &mut info)?;
        let (sq, cq) = (u64::from(le32(&info, 0)), u64::from(le32(&info, 4)));
        let cq_base = (le64(&info, 8) / 8) as usize;
        let ring = Mapping::new(&fd, 0, le64(&info, 16) as usize)?;
        let tx = Mapping::new(&fd, TX_OFFSET, le64(&info, 24) as usize)?;
        let rx = RoMapping::new(&fd, RX_OFFSET, le64(&info, 32) as usize)?;
        Ok(Self {
            fd,
            ring,
            tx,
            rx,
            sq,
            cq,
            cq_base,
            sq_tail: 0,
            cq_head: 0,
            next: 0,
            completed: 0,
            done: Vec::new(),
            inbox: VecDeque::new(),
            mac,
            ip: [0; 4],
            ident: 1,
            received: 0,
        })
    }

    fn push(&mut self, opcode: u64, user_data: u64, addr: u64, len: usize) -> bool {
        let w = self.ring.words();
        if self.sq_tail - w[8].load(Ordering::Acquire) == self.sq {
            return false;
        }
        let e = 16 + (self.sq_tail % self.sq) as usize * 4;
        w[e].store(opcode | ((len as u64) << 32), Ordering::Relaxed);
        w[e + 1].store(user_data, Ordering::Relaxed);
        w[e + 2].store(addr, Ordering::Relaxed);
        w[e + 3].store(0, Ordering::Relaxed);
        self.sq_tail += 1;
        w[0].store(self.sq_tail, Ordering::Release);
        true
    }

    fn enter(&self) {
        let _ = sys::ioctl(&self.fd, ENTER, &mut []);
    }

    /// Reap every completion: frames into the inbox (slots recycled), send
    /// results into `done`.
    fn pump(&mut self) {
        self.enter();
        let mut recycled = false;
        loop {
            let w = self.ring.words();
            let base = self.cq_base;
            if w[base].load(Ordering::Acquire) == self.cq_head {
                break;
            }
            let e = base + 16 + (self.cq_head % self.cq) as usize * 2;
            let (ud, res) = (w[e].load(Ordering::Relaxed), w[e + 1].load(Ordering::Relaxed) as i64);
            self.cq_head += 1;
            w[base + 8].store(self.cq_head, Ordering::Release);
            if ud & RECV_TAG != 0 && res >= 0 {
                let slot = (ud & 0xffff) as usize;
                let mut f = vec![0u8; res as usize];
                if self.rx.read(slot * SLOT + RX_FRAME, &mut f) {
                    self.inbox.push_back(f);
                    self.received += 1;
                }
                while !self.push(OP_RECYCLE, 0, slot as u64, 0) {
                    self.enter();
                    std::thread::sleep(Duration::from_millis(1));
                }
                recycled = true;
            } else {
                self.completed += 1;
                self.done.push((ud, res));
            }
        }
        if recycled {
            self.enter();
        }
    }

    /// Queue `frame` in a transmit slot; its user data.
    fn send(&mut self, frame: &[u8]) -> u64 {
        // A slot is reused only after its frame completed (at most
        // TX_SLOTS - 1 in flight; the kernel copies a frame out before it
        // completes it).
        let end = Instant::now() + Duration::from_secs(2);
        while self.next - self.completed >= TX_SLOTS - 1 && Instant::now() < end {
            self.pump();
            std::thread::sleep(Duration::from_millis(1));
        }
        let ud = self.next;
        self.next += 1;
        let slot = ud % TX_SLOTS;
        let words = self.tx.words();
        let base = slot as usize * SLOT / 8;
        for (i, chunk) in frame.chunks(8).enumerate() {
            let mut b = [0u8; 8];
            b[..chunk.len()].copy_from_slice(chunk);
            words[base + i].store(u64::from_le_bytes(b), Ordering::Relaxed);
        }
        while !self.push(OP_SEND, ud, slot, frame.len()) {
            self.pump();
            std::thread::sleep(Duration::from_millis(1));
        }
        self.enter();
        ud
    }

    /// Send `frame` and wait for its completion (`Ok(seq)` or `Err(errno)`).
    fn send_wait(&mut self, frame: &[u8]) -> Result<i64, Errno> {
        let ud = self.send(frame);
        let end = Instant::now() + Duration::from_secs(2);
        loop {
            self.pump();
            if let Some(i) = self.done.iter().position(|(u, _)| *u == ud) {
                let (_, r) = self.done.swap_remove(i);
                return if r >= 0 { Ok(r) } else { Err(-r as Errno) };
            }
            if Instant::now() > end {
                return Err(-1);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Wait up to `timeout` for a frame `want` accepts (answering ARP for
    /// our address meanwhile); `resend` runs every 500 ms.
    fn wait<T>(
        &mut self,
        timeout: Duration,
        mut resend: impl FnMut(&mut Self),
        mut want: impl FnMut(&mut Self, &[u8]) -> Option<T>,
    ) -> Option<T> {
        let end = Instant::now() + timeout;
        let mut again = Instant::now() + Duration::from_millis(500);
        loop {
            self.pump();
            self.done.clear(); // fire-and-forget sends (ARP answers, ACKs, retransmissions)
            while let Some(f) = self.inbox.pop_front() {
                if self.answer_arp(&f) {
                    continue;
                }
                if let Some(t) = want(self, &f) {
                    return Some(t);
                }
            }
            let now = Instant::now();
            if now > end {
                return None;
            }
            if now > again {
                again = now + Duration::from_millis(500);
                resend(self);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// An ARP request for our address: answer it.
    fn answer_arp(&mut self, f: &[u8]) -> bool {
        if f.len() < 42 || u16_at(f, 12) != 0x0806 || u16_at(f, 20) != 1 || self.ip == [0; 4] || f[38..42] != self.ip {
            return false;
        }
        let mut sha = [0u8; 6];
        sha.copy_from_slice(&f[22..28]);
        let spa = [f[28], f[29], f[30], f[31]];
        let reply = arp(2, self.mac, sha, self.ip, sha, spa);
        self.send(&reply);
        true
    }

    fn ip_frame(&mut self, dst_mac: [u8; 6], dst: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
        self.ident = self.ident.wrapping_add(1);
        eth(dst_mac, self.mac, 0x0800, &ipv4(self.ip, dst, proto, self.ident, l4))
    }
}

// ---------------------------------------------------------------------------
// DHCP, DNS
// ---------------------------------------------------------------------------

fn dhcp(kind: u8, xid: u32, mac: [u8; 6], request: Option<([u8; 4], [u8; 4])>) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[0] = 1; // BOOTREQUEST
    b[1] = 1;
    b[2] = 6;
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    b[10] = 0x80; // broadcast replies
    b[28..34].copy_from_slice(&mac);
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    b.extend_from_slice(&[53, 1, kind]);
    if let Some((ip, server)) = request {
        b.extend_from_slice(&[50, 4]);
        b.extend_from_slice(&ip);
        b.extend_from_slice(&[54, 4]);
        b.extend_from_slice(&server);
    }
    b.extend_from_slice(&[55, 3, 1, 3, 6, 255]);
    b
}

#[derive(Clone, Copy, Debug, Default)]
struct Lease {
    kind: u8,
    ip: [u8; 4],
    server: [u8; 4],
    router: [u8; 4],
    dns: [u8; 4],
}

fn parse_dhcp(f: &[u8], xid: u32) -> Option<Lease> {
    let (_, _, proto, l4) = parse_ip(f)?;
    let (_, dport, b) = parse_udp(l4)?;
    if proto != 17
        || dport != 68
        || b.len() < 240
        || b[0] != 2
        || u32_at(b, 4) != xid
        || b[236..240] != [99, 130, 83, 99]
    {
        return None;
    }
    let mut l = Lease { ip: [b[16], b[17], b[18], b[19]], ..Lease::default() };
    let mut o = 240;
    while o + 1 < b.len() && b[o] != 255 {
        if b[o] == 0 {
            o += 1;
            continue;
        }
        let (t, n) = (b[o], usize::from(b[o + 1]));
        let v = b.get(o + 2..o + 2 + n)?;
        let ip = || (n >= 4).then(|| [v[0], v[1], v[2], v[3]]);
        match t {
            53 if n == 1 => l.kind = v[0],
            54 => l.server = ip()?,
            3 => l.router = ip()?,
            6 => l.dns = ip()?,
            _ => {}
        }
        o += 2 + n;
    }
    (l.kind != 0).then_some(l)
}

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, one question
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]); // A, IN
    q
}

/// The first A record of a reply to query `id`: `Ok(addr)`, or `Err(rcode)`.
fn parse_dns(b: &[u8], id: u16) -> Option<Result<[u8; 4], u8>> {
    if b.len() < 12 || u16_at(b, 0) != id || b[2] & 0x80 == 0 {
        return None;
    }
    let rcode = b[3] & 0xf;
    let (qd, an) = (u16_at(b, 4), u16_at(b, 6));
    let skip_name = |mut o: usize| -> Option<usize> {
        loop {
            let l = *b.get(o)?;
            if l & 0xc0 == 0xc0 {
                return Some(o + 2);
            }
            if l == 0 {
                return Some(o + 1);
            }
            o += 1 + usize::from(l);
        }
    };
    let mut o = 12;
    for _ in 0..qd {
        o = skip_name(o)? + 4;
    }
    for _ in 0..an {
        o = skip_name(o)?;
        let (ty, len) = (u16_at(b.get(o..o + 10)?, 0), usize::from(u16_at(b, o + 8)));
        let data = b.get(o + 10..o + 10 + len)?;
        if ty == 1 && len == 4 {
            return Some(Ok([data[0], data[1], data[2], data[3]]));
        }
        o += 10 + len;
    }
    Some(Err(if rcode == 0 { 0xff } else { rcode }))
}

// ---------------------------------------------------------------------------
// The test
// ---------------------------------------------------------------------------

fn open_dev(write: bool) -> Result<OwnedFd, ()> {
    match OpenOptions::new().read(true).write(write).open("/dev/aetherion-net") {
        Ok(f) => Ok(f.into()),
        Err(e) => {
            println!("nt-test: FAIL open /dev/aetherion-net: {e}");
            Err(())
        }
    }
}

fn nic_info(dev: &OwnedFd) -> Result<[u8; 48], Errno> {
    let mut b = [0u8; 48];
    sys::ioctl(dev, NIC_INFO, &mut b)?;
    Ok(b)
}

fn block_rule(remote: [u8; 4], proto: u8, port: u16) -> [u8; 96] {
    let mut r = [0u8; 96];
    r[4] = 0; // out
    r[5] = 1; // block
    r[6] = proto;
    r[7] = 32;
    r[8..12].copy_from_slice(&remote);
    r[12..14].copy_from_slice(&port.to_le_bytes());
    r[14..16].copy_from_slice(&port.to_le_bytes());
    r[16..20].copy_from_slice(&1u32.to_le_bytes()); // FIRST
    r
}

/// `nt-test net ro`: what a read-only process may do.
pub fn read_only() -> Result<(), ()> {
    let dev = open_dev(false)?;
    let info = nic_info(&dev).map_err(|e| println!("nt-test: FAIL NIC_INFO: errno {e}"))?;
    ensure!(le32(&info, 4) & 1 == 1, "link down");
    let mut spec = [0u8; 64];
    spec[12] = 1;
    spec[48] = 1;
    ensure!(sys::ioctl(&dev, OPEN, &mut spec).err() == Some(EACCES), "a reader opened a raw lane");
    let mut rule = block_rule(GATEWAY, 6, 9);
    ensure!(sys::ioctl(&dev, POLICY_ADD, &mut rule).err() == Some(EACCES), "a reader added a rule");
    println!("nt-test: net ro: NIC_INFO answered; raw lane and POLICY_ADD refused (EACCES)");
    Ok(())
}

/// NIC 0's raw lane with a DHCP lease, the gateway's MAC and the mesh told
/// the address (`SET_IPV4`): what every stack on the lane starts from.
fn bring_up(dev: &OwnedFd) -> Result<(Raw, Lease, [u8; 6]), ()> {
    let info = nic_info(dev).map_err(|e| println!("nt-test: FAIL NIC_INFO: errno {e}"))?;
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&info[8..14]);
    let driver = String::from_utf8_lossy(&info[24..40]).trim_end_matches('\0').to_string();
    let mtu = u16::from_le_bytes([info[14], info[15]]);
    ensure!(le32(&info, 4) & 1 == 1 && mtu == 1500, "NIC 0: flags {:#x}, mtu {mtu}", le32(&info, 4));
    println!("nt-test: net nic 0: {driver} {}, link up, mtu {mtu}", mac_text(mac));

    let mut raw = Raw::open(dev, mac).map_err(|e| println!("nt-test: FAIL raw lane: errno {e}"))?;
    ensure!(nic_info(dev).is_ok_and(|i| le32(&i, 4) & 2 != 0), "NIC_INFO does not show the raw lane");
    let mut second = [0u8; 64];
    second[12] = 1;
    second[48] = 1;
    ensure!(sys::ioctl(dev, OPEN, &mut second).err() == Some(16), "a second raw lane on NIC 0 (want EBUSY)");

    // DHCP: discover -> offer -> request -> ack.
    let xid = 0x5043_0000 | (std::process::id() & 0xffff);
    let disc = eth(
        BROADCAST,
        mac,
        0x0800,
        &ipv4([0; 4], [255; 4], 17, 1, &udp(([0; 4], 68), ([255; 4], 67), &dhcp(1, xid, mac, None))),
    );
    raw.send(&disc);
    let offer = raw.wait(
        Duration::from_secs(10),
        |r| {
            r.send(&disc);
        },
        |_, f| parse_dhcp(f, xid).filter(|l| l.kind == 2),
    );
    let Some(offer) = offer else {
        println!("nt-test: FAIL no DHCPOFFER");
        return Err(());
    };
    let req_body = dhcp(3, xid, mac, Some((offer.ip, offer.server)));
    let req =
        eth(BROADCAST, mac, 0x0800, &ipv4([0; 4], [255; 4], 17, 2, &udp(([0; 4], 68), ([255; 4], 67), &req_body)));
    raw.send(&req);
    let ack = raw.wait(
        Duration::from_secs(10),
        |r| {
            r.send(&req);
        },
        |_, f| parse_dhcp(f, xid).filter(|l| l.kind == 5 || l.kind == 6),
    );
    let Some(lease) = ack.filter(|l| l.kind == 5) else {
        println!("nt-test: FAIL no DHCPACK ({ack:?})");
        return Err(());
    };
    ensure!(lease.ip == offer.ip && lease.router != [0; 4] && lease.dns != [0; 4], "lease {lease:?}");
    raw.ip = lease.ip;
    println!(
        "nt-test: net dhcp: lease {} router {} dns {} from {}",
        ip_text(lease.ip),
        ip_text(lease.router),
        ip_text(lease.dns),
        ip_text(lease.server)
    );

    // ARP for the router.
    let who = arp(1, mac, BROADCAST, lease.ip, [0; 6], lease.router);
    raw.send(&who);
    let gw = raw.wait(
        Duration::from_secs(5),
        |r| {
            r.send(&who);
        },
        |_, f| {
            (f.len() >= 42 && u16_at(f, 12) == 0x0806 && u16_at(f, 20) == 2 && f[28..32] == lease.router).then(|| {
                let mut m = [0u8; 6];
                m.copy_from_slice(&f[22..28]);
                m
            })
        },
    );
    let Some(gw) = gw else {
        println!("nt-test: FAIL no ARP reply from {}", ip_text(lease.router));
        return Err(());
    };
    println!("nt-test: net arp: {} is at {}", ip_text(lease.router), mac_text(gw));
    let mut v4 = [0u8; 16];
    v4[..4].copy_from_slice(&lease.ip);
    v4[4..10].copy_from_slice(&gw);
    ensure!(sys::ioctl(&raw.fd, SET_IPV4, &mut v4).is_ok(), "SET_IPV4");
    ensure!(nic_info(dev).is_ok_and(|i| i[20..24] == lease.ip), "NIC_INFO does not show the lease");
    Ok((raw, lease, gw))
}

/// `nt-test net`.
pub fn run() -> Result<(), ()> {
    let dev = open_dev(true)?;
    let mut st = [0u8; 24];
    ensure!(sys::ioctl(&dev, STATUS, &mut st).is_ok(), "STATUS");
    ensure!(le64(&st, 0) >= 1, "no NIC");
    let (mut raw, lease, gw) = bring_up(&dev)?;

    // DNS: localhost through slirp's resolver.
    let port = 50000 + (std::process::id() % 1000) as u16;
    let resolve = |raw: &mut Raw, id: u16| -> Result<Option<Result<[u8; 4], u8>>, Errno> {
        let q = udp((raw.ip, port), (lease.dns, 53), &dns_query(id, "localhost"));
        let frame = raw.ip_frame(gw, lease.dns, 17, &q);
        raw.send_wait(&frame)?;
        Ok(raw.wait(
            Duration::from_secs(5),
            |r| {
                r.send(&frame);
            },
            |_, f| {
                let (src, _, proto, l4) = parse_ip(f)?;
                let (sp, dp, b) = parse_udp(l4)?;
                if proto != 17 || src != lease.dns || sp != 53 || dp != port {
                    return None;
                }
                parse_dns(b, id)
            },
        ))
    };
    match resolve(&mut raw, 0x1234) {
        Ok(Some(Ok(a))) => println!("nt-test: net dns: localhost -> {} via {}", ip_text(a), ip_text(lease.dns)),
        other => {
            println!("nt-test: FAIL dns localhost: {other:?}");
            return Err(());
        }
    }

    // TCP to the echo target: SYN, SYN-ACK, data both ways, FIN both ways.
    let me = (raw.ip, 40000 + (std::process::id() % 20000) as u16);
    let msg = b"aetherion raw lane: hello through slirp\n";
    let isn: u32 = 0x1000_0000 ^ std::process::id();
    let syn = raw.ip_frame(gw, ECHO.0, 6, &tcp(me, ECHO, isn, 0, SYN, &[]));
    raw.send_wait(&syn).map_err(|e| println!("nt-test: FAIL SYN: errno {e}"))?;
    let synack = raw.wait(
        Duration::from_secs(5),
        |r| {
            r.send(&syn);
        },
        |_, f| {
            let (src, _, proto, l4) = parse_ip(f)?;
            let s = parse_tcp(l4)?;
            (proto == 6 && src == ECHO.0 && s.sport == ECHO.1 && s.dport == me.1 && s.flags & (SYN | ACK) == SYN | ACK)
                .then_some((s.seq, s.ack))
        },
    );
    let Some((peer_isn, ack)) = synack else {
        println!("nt-test: FAIL no SYN-ACK from {}:{}", ip_text(ECHO.0), ECHO.1);
        return Err(());
    };
    ensure!(ack == isn.wrapping_add(1), "SYN-ACK acks {ack:#x}, want {:#x}", isn.wrapping_add(1));
    let mut rcv = peer_isn.wrapping_add(1);
    let snd = isn.wrapping_add(1);
    let data = raw.ip_frame(gw, ECHO.0, 6, &tcp(me, ECHO, snd, rcv, PSH | ACK, msg));
    raw.send_wait(&data).map_err(|e| println!("nt-test: FAIL data: errno {e}"))?;
    let mut echoed = Vec::new();
    let mut acked = false;
    let got = raw.wait(
        Duration::from_secs(10),
        |r| {
            r.send(&data);
        },
        |r, f| {
            let (src, _, proto, l4) = parse_ip(f)?;
            let s = parse_tcp(l4)?;
            if proto != 6 || src != ECHO.0 || s.sport != ECHO.1 || s.dport != me.1 {
                return None;
            }
            if s.flags & ACK != 0 && s.ack == snd.wrapping_add(msg.len() as u32) {
                acked = true;
            }
            if !s.payload.is_empty() && s.seq == rcv {
                echoed.extend_from_slice(s.payload);
                rcv = rcv.wrapping_add(s.payload.len() as u32);
                let a = r.ip_frame(gw, ECHO.0, 6, &tcp(me, ECHO, snd.wrapping_add(msg.len() as u32), rcv, ACK, &[]));
                r.send(&a);
            }
            (acked && echoed.len() >= msg.len()).then_some(())
        },
    );
    ensure!(got.is_some() && echoed == msg, "echo: acked {acked}, got {:?}", String::from_utf8_lossy(&echoed));
    let fin_seq = snd.wrapping_add(msg.len() as u32);
    let fin = raw.ip_frame(gw, ECHO.0, 6, &tcp(me, ECHO, fin_seq, rcv, FIN | ACK, &[]));
    raw.send_wait(&fin).map_err(|e| println!("nt-test: FAIL FIN: errno {e}"))?;
    let (mut fin_acked, mut peer_fin) = (false, false);
    let closed = raw.wait(
        Duration::from_secs(10),
        |r| {
            r.send(&fin);
        },
        |r, f| {
            let (src, _, proto, l4) = parse_ip(f)?;
            let s = parse_tcp(l4)?;
            if proto != 6 || src != ECHO.0 || s.sport != ECHO.1 || s.dport != me.1 {
                return None;
            }
            if s.flags & ACK != 0 && s.ack == fin_seq.wrapping_add(1) {
                fin_acked = true;
            }
            if s.flags & FIN != 0 && s.seq.wrapping_add(s.payload.len() as u32) == rcv {
                peer_fin = true;
                rcv = rcv.wrapping_add(1);
                let a = r.ip_frame(gw, ECHO.0, 6, &tcp(me, ECHO, fin_seq.wrapping_add(1), rcv, ACK, &[]));
                r.send(&a);
            }
            (fin_acked && peer_fin).then_some(())
        },
    );
    ensure!(closed.is_some(), "close: our FIN acked {fin_acked}, peer FIN {peer_fin}");
    println!("nt-test: net tcp: {}:{} echoed {} bytes, closed both ways", ip_text(ECHO.0), ECHO.1, echoed.len());

    // The Ring-0 blackhole: an OTLP SYN never leaves.
    let otlp = raw.ip_frame(gw, lease.router, 6, &tcp((raw.ip, me.1 + 1), (lease.router, 4317), 7, 0, SYN, &[]));
    ensure!(raw.send_wait(&otlp) == Err(EPERM), "SYN to :4317 was not blackholed");
    // A Ring-3 block rule stops the next DNS query; removing it lets the
    // following one through. The built-in rule 1 stays.
    let mut rule = block_rule(lease.dns, 17, 53);
    ensure!(sys::ioctl(&dev, POLICY_ADD, &mut rule).is_ok(), "POLICY_ADD");
    let id = le32(&rule, 0);
    ensure!(id > 5 && le32(&rule, 16) & 4 != 0, "POLICY_ADD wrote back id {id}, flags {:#x}", le32(&rule, 16));
    ensure!(resolve(&mut raw, 0x2345) == Err(EPERM), "the user rule did not block DNS");
    let mut del = u64::from(id).to_le_bytes();
    ensure!(sys::ioctl(&dev, POLICY_DEL, &mut del).is_ok(), "POLICY_DEL {id}");
    ensure!(sys::ioctl(&dev, POLICY_DEL, &mut del).err() == Some(ENOENT), "POLICY_DEL twice");
    ensure!(matches!(resolve(&mut raw, 0x3456), Ok(Some(Ok(_)))), "DNS after the rule was removed");
    let mut builtin = 1u64.to_le_bytes();
    ensure!(sys::ioctl(&dev, POLICY_DEL, &mut builtin).err() == Some(EPERM), "built-in rule 1 removed");
    println!(
        "nt-test: net blackhole: SYN to :4317 -> EPERM before DMA; user rule {id} blocked DNS -> EPERM, removed; built-in rule 1 stays (EPERM)"
    );
    println!("nt-test: net raw lane: {} frames received", raw.received);
    drop(raw);
    ensure!(nic_info(&dev).is_ok_and(|i| le32(&i, 4) & 2 == 0), "the raw lane outlived its descriptor");
    println!("nt-test: net OK");
    Ok(())
}

mod provider;
pub use provider::{provider, remote};
