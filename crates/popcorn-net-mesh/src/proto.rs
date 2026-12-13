//! Ethernet II / IPv4 / UDP: building frames and parsing them strictly.
//!
//! Only what the mesh carries: IPv4 without options or fragments, UDP with a
//! checksum (computed on send, verified on receive when non-zero). Anything
//! else parses as [`Parsed::Other`] and is never delivered to a stream.

use alloc::vec::Vec;

/// EtherType IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// IP protocol number of UDP.
pub const PROTO_UDP: u8 = 17;
/// IP protocol number of TCP (raw lanes and policy matching: PCM1 streams
/// are UDP).
pub const PROTO_TCP: u8 = 6;
/// IP protocol number of ICMP.
pub const PROTO_ICMP: u8 = 1;
/// EtherType ARP.
pub const ETHERTYPE_ARP: u16 = 0x0806;
/// Smallest Ethernet II frame a raw lane may send (the header).
pub const MIN_FRAME: usize = ETH_LEN;
/// Ethernet header bytes.
pub const ETH_LEN: usize = 14;
/// IPv4 header bytes (no options).
pub const IP_LEN: usize = 20;
/// UDP header bytes.
pub const UDP_LEN: usize = 8;
/// All headers before the UDP payload.
pub const HEADERS: usize = ETH_LEN + IP_LEN + UDP_LEN;
/// Largest UDP payload in one 1514-byte frame.
pub const MAX_UDP_PAYLOAD: usize = crate::virtio_net::MAX_FRAME - HEADERS;
/// The broadcast MAC.
pub const BROADCAST: [u8; 6] = [0xff; 6];

/// One UDP endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint {
    /// IPv4 address.
    pub ip: [u8; 4],
    /// UDP port.
    pub port: u16,
}

impl Endpoint {
    /// `ip:port`.
    pub const fn new(ip: [u8; 4], port: u16) -> Self {
        Self { ip, port }
    }

    /// Packed form for audit records: `ip << 16 | port`.
    pub fn packed(&self) -> u64 {
        (u64::from(u32::from_be_bytes(self.ip)) << 16) | u64::from(self.port)
    }
}

/// A parsed UDP datagram (payload as a range of the frame).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Udp {
    /// Destination MAC.
    pub dst_mac: [u8; 6],
    /// Source MAC.
    pub src_mac: [u8; 6],
    /// Source.
    pub src: Endpoint,
    /// Destination.
    pub dst: Endpoint,
    /// Payload offset in the frame.
    pub payload: usize,
    /// Payload length.
    pub len: usize,
}

/// What a received frame is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parsed {
    /// A well-formed UDP/IPv4 datagram.
    Udp(Udp),
    /// IPv4 carrying another protocol: (source, destination, protocol).
    OtherIp([u8; 4], [u8; 4], u8),
    /// Not IPv4, or malformed (bad lengths or checksums).
    Other,
}

/// A raw-lane frame as the policy sees it ([`classify`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame {
    /// ARP for IPv4 over Ethernet: sender and target protocol addresses.
    Arp {
        /// Sender IPv4 address.
        sender: [u8; 4],
        /// Target IPv4 address.
        target: [u8; 4],
    },
    /// IPv4 carrying TCP, UDP or ICMP (ports 0 for ICMP); the layer-4
    /// payload is `frame[payload.0..payload.1]`.
    Ip {
        /// Source address and port.
        src: Endpoint,
        /// Destination address and port.
        dst: Endpoint,
        /// IP protocol.
        proto: u8,
        /// Layer-4 payload range in the frame.
        payload: (usize, usize),
    },
    /// Well formed, but not carried: IPv6, other EtherTypes (VLAN tags
    /// included), IPv4 fragments, IPv4 protocols other than TCP/UDP/ICMP.
    Refused,
    /// Too short, or inconsistent lengths.
    Malformed,
}

/// Classify a whole Ethernet II frame for a raw lane. Only structure is
/// checked (lengths, versions): checksums are the endpoints' business.
pub fn classify(f: &[u8]) -> Frame {
    if f.len() < ETH_LEN {
        return Frame::Malformed;
    }
    match u16::from_be_bytes([f[12], f[13]]) {
        ETHERTYPE_ARP => {
            let a = &f[ETH_LEN..];
            // htype 1 (Ethernet), ptype IPv4, hlen 6, plen 4.
            if a.len() < 28 || a[0..6] != [0, 1, 8, 0, 6, 4] {
                return Frame::Malformed;
            }
            let ip = |o: usize| [a[o], a[o + 1], a[o + 2], a[o + 3]];
            Frame::Arp { sender: ip(14), target: ip(24) }
        }
        ETHERTYPE_IPV4 => {
            let ip = &f[ETH_LEN..];
            if ip.len() < IP_LEN || ip[0] >> 4 != 4 {
                return Frame::Malformed;
            }
            let ihl = usize::from(ip[0] & 0xf) * 4;
            let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            if ihl < IP_LEN || total < ihl || total > ip.len() {
                return Frame::Malformed;
            }
            if u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 {
                return Frame::Refused; // a fragment: never reassembled here
            }
            let src = [ip[12], ip[13], ip[14], ip[15]];
            let dst = [ip[16], ip[17], ip[18], ip[19]];
            let l4 = &ip[ihl..total];
            let base = ETH_LEN + ihl;
            let port = |o: usize| u16::from_be_bytes([l4[o], l4[o + 1]]);
            let (sp, dp, hdr) = match ip[9] {
                PROTO_TCP => {
                    if l4.len() < 20 {
                        return Frame::Malformed;
                    }
                    let off = usize::from(l4[12] >> 4) * 4;
                    if off < 20 || off > l4.len() {
                        return Frame::Malformed;
                    }
                    (port(0), port(2), off)
                }
                PROTO_UDP => {
                    if l4.len() < UDP_LEN {
                        return Frame::Malformed;
                    }
                    (port(0), port(2), UDP_LEN)
                }
                PROTO_ICMP => {
                    if l4.len() < 8 {
                        return Frame::Malformed;
                    }
                    (0, 0, 8)
                }
                _ => return Frame::Refused,
            };
            Frame::Ip {
                src: Endpoint::new(src, sp),
                dst: Endpoint::new(dst, dp),
                proto: ip[9],
                payload: (base + hdr, ETH_LEN + total),
            }
        }
        _ => Frame::Refused,
    }
}

/// The Internet checksum over `data`, starting from `sum`.
pub fn checksum(mut sum: u32, data: &[u8]) -> u16 {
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

fn pseudo(src: [u8; 4], dst: [u8; 4], len: usize) -> u32 {
    let w = |b: [u8; 4]| u32::from(u16::from_be_bytes([b[0], b[1]])) + u32::from(u16::from_be_bytes([b[2], b[3]]));
    w(src) + w(dst) + u32::from(PROTO_UDP) + len as u32
}

/// A complete Ethernet frame carrying `payload` from `src` to `dst`.
pub fn build_udp(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: Endpoint,
    dst: Endpoint,
    ident: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return None;
    }
    let udp_len = UDP_LEN + payload.len();
    let ip_len = IP_LEN + udp_len;
    let mut f = Vec::with_capacity(ETH_LEN + ip_len);
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    // IPv4: version 4, IHL 5, DSCP EF (low latency), DF, TTL 64.
    f.extend_from_slice(&[0x45, 0xb8]);
    f.extend_from_slice(&(ip_len as u16).to_be_bytes());
    f.extend_from_slice(&ident.to_be_bytes());
    f.extend_from_slice(&[0x40, 0x00, 64, PROTO_UDP, 0, 0]);
    f.extend_from_slice(&src.ip);
    f.extend_from_slice(&dst.ip);
    let c = checksum(0, &f[ETH_LEN..ETH_LEN + IP_LEN]);
    f[ETH_LEN + 10..ETH_LEN + 12].copy_from_slice(&c.to_be_bytes());
    // UDP.
    let u = f.len();
    f.extend_from_slice(&src.port.to_be_bytes());
    f.extend_from_slice(&dst.port.to_be_bytes());
    f.extend_from_slice(&(udp_len as u16).to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(payload);
    let mut c = checksum(pseudo(src.ip, dst.ip, udp_len), &f[u..]);
    if c == 0 {
        c = 0xffff;
    }
    f[u + 6..u + 8].copy_from_slice(&c.to_be_bytes());
    Some(f)
}

/// Parse a received frame (only the first `len` bytes of `f` count).
pub fn parse(f: &[u8]) -> Parsed {
    if f.len() < ETH_LEN + IP_LEN || u16::from_be_bytes([f[12], f[13]]) != ETHERTYPE_IPV4 {
        return Parsed::Other;
    }
    let ip = &f[ETH_LEN..];
    if ip[0] != 0x45 {
        return Parsed::Other; // options or not version 4
    }
    let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total < IP_LEN || total > ip.len() || checksum(0, &ip[..IP_LEN]) != 0 {
        return Parsed::Other;
    }
    // More fragments, or a fragment offset: not reassembled.
    if u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 {
        return Parsed::Other;
    }
    let src: [u8; 4] = [ip[12], ip[13], ip[14], ip[15]];
    let dst: [u8; 4] = [ip[16], ip[17], ip[18], ip[19]];
    if ip[9] != PROTO_UDP {
        return Parsed::OtherIp(src, dst, ip[9]);
    }
    let udp = &ip[IP_LEN..total];
    if udp.len() < UDP_LEN {
        return Parsed::Other;
    }
    let ulen = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if ulen < UDP_LEN || ulen != udp.len() {
        return Parsed::Other;
    }
    if u16::from_be_bytes([udp[6], udp[7]]) != 0 && checksum(pseudo(src, dst, ulen), udp) != 0 {
        return Parsed::Other;
    }
    let mut dst_mac = [0u8; 6];
    let mut src_mac = [0u8; 6];
    dst_mac.copy_from_slice(&f[..6]);
    src_mac.copy_from_slice(&f[6..12]);
    Parsed::Udp(Udp {
        dst_mac,
        src_mac,
        src: Endpoint::new(src, u16::from_be_bytes([udp[0], udp[1]])),
        dst: Endpoint::new(dst, u16::from_be_bytes([udp[2], udp[3]])),
        payload: HEADERS,
        len: ulen - UDP_LEN,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_checksums() {
        let a = Endpoint::new([10, 77, 0, 1], 6000);
        let b = Endpoint::new([10, 77, 0, 2], 6001);
        let f = build_udp([2, 0, 0, 0, 0, 1], BROADCAST, a, b, 7, b"hello mesh").unwrap();
        assert_eq!(f.len(), HEADERS + 10);
        let Parsed::Udp(u) = parse(&f) else { panic!("not parsed") };
        assert_eq!((u.src, u.dst, u.len, u.dst_mac), (a, b, 10, BROADCAST));
        assert_eq!(&f[u.payload..u.payload + u.len], b"hello mesh");
        // A flipped payload bit fails the UDP checksum; a header bit the IP one.
        let mut bad = f.clone();
        bad[HEADERS + 3] ^= 1;
        assert_eq!(parse(&bad), Parsed::Other);
        let mut bad = f.clone();
        bad[ETH_LEN + 8] ^= 1; // TTL
        assert_eq!(parse(&bad), Parsed::Other);
        // Truncated, padded (Ethernet minimum frames carry padding: allowed), fragments.
        assert_eq!(parse(&f[..f.len() - 1]), Parsed::Other);
        let mut padded = f.clone();
        padded.extend_from_slice(&[0; 20]);
        assert!(matches!(parse(&padded), Parsed::Udp(_)));
        assert!(build_udp([0; 6], BROADCAST, a, b, 0, &[0; MAX_UDP_PAYLOAD + 1]).is_none());
        assert_eq!(a.packed(), (0x0a4d_0001u64 << 16) | 6000);
    }

    #[test]
    fn raw_frames_are_classified() {
        let a = Endpoint::new([10, 0, 2, 15], 40000);
        let b = Endpoint::new([10, 0, 2, 2], 4317);
        let udp = build_udp([2; 6], BROADCAST, a, b, 1, b"dns?").unwrap();
        assert_eq!(classify(&udp), Frame::Ip { src: a, dst: b, proto: PROTO_UDP, payload: (HEADERS, HEADERS + 4) });
        // TCP: a SYN with 4 bytes of options (data offset 6).
        let mut tcp = udp[..ETH_LEN + IP_LEN].to_vec();
        tcp[ETH_LEN + 9] = PROTO_TCP;
        tcp[ETH_LEN + 2..ETH_LEN + 4].copy_from_slice(&((IP_LEN + 24) as u16).to_be_bytes());
        let mut seg = [0u8; 24];
        seg[0..2].copy_from_slice(&a.port.to_be_bytes());
        seg[2..4].copy_from_slice(&b.port.to_be_bytes());
        seg[12] = 6 << 4;
        seg[13] = 0x02; // SYN
        tcp.extend_from_slice(&seg);
        let t = ETH_LEN + IP_LEN + 24;
        assert_eq!(classify(&tcp), Frame::Ip { src: a, dst: b, proto: PROTO_TCP, payload: (t, t) });
        let mut bad = tcp.clone();
        bad[ETH_LEN + IP_LEN + 12] = 7 << 4; // data offset past the segment
        assert_eq!(classify(&bad), Frame::Malformed);
        // ARP request who-has 10.0.2.2 tell 10.0.2.15.
        let mut arp = alloc::vec![0xff; 6];
        arp.extend_from_slice(&[2; 6]);
        arp.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        arp.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend_from_slice(&[2; 6]);
        arp.extend_from_slice(&a.ip);
        arp.extend_from_slice(&[0; 6]);
        arp.extend_from_slice(&b.ip);
        assert_eq!(classify(&arp), Frame::Arp { sender: a.ip, target: b.ip });
        assert_eq!(classify(&arp[..40]), Frame::Malformed);
        // IPv6, a VLAN tag, a fragment, IGMP: refused; runts malformed.
        let mut v6 = udp.clone();
        v6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        assert_eq!(classify(&v6), Frame::Refused);
        v6[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        assert_eq!(classify(&v6), Frame::Refused);
        let mut frag = udp.clone();
        frag[ETH_LEN + 6] = 0x20; // more fragments
        assert_eq!(classify(&frag), Frame::Refused);
        let mut igmp = udp.clone();
        igmp[ETH_LEN + 9] = 2;
        assert_eq!(classify(&igmp), Frame::Refused);
        assert_eq!(classify(&udp[..13]), Frame::Malformed);
        let mut long = udp.clone();
        long[ETH_LEN + 2..ETH_LEN + 4].copy_from_slice(&2000u16.to_be_bytes());
        assert_eq!(classify(&long), Frame::Malformed);
    }

    #[test]
    fn non_udp_is_classified() {
        let a = Endpoint::new([10, 0, 0, 1], 1);
        let mut f = build_udp([0; 6], BROADCAST, a, a, 0, b"x").unwrap();
        f[ETH_LEN + 9] = PROTO_TCP;
        f[ETH_LEN + 10..ETH_LEN + 12].copy_from_slice(&[0, 0]);
        let c = checksum(0, &f[ETH_LEN..ETH_LEN + IP_LEN]);
        f[ETH_LEN + 10..ETH_LEN + 12].copy_from_slice(&c.to_be_bytes());
        assert_eq!(parse(&f), Parsed::OtherIp(a.ip, a.ip, PROTO_TCP));
        f[12] = 0x86; // IPv6 ethertype
        assert_eq!(parse(&f), Parsed::Other);
    }
}
