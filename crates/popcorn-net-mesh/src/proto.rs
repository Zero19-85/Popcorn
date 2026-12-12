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
/// IP protocol number of TCP (policy matching only: the mesh sends UDP).
pub const PROTO_TCP: u8 = 6;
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
