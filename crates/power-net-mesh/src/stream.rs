//! Framed, TSC-stamped stream packets and their optional session security.
//!
//! A frame is the UDP payload of one datagram:
//!
//! ```text
//! 0   magic "PCM1"        4   kind u8      5   flags u8    6  reserved u16 (0)
//! 8   stream u32 (the sender's stream id)  12  len u32 (payload bytes)
//! 16  seq u64 (per sender, strictly increasing)
//! 24  tsc u64 (the sender's monotonic TSC stamp: the HID provenance clock)
//! 32  payload [len]  (ciphertext when ENCRYPTED)
//! 32+len  tag [16]   (BLAKE3 over header + payload: keyed when KEYED)
//! ```
//!
//! **Sessions.** Without authentication the tag is a plain BLAKE3 checksum
//! (integrity against corruption, not against an attacker). With it, the
//! initiator sends `HELLO` carrying a fresh ML-KEM-768 encapsulation key; the
//! responder encapsulates to it and answers `ACCEPT` with the ciphertext.
//! Both derive per-direction MAC and encryption keys from the shared secret,
//! the transcript `BLAKE3(ek ‖ ct)` and an optional 32-byte pre-shared key.
//! The KEM alone gives confidentiality against a passive observer; the PSK
//! (which also keys the handshake frames' tags) authenticates the peers. Data
//! frames are encrypt-then-MAC: a keyed-BLAKE3 keystream bound to (direction
//! key, sequence number, block) and a 128-bit keyed-BLAKE3 tag. A receiver
//! refuses bad tags, replayed or reordered sequence numbers, a TSC behind
//! the previous frame's and (once keyed) any unkeyed frame: no downgrade.

use alloc::vec::Vec;

use cherub_crypto::blake3;
use cherub_crypto::mlkem::{self, CT_BYTES, DecapsKey, EK_BYTES, EncapsKey};
use cherub_crypto::secret::{Wipe, wipe};

/// Frame magic.
pub const MAGIC: [u8; 4] = *b"PCM1";
/// Header bytes.
pub const HEADER: usize = 32;
/// Tag bytes.
pub const TAG: usize = 16;
/// Largest payload of one frame (one 1514-byte Ethernet frame).
pub const MAX_PAYLOAD: usize = crate::proto::MAX_UDP_PAYLOAD - HEADER - TAG;

/// Frame kinds a client may send (`1..=0x7f`).
pub const KIND_VIDEO: u8 = 1;
/// Input events (the HID provenance clock stamps them).
pub const KIND_INPUT: u8 = 2;
/// Audio.
pub const KIND_AUDIO: u8 = 3;
/// Opaque data.
pub const KIND_DATA: u8 = 4;
/// Handshake: the initiator's encapsulation key.
pub const KIND_HELLO: u8 = 0x80;
/// Handshake: the responder's ciphertext.
pub const KIND_ACCEPT: u8 = 0x81;

/// Payload is encrypted.
pub const FLAG_ENCRYPTED: u8 = 1;
/// Tag is keyed.
pub const FLAG_KEYED: u8 = 2;

const CTX_HANDSHAKE: &str = "power-net-mesh 2026-12 handshake tag key";
const CTX_I2R_MAC: &str = "power-net-mesh 2026-12 initiator->responder mac";
const CTX_I2R_ENC: &str = "power-net-mesh 2026-12 initiator->responder enc";
const CTX_R2I_MAC: &str = "power-net-mesh 2026-12 responder->initiator mac";
const CTX_R2I_ENC: &str = "power-net-mesh 2026-12 responder->initiator enc";

/// Why a frame was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// Not a frame (magic, lengths, reserved bits).
    Malformed,
    /// The tag does not verify.
    BadTag,
    /// Sequence number not above the last accepted one.
    Replay,
    /// TSC behind the last accepted frame's.
    Clock,
    /// Unkeyed frame on a keyed session (or a keyed one on a plain session).
    Downgrade,
    /// Data before the session is established, or an unexpected handshake.
    NotReady,
    /// Payload too large for one frame.
    TooLarge,
}

impl StreamError {
    /// Stable code for audit records.
    pub fn code(self) -> u64 {
        match self {
            Self::Malformed => 1,
            Self::BadTag => 2,
            Self::Replay => 3,
            Self::Clock => 4,
            Self::Downgrade => 5,
            Self::NotReady => 6,
            Self::TooLarge => 7,
        }
    }
}

/// How a stream authenticates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    /// No session: checksummed, unencrypted frames.
    None,
    /// Start the ML-KEM handshake (optionally mixing a pre-shared key).
    Initiate(Option<[u8; 32]>),
    /// Answer the peer's handshake.
    Respond(Option<[u8; 32]>),
}

/// A decoded frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Kind.
    pub kind: u8,
    /// Flags.
    pub flags: u8,
    /// Sender's stream id.
    pub stream: u32,
    /// Payload bytes.
    pub len: u32,
    /// Sequence number.
    pub seq: u64,
    /// TSC stamp.
    pub tsc: u64,
}

impl Header {
    /// Encode.
    pub fn encode(&self) -> [u8; HEADER] {
        let mut h = [0u8; HEADER];
        h[..4].copy_from_slice(&MAGIC);
        h[4] = self.kind;
        h[5] = self.flags;
        h[8..12].copy_from_slice(&self.stream.to_le_bytes());
        h[12..16].copy_from_slice(&self.len.to_le_bytes());
        h[16..24].copy_from_slice(&self.seq.to_le_bytes());
        h[24..32].copy_from_slice(&self.tsc.to_le_bytes());
        h
    }

    /// Decode (magic, reserved bits and flags checked; not the length).
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < HEADER || b[..4] != MAGIC || b[6] != 0 || b[7] != 0 || b[5] & !(FLAG_ENCRYPTED | FLAG_KEYED) != 0 {
            return None;
        }
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"));
        Some(Self { kind: b[4], flags: b[5], stream: u32_at(8), len: u32_at(12), seq: u64_at(16), tsc: u64_at(24) })
    }
}

/// One direction's keys.
#[derive(Clone)]
struct Keys {
    mac: [u8; 32],
    enc: [u8; 32],
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.mac.wipe();
        self.enc.wipe();
    }
}

impl core::fmt::Debug for Keys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Keys(..)")
    }
}

fn tag(key: Option<&[u8; 32]>, header: &[u8], payload: &[u8]) -> [u8; TAG] {
    let mut h = match key {
        Some(k) => blake3::Hasher::new_keyed(k),
        None => blake3::Hasher::new(),
    };
    h.update(header).update(payload);
    let mut t = [0u8; TAG];
    t.copy_from_slice(&h.finalize().0[..TAG]);
    t
}

/// XOR `data` with the keystream of (`key`, `seq`).
fn keystream(key: &[u8; 32], seq: u64, data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(32).enumerate() {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&seq.to_le_bytes());
        nonce[8..].copy_from_slice(&(i as u32).to_le_bytes());
        let block = blake3::keyed_hash(key, &nonce);
        for (b, k) in chunk.iter_mut().zip(block.0.iter()) {
            *b ^= k;
        }
    }
}

/// Where the session is.
#[derive(Clone, Debug)]
enum State {
    /// No authentication.
    Plain,
    /// Initiator: `HELLO` sent with this key, waiting for `ACCEPT`.
    AwaitAccept(DecapsKey),
    /// Responder: waiting for `HELLO`.
    AwaitHello,
    /// Keys in place. A responder remembers the `HELLO` key and its answer
    /// (a retransmitted `HELLO` gets the same `ACCEPT`).
    Established { tx: Keys, rx: Keys, answered: Option<(blake3::Digest, Vec<u8>)> },
}

/// What [`Session::open`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Received {
    /// Application data (payload decrypted).
    Data {
        /// Header.
        header: Header,
        /// Plaintext.
        payload: Vec<u8>,
    },
    /// A handshake frame, consumed; `reply` is a frame to send back.
    Handshake {
        /// The session is established now.
        established: bool,
        /// `ACCEPT` to send (responder).
        reply: Option<Vec<u8>>,
    },
}

/// One end of a stream.
#[derive(Debug)]
pub struct Session {
    stream: u32,
    state: State,
    /// Handshake tag key (from the PSK).
    hs_key: Option<[u8; 32]>,
    psk: Option<[u8; 32]>,
    tx_seq: u64,
    rx_seq: Option<u64>,
    rx_tsc: u64,
}

fn derive(ss: &[u8; 32], ek: &[u8], ct: &[u8], psk: Option<&[u8; 32]>, initiator: bool) -> (Keys, Keys) {
    let mut t = blake3::Hasher::new();
    t.update(ek).update(ct);
    let th = t.finalize();
    let mut material = Vec::with_capacity(97);
    material.extend_from_slice(ss);
    material.extend_from_slice(th.as_bytes());
    material.push(u8::from(psk.is_some()));
    material.extend_from_slice(psk.unwrap_or(&[0; 32]));
    let i2r = Keys { mac: blake3::derive_key(CTX_I2R_MAC, &material), enc: blake3::derive_key(CTX_I2R_ENC, &material) };
    let r2i = Keys { mac: blake3::derive_key(CTX_R2I_MAC, &material), enc: blake3::derive_key(CTX_R2I_ENC, &material) };
    wipe(&mut material);
    if initiator { (i2r, r2i) } else { (r2i, i2r) }
}

/// The PSK and the handshake key are wiped with the session (the
/// direction keys and an initiator's ML-KEM key wipe themselves).
impl Drop for Session {
    fn drop(&mut self) {
        if let Some(k) = self.hs_key.as_mut() {
            k.wipe();
        }
        if let Some(k) = self.psk.as_mut() {
            k.wipe();
        }
    }
}

impl Session {
    /// A session for the sender's stream `stream`; for an initiator,
    /// `rng` provides the ML-KEM seeds.
    pub fn new(stream: u32, auth: Auth, rng: &mut dyn FnMut(&mut [u8])) -> Self {
        let (state, psk) = match auth {
            Auth::None => (State::Plain, None),
            Auth::Initiate(psk) => {
                let mut d = [0u8; 32];
                let mut z = [0u8; 32];
                rng(&mut d);
                rng(&mut z);
                let dk = mlkem::keygen(&d, &z);
                d.wipe();
                z.wipe();
                (State::AwaitAccept(dk), psk)
            }
            Auth::Respond(psk) => (State::AwaitHello, psk),
        };
        let hs_key = psk.map(|k| blake3::derive_key(CTX_HANDSHAKE, &k));
        Self { stream, state, hs_key, psk, tx_seq: 0, rx_seq: None, rx_tsc: 0 }
    }

    /// Whether data may flow.
    pub fn established(&self) -> bool {
        matches!(self.state, State::Plain | State::Established { .. })
    }

    /// Whether frames are encrypted and keyed.
    pub fn keyed(&self) -> bool {
        matches!(self.state, State::Established { .. })
    }

    /// Frames sent so far (the next sequence number).
    pub fn sent(&self) -> u64 {
        self.tx_seq
    }

    fn frame(&mut self, kind: u8, flags: u8, mut payload: Vec<u8>, tsc: u64, keys: Option<&Keys>) -> Vec<u8> {
        let seq = self.tx_seq;
        self.tx_seq += 1;
        let header = Header { kind, flags, stream: self.stream, len: payload.len() as u32, seq, tsc }.encode();
        if let Some(k) = keys.filter(|_| flags & FLAG_ENCRYPTED != 0) {
            keystream(&k.enc, seq, &mut payload);
        }
        let mac_key = match (keys, flags & FLAG_KEYED != 0) {
            (Some(k), true) => Some(&k.mac),
            (None, true) => self.hs_key.as_ref(),
            _ => None,
        };
        let t = tag(mac_key, &header, &payload);
        let mut f = Vec::with_capacity(HEADER + payload.len() + TAG);
        f.extend_from_slice(&header);
        f.extend_from_slice(&payload);
        f.extend_from_slice(&t);
        f
    }

    /// The initiator's `HELLO` (again, while waiting for `ACCEPT`).
    pub fn hello(&mut self, tsc: u64) -> Option<Vec<u8>> {
        let State::AwaitAccept(dk) = &self.state else { return None };
        let ek = dk.encaps_key().as_bytes().to_vec();
        let flags = if self.hs_key.is_some() { FLAG_KEYED } else { 0 };
        Some(self.frame(KIND_HELLO, flags, ek, tsc, None))
    }

    /// Seal application data of `kind` stamped `tsc`.
    pub fn seal(&mut self, kind: u8, payload: &[u8], tsc: u64) -> Result<Vec<u8>, StreamError> {
        if kind == 0 || kind >= KIND_HELLO {
            return Err(StreamError::Malformed);
        }
        if payload.len() > MAX_PAYLOAD {
            return Err(StreamError::TooLarge);
        }
        match &self.state {
            State::Plain => Ok(self.frame(kind, 0, payload.to_vec(), tsc, None)),
            State::Established { tx, .. } => {
                let tx = tx.clone();
                Ok(self.frame(kind, FLAG_ENCRYPTED | FLAG_KEYED, payload.to_vec(), tsc, Some(&tx)))
            }
            _ => Err(StreamError::NotReady),
        }
    }

    /// Check and decode a received frame (the whole UDP payload). `now_tsc`
    /// bounds its stamp from above (pass `u64::MAX` for a peer outside this
    /// machine's TSC domain) and stamps a handshake reply.
    pub fn open(&mut self, f: &[u8], rng: &mut dyn FnMut(&mut [u8]), now_tsc: u64) -> Result<Received, StreamError> {
        let h = Header::decode(f).ok_or(StreamError::Malformed)?;
        let len = h.len as usize;
        if f.len() != HEADER + len + TAG {
            return Err(StreamError::Malformed);
        }
        let (header, rest) = f.split_at(HEADER);
        let (body, t) = rest.split_at(len);
        let handshake = h.kind >= KIND_HELLO;
        let rx_keys = match &self.state {
            State::Established { rx, .. } if !handshake => Some(rx.clone()),
            _ => None,
        };
        // Which tag key the frame must carry.
        let want_flags = match (&self.state, handshake) {
            (State::Plain, false) => 0,
            (State::Established { .. }, false) => FLAG_ENCRYPTED | FLAG_KEYED,
            (State::Plain, true) => return Err(StreamError::Downgrade),
            (_, true) => {
                if self.hs_key.is_some() {
                    FLAG_KEYED
                } else {
                    0
                }
            }
            (_, false) => return Err(StreamError::NotReady),
        };
        if h.flags != want_flags {
            return Err(StreamError::Downgrade);
        }
        let mac_key = match (&rx_keys, want_flags & FLAG_KEYED != 0) {
            (Some(k), true) => Some(&k.mac),
            (None, true) => self.hs_key.as_ref(),
            _ => None,
        };
        if !cherub_crypto::ct_eq(&tag(mac_key, header, body), t) {
            return Err(StreamError::BadTag);
        }
        if self.rx_seq.is_some_and(|s| h.seq <= s) {
            return Err(StreamError::Replay);
        }
        if h.tsc < self.rx_tsc || h.tsc > now_tsc {
            return Err(StreamError::Clock);
        }
        let r = if handshake {
            self.handshake(&h, body, rng, now_tsc)?
        } else {
            let mut payload = body.to_vec();
            if let Some(k) = &rx_keys {
                keystream(&k.enc, h.seq, &mut payload);
            }
            Received::Data { header: h, payload }
        };
        self.rx_seq = Some(h.seq);
        self.rx_tsc = h.tsc;
        Ok(r)
    }

    fn handshake(
        &mut self,
        h: &Header,
        body: &[u8],
        rng: &mut dyn FnMut(&mut [u8]),
        now_tsc: u64,
    ) -> Result<Received, StreamError> {
        match (h.kind, &self.state) {
            (KIND_HELLO, State::AwaitHello) => {
                let ek = EncapsKey::from_bytes(body).ok_or(StreamError::Malformed)?;
                let mut m = [0u8; 32];
                rng(&mut m);
                let (mut ss, ct) = ek.encapsulate(&m);
                let (tx, rx) = derive(&ss, body, &ct, self.psk.as_ref(), false);
                ss.wipe();
                m.wipe();
                let flags = if self.hs_key.is_some() { FLAG_KEYED } else { 0 };
                let reply = self.frame(KIND_ACCEPT, flags, ct.to_vec(), now_tsc, None);
                self.state = State::Established { tx, rx, answered: Some((blake3::hash(body), ct.to_vec())) };
                Ok(Received::Handshake { established: true, reply: Some(reply) })
            }
            (KIND_HELLO, State::Established { answered: Some((ek, ct)), .. }) if *ek == blake3::hash(body) => {
                // The initiator missed our ACCEPT: the same answer again.
                let ct = ct.clone();
                let flags = if self.hs_key.is_some() { FLAG_KEYED } else { 0 };
                let reply = self.frame(KIND_ACCEPT, flags, ct, now_tsc, None);
                Ok(Received::Handshake { established: true, reply: Some(reply) })
            }
            (KIND_ACCEPT, State::AwaitAccept(dk)) => {
                let ct: &[u8; CT_BYTES] = body.try_into().map_err(|_| StreamError::Malformed)?;
                let mut ss = dk.decapsulate(ct);
                let ek: [u8; EK_BYTES] = *dk.encaps_key().as_bytes();
                let (tx, rx) = derive(&ss, &ek, ct, self.psk.as_ref(), true);
                ss.wipe();
                self.state = State::Established { tx, rx, answered: None };
                Ok(Received::Handshake { established: true, reply: None })
            }
            _ => Err(StreamError::NotReady),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> impl FnMut(&mut [u8]) {
        let mut ctr = 0u64;
        move |b: &mut [u8]| {
            for chunk in b.chunks_mut(32) {
                ctr += 1;
                let d = blake3::hash(&ctr.to_le_bytes());
                chunk.copy_from_slice(&d.0[..chunk.len()]);
            }
        }
    }

    fn pair(a: Option<[u8; 32]>, b: Option<[u8; 32]>) -> (Session, Session) {
        let mut r = rng();
        let mut i = Session::new(1, Auth::Initiate(a), &mut r);
        let mut s = Session::new(2, Auth::Respond(b), &mut r);
        let hello = i.hello(100).unwrap();
        assert!(!i.established() && !s.established());
        match s.open(&hello, &mut r, 1000) {
            Ok(Received::Handshake { established: true, reply: Some(accept) }) => {
                assert_eq!(i.open(&accept, &mut r, 1000), Ok(Received::Handshake { established: true, reply: None }));
            }
            other => panic!("handshake: {other:?}"),
        }
        (i, s)
    }

    #[test]
    fn plain_frames_round_trip() {
        let mut r = rng();
        let mut a = Session::new(7, Auth::None, &mut r);
        let mut b = Session::new(8, Auth::None, &mut r);
        let f = a.seal(KIND_VIDEO, b"frame-0", 500).unwrap();
        assert_eq!(f.len(), HEADER + 7 + TAG);
        let Ok(Received::Data { header, payload }) = b.open(&f, &mut r, 600) else { panic!() };
        assert_eq!((header.kind, header.stream, header.seq, header.tsc, header.flags), (KIND_VIDEO, 7, 0, 500, 0));
        assert_eq!(payload, b"frame-0");
        assert_eq!(b.open(&f, &mut r, 600), Err(StreamError::Replay));
        let mut bad = a.seal(KIND_VIDEO, b"frame-1", 501).unwrap();
        bad[HEADER] ^= 1;
        assert_eq!(b.open(&bad, &mut r, 600), Err(StreamError::BadTag), "checksum catches corruption");
        // A frame from the future of this receiver's clock, then one behind the last.
        let future = a.seal(KIND_VIDEO, b"x", 10_000).unwrap();
        assert_eq!(b.open(&future, &mut r, 600), Err(StreamError::Clock));
        let behind = a.seal(KIND_VIDEO, b"x", 499).unwrap();
        assert_eq!(b.open(&behind, &mut r, 600), Err(StreamError::Clock));
        assert_eq!(a.seal(KIND_HELLO, b"", 1), Err(StreamError::Malformed));
        assert_eq!(a.seal(KIND_DATA, &[0; MAX_PAYLOAD + 1], 1), Err(StreamError::TooLarge));
        assert_eq!(b.open(&f[..20], &mut r, 600), Err(StreamError::Malformed));
    }

    #[test]
    fn keyed_sessions_encrypt_and_authenticate() {
        let psk = Some([9u8; 32]);
        let (mut i, mut s) = pair(psk, psk);
        assert!(i.keyed() && s.keyed());
        let mut r = rng();
        let f = i.seal(KIND_VIDEO, b"secret frame payload, longer than one keystream block", 2000).unwrap();
        assert!(!f.windows(6).any(|w| w == b"secret"), "ciphertext on the wire");
        let Ok(Received::Data { header, payload }) = s.open(&f, &mut r, 3000) else { panic!() };
        assert_eq!(header.flags, FLAG_ENCRYPTED | FLAG_KEYED);
        assert_eq!(payload, b"secret frame payload, longer than one keystream block");
        // The other direction uses other keys.
        let back = s.seal(KIND_INPUT, b"key-down A", 2500).unwrap();
        let Ok(Received::Data { payload, .. }) = i.open(&back, &mut r, 3000) else { panic!() };
        assert_eq!(payload, b"key-down A");
        // Reflection (our own frame sent back) fails: different direction keys.
        let mine = i.seal(KIND_VIDEO, b"x", 2600).unwrap();
        assert_eq!(i.open(&mine, &mut r, 3000), Err(StreamError::BadTag));
        // Tampering, replay and downgrade.
        let mut t = i.seal(KIND_VIDEO, b"abc", 2700).unwrap();
        t[HEADER + 1] ^= 0x20;
        assert_eq!(s.open(&t, &mut r, 3000), Err(StreamError::BadTag));
        assert_eq!(s.open(&f, &mut r, 3000), Err(StreamError::Replay));
        let mut plain = Session::new(1, Auth::None, &mut r);
        let p = plain.seal(KIND_VIDEO, b"x", 2800).unwrap();
        assert_eq!(s.open(&p, &mut r, 3000), Err(StreamError::Downgrade));
    }

    #[test]
    fn handshake_failures() {
        let mut r = rng();
        // Mismatched PSKs: the HELLO's tag fails at once.
        let mut i = Session::new(1, Auth::Initiate(Some([1; 32])), &mut r);
        let mut s = Session::new(2, Auth::Respond(Some([2; 32])), &mut r);
        let hello = i.hello(10).unwrap();
        assert_eq!(s.open(&hello, &mut r, 100), Err(StreamError::BadTag));
        assert!(!s.established());
        // Data before the handshake.
        assert_eq!(i.seal(KIND_VIDEO, b"x", 11), Err(StreamError::NotReady));
        // No PSK on either side: established, but a man in the middle with
        // its own key pair would be noticed only by an outer check (documented).
        let (mut a, mut b) = pair(None, None);
        let f = a.seal(KIND_DATA, b"ok", 2000).unwrap();
        assert!(matches!(b.open(&f, &mut r, 3000), Ok(Received::Data { .. })));
        // A retransmitted HELLO gets the same ACCEPT; a different one is refused.
        let mut i2 = Session::new(3, Auth::Initiate(None), &mut r);
        let mut s2 = Session::new(4, Auth::Respond(None), &mut r);
        let h1 = i2.hello(10).unwrap();
        let Ok(Received::Handshake { reply: Some(a1), .. }) = s2.open(&h1, &mut r, 100) else { panic!() };
        let h2 = i2.hello(20).unwrap();
        let Ok(Received::Handshake { reply: Some(a2), .. }) = s2.open(&h2, &mut r, 100) else { panic!() };
        assert_eq!(a1[HEADER..HEADER + CT_BYTES], a2[HEADER..HEADER + CT_BYTES]);
        let mut other = Session::new(5, Auth::Initiate(None), &mut r);
        let h3 = other.hello(30).unwrap();
        assert!(s2.open(&h3, &mut r, 100).is_err(), "a second initiator cannot re-key");
        assert!(matches!(i2.open(&a2, &mut r, 100), Ok(Received::Handshake { established: true, .. })));
        let f = i2.seal(KIND_VIDEO, b"after retransmit", 50).unwrap();
        assert!(matches!(s2.open(&f, &mut r, 100), Ok(Received::Data { .. })));
        // Wrong-length ACCEPT.
        let mut i3 = Session::new(6, Auth::Initiate(None), &mut r);
        let mut bogus = Header { kind: KIND_ACCEPT, flags: 0, stream: 9, len: 3, seq: 0, tsc: 1 }.encode().to_vec();
        bogus.extend_from_slice(b"abc");
        let t = tag(None, &bogus[..HEADER], b"abc");
        bogus.extend_from_slice(&t);
        assert_eq!(i3.open(&bogus, &mut r, 100), Err(StreamError::Malformed));
    }
}
