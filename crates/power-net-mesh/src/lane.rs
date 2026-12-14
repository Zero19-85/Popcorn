//! The stream bypass lane: a `dominion-ring` `IoRing` plus two shared areas.
//!
//! * **Ring** (`Object::Ring`, owned by the mesh service; the client holds a
//!   READ | WRITE capability derived for it): an SPSC submission queue of
//!   [`SQ_ENTRIES`] and a completion queue of [`CQ_ENTRIES`]. The ring is
//!   never mapped into a device domain.
//! * **Transmit area** (the stream's own, [`TX_SLOTS`] slots of
//!   [`SLOT`] bytes): the client writes a payload at `slot * SLOT` and
//!   submits [`OP_SEND`]. The kernel copies it once into kernel memory, judges
//!   it (policy table + filter hook), seals it and hands the frame to the
//!   device: the bytes judged are the bytes sent. This area is never mapped
//!   for a device.
//! * **Receive area** (the NIC's, [`RX_SLOTS`] slots): mapped rw- into the
//!   NIC's IOMMU domain; the device writes each frame straight into a slot
//!   at [`RX_FRAME`] (16-byte aligned, as Realtek receive buffers must be; a
//!   VirtIO NIC's 12-byte `virtio_net_hdr` sits just before it). The kernel verifies it in place (and decrypts
//!   it in place), then completes a [`RECV_TAG`] entry naming the slot: the
//!   client reads the payload at `slot * SLOT + `[`RX_PAYLOAD`] where the
//!   device put it (zero-copy) and gives the slot back with [`OP_RECYCLE`].
//!   A NIC has one receiving stream at a time. A slot is zeroed before it is
//!   posted to the device again, and a packet that is dropped (blackholed,
//!   failed tag, not for the stream) is never completed to the client.
//!
//! | submission    | `addr`  | `len`   | `flags` | completion `result`                  |
//! |---------------|---------|---------|---------|--------------------------------------|
//! | `OP_SEND`     | tx slot | bytes   | kind    | sequence number, or `-errno`         |
//! | `OP_RECYCLE`  | rx slot | -       | -       | none (an error completes `-EINVAL`)  |
//!
//! Errors of `OP_SEND`: `-EPERM` blackholed (policy or filter hook; audited
//! `NetBlocked`), `-EAGAIN` handshake pending or device queue full, `-EINVAL`
//! bad slot / kind / `user_data` with bit 63 set, `-EMSGSIZE` too large.
//!
//! A **raw lane** ([`decode_raw`]) uses the same ring, opcodes and areas,
//! but an `OP_SEND` carries a whole Ethernet II frame of
//! [`proto::MIN_FRAME`]`..=`[`MAX_RAW_FRAME`] bytes (`flags` and `arg` 0),
//! and its receive area is the lane's own: a completion names a slot whose
//! frame starts at [`RX_FRAME`] (kind 0, `result` = frame bytes). Raw sends
//! also fail `-EINVAL` for a source MAC that is not the NIC's or a
//! malformed frame, and `-EPERM` for a kind the mesh does not carry.

use dominion_ring::{Cqe, RingConfig, Sqe};

use crate::{proto, stream, virtio_net};

/// Bytes per slot.
pub const SLOT: usize = virtio_net::BUF_LEN;
/// Slots of a transmit area.
pub const TX_SLOTS: usize = 32;
/// Pages of a transmit area.
pub const TX_PAGES: usize = TX_SLOTS * SLOT / 4096;
/// Slots of a NIC's receive area (= receive-queue entries).
pub const RX_SLOTS: usize = 64;
/// Pages of a receive area.
pub const RX_PAGES: usize = RX_SLOTS * SLOT / 4096;
/// Submission-queue entries.
pub const SQ_ENTRIES: u32 = 64;
/// Completion-queue entries.
pub const CQ_ENTRIES: u32 = 128;
/// Offset of the Ethernet frame in a receive slot (16-byte aligned; at
/// least the VirtIO header in front of it).
pub const RX_FRAME: usize = 16;
/// Offset of the stream header in a receive slot.
pub const RX_HEADER: usize = RX_FRAME + proto::HEADERS;
/// Offset of the payload in a receive slot.
pub const RX_PAYLOAD: usize = RX_HEADER + stream::HEADER;

/// Largest frame a raw lane sends (Ethernet II, no FCS).
pub const MAX_RAW_FRAME: usize = virtio_net::MAX_FRAME;

/// Send the payload in a transmit slot.
pub const OP_SEND: u16 = 1;
/// Give a receive slot back.
pub const OP_RECYCLE: u16 = 2;
/// Bit 63 of a completion's `user_data`: a received frame.
pub const RECV_TAG: u64 = 1 << 63;

/// `EPERM`: blackholed.
pub const EPERM: i64 = 1;
/// `EAGAIN`.
pub const EAGAIN: i64 = 11;
/// `EINVAL`.
pub const EINVAL: i64 = 22;
/// `EMSGSIZE`.
pub const EMSGSIZE: i64 = 90;

/// The ring's shape.
pub fn ring_config() -> RingConfig {
    RingConfig::new(SQ_ENTRIES, Some(CQ_ENTRIES), false).expect("static ring geometry")
}

/// Pages the ring needs.
pub fn ring_pages() -> usize {
    (ring_config().words() * 8).div_ceil(4096)
}

/// A decoded submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Send `len` bytes of transmit slot `slot` as a frame of `kind`.
    Send {
        /// Slot.
        slot: usize,
        /// Bytes.
        len: usize,
        /// Frame kind.
        kind: u8,
        /// Echoed in the completion.
        user_data: u64,
    },
    /// Give receive slot `slot` back.
    Recycle {
        /// Slot.
        slot: usize,
        /// Echoed in an error completion.
        user_data: u64,
    },
    /// Malformed: complete with `-errno`.
    Bad {
        /// Echoed.
        user_data: u64,
        /// Negative errno.
        errno: i64,
    },
}

/// Decode and validate one submission.
pub fn decode(s: &Sqe) -> Op {
    let user_data = s.user_data;
    if user_data & RECV_TAG != 0 {
        return Op::Bad { user_data, errno: -EINVAL };
    }
    match s.opcode {
        OP_SEND => {
            let kind = s.flags as u8;
            let slot = s.addr as usize;
            if s.addr >= TX_SLOTS as u64 || s.flags > 0xff || kind == 0 || kind >= stream::KIND_HELLO {
                return Op::Bad { user_data, errno: -EINVAL };
            }
            if s.len as usize > stream::MAX_PAYLOAD {
                return Op::Bad { user_data, errno: -EMSGSIZE };
            }
            Op::Send { slot, len: s.len as usize, kind, user_data }
        }
        OP_RECYCLE if s.addr < RX_SLOTS as u64 => Op::Recycle { slot: s.addr as usize, user_data },
        _ => Op::Bad { user_data, errno: -EINVAL },
    }
}

/// Decode and validate one submission of a raw lane (a [`Op::Send`] has
/// kind 0).
pub fn decode_raw(s: &Sqe) -> Op {
    let user_data = s.user_data;
    if user_data & RECV_TAG != 0 || s.arg != 0 {
        return Op::Bad { user_data, errno: -EINVAL };
    }
    match s.opcode {
        OP_SEND => {
            if s.addr >= TX_SLOTS as u64 || s.flags != 0 || (s.len as usize) < proto::MIN_FRAME {
                return Op::Bad { user_data, errno: -EINVAL };
            }
            if s.len as usize > MAX_RAW_FRAME {
                return Op::Bad { user_data, errno: -EMSGSIZE };
            }
            Op::Send { slot: s.addr as usize, len: s.len as usize, kind: 0, user_data }
        }
        OP_RECYCLE if s.addr < RX_SLOTS as u64 => Op::Recycle { slot: s.addr as usize, user_data },
        _ => Op::Bad { user_data, errno: -EINVAL },
    }
}

/// The completion announcing a received frame of `kind` and `len` payload
/// bytes in receive slot `slot`.
pub fn recv_cqe(slot: usize, kind: u8, len: usize) -> Cqe {
    Cqe { user_data: RECV_TAG | (u64::from(kind) << 16) | slot as u64, result: len as i64 }
}

/// `(slot, kind, len)` of a receive completion.
pub fn parse_recv(c: &Cqe) -> Option<(usize, u8, usize)> {
    (c.user_data & RECV_TAG != 0 && c.result >= 0).then_some((
        (c.user_data & 0xffff) as usize,
        (c.user_data >> 16) as u8,
        c.result as usize,
    ))
}

// A received frame's largest payload and tag fit in one slot, and the
// VirtIO header fits in front of the frame.
const _: () = assert!(RX_PAYLOAD + stream::MAX_PAYLOAD + stream::TAG <= SLOT);
const _: () = assert!(RX_FRAME >= virtio_net::HDR_LEN && RX_FRAME.is_multiple_of(16));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_encoding() {
        assert_eq!((TX_PAGES, RX_PAGES), (16, 32));
        assert_eq!((RX_FRAME, RX_HEADER, RX_PAYLOAD), (16, 58, 90));
        assert!(ring_pages() <= 2);
        let send = Sqe { opcode: OP_SEND, flags: 1, len: 100, user_data: 7, addr: 3, arg: 0 };
        assert_eq!(decode(&send), Op::Send { slot: 3, len: 100, kind: 1, user_data: 7 });
        for bad in [
            Sqe { addr: TX_SLOTS as u64, ..send },
            Sqe { flags: 0, ..send },
            Sqe { flags: 0x80, ..send },
            Sqe { flags: 0x101, ..send },
            Sqe { user_data: RECV_TAG | 1, ..send },
            Sqe { opcode: 9, ..send },
        ] {
            assert!(matches!(decode(&bad), Op::Bad { errno: -22, .. }), "{bad:?}");
        }
        assert!(matches!(decode(&Sqe { len: 2000, ..send }), Op::Bad { errno: -90, .. }));
        let rec = Sqe { opcode: OP_RECYCLE, addr: 63, ..send };
        assert_eq!(decode(&rec), Op::Recycle { slot: 63, user_data: 7 });
        assert!(matches!(decode(&Sqe { addr: 64, ..rec }), Op::Bad { .. }));
        // Raw lanes: whole frames, no kind.
        let raw = Sqe { flags: 0, len: 60, ..send };
        assert_eq!(decode_raw(&raw), Op::Send { slot: 3, len: 60, kind: 0, user_data: 7 });
        for bad in [
            Sqe { flags: 1, ..raw },
            Sqe { len: 13, ..raw },
            Sqe { arg: 1, ..raw },
            Sqe { addr: TX_SLOTS as u64, ..raw },
            Sqe { user_data: RECV_TAG, ..raw },
        ] {
            assert!(matches!(decode_raw(&bad), Op::Bad { errno: -22, .. }), "{bad:?}");
        }
        assert!(matches!(decode_raw(&Sqe { len: 1515, ..raw }), Op::Bad { errno: -90, .. }));
        assert_eq!(decode_raw(&Sqe { len: 1514, ..raw }), Op::Send { slot: 3, len: 1514, kind: 0, user_data: 7 });
        assert_eq!(decode_raw(&rec), Op::Recycle { slot: 63, user_data: 7 });
        let c = recv_cqe(17, 2, 300);
        assert_eq!(parse_recv(&c), Some((17, 2, 300)));
        assert_eq!(parse_recv(&Cqe { user_data: 5, result: 0 }), None);
    }
}
