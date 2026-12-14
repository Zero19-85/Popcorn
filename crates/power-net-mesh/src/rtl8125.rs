//! Realtek RTL8125 2.5GbE driver (PCIe 10ec:8125, also sold as Killer
//! E3000 10ec:3000).
//!
//! The register interface is the r8169 family's, with the RTL8125's 32-bit
//! interrupt registers and its own transmit doorbell. Bring-up:
//!
//! 1. Interrupts masked and acknowledged, receiver and transmitter off,
//!    **soft reset** (`ChipCmd.RST`, polled until it clears, bounded).
//! 2. **MAC address** from the backup registers `MAC0_BKP` (0x19E0; what
//!    firmware loaded from the EEPROM), else `IDR0..5`, else the configured
//!    fallback. Written to `IDR0..5` (config registers unlocked through
//!    `Cfg9346`) only when they differ; the EEPROM is never written.
//! 3. **Descriptor rings**: one page each of [`RING`] 16-byte descriptors
//!    (`opts1` with OWN / EOR / FS / LS and the length, `opts2`, a 64-bit
//!    buffer address), `EOR` (RingEnd) on the last one, so both rings wrap.
//!    Receive descriptors point at mesh receive slots (+ [`lane::RX_FRAME`],
//!    16-byte aligned) mapped rw- into the NIC's IOMMU domain: the frame
//!    lands where the lane client reads it (**zero-copy**). Transmit
//!    descriptors point at driver-owned DMA buffers the frame was copied into
//!    (**copy-once**: the bytes the policy judged are the bytes sent).
//!    Per-descriptor tables are fixed at init (no heap churn per frame).
//! 4. No checksum offload, no VLAN stripping (`CPlusCmd`), RXDV gate open
//!    (`MISC`), interrupt coalescing off, unicast + broadcast accepted,
//!    receiver and transmitter on, config registers locked again.
//! 5. One interrupt vector (MSI-X entry 0, else MSI, else polling) for
//!    receive, transmit, link change and errors; the interrupt only wakes the
//!    mesh, which acknowledges the status and scans the rings.
//!
//! Link state is read from `PHYstatus` (link, duplex, 10/100/1000/2500
//! Mbit/s). The PHY keeps its power-on auto-negotiation; no PHY firmware is
//! loaded.

use alloc::vec;
use alloc::vec::Vec;

use crate::lane;
use crate::nic::{DriverStats, Link, NicDriver, RxDone};
use crate::{Dma, InterruptRouter, NetError, PAGE};

/// PCI vendor.
pub const VENDOR: u16 = 0x10ec;
/// RTL8125 device IDs: RTL8125 and the Killer E3000 variant.
pub const DEVICE_IDS: [u16; 2] = [0x8125, 0x3000];

/// Descriptors per ring (one 4 KiB page of 16-byte descriptors).
pub const RING: usize = 256;
/// Transmit buffers (two per DMA page): at most this many frames in flight.
pub const TX_BUFFERS: usize = 64;
/// Bytes of a transmit buffer.
pub const TX_BUF: usize = 2048;
/// Largest Ethernet frame without FCS (no VLAN tag).
pub const MAX_FRAME: usize = 1514;
/// Shortest frame on the wire without FCS: shorter ones are zero-padded.
pub const MIN_FRAME: usize = 60;
/// Frame check sequence the device leaves at the end of a received frame.
pub const FCS: usize = 4;
/// `RxMaxSize`: longer frames are dropped by the device (1518 + VLAN + slack).
pub const RX_MAX: u16 = 1536;

/// Register offsets (memory BAR).
pub mod reg {
    /// `IDR0..3` (the MAC filter address, bytes 0..3).
    pub const MAC0: u64 = 0x00;
    /// `IDR4..5`.
    pub const MAC4: u64 = 0x04;
    /// Transmit descriptor ring base, low / high.
    pub const TX_DESC_LO: u64 = 0x20;
    /// See [`TX_DESC_LO`].
    pub const TX_DESC_HI: u64 = 0x24;
    /// `INT_CFG0_8125` (bit 0: multi-vector interrupt mapping).
    pub const INT_CFG0: u64 = 0x34;
    /// `ChipCmd` (8-bit).
    pub const CHIP_CMD: u64 = 0x37;
    /// `IntrMask_8125` (32-bit).
    pub const INTR_MASK: u64 = 0x38;
    /// `IntrStatus_8125` (32-bit, write 1 to clear).
    pub const INTR_STATUS: u64 = 0x3c;
    /// `TxConfig` (bits 30:20 hold the chip version, XID).
    pub const TX_CONFIG: u64 = 0x40;
    /// `RxConfig`.
    pub const RX_CONFIG: u64 = 0x44;
    /// `Cfg9346` (config register lock).
    pub const CFG9346: u64 = 0x50;
    /// `PHYstatus` (16-bit on the RTL8125).
    pub const PHY_STATUS: u64 = 0x6c;
    /// `TxPoll_8125`: bit 0 = normal-priority queue doorbell.
    pub const TX_POLL: u64 = 0x90;
    /// `RxMaxSize` (16-bit).
    pub const RX_MAX_SIZE: u64 = 0xda;
    /// `CPlusCmd` (16-bit).
    pub const CPLUS_CMD: u64 = 0xe0;
    /// Receive descriptor ring base, low / high.
    pub const RX_DESC_LO: u64 = 0xe4;
    /// See [`RX_DESC_LO`].
    pub const RX_DESC_HI: u64 = 0xe8;
    /// `MISC` (bit 19: RXDV gate).
    pub const MISC: u64 = 0xf0;
    /// Interrupt moderation registers (cleared: no coalescing).
    pub const INTR_MOD: core::ops::Range<u64> = 0xa00..0xb00;
    /// `MAC0_BKP`: the factory MAC loaded by firmware.
    pub const MAC_BKP: u64 = 0x19e0;
}

/// `ChipCmd` bits.
pub const CMD_RESET: u8 = 0x10;
/// Receiver enable.
pub const CMD_RX_EN: u8 = 0x08;
/// Transmitter enable.
pub const CMD_TX_EN: u8 = 0x04;
/// `Cfg9346` unlock / lock values.
pub const CFG_UNLOCK: u8 = 0xc0;
/// See [`CFG_UNLOCK`].
pub const CFG_LOCK: u8 = 0x00;

/// Interrupt status / mask bits.
pub mod int {
    /// Frame received.
    pub const RX_OK: u32 = 0x0001;
    /// Receive error.
    pub const RX_ERR: u32 = 0x0002;
    /// Frame transmitted.
    pub const TX_OK: u32 = 0x0004;
    /// Transmit error.
    pub const TX_ERR: u32 = 0x0008;
    /// Receive descriptors exhausted.
    pub const RX_NO_DESC: u32 = 0x0010;
    /// Link changed.
    pub const LINK_CHG: u32 = 0x0020;
    /// Receive FIFO overflow.
    pub const RX_FIFO: u32 = 0x0040;
    /// System (PCIe) error.
    pub const SYS_ERR: u32 = 0x8000;
    /// What the driver unmasks.
    pub const ENABLED: u32 = RX_OK | RX_ERR | TX_OK | TX_ERR | RX_NO_DESC | LINK_CHG | RX_FIFO | SYS_ERR;
}

/// Descriptor `opts1` bits.
pub mod desc {
    /// Owned by the device.
    pub const OWN: u32 = 1 << 31;
    /// Last descriptor of the ring (RingEnd).
    pub const EOR: u32 = 1 << 30;
    /// First fragment of a frame.
    pub const FS: u32 = 1 << 29;
    /// Last fragment of a frame.
    pub const LS: u32 = 1 << 28;
    /// Receive error summary.
    pub const RX_RES: u32 = 1 << 21;
    /// Receive length (with FCS) / buffer size.
    pub const RX_LEN: u32 = 0x3fff;
    /// Transmit length.
    pub const TX_LEN: u32 = 0xffff;
    /// Bytes per descriptor.
    pub const SIZE: u64 = 16;
}

/// `PHYstatus` bits.
pub mod phy {
    /// Full duplex.
    pub const FULL_DUPLEX: u16 = 0x0001;
    /// Link up.
    pub const LINK: u16 = 0x0002;
    /// 10 Mbit/s.
    pub const M10: u16 = 0x0004;
    /// 100 Mbit/s.
    pub const M100: u16 = 0x0008;
    /// 1000 Mbit/s (full duplex).
    pub const M1000: u16 = 0x0010;
    /// 2500 Mbit/s (full duplex).
    pub const M2500: u16 = 0x0400;
}

/// `TxConfig`: DMA burst unlimited, standard inter-frame gap, auto FIFO.
pub const TX_CONFIG: u32 = (7 << 8) | (3 << 24) | (1 << 7);
/// `RxConfig`: 8125 fetch default, DMA burst unlimited, accept broadcast +
/// frames to our MAC (no multicast, no promiscuous mode).
pub const RX_CONFIG: u32 = (8 << 27) | (7 << 8) | RX_ACCEPT_BROADCAST | RX_ACCEPT_MY_MAC;
/// `RxConfig`: accept broadcast.
pub const RX_ACCEPT_BROADCAST: u32 = 0x08;
/// `RxConfig`: accept frames to our MAC.
pub const RX_ACCEPT_MY_MAC: u32 = 0x02;
/// `CPlusCmd`: receive checksum offload / VLAN stripping (both cleared).
pub const CPLUS_RX_CSUM: u16 = 1 << 5;
/// See [`CPLUS_RX_CSUM`].
pub const CPLUS_RX_VLAN: u16 = 1 << 6;
/// `MISC`: the RXDV gate (blocks reception while set).
pub const MISC_RXDV_GATE: u32 = 1 << 19;
/// Polls of `ChipCmd` before a reset counts as failed.
pub const RESET_SPINS: u32 = 100_000;

/// Register access to the RTL8125's memory BAR.
pub trait Regs {
    /// 8-bit read at `off`.
    fn read8(&self, off: u64) -> Option<u8>;
    /// 16-bit read (aligned).
    fn read16(&self, off: u64) -> Option<u16>;
    /// 32-bit read (aligned).
    fn read32(&self, off: u64) -> Option<u32>;
    /// 8-bit write; `false` if refused.
    fn write8(&mut self, off: u64, v: u8) -> bool;
    /// 16-bit write (aligned).
    fn write16(&mut self, off: u64, v: u16) -> bool;
    /// 32-bit write (aligned).
    fn write32(&mut self, off: u64, v: u32) -> bool;
}

/// Chip family from `TxConfig`'s XID bits (r8169 numbering).
pub fn chip_name(tx_config: u32) -> &'static str {
    match (tx_config >> 20) & 0x7cf {
        0x609 => "RTL8125A",
        0x641 => "RTL8125B",
        0x688 | 0x689 => "RTL8125D",
        0x64a => "RTL8126A",
        _ => "RTL8125",
    }
}

/// Decode `PHYstatus`.
pub fn parse_link(status: u16) -> Link {
    let up = status & phy::LINK != 0;
    let mbps = if !up {
        0
    } else if status & phy::M2500 != 0 {
        2500
    } else if status & phy::M1000 != 0 {
        1000
    } else if status & phy::M100 != 0 {
        100
    } else if status & phy::M10 != 0 {
        10
    } else {
        0
    };
    Link { up, mbps, full_duplex: up && status & phy::FULL_DUPLEX != 0 }
}

/// A usable unicast MAC (not all zeros, not all ones, not multicast).
pub fn valid_mac(mac: &[u8; 6]) -> bool {
    mac[0] & 1 == 0 && mac.iter().any(|&b| b != 0)
}

/// Driver settings.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// MAC to use when the device holds no valid one.
    pub fallback_mac: [u8; 6],
}

impl Default for Config {
    fn default() -> Self {
        Self { fallback_mac: [0x02, 0x50, 0x43, 0x52, 0x54, 1] }
    }
}

/// A running RTL8125.
pub struct Rtl8125<R: Regs, D: Dma> {
    r: R,
    dma: D,
    mac: [u8; 6],
    tx_config: u32,
    irq: Option<u8>,
    tx_ring: u64,
    rx_ring: u64,
    tx_pages: Vec<u64>,
    tx_free: Vec<u32>,
    /// Transmit buffer of each in-flight descriptor index.
    tx_slot: Vec<Option<u32>>,
    /// Free-running producer / consumer counts (index = count % RING).
    tx_next: u64,
    tx_done: u64,
    /// `(token, capacity)` of each posted receive descriptor index.
    rx_token: Vec<Option<(u64, u32)>>,
    rx_next: u64,
    rx_done: u64,
    /// Interrupt status bits seen (sticky, diagnostics).
    seen: u32,
    stopped: bool,
    stats: DriverStats,
}

impl<R: Regs, D: Dma> core::fmt::Debug for Rtl8125<R, D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rtl8125")
            .field("chip", &chip_name(self.tx_config))
            .field("mac", &self.mac)
            .field("irq", &self.irq)
            .field("stats", &self.stats)
            .finish()
    }
}

impl<R: Regs, D: Dma> Rtl8125<R, D> {
    /// Bring the device up. On failure the device is reset and the
    /// registers and DMA memory come back.
    #[allow(clippy::type_complexity)]
    pub fn init(r: R, dma: D, router: &mut dyn InterruptRouter, cfg: Config) -> Result<Self, (NetError, R, D)> {
        let mut n = Self {
            r,
            dma,
            mac: cfg.fallback_mac,
            tx_config: 0,
            irq: None,
            tx_ring: 0,
            rx_ring: 0,
            tx_pages: Vec::new(),
            tx_free: Vec::new(),
            tx_slot: vec![None; RING],
            tx_next: 0,
            tx_done: 0,
            rx_token: vec![None; RING],
            rx_next: 0,
            rx_done: 0,
            seen: 0,
            stopped: false,
            stats: DriverStats::default(),
        };
        match n.bring_up(router) {
            Ok(()) => Ok(n),
            Err(e) => {
                n.quiesce();
                let (r, dma) = n.teardown();
                Err((e, r, dma))
            }
        }
    }

    fn reset(&mut self) -> Result<(), NetError> {
        let ok = self.r.write32(reg::INTR_MASK, 0)
            && self.r.write32(reg::INTR_STATUS, u32::MAX)
            && self.r.write8(reg::CHIP_CMD, 0)
            && self.r.write8(reg::CHIP_CMD, CMD_RESET);
        if !ok {
            return Err(NetError::Mmio);
        }
        for _ in 0..RESET_SPINS {
            if self.r.read8(reg::CHIP_CMD).ok_or(NetError::Mmio)? & CMD_RESET == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(NetError::DeviceFailed)
    }

    fn read_mac(&self, base: u64) -> Option<[u8; 6]> {
        let mut mac = [0u8; 6];
        for (i, b) in mac.iter_mut().enumerate() {
            *b = self.r.read8(base + i as u64)?;
        }
        Some(mac)
    }

    fn bring_up(&mut self, router: &mut dyn InterruptRouter) -> Result<(), NetError> {
        let tx_config = self.r.read32(reg::TX_CONFIG).ok_or(NetError::Mmio)?;
        if tx_config == u32::MAX {
            return Err(NetError::NotSupported); // nothing answers
        }
        self.tx_config = tx_config;
        self.reset()?;

        let current = self.read_mac(reg::MAC0).ok_or(NetError::Mmio)?;
        let backup = self.read_mac(reg::MAC_BKP).ok_or(NetError::Mmio)?;
        self.mac = [backup, current].into_iter().find(valid_mac).unwrap_or(self.mac);

        let tx_ring = self.dma.alloc_page().ok_or(NetError::Dma)?;
        self.tx_ring = tx_ring;
        let rx_ring = self.dma.alloc_page().ok_or(NetError::Dma)?;
        self.rx_ring = rx_ring;
        for i in 0..RING as u64 {
            let eor = if i == RING as u64 - 1 { desc::EOR } else { 0 };
            for ring in [tx_ring, rx_ring] {
                if !(self.dma.write_u64(ring, i * desc::SIZE + 8, 0)
                    && self.dma.write_u32(ring, i * desc::SIZE + 4, 0)
                    && self.dma.write_u32(ring, i * desc::SIZE, eor))
                {
                    return Err(NetError::Dma);
                }
            }
        }
        let per_page = PAGE as usize / TX_BUF;
        for _ in 0..TX_BUFFERS.div_ceil(per_page) {
            let p = self.dma.alloc_page().ok_or(NetError::Dma)?;
            self.tx_pages.push(p);
        }
        self.tx_free = (0..TX_BUFFERS as u32).rev().collect();

        let r = &mut self.r;
        let mut ok = r.write8(reg::CFG9346, CFG_UNLOCK);
        if ok && current != self.mac {
            let m = self.mac;
            ok = r.write32(reg::MAC4, u32::from(m[4]) | u32::from(m[5]) << 8)
                && r.write32(reg::MAC0, u32::from_le_bytes([m[0], m[1], m[2], m[3]]));
        }
        let int_cfg0 = r.read8(reg::INT_CFG0).unwrap_or(0);
        let cplus = r.read16(reg::CPLUS_CMD).unwrap_or(0);
        let misc = r.read32(reg::MISC).unwrap_or(0);
        ok = ok
            && r.write32(reg::TX_DESC_HI, (tx_ring >> 32) as u32)
            && r.write32(reg::TX_DESC_LO, tx_ring as u32)
            && r.write32(reg::RX_DESC_HI, (rx_ring >> 32) as u32)
            && r.write32(reg::RX_DESC_LO, rx_ring as u32)
            && r.write16(reg::RX_MAX_SIZE, RX_MAX)
            && r.write16(reg::CPLUS_CMD, cplus & !(CPLUS_RX_CSUM | CPLUS_RX_VLAN))
            && r.write32(reg::MISC, misc & !MISC_RXDV_GATE)
            && r.write8(reg::INT_CFG0, int_cfg0 & !1)
            && reg::INTR_MOD.step_by(4).all(|o| r.write32(o, 0))
            && r.write8(reg::CHIP_CMD, CMD_TX_EN | CMD_RX_EN)
            && r.write32(reg::TX_CONFIG, TX_CONFIG)
            && r.write32(reg::RX_CONFIG, RX_CONFIG)
            && r.write8(reg::CFG9346, CFG_LOCK);
        if !ok {
            return Err(NetError::Mmio);
        }
        // One vector for everything (entry 0; the router falls back to MSI
        // or refuses: then the mesh polls).
        self.irq = router.route(0);
        let mask = if self.irq.is_some() { int::ENABLED } else { 0 };
        if !(self.r.write32(reg::INTR_STATUS, u32::MAX) && self.r.write32(reg::INTR_MASK, mask)) {
            return Err(NetError::Mmio);
        }
        Ok(())
    }

    /// Chip family ("RTL8125B", ...).
    pub fn chip(&self) -> &'static str {
        chip_name(self.tx_config)
    }

    /// The raw `TxConfig` read at bring-up (chip version in bits 30:20).
    pub fn tx_config(&self) -> u32 {
        self.tx_config
    }

    /// Interrupt status bits seen so far (diagnostics).
    pub fn status_seen(&self) -> u32 {
        self.seen
    }

    /// Transmit buffers in flight.
    pub fn tx_in_flight(&self) -> usize {
        (self.tx_next - self.tx_done) as usize
    }

    /// Byte offset of the descriptor for free-running count `count`.
    fn desc(count: u64) -> u64 {
        (count % RING as u64) * desc::SIZE
    }

    fn eor(count: u64) -> u32 {
        if count % RING as u64 == RING as u64 - 1 { desc::EOR } else { 0 }
    }

    /// Acknowledge (write-1-to-clear) whatever the device signalled.
    fn ack(&mut self) {
        if let Some(st) = self.r.read32(reg::INTR_STATUS).filter(|&s| s != 0 && s != u32::MAX) {
            self.seen |= st;
            let _ = self.r.write32(reg::INTR_STATUS, st);
        }
    }

    fn teardown(mut self) -> (R, D) {
        for p in [self.tx_ring, self.rx_ring].into_iter().chain(self.tx_pages.drain(..)) {
            if p != 0 {
                self.dma.free_page(p);
            }
        }
        (self.r, self.dma)
    }

    /// Reset the device (it stops all DMA) and free the rings and transmit
    /// buffers. Receive slots the caller posted are its own to unmap.
    pub fn shutdown(mut self) -> (R, D) {
        self.quiesce();
        self.teardown()
    }
}

impl<R: Regs, D: Dma> NicDriver for Rtl8125<R, D> {
    type Dma = D;

    fn kind(&self) -> &'static str {
        "rtl8125"
    }
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn irq_vectors(&self) -> [Option<u8>; 2] {
        [self.irq, self.irq]
    }
    fn stats(&self) -> DriverStats {
        self.stats
    }
    fn rx_capacity(&self) -> usize {
        RING
    }
    fn rx_posted(&self) -> usize {
        (self.rx_next - self.rx_done) as usize
    }
    fn dma(&self) -> &D {
        &self.dma
    }
    fn dma_mut(&mut self) -> &mut D {
        &mut self.dma
    }

    fn post_slot(&mut self, slot_iova: u64, len: u32, token: u64) -> Result<(), NetError> {
        let cap = (len as usize).checked_sub(lane::RX_FRAME).ok_or(NetError::Invalid)?;
        let size = (cap.min(desc::RX_LEN as usize) & !7) as u32;
        if (size as usize) < usize::from(RX_MAX) {
            return Err(NetError::Invalid);
        }
        if self.stopped {
            return Err(NetError::DeviceFailed);
        }
        if self.rx_next - self.rx_done >= RING as u64 {
            return Err(NetError::QueueFull);
        }
        let i = (self.rx_next % RING as u64) as usize;
        if self.rx_token[i].is_some() {
            return Err(NetError::QueueFull);
        }
        let off = Self::desc(self.rx_next);
        // Address first, ownership last: the device sees a complete
        // descriptor or none.
        let ok = self.dma.write_u64(self.rx_ring, off + 8, slot_iova + lane::RX_FRAME as u64)
            && self.dma.write_u32(self.rx_ring, off + 4, 0)
            && self.dma.write_u32(self.rx_ring, off, desc::OWN | Self::eor(self.rx_next) | size);
        if !ok {
            return Err(NetError::Dma);
        }
        self.rx_token[i] = Some((token, size));
        self.rx_next += 1;
        Ok(())
    }

    fn poll_rx(&mut self) -> Vec<RxDone> {
        self.ack();
        let mut out = Vec::new();
        while self.rx_done < self.rx_next {
            let off = Self::desc(self.rx_done);
            let Some(opts1) = self.dma.read_u32(self.rx_ring, off) else { break };
            if opts1 & desc::OWN != 0 {
                break;
            }
            let i = (self.rx_done % RING as u64) as usize;
            self.rx_done += 1;
            // Hand the descriptor back to the driver: nothing of the frame
            // stays in the ring.
            let _ = self.dma.write_u32(self.rx_ring, off, Self::eor(self.rx_done - 1));
            let Some((token, cap)) = self.rx_token[i].take() else {
                self.stats.bad += 1;
                continue;
            };
            let wire = (opts1 & desc::RX_LEN) as usize;
            let whole = opts1 & (desc::FS | desc::LS) == desc::FS | desc::LS;
            let len = wire.saturating_sub(FCS);
            if !whole || opts1 & desc::RX_RES != 0 || !(14..=MAX_FRAME).contains(&len) || wire > cap as usize {
                self.stats.bad += 1;
                out.push(RxDone { token, len: 0 });
                continue;
            }
            self.stats.rx_frames += 1;
            self.stats.rx_bytes += len as u64;
            out.push(RxDone { token, len });
        }
        out
    }

    fn poll_tx(&mut self) -> usize {
        let mut n = 0;
        while self.tx_done < self.tx_next {
            let off = Self::desc(self.tx_done);
            let Some(opts1) = self.dma.read_u32(self.tx_ring, off) else { break };
            if opts1 & desc::OWN != 0 && !self.stopped {
                break;
            }
            let i = (self.tx_done % RING as u64) as usize;
            self.tx_done += 1;
            match self.tx_slot[i].take() {
                Some(buf) => {
                    self.tx_free.push(buf);
                    n += 1;
                }
                None => self.stats.bad += 1,
            }
        }
        n
    }

    fn send(&mut self, frame: &[u8]) -> Result<(), NetError> {
        if frame.len() < 14 || frame.len() > MAX_FRAME {
            return Err(NetError::TooLarge);
        }
        if self.stopped {
            return Err(NetError::DeviceFailed);
        }
        if self.tx_free.is_empty() {
            self.poll_tx();
        }
        if self.tx_next - self.tx_done >= RING as u64 {
            self.stats.tx_full += 1;
            return Err(NetError::QueueFull);
        }
        let Some(buf) = self.tx_free.pop() else {
            self.stats.tx_full += 1;
            return Err(NetError::QueueFull);
        };
        let per_page = PAGE as usize / TX_BUF;
        let page = self.tx_pages[buf as usize / per_page];
        let boff = (buf as usize % per_page * TX_BUF) as u64;
        let len = frame.len().max(MIN_FRAME);
        let pad = [0u8; MIN_FRAME];
        let copied = self.dma.write_bytes(page, boff, frame)
            && (frame.len() >= MIN_FRAME || self.dma.write_bytes(page, boff + frame.len() as u64, &pad[frame.len()..]));
        if !copied {
            self.tx_free.push(buf);
            return Err(NetError::Dma);
        }
        let off = Self::desc(self.tx_next);
        let ok = self.dma.write_u64(self.tx_ring, off + 8, page + boff)
            && self.dma.write_u32(self.tx_ring, off + 4, 0)
            && self.dma.write_u32(
                self.tx_ring,
                off,
                desc::OWN | desc::FS | desc::LS | Self::eor(self.tx_next) | (len as u32 & desc::TX_LEN),
            );
        if !ok {
            self.tx_free.push(buf);
            return Err(NetError::Dma);
        }
        self.tx_slot[(self.tx_next % RING as u64) as usize] = Some(buf);
        self.tx_next += 1;
        if !self.r.write8(reg::TX_POLL, 1) {
            return Err(NetError::Mmio);
        }
        self.stats.tx_frames += 1;
        self.stats.tx_bytes += len as u64;
        Ok(())
    }

    fn link(&self) -> Link {
        self.r.read16(reg::PHY_STATUS).filter(|&s| s != u16::MAX).map(parse_link).unwrap_or_default()
    }

    fn quiesce(&mut self) {
        if !self.stopped {
            let _ = self.reset();
            self.stopped = true;
        }
    }
}
