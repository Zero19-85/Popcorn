//! Realtek RTL8125 2.5GbE driver (PCIe 10ec:8125, also sold as Killer
//! E3000 10ec:3000).
//!
//! The register interface is the r8169 family's, with the RTL8125's 32-bit
//! interrupt registers and its own transmit doorbell. Bring-up follows
//! upstream Linux `r8169` (probe, then open) step by step; every step names
//! the Linux function it comes from, and chip differences follow r8169's
//! `mac_version` ([`Variant`]: 8125A = VER_61, 8125B = VER_63, 8125D/K and
//! RTL9151A = VER_64, 8125CP = VER_65, 8125BP = VER_66):
//!
//! 1. Interrupts masked and acknowledged.
//! 2. **Firmware hand-off** (`rtl_hw_init_8125`): RXDV gate on and the FIFOs
//!    drained, receiver and transmitter off, the **out-of-band** mode
//!    (`MCU.NOW_IS_OOB`, left on by UEFI network drivers and Wake-on-LAN:
//!    the chip's own firmware then owns RX/TX) switched off, the link-list
//!    FIFO set up through MAC-OCP.
//! 3. **Soft reset** (`rtl8169_cleanup` + `rtl_hw_reset`), bounded.
//! 4. **MAC address** from the backup registers `MAC0_BKP` (0x19E0; what
//!    firmware loaded from the EEPROM), else `IDR0..5`, else the configured
//!    fallback. Written to `IDR0..5` (`rtl_rar_set`: config registers
//!    unlocked, `MAC4` then `MAC0`, each read back) only when they differ;
//!    the EEPROM is never written.
//! 5. **Descriptor rings**: one page each of [`RING`] 16-byte descriptors
//!    (`opts1` with OWN / EOR / FS / LS and the length, `opts2`, a 64-bit
//!    buffer address), `EOR` (RingEnd) on the last one, so both rings wrap.
//!    Receive descriptors point at mesh receive slots (+ [`lane::RX_FRAME`],
//!    16-byte aligned) mapped rw- into the NIC's IOMMU domain: the frame
//!    lands where the lane client reads it (**zero-copy**). Transmit
//!    descriptors point at driver-owned DMA buffers the frame was copied into
//!    (**copy-once**: the bytes the policy judged are the bytes sent).
//!    Per-descriptor tables are fixed at init (no heap churn per frame).
//! 6. **PHY** ([`Rtl8125::phy_up`], the internal PHY through PHY-OCP): woken
//!    from power-down (Linux powers it down on shutdown and at probe, so a
//!    warm reboot from Linux leaves it off), r8169's firmware-free PHY
//!    settings (10M on, ALDPS off, 8125D legacy force mode off),
//!    10/100/1000 + pause advertised, 2.5G if the PHY reports it, and
//!    auto-negotiation restarted when anything was off or the link is down.
//!    No PHY firmware is loaded (Linux's `rtl_nic/rtl8125*.fw`).
//! 7. **Start** (`rtl_hw_start` / `rtl_hw_start_8125` /
//!    `rtl_hw_start_8125_common`): chip-side ASPM and CLKREQ off (and never
//!    turned on), coalescing off, one queue (RSS off), the **legacy transmit
//!    descriptor format**, r8169's MAC-OCP settings, no checksum offload or
//!    VLAN stripping, RXDV gate open, unicast + broadcast accepted, receiver
//!    and transmitter on, config registers locked again. Not done: the
//!    8125A/B PCIe-PHY (EPHY) tables and ASPM entry latency (ASPM stays off;
//!    the link's ASPM is cleared by the PCI binding).
//! 8. One interrupt vector (MSI-X entry 0, else MSI, else polling) for
//!    receive, transmit, link change and errors; the interrupt only wakes the
//!    mesh, which acknowledges the status and scans the rings.
//!
//! Timeouts in steps 2, 6 and 7 are counted in [`BringUp`] and do not fail
//! the bring-up (as in Linux); a reset that never completes does. Every
//! wait is bounded by [`Config::clock`].
//!
//! Link state is read from `PHYstatus` (link, duplex, 10/100/1000/2500
//! Mbit/s).

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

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
    /// `INT_CFG0_8125` (bit 0: multi-vector mapping, bit 3: CLKREQ).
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
    /// `Config1` (bit 4 cleared at start).
    pub const CONFIG1: u64 = 0x52;
    /// `Config2` (bit 7: `ClkReqEn`).
    pub const CONFIG2: u64 = 0x53;
    /// `Config3` (bit 1: `Rdy_to_L23`).
    pub const CONFIG3: u64 = 0x54;
    /// `Config5` (bit 0: `ASPM_en`).
    pub const CONFIG5: u64 = 0x56;
    /// `PHYstatus` (16-bit on the RTL8125).
    pub const PHY_STATUS: u64 = 0x6c;
    /// `INT_CFG1_8125` (16-bit; cleared on the 8125B).
    pub const INT_CFG1: u64 = 0x7a;
    /// `TxPoll_8125`: bit 0 = normal-priority queue doorbell.
    pub const TX_POLL: u64 = 0x90;
    /// `OCPDR`: MAC-OCP access window (see [`super::OCPAR_FLAG`]).
    pub const OCPDR: u64 = 0xb0;
    /// `GPHY_OCP`: PHY-OCP access window.
    pub const GPHY_OCP: u64 = 0xb8;
    /// `MCU` (8-bit: `NOW_IS_OOB`, FIFO empty bits, link-list ready).
    pub const MCU: u64 = 0xd3;
    /// `RxMaxSize` (16-bit).
    pub const RX_MAX_SIZE: u64 = 0xda;
    /// `CPlusCmd` (16-bit).
    pub const CPLUS_CMD: u64 = 0xe0;
    /// `IntrMitigate` (16-bit; on the 8125 also a FIFO-empty indicator).
    pub const INTR_MITIGATE: u64 = 0xe2;
    /// Receive descriptor ring base, low / high.
    pub const RX_DESC_LO: u64 = 0xe4;
    /// See [`RX_DESC_LO`].
    pub const RX_DESC_HI: u64 = 0xe8;
    /// `MISC` (bit 19: RXDV gate).
    pub const MISC: u64 = 0xf0;
    /// Undocumented 16-bit register r8169 sets to 0x221b at start.
    pub const R382: u64 = 0x382;
    /// Interrupt moderation registers (cleared: no coalescing).
    pub const INTR_MOD: core::ops::Range<u64> = 0xa00..0xb00;
    /// The 8125B's (and 8126A's) shorter moderation block.
    pub const INTR_MOD_B: core::ops::Range<u64> = 0xa00..0xa80;
    /// Undocumented 16-bit register; bits 5:4 cleared at start.
    pub const R1880: u64 = 0x1880;
    /// `MAC0_BKP`: the factory MAC loaded by firmware.
    pub const MAC_BKP: u64 = 0x19e0;
    /// `RSS_CTRL_8125` (0: receive-side scaling off).
    pub const RSS_CTRL: u64 = 0x4500;
    /// `Q_NUM_CTRL_8125` (16-bit; 0: one queue).
    pub const Q_NUM_CTRL: u64 = 0x4800;
    /// `EEE_TXIDLE_TIMER_8125` (16-bit).
    pub const EEE_TXIDLE_TIMER: u64 = 0x6048;
}

/// `ChipCmd` bits.
pub const CMD_RESET: u8 = 0x10;
/// Receiver enable.
pub const CMD_RX_EN: u8 = 0x08;
/// Transmitter enable.
pub const CMD_TX_EN: u8 = 0x04;
/// Stop request (drain before a reset).
pub const CMD_STOP_REQ: u8 = 0x80;
/// `Cfg9346` unlock / lock values.
pub const CFG_UNLOCK: u8 = 0xc0;
/// See [`CFG_UNLOCK`].
pub const CFG_LOCK: u8 = 0x00;

/// `MCU` bits.
pub mod mcu {
    /// The chip's out-of-band firmware owns RX/TX.
    pub const NOW_IS_OOB: u8 = 1 << 7;
    /// Transmit FIFO empty.
    pub const TX_EMPTY: u8 = 1 << 5;
    /// Receive FIFO empty.
    pub const RX_EMPTY: u8 = 1 << 4;
    /// Link-list share FIFO ready.
    pub const LINK_LIST_RDY: u8 = 1 << 1;
}

/// `OCPDR` / `GPHY_OCP`: bit 31 = write (MAC) or busy/ready flag (PHY);
/// the 16-bit register address (even, below 0x10000) sits at bit 15.
pub const OCPAR_FLAG: u32 = 0x8000_0000;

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

/// Internal PHY registers, as PHY-OCP addresses. The standard (clause 22)
/// registers sit at `0xa400 + 2 * reg`; a vendor page `p`, register `r`
/// (`r >= 0x10`) at `(p << 4) + 2 * (r - 0x10)` (r8169's `r8168g_mdio_*`);
/// MMD 31 (VEND2) registers are their own OCP address.
pub mod gphy {
    /// `BMCR`.
    pub const BMCR: u16 = 0xa400;
    /// `ADVERTISE`.
    pub const ADVERTISE: u16 = 0xa408;
    /// `CTRL1000`.
    pub const CTRL1000: u16 = 0xa412;
    /// `ESTATUS` (1000BASE-T abilities).
    pub const ESTATUS: u16 = 0xa41e;
    /// Page 0xa43 register 0x10: bit 2 = ALDPS (link-down power saving).
    pub const ALDPS: u16 = 0xa430;
    /// Page 0xa44 register 0x11: bit 11 = 10 Mbit/s enable.
    pub const GPHY_10M: u16 = 0xa442;
    /// Page 0xa5b register 0x12: bit 15 = legacy force mode (8125D).
    pub const LEGACY_FORCE: u16 = 0xa5b4;
    /// `RTL_MDIO_AN_10GBT_CTRL` (MMD VEND2): 2.5G / 5G / 10G advertisement.
    pub const AN_10GBT_CTRL: u16 = 0xa5d4;
    /// `RTL_MDIO_PMA_SPEED` (MMD VEND2): speed abilities.
    pub const PMA_SPEED: u16 = 0xa616;

    /// `BMCR` bits.
    pub const BMCR_ANRESTART: u16 = 0x0200;
    /// See [`BMCR_ANRESTART`].
    pub const BMCR_ISOLATE: u16 = 0x0400;
    /// See [`BMCR_ANRESTART`].
    pub const BMCR_PDOWN: u16 = 0x0800;
    /// See [`BMCR_ANRESTART`].
    pub const BMCR_ANENABLE: u16 = 0x1000;
    /// `ADVERTISE`: selector field (IEEE 802.3 = 1).
    pub const ADVERTISE_SELECTOR: u16 = 0x001f;
    /// `ADVERTISE`: 10/100 half + full.
    pub const ADVERTISE_ALL: u16 = 0x01e0;
    /// `ADVERTISE`: symmetric + asymmetric pause.
    pub const ADVERTISE_PAUSE: u16 = 0x0c00;
    /// `CTRL1000`: 1000BASE-T half / full.
    pub const ADVERTISE_1000HALF: u16 = 0x0100;
    /// See [`ADVERTISE_1000HALF`].
    pub const ADVERTISE_1000FULL: u16 = 0x0200;
    /// `ESTATUS`: 1000BASE-T half / full capable.
    pub const ESTATUS_1000_THALF: u16 = 0x1000;
    /// See [`ESTATUS_1000_THALF`].
    pub const ESTATUS_1000_TFULL: u16 = 0x2000;
    /// `AN_10GBT_CTRL` bits.
    pub const ADV_2500: u16 = 0x0080;
    /// See [`ADV_2500`].
    pub const ADV_5000: u16 = 0x0100;
    /// See [`ADV_2500`].
    pub const ADV_10000: u16 = 0x1000;
    /// `PMA_SPEED`: 2.5G capable.
    pub const PMA_SPEED_2500: u16 = 0x2000;
}

/// `TxConfig`: DMA burst unlimited, standard inter-frame gap, auto FIFO.
pub const TX_CONFIG: u32 = (7 << 8) | (3 << 24) | (1 << 7);
/// `RxConfig` fetch default + DMA burst unlimited (`rtl_init_rxcfg`).
pub const RX_CONFIG_BASE: u32 = (8 << 27) | (7 << 8);
/// `RxConfig`: pause slot (8125B and later).
pub const RX_PAUSE_SLOT_ON: u32 = 1 << 11;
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
/// `Config2`: clock request enable.
pub const CONFIG2_CLKREQ: u8 = 1 << 7;
/// `Config3`: ready to enter L2/L3.
pub const CONFIG3_RDY_TO_L23: u8 = 1 << 1;
/// `Config5`: chip-side ASPM enable.
pub const CONFIG5_ASPM: u8 = 1 << 0;
/// `EEE_TXIDLE_TIMER_8125`: MTU + Ethernet header + 0x20 (`rtl_set_eee_txidle_timer`).
pub const EEE_TXIDLE: u16 = 1500 + 14 + 0x20;
/// A chip reset that has not completed by then failed.
pub const RESET_TIMEOUT_US: u64 = 100_000;

/// RTL8125 family member (r8169's `mac_version`), from `TxConfig`'s XID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// RTL8125A (VER_61).
    A,
    /// RTL8125B (VER_63).
    B,
    /// RTL8125D, RTL8125K, RTL9151A (VER_64).
    D,
    /// RTL8125CP (VER_65).
    Cp,
    /// RTL8125BP (VER_66).
    Bp,
    /// An XID r8169 does not know: driven like the newest (VER_64) parts.
    Unknown,
}

impl Variant {
    /// From a `TxConfig` value.
    pub fn of(tx_config: u32) -> Self {
        match (tx_config >> 20) & 0x7cf {
            0x609 => Variant::A,
            0x641 => Variant::B,
            0x688..=0x68b => Variant::D,
            0x708 => Variant::Cp,
            0x681 => Variant::Bp,
            _ => Variant::Unknown,
        }
    }
}

/// Chip name from `TxConfig`'s XID bits (r8169's table).
pub fn chip_name(tx_config: u32) -> &'static str {
    match (tx_config >> 20) & 0x7cf {
        0x609 => "RTL8125A",
        0x641 => "RTL8125B",
        0x688 | 0x689 => "RTL8125D",
        0x68a => "RTL8125K",
        0x68b => "RTL9151A",
        0x708 => "RTL8125CP",
        0x681 => "RTL8125BP",
        _ => "RTL8125",
    }
}

/// `RxConfig` for `variant`: unicast + broadcast (no multicast, no
/// promiscuous mode).
pub fn rx_config(variant: Variant) -> u32 {
    let pause = if variant == Variant::A { 0 } else { RX_PAUSE_SLOT_ON };
    RX_CONFIG_BASE | pause | RX_ACCEPT_BROADCAST | RX_ACCEPT_MY_MAC
}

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

/// A clock for callers without one: advances 1 us per reading, so every
/// wait stays bounded (host tests; never a real delay).
pub fn counter_clock() -> u64 {
    static NS: AtomicU64 = AtomicU64::new(0);
    NS.fetch_add(1_000, Ordering::Relaxed)
}

/// Driver settings.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// MAC to use when the device holds no valid one.
    pub fallback_mac: [u8; 6],
    /// Monotonic nanoseconds, for the bring-up delays and timeouts.
    pub clock: fn() -> u64,
}

impl Default for Config {
    fn default() -> Self {
        Self { fallback_mac: [0x02, 0x50, 0x43, 0x52, 0x54, 1], clock: counter_clock }
    }
}

/// What bring-up found and did (diagnostics: the inventory screen shows it,
/// since a desktop has no serial console).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BringUp {
    /// The chip was in out-of-band mode (its firmware owned RX/TX).
    pub oob_was_on: bool,
    /// Receive-side scaling or several queues were configured.
    pub rss_was_on: bool,
    /// The new transmit descriptor format was selected.
    pub new_desc_was_on: bool,
    /// Chip-side ASPM or CLKREQ was enabled.
    pub chip_aspm_was_on: bool,
    /// The PHY answered on PHY-OCP.
    pub phy_answered: bool,
    /// The PHY was powered down.
    pub phy_was_down: bool,
    /// Auto-negotiation was off or the PHY isolated.
    pub autoneg_was_off: bool,
    /// The advertisement had to be changed.
    pub adv_changed: bool,
    /// 2.5 Gbit/s is advertised.
    pub adv_2500: bool,
    /// Auto-negotiation was restarted.
    pub autoneg_restarted: bool,
    /// Bounded waits that ran out (FIFO drain, link-list ready, OCP flags).
    pub timeouts: u16,
}

/// A running RTL8125.
pub struct Rtl8125<R: Regs, D: Dma> {
    r: R,
    dma: D,
    clock: fn() -> u64,
    mac: [u8; 6],
    tx_config: u32,
    variant: Variant,
    report: BringUp,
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
            clock: cfg.clock,
            mac: cfg.fallback_mac,
            tx_config: 0,
            variant: Variant::Unknown,
            report: BringUp::default(),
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

    // ---- time -------------------------------------------------------------

    fn delay_us(&self, us: u64) {
        let end = (self.clock)().saturating_add(us * 1_000);
        while (self.clock)() < end {
            core::hint::spin_loop();
        }
    }

    /// Poll `cond` until it holds (`true`) or `us` microseconds passed.
    fn wait_us(&self, us: u64, mut cond: impl FnMut(&R) -> bool) -> bool {
        let end = (self.clock)().saturating_add(us * 1_000);
        loop {
            if cond(&self.r) {
                return true;
            }
            if (self.clock)() >= end {
                return false;
            }
            core::hint::spin_loop();
        }
    }

    /// [`Self::wait_us`], counting a timeout in the report.
    fn wait_counted(&mut self, us: u64, cond: impl FnMut(&R) -> bool) -> bool {
        let ok = self.wait_us(us, cond);
        if !ok {
            self.report.timeouts = self.report.timeouts.saturating_add(1);
        }
        ok
    }

    // ---- register helpers -------------------------------------------------

    fn modify8(&mut self, off: u64, clear: u8, set: u8) -> Option<u8> {
        let old = self.r.read8(off)?;
        self.r.write8(off, (old & !clear) | set).then_some(old)
    }

    /// Read a register to push preceding posted writes out (`rtl_pci_commit`).
    fn commit(&self) {
        let _ = self.r.read8(reg::CHIP_CMD);
    }

    fn mac_ocp_read(&mut self, at: u16) -> u16 {
        debug_assert!(at & 1 == 0, "OCP registers are even");
        if !self.r.write32(reg::OCPDR, u32::from(at) << 15) {
            return 0;
        }
        self.r.read32(reg::OCPDR).unwrap_or(0) as u16
    }

    fn mac_ocp_write(&mut self, at: u16, v: u16) -> bool {
        debug_assert!(at & 1 == 0, "OCP registers are even");
        self.r.write32(reg::OCPDR, OCPAR_FLAG | u32::from(at) << 15 | u32::from(v))
    }

    /// `r8168_mac_ocp_modify`: clear `mask`, then set `set`.
    fn mac_ocp_modify(&mut self, at: u16, mask: u16, set: u16) -> bool {
        let v = self.mac_ocp_read(at);
        self.mac_ocp_write(at, (v & !mask) | set)
    }

    /// `r8168_phy_ocp_read` (bounded: 25 x 10 us).
    fn phy_read(&mut self, at: u16) -> Option<u16> {
        debug_assert!(at & 1 == 0, "OCP registers are even");
        if !self.r.write32(reg::GPHY_OCP, u32::from(at) << 15) {
            return None;
        }
        if !self.wait_counted(250, |r| r.read32(reg::GPHY_OCP).is_some_and(|v| v & OCPAR_FLAG != 0)) {
            return None;
        }
        self.r.read32(reg::GPHY_OCP).map(|v| v as u16)
    }

    /// `r8168_phy_ocp_write` (bounded: 25 x 10 us for the flag to clear).
    fn phy_write(&mut self, at: u16, v: u16) -> bool {
        debug_assert!(at & 1 == 0, "OCP registers are even");
        self.r.write32(reg::GPHY_OCP, OCPAR_FLAG | u32::from(at) << 15 | u32::from(v))
            && self.wait_counted(250, |r| r.read32(reg::GPHY_OCP).is_some_and(|v| v & OCPAR_FLAG == 0))
    }

    /// Clear `mask`, set `set`; `Some(changed)` if the PHY answered.
    fn phy_modify(&mut self, at: u16, mask: u16, set: u16) -> Option<bool> {
        let old = self.phy_read(at)?;
        let new = (old & !mask) | set;
        if new == old {
            return Some(false);
        }
        self.phy_write(at, new).then_some(true)
    }

    // ---- bring-up ---------------------------------------------------------

    /// `rtl_enable_rxdvgate` + `rtl_wait_txrx_fifo_empty`: gate reception
    /// and let both FIFOs drain (bounded; a timeout is counted).
    fn gate_and_drain(&mut self) -> Result<(), NetError> {
        let misc = self.r.read32(reg::MISC).ok_or(NetError::Mmio)?;
        if !self.r.write32(reg::MISC, misc | MISC_RXDV_GATE) {
            return Err(NetError::Mmio);
        }
        self.delay_us(2_000);
        if self.variant != Variant::A {
            self.modify8(reg::CHIP_CMD, 0, CMD_STOP_REQ).ok_or(NetError::Mmio)?;
        }
        let empty = mcu::TX_EMPTY | mcu::RX_EMPTY;
        self.wait_counted(4_200, |r| r.read8(reg::MCU).is_some_and(|m| m & empty == empty));
        if self.variant != Variant::A {
            self.wait_counted(4_200, |r| r.read16(reg::INTR_MITIGATE).is_some_and(|m| m & 0x0103 == 0x0103));
        }
        Ok(())
    }

    /// `r8168g_wait_ll_share_fifo_ready` (100 x 42 us).
    fn wait_link_list(&mut self) {
        self.wait_counted(4_200, |r| r.read8(reg::MCU).is_some_and(|m| m & mcu::LINK_LIST_RDY != 0));
    }

    /// `rtl_hw_init_8125`: take the chip over from its firmware.
    fn hw_init(&mut self) -> Result<(), NetError> {
        self.gate_and_drain()?;
        self.modify8(reg::CHIP_CMD, CMD_TX_EN | CMD_RX_EN, 0).ok_or(NetError::Mmio)?;
        self.delay_us(1_000);
        let mcu = self.modify8(reg::MCU, mcu::NOW_IS_OOB, 0).ok_or(NetError::Mmio)?;
        self.report.oob_was_on = mcu & mcu::NOW_IS_OOB != 0;
        self.mac_ocp_modify(0xe8de, 1 << 14, 0);
        self.wait_link_list();
        self.mac_ocp_write(0xc0aa, 0x07d0);
        self.mac_ocp_write(0xc0a6, 0x0150);
        self.mac_ocp_write(0xc01e, 0x5555);
        self.wait_link_list();
        Ok(())
    }

    /// `rtl8169_cleanup` (interrupts off, RXDV gate, FIFOs drained) +
    /// `rtl_hw_reset` (`ChipCmd.RST`, polled until it clears, bounded).
    fn reset(&mut self) -> Result<(), NetError> {
        let ok = self.r.write32(reg::INTR_MASK, 0) && self.r.write32(reg::INTR_STATUS, u32::MAX);
        if !ok {
            return Err(NetError::Mmio);
        }
        self.gate_and_drain()?;
        if !(self.r.write8(reg::CHIP_CMD, 0) && self.r.write8(reg::CHIP_CMD, CMD_RESET)) {
            return Err(NetError::Mmio);
        }
        let mut mmio = false;
        let done = self.wait_us(RESET_TIMEOUT_US, |r| match r.read8(reg::CHIP_CMD) {
            Some(c) => c & CMD_RESET == 0,
            None => {
                mmio = true;
                true
            }
        });
        match (mmio, done) {
            (true, _) => Err(NetError::Mmio),
            (false, true) => Ok(()),
            (false, false) => Err(NetError::DeviceFailed),
        }
    }

    fn read_mac(&self, base: u64) -> Option<[u8; 6]> {
        let mut mac = [0u8; 6];
        for (i, b) in mac.iter_mut().enumerate() {
            *b = self.r.read8(base + i as u64)?;
        }
        Some(mac)
    }

    /// Wake the internal PHY and (re)start auto-negotiation when needed
    /// (`rtl8169_init_phy`, `rtlgen_resume`, `rtl8125d_hw_phy_config` without
    /// firmware, `rtl822x_config_aneg`). Nothing here fails the bring-up:
    /// a PHY that does not answer leaves the link down, which the inventory
    /// shows.
    fn phy_up(&mut self) {
        use gphy::*;
        let Some(bmcr) = self.phy_read(BMCR).filter(|&b| b != u16::MAX) else { return };
        self.report.phy_answered = true;
        self.report.phy_was_down = bmcr & BMCR_PDOWN != 0;
        self.report.autoneg_was_off = bmcr & BMCR_ANENABLE == 0 || bmcr & BMCR_ISOLATE != 0;
        if self.report.phy_was_down {
            // genphy_resume, then rtlgen_resume's settle time.
            self.phy_write(BMCR, bmcr & !BMCR_PDOWN);
            self.delay_us(20_000);
        }
        // r8169_hw_phy_config, the firmware-free part every 8125 shares
        // (and the 8125D's legacy force mode).
        self.phy_modify(GPHY_10M, 0, 1 << 11);
        if matches!(self.variant, Variant::D | Variant::Unknown) {
            self.phy_modify(LEGACY_FORCE, 1 << 15, 0);
        }
        self.phy_modify(ALDPS, 1 << 2, 0);
        // Advertise everything the PHY can do (phylib's default).
        let mut changed = false;
        let adv_mask = ADVERTISE_SELECTOR | ADVERTISE_ALL | ADVERTISE_PAUSE;
        changed |= self.phy_modify(ADVERTISE, adv_mask, 1 | ADVERTISE_ALL | ADVERTISE_PAUSE).unwrap_or(false);
        let est = self.phy_read(ESTATUS).unwrap_or(ESTATUS_1000_TFULL);
        let mut g = 0;
        if est & ESTATUS_1000_TFULL != 0 {
            g |= ADVERTISE_1000FULL;
        }
        if est & ESTATUS_1000_THALF != 0 {
            g |= ADVERTISE_1000HALF;
        }
        changed |= self.phy_modify(CTRL1000, ADVERTISE_1000FULL | ADVERTISE_1000HALF, g).unwrap_or(false);
        let can_2500 = self.phy_read(PMA_SPEED).is_some_and(|s| s & PMA_SPEED_2500 != 0);
        let nbt = if can_2500 { ADV_2500 } else { 0 };
        changed |= self.phy_modify(AN_10GBT_CTRL, ADV_2500 | ADV_5000 | ADV_10000, nbt).unwrap_or(false);
        self.report.adv_changed = changed;
        self.report.adv_2500 = can_2500;
        let link = self.r.read16(reg::PHY_STATUS).is_some_and(|s| s != u16::MAX && s & phy::LINK != 0);
        if self.report.phy_was_down || self.report.autoneg_was_off || changed || !link {
            let ctl = (bmcr & !(BMCR_PDOWN | BMCR_ISOLATE)) | BMCR_ANENABLE | BMCR_ANRESTART;
            self.report.autoneg_restarted = self.phy_write(BMCR, ctl);
        }
    }

    /// `rtl_hw_aspm_clkreq_enable(false)` + `rtl_hw_start_8125` +
    /// `rtl_hw_start_8125_common` (config registers unlocked by the caller).
    fn hw_start(&mut self) -> Result<(), NetError> {
        let v = self.variant;
        let b = v == Variant::B;
        // Chip-side ASPM and CLKREQ off (never turned on again).
        let c2 = self.modify8(reg::CONFIG2, CONFIG2_CLKREQ, 0).ok_or(NetError::Mmio)?;
        let c5 = self.modify8(reg::CONFIG5, CONFIG5_ASPM, 0).ok_or(NetError::Mmio)?;
        self.report.chip_aspm_was_on = c2 & CONFIG2_CLKREQ != 0 || c5 & CONFIG5_ASPM != 0;
        self.mac_ocp_modify(0xe092, 0x00ff, 0);
        let r = &mut self.r;
        let ok = r.write16(reg::EEE_TXIDLE_TIMER, EEE_TXIDLE) && r.write8(reg::INT_CFG0, 0);
        // Interrupt coalescing off.
        let ok = ok
            && if b {
                reg::INTR_MOD_B.step_by(4).all(|o| r.write32(o, 0)) && r.write16(reg::INT_CFG1, 0)
            } else {
                reg::INTR_MOD.step_by(4).all(|o| r.write32(o, 0))
            };
        if !ok {
            return Err(NetError::Mmio);
        }
        self.mac_ocp_modify(0xea84, 0, 0x0003); // extended tally counter
        // rtl_hw_start_8125_common.
        self.modify8(reg::CONFIG3, CONFIG3_RDY_TO_L23, 0).ok_or(NetError::Mmio)?;
        self.report.rss_was_on = self.r.read32(reg::RSS_CTRL).is_some_and(|x| x != 0)
            || self.r.read16(reg::Q_NUM_CTRL).is_some_and(|x| x != 0);
        let ok =
            self.r.write16(reg::R382, 0x221b) && self.r.write32(reg::RSS_CTRL, 0) && self.r.write16(reg::Q_NUM_CTRL, 0);
        if !ok {
            return Err(NetError::Mmio);
        }
        self.mac_ocp_modify(0xd40a, 0x0010, 0); // UPS off
        self.modify8(reg::CONFIG1, 0x10, 0).ok_or(NetError::Mmio)?;
        self.mac_ocp_write(0xc140, 0xffff);
        self.mac_ocp_write(0xc142, 0xffff);
        self.mac_ocp_modify(0xd3e2, 0x0fff, 0x03a9);
        self.mac_ocp_modify(0xd3e4, 0x00ff, 0);
        self.mac_ocp_modify(0xe860, 0, 0x0080);
        // The legacy (16-byte) transmit descriptor format.
        self.report.new_desc_was_on = self.mac_ocp_read(0xeb58) & 1 != 0;
        self.mac_ocp_modify(0xeb58, 0x0001, 0);
        self.mac_ocp_modify(0xe614, 0x0700, if b { 0x0200 } else { 0x0300 });
        self.mac_ocp_modify(0xe63e, 0x0c30, if b { 0 } else { 0x0020 });
        self.mac_ocp_modify(0xc0b4, 0, 0x000c);
        self.mac_ocp_modify(0xeb6a, 0x00ff, 0x0033);
        self.mac_ocp_modify(0xeb50, 0x03e0, 0x0040);
        self.mac_ocp_modify(0xe056, 0x00f0, 0);
        self.mac_ocp_modify(0xe040, 0x1000, 0);
        self.mac_ocp_modify(0xea1c, 0x0003, 0x0001);
        self.mac_ocp_modify(0xea1c, 0x0004, 0);
        self.mac_ocp_modify(0xe0c0, 0x4f0f, 0x4403);
        self.mac_ocp_modify(0xe052, 0x0080, 0x0068);
        self.mac_ocp_modify(0xd430, 0x0fff, 0x047f);
        self.mac_ocp_modify(0xea1c, 0x0004, 0);
        self.mac_ocp_modify(0xeb54, 0, 0x0001);
        self.delay_us(1);
        self.mac_ocp_modify(0xeb54, 0x0001, 0);
        let r1880 = self.r.read16(reg::R1880).ok_or(NetError::Mmio)?;
        if !self.r.write16(reg::R1880, r1880 & !0x0030) {
            return Err(NetError::Mmio);
        }
        self.mac_ocp_write(0xe098, 0xc302);
        // rtl_mac_ocp_e00e_cond, low (1000 x 10 us). An OCP read is a write
        // then a read, so it is polled here rather than through `wait_us`.
        let end = (self.clock)().saturating_add(10_000 * 1_000);
        loop {
            if self.mac_ocp_read(0xe00e) & (1 << 13) == 0 {
                break;
            }
            if (self.clock)() >= end {
                self.report.timeouts = self.report.timeouts.saturating_add(1);
                break;
            }
            core::hint::spin_loop();
        }
        // rtl_disable_rxdvgate.
        let misc = self.r.read32(reg::MISC).ok_or(NetError::Mmio)?;
        if !self.r.write32(reg::MISC, misc & !MISC_RXDV_GATE) {
            return Err(NetError::Mmio);
        }
        // rtl_enable_exit_l1.
        self.mac_ocp_modify(0xc0ac, 0, 0x1f80);
        Ok(())
    }

    fn bring_up(&mut self, router: &mut dyn InterruptRouter) -> Result<(), NetError> {
        let tx_config = self.r.read32(reg::TX_CONFIG).ok_or(NetError::Mmio)?;
        if tx_config == u32::MAX {
            return Err(NetError::NotSupported); // nothing answers
        }
        self.tx_config = tx_config;
        self.variant = Variant::of(tx_config);
        if !(self.r.write32(reg::INTR_MASK, 0) && self.r.write32(reg::INTR_STATUS, u32::MAX)) {
            return Err(NetError::Mmio);
        }
        self.hw_init()?;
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

        self.phy_up();

        // rtl_hw_start: unlocked config registers for everything up to the
        // descriptor bases.
        if !self.r.write8(reg::CFG9346, CFG_UNLOCK) {
            return Err(NetError::Mmio);
        }
        if current != self.mac {
            // rtl_rar_set: MAC4 first, each write read back.
            let m = self.mac;
            if !self.r.write32(reg::MAC4, u32::from(m[4]) | u32::from(m[5]) << 8) {
                return Err(NetError::Mmio);
            }
            self.commit();
            if !self.r.write32(reg::MAC0, u32::from_le_bytes([m[0], m[1], m[2], m[3]])) {
                return Err(NetError::Mmio);
            }
            self.commit();
        }
        let cplus = self.r.read16(reg::CPLUS_CMD).ok_or(NetError::Mmio)?;
        if !self.r.write16(reg::CPLUS_CMD, cplus & !(CPLUS_RX_CSUM | CPLUS_RX_VLAN)) {
            return Err(NetError::Mmio);
        }
        self.hw_start()?;
        let r = &mut self.r;
        let ok = r.write16(reg::RX_MAX_SIZE, RX_MAX)
            && r.write32(reg::TX_DESC_HI, (tx_ring >> 32) as u32)
            && r.write32(reg::TX_DESC_LO, tx_ring as u32)
            && r.write32(reg::RX_DESC_HI, (rx_ring >> 32) as u32)
            && r.write32(reg::RX_DESC_LO, rx_ring as u32)
            && r.write32(reg::RSS_CTRL, 0)
            && r.write8(reg::CFG9346, CFG_LOCK);
        if !ok {
            return Err(NetError::Mmio);
        }
        self.commit();
        let ok = self.r.write8(reg::CHIP_CMD, CMD_TX_EN | CMD_RX_EN)
            && self.r.write32(reg::RX_CONFIG, rx_config(self.variant))
            && self.r.write32(reg::TX_CONFIG, TX_CONFIG);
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

    /// The family member (r8169's `mac_version`).
    pub fn variant(&self) -> Variant {
        self.variant
    }

    /// What bring-up found and did.
    pub fn bring_up_report(&self) -> BringUp {
        self.report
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
