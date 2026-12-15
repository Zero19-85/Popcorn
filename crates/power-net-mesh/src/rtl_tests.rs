//! Host tests of the RTL8125 driver against a mock chip: a 64 KiB register
//! file with the reset, interrupt-status and doorbell side effects, and a
//! device model that walks the descriptor rings through the simulated IOMMU
//! (`SimDma`: a device access to an IOVA nothing is mapped at faults).

use std::cell::RefCell;
use std::rc::Rc;
use std::vec::Vec;

use crate::lane;
use crate::mesh::{Mesh, Nic};
use crate::nic::{Link, NicDriver};
use crate::policy::PolicyTable;
use crate::proto::{self, Endpoint};
use crate::rtl8125::{self, BringUp, Config, RING, Regs, Rtl8125, Variant, desc, gphy, int, mcu, phy, reg};
use crate::sim::{SimDma, SimRouter};
use crate::{Area, Dma, NetError, read_area};

struct Chip {
    regs: Vec<u8>,
    dma: SimDma,
    /// Reads of `ChipCmd` until a reset completes (`u32::MAX`: never).
    reset_delay: u32,
    reset_left: u32,
    resets: u32,
    /// Every read returns all-ones (no device behind the BAR).
    absent: bool,
    rx_cur: u64,
    tx_cur: u64,
    wire: Vec<Vec<u8>>,
    interrupts: u64,
    missed: u64,
    doorbells: u64,
    /// MAC-OCP registers (index = address / 2).
    mac_ocp: Vec<u16>,
    /// PHY-OCP registers (index = address / 2).
    phy: Vec<u16>,
    /// The PHY never answers on PHY-OCP.
    phy_dead: bool,
    /// `MCU.LINK_LIST_RDY` never comes up.
    ll_never_ready: bool,
    /// A cable is plugged in (auto-negotiation then brings the link up).
    cable: bool,
    an_restarts: u32,
}

impl Chip {
    fn get(&self, off: u64, n: usize) -> u64 {
        let mut v = 0u64;
        for i in 0..n {
            v |= u64::from(self.regs[off as usize + i]) << (8 * i);
        }
        v
    }

    fn set(&mut self, off: u64, n: usize, v: u64) {
        for i in 0..n {
            self.regs[off as usize + i] = (v >> (8 * i)) as u8;
        }
    }

    fn base(&self, lo: u64) -> u64 {
        self.get(lo, 4) | (self.get(lo + 4, 4) << 32)
    }

    fn ocp(&self, at: u16) -> u16 {
        self.mac_ocp[usize::from(at / 2)]
    }

    fn phy_reg(&self, at: u16) -> u16 {
        self.phy[usize::from(at / 2)]
    }

    /// The firmware left the chip to someone else: no frame moves.
    fn oob(&self) -> bool {
        self.get(reg::MCU, 1) as u8 & mcu::NOW_IS_OOB != 0
    }

    /// A PHY register write, with BMCR's power-down and restart effects.
    fn phy_write(&mut self, at: u16, v: u16) {
        let mut v = v;
        if at == gphy::BMCR {
            if v & gphy::BMCR_PDOWN != 0 {
                self.set(reg::PHY_STATUS, 2, 0);
            } else if v & gphy::BMCR_ANRESTART != 0 {
                self.an_restarts += 1;
                v &= !gphy::BMCR_ANRESTART; // self-clearing
                let speed = if self.phy_reg(gphy::AN_10GBT_CTRL) & gphy::ADV_2500 != 0
                    && self.phy_reg(gphy::PMA_SPEED) & gphy::PMA_SPEED_2500 != 0
                {
                    phy::M2500
                } else if self.phy_reg(gphy::CTRL1000) & gphy::ADVERTISE_1000FULL != 0 {
                    phy::M1000
                } else {
                    phy::M100
                };
                let st = if self.cable { phy::LINK | phy::FULL_DUPLEX | speed } else { 0 };
                self.set(reg::PHY_STATUS, 2, u64::from(st));
            }
        }
        self.phy[usize::from(at / 2)] = v;
    }

    fn raise(&mut self, bits: u32) {
        let st = self.get(reg::INTR_STATUS, 4) as u32 | bits;
        self.set(reg::INTR_STATUS, 4, u64::from(st));
        if self.get(reg::INTR_MASK, 4) as u32 & bits != 0 {
            self.interrupts += 1;
        }
    }

    fn desc32(&self, ring: u64, i: u64, off: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        self.dma.dev_read(ring + i * desc::SIZE + off, &mut b).then(|| u32::from_le_bytes(b))
    }

    fn desc64(&self, ring: u64, i: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        self.dma.dev_read(ring + i * desc::SIZE + 8, &mut b).then(|| u64::from_le_bytes(b))
    }

    fn set_opts1(&self, ring: u64, i: u64, v: u32) -> bool {
        self.dma.dev_write(ring + i * desc::SIZE, &v.to_le_bytes())
    }

    /// The transmit doorbell: send every descriptor the driver handed over.
    fn transmit(&mut self) {
        if self.get(reg::CHIP_CMD, 1) as u8 & rtl8125::CMD_TX_EN == 0 || self.oob() || self.ocp(0xeb58) & 1 != 0 {
            return; // off, owned by the OOB firmware, or new descriptor format
        }
        let ring = self.base(reg::TX_DESC_LO);
        loop {
            let i = self.tx_cur;
            let Some(opts1) = self.desc32(ring, i, 0) else { return };
            if opts1 & desc::OWN == 0 {
                return;
            }
            assert_eq!(opts1 & (desc::FS | desc::LS), desc::FS | desc::LS, "one buffer per frame");
            let addr = self.desc64(ring, i).expect("descriptor");
            let mut frame = std::vec![0u8; (opts1 & desc::TX_LEN) as usize];
            assert!(self.dma.dev_read(addr, &mut frame), "transmit buffer outside the domain");
            self.wire.push(frame);
            assert!(self.set_opts1(ring, i, opts1 & desc::EOR));
            self.tx_cur = if opts1 & desc::EOR != 0 { 0 } else { i + 1 };
            assert!(self.tx_cur < RING as u64, "transmit ring walked off its page");
            self.raise(int::TX_OK);
        }
    }

    /// The wire delivers `frame` (FCS appended) into the next receive
    /// descriptor; `status` adds error bits.
    fn receive(&mut self, frame: &[u8], status: u32) {
        let gated = self.get(reg::MISC, 4) as u32 & rtl8125::MISC_RXDV_GATE != 0;
        let rss = self.get(reg::RSS_CTRL, 4) != 0 || self.get(reg::Q_NUM_CTRL, 2) != 0;
        if self.get(reg::CHIP_CMD, 1) as u8 & rtl8125::CMD_RX_EN == 0 || self.oob() || gated || rss {
            self.missed += 1; // off, OOB, gated, or steered to a queue nobody set up
            return;
        }
        let ring = self.base(reg::RX_DESC_LO);
        let i = self.rx_cur;
        let opts1 = self.desc32(ring, i, 0).expect("receive ring");
        if opts1 & desc::OWN == 0 {
            self.missed += 1;
            self.raise(int::RX_NO_DESC);
            return;
        }
        let size = (opts1 & desc::RX_LEN) as usize;
        let addr = self.desc64(ring, i).expect("descriptor");
        assert_eq!(addr % 8, 0, "receive buffers must be 8-byte aligned");
        let mut wire = frame.to_vec();
        wire.extend_from_slice(&[0xfc, 0xfc, 0xfc, 0xfc]);
        let mut st = status;
        if wire.len() > size {
            st |= desc::RX_RES;
        } else if !self.dma.dev_write(addr, &wire) {
            st |= desc::RX_RES; // the IOMMU blocked the write
        }
        let done = (opts1 & desc::EOR) | desc::FS | desc::LS | st | wire.len() as u32;
        assert!(self.set_opts1(ring, i, done));
        self.rx_cur = if opts1 & desc::EOR != 0 { 0 } else { i + 1 };
        assert!(self.rx_cur < RING as u64, "receive ring walked off its page");
        self.raise(if st & desc::RX_RES != 0 { int::RX_ERR } else { int::RX_OK });
    }
}

#[derive(Clone)]
struct MockRtl(Rc<RefCell<Chip>>);

impl MockRtl {
    fn new(dma: &SimDma) -> Self {
        let mut c = Chip {
            regs: std::vec![0; 0x10000],
            dma: dma.clone(),
            reset_delay: 3,
            reset_left: 0,
            resets: 0,
            absent: false,
            rx_cur: 0,
            tx_cur: 0,
            wire: Vec::new(),
            interrupts: 0,
            missed: 0,
            doorbells: 0,
            mac_ocp: std::vec![0; 0x8000],
            phy: std::vec![0; 0x8000],
            phy_dead: false,
            ll_never_ready: false,
            cable: true,
            an_restarts: 0,
        };
        c.set(reg::TX_CONFIG, 4, 0x641 << 20); // RTL8125B
        c.set(reg::MCU, 1, u64::from(mcu::TX_EMPTY | mcu::RX_EMPTY | mcu::LINK_LIST_RDY));
        c.set(reg::INTR_MITIGATE, 2, 0x0103);
        // A PHY as a clean power-on leaves it: everything advertised.
        for (at, v) in [
            (gphy::BMCR, gphy::BMCR_ANENABLE | 0x0140),
            (gphy::ADVERTISE, 1 | gphy::ADVERTISE_ALL | gphy::ADVERTISE_PAUSE),
            (gphy::CTRL1000, gphy::ADVERTISE_1000FULL | gphy::ADVERTISE_1000HALF),
            (gphy::ESTATUS, gphy::ESTATUS_1000_TFULL | gphy::ESTATUS_1000_THALF),
            (gphy::PMA_SPEED, gphy::PMA_SPEED_2500),
            (gphy::AN_10GBT_CTRL, gphy::ADV_2500),
            (gphy::ALDPS, 1 << 2),
        ] {
            c.phy[usize::from(at / 2)] = v;
        }
        for (i, b) in [0x00, 0xe0, 0x4c, 0x68, 0x00, 0x01].into_iter().enumerate() {
            c.set(reg::MAC_BKP + i as u64, 1, b);
        }
        c.set(reg::PHY_STATUS, 2, u64::from(phy::LINK | phy::FULL_DUPLEX | phy::M2500));
        c.set(reg::MISC, 4, u64::from(rtl8125::MISC_RXDV_GATE));
        c.set(reg::CPLUS_CMD, 2, u64::from(rtl8125::CPLUS_RX_CSUM | rtl8125::CPLUS_RX_VLAN | 1));
        Self(Rc::new(RefCell::new(c)))
    }

    fn chip(&self) -> std::cell::RefMut<'_, Chip> {
        self.0.borrow_mut()
    }

    fn reg32(&self, off: u64) -> u32 {
        self.0.borrow().get(off, 4) as u32
    }
}

impl Regs for MockRtl {
    fn read8(&self, off: u64) -> Option<u8> {
        let mut c = self.0.borrow_mut();
        if c.absent {
            return Some(0xff);
        }
        if off == reg::CHIP_CMD && c.reset_left > 0 {
            if c.reset_left != u32::MAX {
                c.reset_left -= 1;
            }
            if c.reset_left == 0 {
                let v = c.get(off, 1) & !u64::from(rtl8125::CMD_RESET);
                c.set(off, 1, v);
            }
        }
        if off == reg::MCU && c.ll_never_ready {
            return Some(c.get(off, 1) as u8 & !mcu::LINK_LIST_RDY);
        }
        Some(c.get(off, 1) as u8)
    }
    fn read16(&self, off: u64) -> Option<u16> {
        let c = self.0.borrow();
        (off % 2 == 0).then(|| if c.absent { u16::MAX } else { c.get(off, 2) as u16 })
    }
    fn read32(&self, off: u64) -> Option<u32> {
        let c = self.0.borrow();
        (off % 4 == 0).then(|| if c.absent { u32::MAX } else { c.get(off, 4) as u32 })
    }
    fn write8(&mut self, off: u64, v: u8) -> bool {
        let mut c = self.0.borrow_mut();
        match off {
            reg::CHIP_CMD if v & rtl8125::CMD_RESET != 0 => {
                // Reset: receiver and transmitter off, cursors back to the
                // ring bases, interrupts masked.
                c.resets += 1;
                c.reset_left = c.reset_delay;
                c.rx_cur = 0;
                c.tx_cur = 0;
                c.set(off, 1, u64::from(rtl8125::CMD_RESET));
                c.set(reg::INTR_MASK, 4, 0);
                if c.reset_delay == 0 {
                    c.set(off, 1, 0);
                }
            }
            reg::TX_POLL => {
                assert_eq!(v, 1, "normal-priority queue doorbell");
                c.doorbells += 1;
                c.transmit();
            }
            _ => c.set(off, 1, u64::from(v)),
        }
        true
    }
    fn write16(&mut self, off: u64, v: u16) -> bool {
        off % 2 == 0 && {
            self.0.borrow_mut().set(off, 2, u64::from(v));
            true
        }
    }
    fn write32(&mut self, off: u64, v: u32) -> bool {
        if off % 4 != 0 {
            return false;
        }
        let mut c = self.0.borrow_mut();
        let at = (v >> 15) as u16 & !1;
        let flag = v & rtl8125::OCPAR_FLAG != 0;
        if off == reg::INTR_STATUS {
            let st = c.get(off, 4) as u32 & !v; // write 1 to clear
            c.set(off, 4, u64::from(st));
        } else if off == reg::OCPDR {
            if flag {
                c.mac_ocp[usize::from(at / 2)] = v as u16;
            } else {
                let x = c.ocp(at);
                c.set(off, 4, u64::from(x));
            }
        } else if off == reg::GPHY_OCP {
            // A write completes (flag clear) and a read delivers (flag set)
            // at once, unless the PHY is dead: then the flag never moves.
            let x = if c.phy_dead {
                v
            } else if flag {
                c.phy_write(at, v as u16);
                v & !rtl8125::OCPAR_FLAG
            } else {
                rtl8125::OCPAR_FLAG | u32::from(at) << 15 | u32::from(c.phy_reg(at))
            };
            c.set(off, 4, u64::from(x));
        } else {
            c.set(off, 4, u64::from(v));
        }
        true
    }
}

type Drv = Rtl8125<MockRtl, SimDma>;

fn up(router: &mut SimRouter, tweak: impl FnOnce(&mut Chip)) -> (Result<Drv, NetError>, MockRtl, SimDma) {
    let dma = SimDma::default();
    let chip = MockRtl::new(&dma);
    tweak(&mut chip.chip());
    let r = Rtl8125::init(chip.clone(), dma.clone(), router, Config::default()).map_err(|(e, _, _)| e);
    (r, chip, dma)
}

const BKP_MAC: [u8; 6] = [0x00, 0xe0, 0x4c, 0x68, 0x00, 0x01];

#[test]
fn bring_up_programs_the_chip() {
    let mut router = SimRouter::default();
    let (n, chip, dma) = up(&mut router, |_| {});
    let n = n.unwrap();
    assert_eq!(n.chip(), "RTL8125B");
    assert_eq!(n.kind(), "rtl8125");
    // The backup MAC wins and is written to IDR0..5 (which held zeros).
    assert_eq!(n.mac(), BKP_MAC);
    assert_eq!(chip.reg32(reg::MAC0), u32::from_le_bytes([0x00, 0xe0, 0x4c, 0x68]));
    assert_eq!(chip.reg32(reg::MAC4) & 0xffff, 0x0100);
    {
        let c = chip.chip();
        assert_eq!(c.resets, 1, "soft reset before anything else");
        assert_eq!(c.get(reg::CHIP_CMD, 1) as u8, rtl8125::CMD_RX_EN | rtl8125::CMD_TX_EN);
        assert_eq!(c.get(reg::CFG9346, 1), 0, "config registers locked again");
        assert_eq!(c.get(reg::TX_CONFIG, 4) as u32, rtl8125::TX_CONFIG);
        assert_eq!(c.get(reg::RX_CONFIG, 4) as u32, rtl8125::rx_config(Variant::B));
        assert_ne!(c.get(reg::RX_CONFIG, 4) as u32 & rtl8125::RX_PAUSE_SLOT_ON, 0, "8125B and later");
        // A clean chip with its link up: nothing to fix, no renegotiation.
        assert_eq!(c.an_restarts, 0, "a working link is left alone");
        assert_eq!(c.get(reg::MCU, 1) as u8 & mcu::NOW_IS_OOB, 0);
        assert_eq!(c.get(reg::RX_MAX_SIZE, 2) as u16, rtl8125::RX_MAX);
        assert_eq!(c.get(reg::CPLUS_CMD, 2), 1, "no checksum offload, no VLAN stripping");
        assert_eq!(c.get(reg::MISC, 4), 0, "RXDV gate open");
        assert_eq!(c.get(reg::INTR_MASK, 4) as u32, int::ENABLED);
        // 64-bit ring bases (the high halves are written too).
        assert_ne!(c.base(reg::TX_DESC_LO) >> 32, 0);
        assert_ne!(c.base(reg::RX_DESC_LO), c.base(reg::TX_DESC_LO));
    }
    // One vector for everything.
    assert_eq!(n.irq_vectors(), [Some(0x40), Some(0x40)]);
    assert_eq!(router.routed, [0]);
    assert_eq!(n.rx_capacity(), RING);
    // Two ring pages + 32 transmit pages (two buffers each).
    assert_eq!(dma.pages(), 2 + 32);
    assert_eq!(n.link(), Link { up: true, mbps: 2500, full_duplex: true });
    assert_eq!(n.variant(), Variant::B);
    assert_eq!(
        n.bring_up_report(),
        BringUp { phy_answered: true, adv_2500: true, ..BringUp::default() },
        "nothing left over by firmware"
    );
    let (_r, dma) = n.shutdown();
    assert_eq!(dma.pages(), 0);
    assert_eq!(chip.chip().resets, 2, "shutdown resets the chip");
    assert_eq!(chip.reg32(reg::INTR_MASK), 0);
}

#[test]
fn mac_sources_polling_and_refusals() {
    // No valid backup: IDR0..5 is used and left alone.
    let idr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let mut router = SimRouter { refuse: true, ..SimRouter::default() };
    let (n, chip, _) = up(&mut router, |c| {
        for i in 0..6 {
            c.set(reg::MAC_BKP + i, 1, 0);
            c.set(reg::MAC0 + i, 1, u64::from(idr[i as usize]));
        }
    });
    let n = n.unwrap();
    assert_eq!(n.mac(), idr);
    // No interrupt route: the mesh polls, nothing is unmasked.
    assert_eq!(n.irq_vectors(), [None, None]);
    assert_eq!(chip.reg32(reg::INTR_MASK), 0);
    drop(n.shutdown());

    // Neither holds a unicast MAC (multicast bit / all zeros): the fallback.
    let mut router = SimRouter::default();
    let (n, _, _) = up(&mut router, |c| {
        c.set(reg::MAC_BKP, 1, 0x01);
    });
    // 01:e0:4c:68:00:01 is multicast, IDR is zero.
    assert_eq!(n.unwrap().mac(), Config::default().fallback_mac);

    // Nothing behind the BAR, and a reset that never completes: refused,
    // with every page given back.
    let (n, _, dma) = up(&mut SimRouter::default(), |c| c.absent = true);
    assert_eq!(n.unwrap_err(), NetError::NotSupported);
    assert_eq!(dma.pages(), 0);
    let (n, chip, dma) = up(&mut SimRouter::default(), |c| c.reset_delay = u32::MAX);
    assert_eq!(n.unwrap_err(), NetError::DeviceFailed);
    assert_eq!(dma.pages(), 0);
    assert!(chip.chip().resets >= 1);
}

#[test]
fn link_status_parsing() {
    use rtl8125::parse_link;
    assert_eq!(parse_link(0), Link::default());
    assert_eq!(parse_link(phy::FULL_DUPLEX | phy::M1000), Link::default(), "no carrier, no speed");
    assert_eq!(parse_link(phy::LINK | phy::FULL_DUPLEX | phy::M2500), Link { up: true, mbps: 2500, full_duplex: true });
    assert_eq!(parse_link(phy::LINK | phy::FULL_DUPLEX | phy::M1000), Link { up: true, mbps: 1000, full_duplex: true });
    assert_eq!(parse_link(phy::LINK | phy::M100), Link { up: true, mbps: 100, full_duplex: false });
    assert_eq!(parse_link(phy::LINK | phy::FULL_DUPLEX | phy::M10), Link { up: true, mbps: 10, full_duplex: true });
    assert_eq!(parse_link(phy::LINK), Link { up: true, mbps: 0, full_duplex: false });
    assert_eq!(
        std::format!("{}", parse_link(phy::LINK | phy::FULL_DUPLEX | phy::M2500)),
        "link up 2500 Mbps full duplex"
    );
    assert_eq!(std::format!("{}", parse_link(0)), "link down");
    assert_eq!(rtl8125::chip_name(0x609 << 20), "RTL8125A");
    assert_eq!(rtl8125::chip_name(0x688 << 20), "RTL8125D");
    assert_eq!(rtl8125::chip_name(0x689 << 20), "RTL8125D");
    assert_eq!(rtl8125::chip_name(0x68a << 20), "RTL8125K");
    assert_eq!(rtl8125::chip_name(0x68b << 20), "RTL9151A");
    assert_eq!(rtl8125::chip_name(0x708 << 20), "RTL8125CP");
    assert_eq!(rtl8125::chip_name(0x681 << 20), "RTL8125BP");
    // r8169's mac_version groups (XID masked with 0x7cf: bits 5:4 are the
    // revision and do not count).
    for (xid, v) in [
        (0x609, Variant::A),
        (0x641, Variant::B),
        (0x688, Variant::D),
        (0x689, Variant::D),
        (0x68a, Variant::D),
        (0x68b, Variant::D),
        (0x708, Variant::Cp),
        (0x681, Variant::Bp),
        (0x6b9, Variant::D),
        (0x64a, Variant::Unknown),
        (0, Variant::Unknown),
    ] {
        assert_eq!(Variant::of(xid << 20), v, "XID {xid:#x}");
    }
    assert_eq!(rtl8125::rx_config(Variant::A) & rtl8125::RX_PAUSE_SLOT_ON, 0, "VER_61 has no pause slot");
    assert_eq!(rtl8125::chip_name(0), "RTL8125");

    // Live: the cable comes and goes; a vanished device reads as down.
    let (n, chip, _) = up(&mut SimRouter::default(), |_| {});
    let n = n.unwrap();
    chip.chip().set(reg::PHY_STATUS, 2, u64::from(phy::FULL_DUPLEX));
    assert!(!n.link().up);
    chip.chip().set(reg::PHY_STATUS, 2, u64::from(phy::LINK | phy::FULL_DUPLEX | phy::M1000));
    assert_eq!(n.link().mbps, 1000);
    chip.chip().absent = true;
    assert_eq!(n.link(), Link::default());
}

fn udp(i: u16, payload: &[u8]) -> Vec<u8> {
    let src = Endpoint::new([10, 0, 0, 2], 9);
    let dst = Endpoint::new([10, 0, 0, 1], 9);
    let mut p = payload.to_vec();
    p.extend_from_slice(&i.to_le_bytes());
    proto::build_udp([2, 0, 0, 0, 0, 2], BKP_MAC, src, dst, i, &p).unwrap()
}

#[test]
fn receive_ring_wraps_zero_copy() {
    let (n, chip, mut dma) = up(&mut SimRouter::default(), |_| {});
    let mut n = n.unwrap();
    let area = dma.alloc_area(lane::RX_PAGES).unwrap();
    let iova = n.dma_mut().map_area(&area, true).unwrap();
    assert_eq!(n.post_slot(iova, 1000, 0), Err(NetError::Invalid), "too small for a full frame");
    for slot in 0..lane::RX_SLOTS as u64 {
        n.post_slot(iova + slot * lane::SLOT as u64, lane::SLOT as u32, slot).unwrap();
    }
    assert_eq!(n.rx_posted(), lane::RX_SLOTS);
    // Ten times around the 256-entry ring, 64 slots in flight: every frame
    // lands in its slot at RX_FRAME, FCS not counted, tokens in ring order.
    let mut expect_token = 0u64;
    for round in 0..40u16 {
        for k in 0..lane::RX_SLOTS as u16 {
            chip.chip().receive(&udp(round * 64 + k, b"frame"), 0);
        }
        // The 65th frame finds no descriptor: missed, not written anywhere.
        chip.chip().receive(&udp(0, b"x"), 0);
        let done = n.poll_rx();
        assert_eq!(done.len(), lane::RX_SLOTS);
        for (k, d) in done.iter().enumerate() {
            assert_eq!(d.token, expect_token % lane::RX_SLOTS as u64);
            expect_token += 1;
            let want = udp(round * 64 + k as u16, b"frame");
            assert_eq!(d.len, want.len());
            let mut got = std::vec![0u8; d.len];
            assert!(read_area(area.words(), d.token as usize * lane::SLOT + lane::RX_FRAME, &mut got));
            assert_eq!(got, want);
            n.post_slot(iova + d.token * lane::SLOT as u64, lane::SLOT as u32, d.token).unwrap();
        }
        assert_eq!(chip.reg32(reg::INTR_STATUS), 0, "poll acknowledged the status");
    }
    assert_eq!(chip.chip().missed, 40);
    assert_eq!(n.stats().rx_frames, 40 * 64);
    assert_eq!(n.stats().bad, 0);
    assert!(chip.chip().interrupts >= 40);
    let (_r, mut dma) = n.shutdown();
    assert!(dma.unmap_area(iova, lane::RX_PAGES));
    assert_eq!((dma.pages(), dma.mapped(), dma.faults()), (0, 0, 0));
}

#[test]
fn receive_errors_runts_and_iommu_faults() {
    let (n, chip, mut dma) = up(&mut SimRouter::default(), |_| {});
    let mut n = n.unwrap();
    let area = dma.alloc_area(lane::RX_PAGES).unwrap();
    let iova = n.dma_mut().map_area(&area, true).unwrap();
    for slot in 0..4u64 {
        n.post_slot(iova + slot * lane::SLOT as u64, lane::SLOT as u32, slot).unwrap();
    }
    chip.chip().receive(&udp(1, b"crc"), 1 << 19 | desc::RX_RES); // CRC error
    chip.chip().receive(&[0u8; 10], 0); // runt
    chip.chip().receive(&std::vec![0u8; 1600], 0); // longer than any frame
    chip.chip().receive(&udp(2, b"ok"), 0);
    let done = n.poll_rx();
    assert_eq!(
        done.iter().map(|d| (d.token, d.len)).collect::<Vec<_>>(),
        [(0, 0), (1, 0), (2, 0), (3, udp(2, b"ok").len())]
    );
    assert_eq!(n.stats().bad, 3);
    // A slot at an IOVA nothing is mapped at: the IOMMU model blocks the
    // device's write; the completion is an error, never data.
    n.post_slot(0x7000_0000, lane::SLOT as u32, 99).unwrap();
    chip.chip().receive(&udp(3, b"blocked"), 0);
    assert_eq!(n.poll_rx(), [crate::nic::RxDone { token: 99, len: 0 }]);
    assert!(dma.faults() > 0);
    let (_r, mut dma) = n.shutdown();
    assert!(dma.unmap_area(iova, lane::RX_PAGES));
}

#[test]
fn transmit_ring_wraps_copy_once() {
    let (n, chip, dma) = up(&mut SimRouter::default(), |_| {});
    let mut n = n.unwrap();
    // Far more frames than buffers and ring entries: completions reclaim them.
    for i in 0..1000u16 {
        let f = udp(i, b"tx");
        n.send(&f).unwrap();
        let mut want = f.clone();
        want.resize(f.len().max(rtl8125::MIN_FRAME), 0);
        assert_eq!(chip.chip().wire.last().unwrap(), &want, "the device sent exactly the copied bytes");
        if i % 7 == 0 {
            n.poll_tx();
        }
    }
    n.poll_tx();
    assert_eq!(n.tx_in_flight(), 0);
    assert_eq!(chip.chip().wire.len(), 1000);
    assert_eq!(chip.chip().doorbells, 1000);
    assert_eq!(n.stats().tx_frames, 1000);
    // Short frames are zero-padded to 60 bytes; limits refused.
    n.send(&[0xab; 20]).unwrap();
    let last = chip.chip().wire.last().unwrap().clone();
    assert_eq!(last.len(), rtl8125::MIN_FRAME);
    assert!(last[..20].iter().all(|&b| b == 0xab) && last[20..].iter().all(|&b| b == 0));
    n.send(&[0x11; rtl8125::MAX_FRAME]).unwrap();
    assert_eq!(n.send(&[0; 13]), Err(NetError::TooLarge));
    assert_eq!(n.send(&[0; rtl8125::MAX_FRAME + 1]), Err(NetError::TooLarge));

    // A device that stops completing: backpressure, never an overwrite.
    chip.chip().set(reg::CHIP_CMD, 1, 0);
    let mut queued = 0;
    while n.send(&udp(0, b"stuck")).is_ok() {
        queued += 1;
    }
    assert!(queued > 0);
    assert_eq!(n.tx_in_flight(), rtl8125::TX_BUFFERS);
    assert!(n.stats().tx_full >= 1);
    let (_r, dma2) = n.shutdown();
    assert_eq!(dma2.pages(), 0);
    assert_eq!(dma.faults(), 0);
}

#[test]
fn mesh_runs_an_rtl8125_nic() {
    let (n, chip, _) = up(&mut SimRouter::default(), |_| {});
    let nic = Nic::new(n.unwrap(), [10, 0, 0, 1]).unwrap();
    let area_pages = nic.area().pages();
    assert_eq!(area_pages, lane::RX_PAGES);
    let mut mesh = Mesh::new(std::vec![nic], PolicyTable::with_defaults());
    let info = mesh.nic_info(0).unwrap();
    assert_eq!((info.kind, info.mac, info.posted), ("rtl8125", BKP_MAC, lane::RX_SLOTS));
    assert_eq!(info.link.mbps, 2500);
    assert_eq!(info.mapped_pages, 2 + 32 + lane::RX_PAGES);
    // A frame for no stream: counted unclaimed, its slot zeroed and re-posted.
    for i in 0..300u16 {
        chip.chip().receive(&udp(i, b"nobody"), 0);
        let mut rng = |b: &mut [u8]| b.fill(7);
        let (pending, events) = mesh.collect(1000 + u64::from(i), &mut rng);
        assert!(pending.is_empty() && events.is_empty());
    }
    let info = mesh.nic_info(0).unwrap();
    assert_eq!((info.stats.unclaimed, info.posted, info.driver.rx_frames), (300, lane::RX_SLOTS, 300));
    // Shutdown: the chip is reset before the receive area is unmapped.
    let mut drivers = mesh.shutdown();
    let d = drivers.pop().unwrap();
    assert_eq!(chip.chip().resets, 2);
    assert_eq!(d.dma().mapped(), 0, "receive area unmapped");
    let (_r, dma) = d.shutdown();
    assert_eq!((dma.pages(), dma.faults()), (0, 0));
}

/// What UEFI network drivers, Wake-on-LAN and a previous OS can leave in an
/// RTL8125D: out-of-band mode on, receive gated, RSS on, the new transmit
/// descriptor format, chip ASPM + CLKREQ, multi-vector mapping, coalescing,
/// and a powered-down PHY advertising 100 Mbit/s only.
fn dirty_8125d(c: &mut Chip) {
    c.set(reg::TX_CONFIG, 4, 0x688 << 20);
    let m = c.get(reg::MCU, 1) | u64::from(mcu::NOW_IS_OOB);
    c.set(reg::MCU, 1, m);
    c.set(reg::RSS_CTRL, 4, 0x0003_0001);
    c.set(reg::Q_NUM_CTRL, 2, 3);
    c.mac_ocp[0xeb58 / 2] |= 1;
    c.set(reg::INT_CFG0, 1, 0x09);
    c.set(reg::CONFIG2, 1, u64::from(rtl8125::CONFIG2_CLKREQ));
    c.set(reg::CONFIG5, 1, u64::from(rtl8125::CONFIG5_ASPM));
    c.set(0xa90, 4, 0xdead_beef); // coalescing beyond the 8125B's block
    c.phy_write(gphy::BMCR, gphy::BMCR_ANENABLE | gphy::BMCR_PDOWN);
    c.phy[usize::from(gphy::ADVERTISE / 2)] = 1 | 0x0100;
    c.phy[usize::from(gphy::CTRL1000 / 2)] = 0;
    c.phy[usize::from(gphy::AN_10GBT_CTRL / 2)] = 0;
    c.phy[usize::from(gphy::LEGACY_FORCE / 2)] = 1 << 15;
}

#[test]
fn dirty_firmware_rtl8125d_is_taken_over() {
    let (n, chip, mut dma) = up(&mut SimRouter::default(), dirty_8125d);
    let mut n = n.unwrap();
    assert_eq!((n.chip(), n.variant()), ("RTL8125D", Variant::D));
    let rep = n.bring_up_report();
    assert_eq!(
        rep,
        BringUp {
            oob_was_on: true,
            rss_was_on: true,
            new_desc_was_on: true,
            chip_aspm_was_on: true,
            phy_answered: true,
            phy_was_down: true,
            autoneg_was_off: false,
            adv_changed: true,
            adv_2500: true,
            autoneg_restarted: true,
            timeouts: 0,
        }
    );
    {
        let c = chip.chip();
        assert_eq!(c.get(reg::MCU, 1) as u8 & mcu::NOW_IS_OOB, 0, "out-of-band mode off");
        assert_eq!(c.get(reg::MISC, 4) as u32 & rtl8125::MISC_RXDV_GATE, 0, "RXDV gate open");
        assert_eq!((c.get(reg::RSS_CTRL, 4), c.get(reg::Q_NUM_CTRL, 2)), (0, 0), "one queue");
        assert_eq!(c.ocp(0xeb58) & 1, 0, "legacy transmit descriptors");
        assert_eq!(c.get(reg::INT_CFG0, 1), 0, "single-vector interrupts, no CLKREQ");
        assert_eq!(c.get(reg::CONFIG2, 1) as u8 & rtl8125::CONFIG2_CLKREQ, 0);
        assert_eq!(c.get(reg::CONFIG5, 1) as u8 & rtl8125::CONFIG5_ASPM, 0);
        assert_eq!(c.get(0xa90, 4), 0, "VER_64 clears the whole 0xa00..0xb00 block");
        assert_eq!(c.get(reg::RX_CONFIG, 4) as u32, rtl8125::rx_config(Variant::D));
        // r8169's VER_64 branches of rtl_hw_start_8125_common.
        assert_eq!(c.ocp(0xe614) & 0x0700, 0x0300);
        assert_eq!(c.ocp(0xe63e) & 0x0c30, 0x0020);
        assert_eq!(c.ocp(0xd3e2) & 0x0fff, 0x03a9);
        assert_eq!(c.ocp(0xe052), 0x0068);
        assert_eq!(c.ocp(0xeb54) & 1, 0, "pulsed, then cleared");
        assert_eq!(c.ocp(0xc0ac) & 0x1f80, 0x1f80, "L1 exit events");
        assert_eq!((c.ocp(0xc0aa), c.ocp(0xc0a6), c.ocp(0xc01e)), (0x07d0, 0x0150, 0x5555));
        // The PHY: awake, firmware-free settings, everything advertised.
        let bmcr = c.phy_reg(gphy::BMCR);
        assert_eq!(bmcr & (gphy::BMCR_PDOWN | gphy::BMCR_ISOLATE), 0);
        assert_ne!(bmcr & gphy::BMCR_ANENABLE, 0);
        assert_eq!(c.phy_reg(gphy::ALDPS) & (1 << 2), 0, "ALDPS off");
        assert_ne!(c.phy_reg(gphy::GPHY_10M) & (1 << 11), 0, "10M on");
        assert_eq!(c.phy_reg(gphy::LEGACY_FORCE) & (1 << 15), 0, "legacy force mode off");
        assert_eq!(c.phy_reg(gphy::ADVERTISE), 1 | gphy::ADVERTISE_ALL | gphy::ADVERTISE_PAUSE);
        assert_eq!(c.phy_reg(gphy::CTRL1000), gphy::ADVERTISE_1000FULL | gphy::ADVERTISE_1000HALF);
        assert_eq!(c.phy_reg(gphy::AN_10GBT_CTRL), gphy::ADV_2500);
        assert_eq!(c.an_restarts, 1);
    }
    assert_eq!(n.link(), Link { up: true, mbps: 2500, full_duplex: true });

    // Frames move both ways.
    let area = dma.alloc_area(lane::RX_PAGES).unwrap();
    let iova = n.dma_mut().map_area(&area, true).unwrap();
    n.post_slot(iova, lane::SLOT as u32, 7).unwrap();
    chip.chip().receive(&udp(1, b"offer"), 0);
    assert_eq!(n.poll_rx(), [crate::nic::RxDone { token: 7, len: udp(1, b"offer").len() }]);
    n.send(&udp(2, b"request")).unwrap();
    assert_eq!(chip.chip().wire.len(), 1);
    assert_eq!(chip.chip().missed, 0);
    // The model refuses traffic while the firmware owns the chip: what the
    // previous bring-up (which never cleared NOW_IS_OOB) ran into.
    let m = chip.chip().get(reg::MCU, 1) | u64::from(mcu::NOW_IS_OOB);
    chip.chip().set(reg::MCU, 1, m);
    n.post_slot(iova + lane::SLOT as u64, lane::SLOT as u32, 8).unwrap();
    chip.chip().receive(&udp(3, b"lost"), 0);
    assert_eq!(chip.chip().missed, 1);

    let (_r, mut dma) = n.shutdown();
    assert!(dma.unmap_area(iova, lane::RX_PAGES));
    assert_eq!((dma.pages(), dma.mapped(), dma.faults()), (0, 0, 0));
}

#[test]
fn rtl8125a_and_b_branches() {
    // 8125B: the short coalescing block + INT_CFG1, its own MAC-OCP values,
    // no 8125D legacy-force write.
    let (n, chip, _) = up(&mut SimRouter::default(), |c| {
        c.set(0xa90, 4, 0x1234);
        c.set(reg::INT_CFG1, 2, 0xffff);
        c.phy[usize::from(gphy::LEGACY_FORCE / 2)] = 1 << 15;
    });
    let n = n.unwrap();
    {
        let c = chip.chip();
        assert_eq!(c.get(0xa90, 4), 0x1234, "VER_63 clears only 0xa00..0xa80");
        assert_eq!(c.get(0xa7c, 4), 0);
        assert_eq!(c.get(reg::INT_CFG1, 2), 0);
        assert_eq!(c.ocp(0xe614) & 0x0700, 0x0200);
        assert_eq!(c.ocp(0xe63e) & 0x0c30, 0);
        assert_eq!(c.phy_reg(gphy::LEGACY_FORCE), 1 << 15, "8125D-only PHY setting");
    }
    drop(n.shutdown());

    // 8125A: no pause slot.
    let (n, chip, _) = up(&mut SimRouter::default(), |c| c.set(reg::TX_CONFIG, 4, 0x609 << 20));
    let n = n.unwrap();
    assert_eq!(n.variant(), Variant::A);
    assert_eq!(chip.reg32(reg::RX_CONFIG), rtl8125::rx_config(Variant::A));
    drop(n.shutdown());
}

#[test]
fn dead_phy_and_stuck_fifos_are_counted_not_fatal() {
    let (n, chip, _) = up(&mut SimRouter::default(), |c| {
        c.phy_dead = true;
        c.ll_never_ready = true;
        c.set(reg::INTR_MITIGATE, 2, 0);
        c.set(reg::PHY_STATUS, 2, 0);
    });
    let n = n.unwrap();
    let rep = n.bring_up_report();
    assert!(!rep.phy_answered && !rep.autoneg_restarted);
    // Link-list ready twice, the FIFO drain twice (init + reset), one PHY read.
    assert!(rep.timeouts >= 5, "{rep:?}");
    assert_eq!(chip.chip().an_restarts, 0);
    assert_eq!(n.link(), Link::default());
    drop(n.shutdown());

    // No cable: the PHY is fine, negotiation restarts (link down), the link
    // stays down and nothing else is wrong.
    let (n, chip, _) = up(&mut SimRouter::default(), |c| {
        c.cable = false;
        c.set(reg::PHY_STATUS, 2, 0);
    });
    let n = n.unwrap();
    let rep = n.bring_up_report();
    assert!(rep.phy_answered && rep.autoneg_restarted && !rep.phy_was_down && !rep.adv_changed);
    assert_eq!(rep.timeouts, 0);
    assert_eq!(chip.chip().an_restarts, 1);
    assert!(!n.link().up);
    drop(n.shutdown());
}

/// The state a Windows shutdown with Fast Startup leaves (ground truth from
/// the target board, Realtek's Windows driver 1125.28: `S5WakeOnLan` on,
/// `WolShutdownLinkSpeed` "10 Mbps First", EEE off): the PHY is awake with
/// auto-negotiation on, but advertises 10 Mbit/s only and holds a 10 Mbit/s
/// link for wake-up. Nothing is "down", so only the advertisement check can
/// notice it: it must be rewritten and negotiation restarted, or the link
/// stays at 10 Mbit/s.
#[test]
fn windows_wol_shutdown_link_is_renegotiated() {
    const ADVERTISE_10: u16 = 0x0060; // 10BASE-T half + full
    let (n, chip, _) = up(&mut SimRouter::default(), |c| {
        c.set(reg::TX_CONFIG, 4, 0x688 << 20);
        c.phy[usize::from(gphy::ADVERTISE / 2)] = 1 | ADVERTISE_10 | gphy::ADVERTISE_PAUSE;
        c.phy[usize::from(gphy::CTRL1000 / 2)] = 0;
        c.phy[usize::from(gphy::AN_10GBT_CTRL / 2)] = 0;
        c.set(reg::PHY_STATUS, 2, u64::from(phy::LINK | phy::FULL_DUPLEX | phy::M10));
    });
    let n = n.unwrap();
    assert_eq!(n.variant(), Variant::D);
    let rep = n.bring_up_report();
    assert!(rep.phy_answered && !rep.phy_was_down && !rep.autoneg_was_off, "{rep:?}");
    assert!(rep.adv_changed && rep.adv_2500 && rep.autoneg_restarted, "{rep:?}");
    assert_eq!(rep.timeouts, 0);
    {
        let c = chip.chip();
        assert_eq!(c.phy_reg(gphy::ADVERTISE), 1 | gphy::ADVERTISE_ALL | gphy::ADVERTISE_PAUSE);
        assert_eq!(c.phy_reg(gphy::AN_10GBT_CTRL), gphy::ADV_2500);
        assert_eq!(c.an_restarts, 1);
    }
    assert_eq!(n.link(), Link { up: true, mbps: 2500, full_duplex: true });
    drop(n.shutdown());
}
