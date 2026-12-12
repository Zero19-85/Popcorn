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
use crate::rtl8125::{self, Config, RING, Regs, Rtl8125, desc, int, phy, reg};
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
        if self.get(reg::CHIP_CMD, 1) as u8 & rtl8125::CMD_TX_EN == 0 {
            return;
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
        if self.get(reg::CHIP_CMD, 1) as u8 & rtl8125::CMD_RX_EN == 0 {
            self.missed += 1;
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
        };
        c.set(reg::TX_CONFIG, 4, 0x641 << 20); // RTL8125B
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
        if off == reg::INTR_STATUS {
            let st = c.get(off, 4) as u32 & !v; // write 1 to clear
            c.set(off, 4, u64::from(st));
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
        assert_eq!(c.get(reg::RX_CONFIG, 4) as u32, rtl8125::RX_CONFIG);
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
