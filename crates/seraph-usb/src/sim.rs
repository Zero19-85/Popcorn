//! A simulated xHCI behind an IOMMU model, for host tests.
//!
//! Registers, command ring, event ring (with cycle bits and a full check
//! against ERDP), transfer rings with Link TRBs, device contexts written
//! back, USB2 port reset / USB3 link training, legacy support handoff,
//! scratchpads, and devices: boot keyboards and mice (one stalls
//! SET_IDLE, one needs its EP0 packet size fixed), a keyboard with a
//! consumer-control interface (report descriptor answered per interface),
//! hubs, a combo receiver and Bulk-Only mass-storage disks (SCSI: INQUIRY,
//! TEST UNIT READY, REQUEST SENSE, READ CAPACITY(10)/(16), READ(10)/(16);
//! failed commands stall the data stage; fault injection for bad, mismatched
//! and phase-error CSWs, stalled status stages, short reads, a disk that
//! never answers, and the spurious second completion some controllers post
//! after a short packet). Every device access to
//! memory goes through the IOMMU model: an IOVA the driver did not map is a
//! fault, never a read or write.
//!
//! Hubs (USB 2.0 chapter 11): full speed (as QEMU's usb-hub), high speed
//! with one TT or Multi-TT (alternate setting 1), SuperSpeed. Devices sit
//! in a tree behind root ports; class requests stall before
//! SET_CONFIGURATION; ports have power, reset (completed on the next
//! GET_STATUS), enable and change state, and the status-change endpoint
//! reports the change bitmap while any change bit is set. Address Device
//! resolves the slot context's root port + route string through the tree
//! (every hub port on the way powered and enabled) and refuses, with a
//! parameter error, a speed, TT hub slot, TT port or MTT that is not what
//! the xHCI rules give for that path; Configure Endpoint checks a hub's
//! Hub / Number of Ports / TTT / MTT fields. A hub slot disabled while a
//! slot behind it still exists is counted in `order_violations`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::spec::{cc, trb, usb};
use crate::{Dma, InterruptRouter, PAGE, Platform, Regs};

pub const CAPLEN: u64 = 0x40;
pub const RT: u64 = 0x1000;
pub const DB: u64 = 0x2000;
pub const LEGACY: u64 = 0x800;
pub const PORTS: usize = 8;
pub const SCRATCHPADS: u32 = 4;
pub const IOVA0: u64 = 0x1000_0000;

/// What sits on a port.
#[derive(Clone, Debug)]
pub struct SimDevice {
    pub speed: u8,
    pub max_packet0: u8,
    pub vendor: u16,
    pub product: u16,
    pub class: u8,
    pub name: &'static str,
    /// (class, subclass, protocol, endpoint, max packet, interval).
    pub interfaces: Vec<(u8, u8, u8, u8, u16, u8)>,
    pub stall_set_idle: bool,
    pub address: u8,
    pub configured: u8,
    /// Interfaces sent SET_PROTOCOL(boot).
    pub boot_protocol: Vec<u8>,
    /// Interfaces sent SET_PROTOCOL(report).
    pub report_protocol: Vec<u8>,
    pub idle_set: Vec<u8>,
    /// Reports waiting per endpoint address.
    pub reports: BTreeMap<u8, VecDeque<Vec<u8>>>,
    /// HID report descriptors per interface number (others stall).
    pub report_descs: BTreeMap<u8, Vec<u8>>,
    /// bDeviceProtocol.
    pub protocol: u8,
    /// A hub's state.
    pub hub: Option<SimHub>,
    /// Class requests received (bmRequestType type 1).
    pub class_requests: u32,
    /// A Bulk-Only disk's state.
    pub msc: Option<SimMsc>,
}

/// A Bulk-Only SCSI disk behind a mass-storage interface (bulk IN 0x81,
/// bulk OUT 0x02).
#[derive(Clone, Debug, Default)]
pub struct SimMsc {
    /// The medium (blocks past its end read as zeros up to `blocks`).
    pub disk: Vec<u8>,
    pub block: u32,
    /// Blocks reported (READ CAPACITY).
    pub blocks: u64,
    pub max_lun: u8,
    pub stall_max_lun: bool,
    pub device_type: u8,
    /// TEST UNIT READYs answered UNIT ATTENTION first.
    pub not_ready: u32,
    /// Never becomes ready (NOT READY, medium not present).
    pub no_medium: bool,
    sense: (u8, u8, u8),
    /// Device-side halts (cleared by CLEAR_FEATURE(ENDPOINT_HALT)).
    pub halt_in: bool,
    pub halt_out: bool,
    state: Bot,
    /// Opcodes received, in order.
    pub opcodes: Vec<u8>,
    /// Write-class commands received (WRITE(10)/(16) included, whether
    /// they succeeded or not).
    pub writes: u32,
    /// Blocks written: `(LBA, count)` of every WRITE that completed.
    pub written: Vec<(u64, u64)>,
    /// Write protected: WRITE fails with DATA PROTECT (its data stalled).
    pub write_protect: bool,
    /// SYNCHRONIZE CACHE is unknown (ILLEGAL REQUEST).
    pub no_sync: bool,
    /// SYNCHRONIZE CACHEs that succeeded.
    pub syncs: u32,
    /// Take only half of a WRITE's data (the next N writes).
    pub short_write: u32,
    /// Fault injection, each for the next N commands.
    pub bad_csw: u32,
    pub wrong_tag: u32,
    pub phase_error: u32,
    pub short_read: u32,
    pub stall_csw: u32,
    /// Never answers on bulk IN.
    pub hang: bool,
    pub clear_halts: u32,
    pub resets: u32,
}

/// Bulk-Only state.
#[derive(Clone, Debug, Default)]
enum Bot {
    /// Waiting for a CBW.
    #[default]
    Idle,
    /// Data for the host, then the CSW.
    DataIn { data: Vec<u8>, at: usize, csw: [u8; 13] },
    /// Data from the host for blocks `lba..`, then the CSW.
    DataOut { lba: u64, expected: usize, got: Vec<u8>, tag: u32 },
    /// The CSW.
    Status([u8; 13]),
}

impl SimMsc {
    pub fn new(disk: Vec<u8>, block: u32) -> Self {
        let blocks = (disk.len() / block as usize) as u64;
        Self { disk, block, blocks, ..Default::default() }
    }

    fn csw(tag: u32, residue: u32, status: u8) -> [u8; 13] {
        let mut c = [0u8; 13];
        c[0..4].copy_from_slice(&crate::msc::CSW_SIGNATURE.to_le_bytes());
        c[4..8].copy_from_slice(&tag.to_le_bytes());
        c[8..12].copy_from_slice(&residue.to_le_bytes());
        c[12] = status;
        c
    }

    fn read(&self, lba: u64, count: u64) -> Option<Vec<u8>> {
        if lba.checked_add(count)? > self.blocks {
            return None;
        }
        let bs = self.block as u64;
        let mut out = vec![0u8; (count * bs) as usize];
        let start = (lba * bs) as usize;
        if start < self.disk.len() {
            let n = (self.disk.len() - start).min(out.len());
            out[..n].copy_from_slice(&self.disk[start..start + n]);
        }
        Some(out)
    }

    /// A CBW arrived: run it and set up the data and status stages.
    fn command(&mut self, cbw: &[u8]) {
        let tag = u32::from_le_bytes([cbw[4], cbw[5], cbw[6], cbw[7]]);
        let expected = u32::from_le_bytes([cbw[8], cbw[9], cbw[10], cbw[11]]);
        let inbound = cbw[12] & 0x80 != 0;
        let n = usize::from(cbw[14].min(16));
        let cdb = &cbw[15..15 + n];
        let op = cdb.first().copied().unwrap_or(0xff);
        self.opcodes.push(op);
        let be32 = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let fail = |m: &mut Self, sense: (u8, u8, u8)| {
            m.sense = sense;
            (Vec::new(), 1u8)
        };
        let (mut data, status) = match op {
            0x00 if self.no_medium => fail(self, (2, 0x3a, 0)),
            0x00 if self.not_ready > 0 => {
                self.not_ready -= 1;
                fail(self, (6, 0x28, 0))
            }
            0x00 => (Vec::new(), 0),
            0x03 => {
                let mut d = vec![0u8; 18];
                d[0] = 0x70;
                d[2] = self.sense.0;
                d[7] = 10;
                d[12] = self.sense.1;
                d[13] = self.sense.2;
                self.sense = (0, 0, 0);
                (d, 0)
            }
            0x12 => {
                let mut d = vec![0u8; 36];
                d[0] = self.device_type;
                d[1] = 0x80;
                d[2] = 6;
                d[3] = 2;
                d[4] = 31;
                d[8..16].copy_from_slice(b"QEMU    ");
                d[16..32].copy_from_slice(b"QEMU HARDDISK   ");
                d[32..36].copy_from_slice(b"2.5+");
                (d, 0)
            }
            0x25 => {
                let last = self.blocks.saturating_sub(1).min(u64::from(u32::MAX)) as u32;
                let mut d = last.to_be_bytes().to_vec();
                d.extend_from_slice(&self.block.to_be_bytes());
                (d, 0)
            }
            0x9e if cdb.get(1) == Some(&0x10) => {
                let mut d = vec![0u8; 32];
                d[..8].copy_from_slice(&self.blocks.saturating_sub(1).to_be_bytes());
                d[8..12].copy_from_slice(&self.block.to_be_bytes());
                (d, 0)
            }
            0x28 | 0x88 => {
                let (lba, count) = if op == 0x28 {
                    (u64::from(be32(&cdb[2..6])), u64::from(u16::from_be_bytes([cdb[7], cdb[8]])))
                } else {
                    let mut l = [0u8; 8];
                    l.copy_from_slice(&cdb[2..10]);
                    (u64::from_be_bytes(l), u64::from(be32(&cdb[10..14])))
                };
                match self.read(lba, count) {
                    Some(d) => (d, 0),
                    None => fail(self, (5, 0x21, 0)),
                }
            }
            0x2a | 0x8a => {
                self.writes += 1;
                let (lba, count) = if op == 0x2a {
                    (u64::from(be32(&cdb[2..6])), u64::from(u16::from_be_bytes([cdb[7], cdb[8]])))
                } else {
                    let mut l = [0u8; 8];
                    l.copy_from_slice(&cdb[2..10]);
                    (u64::from_be_bytes(l), u64::from(be32(&cdb[10..14])))
                };
                let bytes = count * u64::from(self.block);
                let in_range = lba.checked_add(count).is_some_and(|e| e <= self.blocks);
                if self.write_protect || !in_range || inbound || bytes != u64::from(expected) {
                    let sense = if self.write_protect { (7, 0x27, 0) } else { (5, 0x21, 0) };
                    self.sense = sense;
                    if expected > 0 && !inbound {
                        self.halt_out = true;
                    }
                    self.state = Bot::Status(Self::csw(tag, expected, 1));
                    return;
                }
                self.state = Bot::DataOut { lba, expected: expected as usize, got: Vec::new(), tag };
                return;
            }
            0x35 if self.no_sync => fail(self, (5, 0x20, 0)),
            0x35 => {
                self.syncs += 1;
                (Vec::new(), 0)
            }
            // WRITE(6/12), WRITE AND VERIFY, WRITE SAME, FORMAT UNIT, ... :
            // recorded, refused.
            0x04 | 0x0a | 0x2e | 0x41 | 0x8e | 0x91 | 0x93 | 0xaa | 0xae => {
                self.writes += 1;
                fail(self, (7, 0x27, 0))
            }
            _ => fail(self, (5, 0x20, 0)),
        };
        data.truncate(expected as usize);
        if self.short_read > 0 && matches!(op, 0x28 | 0x88) && data.len() >= self.block as usize {
            self.short_read -= 1;
            // Half the data: a multi-TRB TD ends short in the middle.
            let keep = data.len() / 2;
            data.truncate(keep);
        }
        let mut status = status;
        if self.phase_error > 0 {
            self.phase_error -= 1;
            status = 2;
        }
        let residue = if inbound { expected - data.len() as u32 } else { expected };
        let mut csw = Self::csw(tag, residue, status);
        if self.bad_csw > 0 {
            self.bad_csw -= 1;
            csw[0] = b'X';
        }
        if self.wrong_tag > 0 {
            self.wrong_tag -= 1;
            csw[4] ^= 1;
        }
        if status == 1 && expected > 0 && inbound {
            // A failed command that owed data stalls its data stage.
            self.halt_in = true;
            self.state = Bot::Status(csw);
        } else if inbound && expected > 0 {
            self.state = Bot::DataIn { data, at: 0, csw };
        } else {
            if !inbound && expected > 0 {
                self.halt_out = true;
            }
            self.state = Bot::Status(csw);
        }
    }
}

/// A hub's downstream side.
#[derive(Clone, Debug, Default)]
pub struct SimHub {
    pub ports: Vec<HubPort>,
    pub characteristics: u16,
    pub power_on_2ms: u8,
    /// Offers alternate setting 1 (interface protocol 2: Multi-TT).
    pub mtt_alt: bool,
    pub stall_set_interface: bool,
    /// The interface's current alternate setting.
    pub alt: u8,
    /// Hub-level change bits (local power, over-current).
    pub hub_change: u16,
    /// Answer this instead of the hub descriptor.
    pub desc_override: Option<Vec<u8>>,
}

/// One downstream port of a hub.
#[derive(Clone, Debug, Default)]
pub struct HubPort {
    pub dev: Option<alloc::boxed::Box<SimDevice>>,
    pub power: bool,
    pub enabled: bool,
    pub resetting: bool,
    pub change: u16,
    pub over_current: bool,
    /// A reset that never completes.
    pub reset_hangs: bool,
    pub resets: u32,
}

impl SimHub {
    fn bitmap(&self) -> u32 {
        let mut b = u32::from(self.hub_change != 0);
        for (i, p) in self.ports.iter().enumerate().take(31) {
            if p.change != 0 && p.power {
                b |= 1 << (i + 1);
            }
        }
        b
    }

    /// A hub class request other than GET_DESCRIPTOR(HUB).
    fn request(&mut self, rt: u8, req: u8, value: u16, index: u16) -> Result<Vec<u8>, u8> {
        use crate::spec::hub::{C_CONNECTION, C_RESET, feature as f, status as st};
        if rt & 3 == 0 {
            // To the hub itself.
            return match (rt, req) {
                (0xa0, usb::GET_STATUS) => {
                    let c = self.hub_change.to_le_bytes();
                    Ok(vec![0, 0, c[0], c[1]])
                }
                (0x20, usb::CLEAR_FEATURE) if value < 16 => {
                    self.hub_change &= !(1 << value);
                    Ok(Vec::new())
                }
                _ => Err(cc::STALL),
            };
        }
        let Some(p) = usize::from(index).checked_sub(1).and_then(|i| self.ports.get_mut(i)) else {
            return Err(cc::STALL);
        };
        match (rt, req, value) {
            (0xa3, usb::GET_STATUS, 0) => {
                let connected = p.dev.is_some() && p.power;
                let speed = match p.dev.as_ref().map(|d| d.speed) {
                    Some(2) if connected => st::LOW_SPEED,
                    Some(3) if connected => st::HIGH_SPEED,
                    _ => 0,
                };
                let bit = |on: bool, b: u16| if on { b } else { 0 };
                let status = bit(connected, st::CONNECTION)
                    | bit(p.enabled, st::ENABLE)
                    | bit(p.over_current, st::OVER_CURRENT)
                    | bit(p.resetting, st::RESET)
                    | bit(p.power, st::POWER)
                    | speed;
                let out = [status.to_le_bytes(), p.change.to_le_bytes()].concat();
                // A reset is seen in progress once, then completes.
                if p.resetting && !p.reset_hangs {
                    p.resetting = false;
                    p.enabled = connected;
                    p.change |= C_RESET;
                }
                Ok(out)
            }
            (0x23, usb::SET_FEATURE, f::PORT_POWER) => {
                if !p.power {
                    p.power = true;
                    if p.dev.is_some() {
                        p.change |= C_CONNECTION;
                    }
                }
                Ok(Vec::new())
            }
            (0x23, usb::SET_FEATURE, f::PORT_RESET) => {
                if p.power && p.dev.is_some() {
                    p.resetting = true;
                    p.enabled = false;
                    p.resets += 1;
                    if let Some(d) = p.dev.as_mut() {
                        d.reset_tree();
                    }
                }
                Ok(Vec::new())
            }
            (0x23, usb::CLEAR_FEATURE, f::PORT_ENABLE) => {
                p.enabled = false;
                Ok(Vec::new())
            }
            (0x23, usb::CLEAR_FEATURE, f::PORT_POWER) => {
                p.power = false;
                p.enabled = false;
                Ok(Vec::new())
            }
            (0x23, usb::CLEAR_FEATURE, c @ 16..=20) => {
                p.change &= !(1 << (c - 16));
                Ok(Vec::new())
            }
            _ => Err(cc::STALL),
        }
    }

    fn descriptor(&self) -> Vec<u8> {
        if let Some(d) = &self.desc_override {
            return d.clone();
        }
        let n = self.ports.len();
        let bytes = (n + 1).div_ceil(8);
        let mut d = vec![(7 + 2 * bytes) as u8, usb::HUB, n as u8];
        d.extend_from_slice(&self.characteristics.to_le_bytes());
        d.extend_from_slice(&[self.power_on_2ms, 0]);
        d.extend(core::iter::repeat_n(0u8, bytes)); // DeviceRemovable
        d.extend(core::iter::repeat_n(0xffu8, bytes)); // PortPwrCtrlMask
        d
    }
}

impl SimDevice {
    pub fn keyboard() -> Self {
        Self::new(1, 8, 0x0627, 0x0001, 0, "QEMU USB Keyboard", vec![(3, 1, 1, 0x81, 8, 10), (3, 0, 0, 0x82, 8, 10)])
    }
    pub fn mouse() -> Self {
        let mut m = Self::new(1, 64, 0x046d, 0xc077, 0, "USB Optical Mouse", vec![(3, 1, 2, 0x81, 4, 10)]);
        m.stall_set_idle = true;
        m
    }
    /// A boot mouse (interface 0, endpoint 0x81) whose report descriptor
    /// is `desc` (a gaming or wireless mouse: report protocol, report IDs,
    /// wide axes).
    pub fn report_mouse(desc: &[u8], max_packet: u16) -> Self {
        let mut m = Self::new(1, 8, 0x1532, 0x00b4, 0, "Gaming Mouse", vec![(3, 1, 2, 0x81, max_packet, 1)]);
        m.report_descs.insert(0, desc.to_vec());
        m
    }
    /// A boot keyboard whose second interface is a consumer control
    /// (report protocol) described by `desc`.
    pub fn assistant_keyboard(desc: &[u8], max_packet: u16) -> Self {
        let mut k = Self::new(
            1,
            8,
            0x1234,
            0x5678,
            0,
            "AI Keyboard",
            vec![(3, 1, 1, 0x81, 8, 10), (3, 0, 0, 0x82, max_packet, 10)],
        );
        k.report_descs.insert(1, desc.to_vec());
        k
    }
    pub fn combo() -> Self {
        Self::new(1, 8, 0x046d, 0xc52b, 0, "Unifying Receiver", vec![(3, 1, 1, 0x81, 8, 8), (3, 1, 2, 0x82, 8, 2)])
    }
    /// A high-speed hub with one TT and 4 ports.
    pub fn hub() -> Self {
        Self::hs_hub(4, false)
    }
    /// A full-speed hub (as QEMU's usb-hub).
    pub fn fs_hub(ports: usize) -> Self {
        let mp = (ports + 1).div_ceil(8) as u16;
        let mut h = Self::new(1, 8, 0x0409, 0x55aa, 9, "QEMU USB Hub", vec![(9, 0, 0, 0x81, mp, 0xff)]);
        h.hub = Some(SimHub { ports: vec![HubPort::default(); ports], power_on_2ms: 10, ..Default::default() });
        h
    }
    /// A high-speed hub: one TT, or Multi-TT offered as alternate setting 1.
    /// TT think time 2 (24 FS bit times).
    pub fn hs_hub(ports: usize, mtt: bool) -> Self {
        let mp = (ports + 1).div_ceil(8) as u16;
        let mut h = Self::new(3, 64, 0x05e3, 0x0610, 9, "USB2.1 Hub", vec![(9, 0, 1, 0x81, mp, 12)]);
        h.protocol = if mtt { 2 } else { 1 };
        h.hub = Some(SimHub {
            ports: vec![HubPort::default(); ports],
            characteristics: 2 << 5,
            power_on_2ms: 50,
            mtt_alt: mtt,
            ..Default::default()
        });
        h
    }
    /// A SuperSpeed hub (the USB3 half of a USB3 hub).
    pub fn usb3_hub(ports: usize) -> Self {
        let mut h = Self::new(4, 9, 0x05e3, 0x0620, 9, "USB3.1 Hub", vec![(9, 0, 0, 0x81, 2, 12)]);
        h.protocol = 3;
        h.hub = Some(SimHub { ports: vec![HubPort::default(); ports], ..Default::default() });
        h
    }
    /// A SuperSpeed stick (1 MiB of zeros).
    pub fn storage() -> Self {
        let mut d = Self::new(4, 9, 0x46f4, 0x0001, 0, "QEMU USB HARDDRIVE", vec![(8, 6, 0x50, 0x81, 1024, 0)]);
        d.msc = Some(SimMsc::new(vec![0; 1 << 20], 512));
        d
    }
    /// A high-speed stick holding `disk` in blocks of `block` bytes.
    pub fn disk(disk: Vec<u8>, block: u32) -> Self {
        let mut d = Self::new(3, 64, 0x46f4, 0x0001, 0, "QEMU USB HARDDRIVE", vec![(8, 6, 0x50, 0x81, 512, 0)]);
        d.msc = Some(SimMsc::new(disk, block));
        d
    }
    fn new(
        speed: u8,
        max_packet0: u8,
        vendor: u16,
        product: u16,
        class: u8,
        name: &'static str,
        interfaces: Vec<(u8, u8, u8, u8, u16, u8)>,
    ) -> Self {
        Self {
            speed,
            max_packet0,
            vendor,
            product,
            class,
            name,
            interfaces,
            stall_set_idle: false,
            address: 0,
            configured: 0,
            boot_protocol: Vec::new(),
            report_protocol: Vec::new(),
            idle_set: Vec::new(),
            reports: BTreeMap::new(),
            report_descs: BTreeMap::new(),
            protocol: 0,
            hub: None,
            class_requests: 0,
            msc: None,
        }
    }

    /// Back to the default state (a bus or port reset): unaddressed,
    /// unconfigured; a hub's ports lose power and everything behind them
    /// is reset too.
    fn reset_tree(&mut self) {
        self.address = 0;
        self.configured = 0;
        if let Some(h) = self.hub.as_mut() {
            h.alt = 0;
            h.hub_change = 0;
            for p in &mut h.ports {
                p.power = false;
                p.enabled = false;
                p.resetting = false;
                p.change = 0;
                if let Some(d) = p.dev.as_mut() {
                    d.reset_tree();
                }
            }
        }
    }

    fn device_descriptor(&self) -> Vec<u8> {
        let usb = if self.speed >= 4 { 0x0300u16 } else { 0x0200 };
        let mut d = vec![18, usb::DEVICE];
        d.extend_from_slice(&usb.to_le_bytes());
        d.extend_from_slice(&[self.class, 0, self.protocol, self.max_packet0]);
        d.extend_from_slice(&self.vendor.to_le_bytes());
        d.extend_from_slice(&self.product.to_le_bytes());
        d.extend_from_slice(&[0x00, 0x01, 1, 2, 0, 1]);
        d
    }

    fn config_descriptor(&self) -> Vec<u8> {
        let mut body = Vec::new();
        for (i, &(class, sub, proto, ep, mp, interval)) in self.interfaces.iter().enumerate() {
            let eps = if class == 8 { 2 } else { 1 };
            body.extend_from_slice(&[9, usb::INTERFACE, i as u8, 0, eps, class, sub, proto, 0]);
            if class == 3 {
                let len = self.report_descs.get(&(i as u8)).map_or(63, |d| d.len() as u16).to_le_bytes();
                body.extend_from_slice(&[9, 0x21, 0x11, 0x01, 0, 1, 0x22, len[0], len[1]]); // HID descriptor
            }
            let attr = if class == 8 { 2 } else { 3 };
            let endpoint = |body: &mut Vec<u8>| {
                body.extend_from_slice(&[7, usb::ENDPOINT, ep, attr]);
                body.extend_from_slice(&mp.to_le_bytes());
                body.push(interval);
                if self.speed >= 4 {
                    body.extend_from_slice(&[6, usb::SS_COMPANION, 0, 0, 0, 0]);
                }
            };
            endpoint(&mut body);
            if class == 8 {
                // Bulk OUT, the next endpoint number.
                body.extend_from_slice(&[7, usb::ENDPOINT, (ep & 0x0f) + 1, 2]);
                body.extend_from_slice(&mp.to_le_bytes());
                body.push(0);
                if self.speed >= 4 {
                    body.extend_from_slice(&[6, usb::SS_COMPANION, 0, 0, 0, 0]);
                }
            }
            if class == 9 && self.hub.as_ref().is_some_and(|h| h.mtt_alt) {
                body.extend_from_slice(&[9, usb::INTERFACE, i as u8, 1, 1, 9, 0, 2, 0]);
                endpoint(&mut body);
            }
        }
        let total = (9 + body.len()) as u16;
        let mut d = vec![9, usb::CONFIGURATION];
        d.extend_from_slice(&total.to_le_bytes());
        d.extend_from_slice(&[self.interfaces.len() as u8, 1, 0, 0xa0, 50]);
        d.extend_from_slice(&body);
        d
    }

    fn string(&self, index: u8) -> Option<Vec<u8>> {
        let text: &str = match index {
            0 => return Some(vec![4, usb::STRING, 0x09, 0x04]),
            1 => "QEMU",
            2 => self.name,
            _ => return None,
        };
        let mut d = vec![(2 + 2 * text.len()) as u8, usb::STRING];
        for c in text.encode_utf16() {
            d.extend_from_slice(&c.to_le_bytes());
        }
        Some(d)
    }
}

#[derive(Clone, Debug, Default)]
struct Port {
    dev: Option<SimDevice>,
    usb3: bool,
    ped: bool,
    pp: bool,
    changes: u32,
    resets: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct Ep {
    deq: u64,
    cycle: bool,
    halted: bool,
    stopped: bool,
    interrupt_in: bool,
    /// Endpoint type (2 bulk OUT, 6 bulk IN, 7 interrupt IN).
    kind: u8,
    max_packet: u16,
}

#[derive(Clone, Debug, Default)]
struct Slot {
    port: u8,
    route: u32,
    /// Hub fields given with Configure Endpoint: (ports, TTT, MTT).
    hub: Option<(u8, u8, bool)>,
    /// The MTT bit given at Address Device (a low/full-speed device or
    /// full-speed hub behind a Multi-TT hub).
    mtt: bool,
    output: u64,
    addressed: bool,
    eps: [Option<Ep>; 32],
}

/// Shared simulator state.
#[derive(Debug, Default)]
pub struct Hc {
    pub mem: BTreeMap<u64, Vec<u8>>,
    free_iovas: Vec<u64>,
    next_iova: u64,
    /// Device accesses the IOMMU blocked (IOVA).
    pub faults: Vec<u64>,
    pub clock: u64,
    // registers
    pub usbcmd: u32,
    halted: bool,
    pub hse: bool,
    eint: bool,
    pcd: bool,
    cnr_reads: u32,
    crcr_lo: u32,
    cmd_deq: u64,
    cmd_cycle: bool,
    dcbaap: u64,
    dcbaap_lo: u32,
    pub config: u32,
    pub legacy: u32,
    pub legctl: u32,
    /// Reads of USBLEGSUP before the BIOS lets go (`None`: never).
    pub bios_release: Option<u32>,
    pub no_legacy: bool,
    pub absent: bool,
    /// Stop answering commands (a wedged controller).
    pub wedged: bool,
    ports: Vec<Port>,
    pub iman: u32,
    pub imod: u32,
    erstsz: u32,
    erstba_lo: u32,
    erdp_lo: u32,
    erdp: u64,
    seg: u64,
    seg_size: u64,
    ev_enq: u64,
    ev_cycle: bool,
    pub ring_full: u64,
    pub irqs: u64,
    pub ped_writes: u64,
    pub scratch_checked: bool,
    slots: Vec<Option<Slot>>,
    pub commands: Vec<u8>,
    pub requests: Vec<(u8, u8, u16, u16)>,
    /// Hub slots disabled while a slot behind them still existed.
    pub order_violations: u32,
    /// Address Device refusals for a slot context that does not match the
    /// device's place (speed, TT, MTT).
    pub tt_refusals: u32,
    /// Post a second (success) event for the last TRB of a TD that ended
    /// in a short packet, as some controllers do.
    pub spurious_success: bool,
    /// Stop Endpoint commands that stopped a running endpoint.
    pub stops: u32,
}

/// Route-string bits of the first `depth` tiers.
fn route_mask(depth: u32) -> u32 {
    (1u32 << (4 * depth.min(5))) - 1
}

/// Tiers a route string names.
fn route_depth(route: u32) -> u32 {
    (0..5).take_while(|i| (route >> (4 * i)) & 0xf != 0).count() as u32
}

/// Handle to the simulator.
#[derive(Clone, Debug)]
pub struct Sim(pub Rc<RefCell<Hc>>);

impl Sim {
    /// Controller with keyboard (1), mouse (2), hub (3), combo (4), and
    /// mass storage (5, USB3); ports 1..=4 USB2, 5..=8 USB3.
    pub fn new() -> Self {
        let mut hc =
            Hc { next_iova: IOVA0, bios_release: Some(3), legacy: 1 | (4 << 8) | (1 << 16), ..Default::default() };
        hc.legctl = 0xe000_0000 | 0x0001_ffff;
        hc.ports = (0..PORTS).map(|i| Port { usb3: i >= 4, pp: true, ..Default::default() }).collect();
        hc.slots = vec![None; 17];
        hc.halted = true;
        // Firmware left it running.
        hc.usbcmd = 1;
        hc.halted = false;
        let s = Sim(Rc::new(RefCell::new(hc)));
        s.plug(1, SimDevice::keyboard());
        s.plug(2, SimDevice::mouse());
        s.plug(3, SimDevice::hub());
        s.plug(4, SimDevice::combo());
        s.plug(5, SimDevice::storage());
        s.0.borrow_mut().ports.iter_mut().for_each(|p| p.changes = 0);
        s
    }

    pub fn regs(&self) -> SimRegs {
        SimRegs(self.clone())
    }
    pub fn dma(&self) -> SimDma {
        SimDma(self.clone())
    }
    pub fn clock(&self) -> SimClock {
        SimClock(self.clone())
    }

    /// Plug `dev` into root port `p` (1-based).
    pub fn plug(&self, p: usize, dev: SimDevice) {
        let mut hc = self.0.borrow_mut();
        let usb3 = hc.ports[p - 1].usb3;
        let port = &mut hc.ports[p - 1];
        port.dev = Some(dev);
        port.ped = usb3;
        port.changes |= crate::spec::port::CSC;
        hc.port_event(p as u8);
    }

    /// Pull whatever is on port `p`.
    pub fn unplug(&self, p: usize) {
        let mut hc = self.0.borrow_mut();
        let port = &mut hc.ports[p - 1];
        port.dev = None;
        port.ped = false;
        port.changes |= crate::spec::port::CSC;
        hc.port_event(p as u8);
    }

    /// Queue a report on endpoint `ep` of the device on port `p` and let
    /// the controller deliver what it can.
    pub fn report(&self, p: usize, ep: u8, r: &[u8]) {
        let mut hc = self.0.borrow_mut();
        if let Some(d) = hc.ports[p - 1].dev.as_mut() {
            d.reports.entry(ep).or_default().push_back(r.to_vec());
        }
        hc.pump();
    }

    /// Reports not yet taken by the driver on port `p`.
    pub fn queued(&self, p: usize) -> usize {
        self.0.borrow().ports[p - 1].dev.as_ref().map_or(0, |d| d.reports.values().map(VecDeque::len).sum())
    }

    pub fn device(&self, p: usize) -> Option<SimDevice> {
        self.0.borrow().ports[p - 1].dev.clone()
    }

    pub fn port_resets(&self, p: usize) -> u32 {
        self.0.borrow().ports[p - 1].resets
    }

    pub fn slots_in_use(&self) -> usize {
        self.0.borrow().slots.iter().filter(|s| s.is_some()).count()
    }

    /// Plug `dev` into a hub port: `path` = root port, then hub ports.
    pub fn plug_at(&self, path: &[u8], dev: SimDevice) {
        let mut hc = self.0.borrow_mut();
        if let Some(p) = hc.hub_port(path) {
            p.dev = Some(alloc::boxed::Box::new(dev));
            if p.power {
                p.change |= crate::spec::hub::C_CONNECTION;
            }
        }
        hc.pump();
    }

    /// Pull whatever is on a hub port (and everything behind it).
    pub fn unplug_at(&self, path: &[u8]) {
        let mut hc = self.0.borrow_mut();
        if let Some(p) = hc.hub_port(path) {
            p.dev = None;
            p.enabled = false;
            if p.power {
                p.change |= crate::spec::hub::C_CONNECTION;
            }
        }
        hc.pump();
    }

    /// Queue a report on endpoint `ep` of the device at `path`.
    pub fn report_at(&self, path: &[u8], ep: u8, r: &[u8]) {
        let mut hc = self.0.borrow_mut();
        if let Some(d) = hc.dev_path(path) {
            d.reports.entry(ep).or_default().push_back(r.to_vec());
        }
        hc.pump();
    }

    /// Change a hub port's state (fault injection) and let the hub report.
    pub fn with_hub_port(&self, path: &[u8], f: impl FnOnce(&mut HubPort)) {
        let mut hc = self.0.borrow_mut();
        if let Some(p) = hc.hub_port(path) {
            f(p);
        }
        hc.pump();
    }

    /// Change a device in the tree (fault injection).
    pub fn with_device(&self, path: &[u8], f: impl FnOnce(&mut SimDevice)) {
        let mut hc = self.0.borrow_mut();
        if let Some(d) = hc.dev_path(path) {
            f(d);
        }
        hc.pump();
    }
}

impl Hc {
    // ---- the device tree ----

    /// The device at `path` (root port, then hub ports), whatever state the
    /// ports on the way are in.
    fn dev_path(&mut self, path: &[u8]) -> Option<&mut SimDevice> {
        let (&root, rest) = path.split_first()?;
        let mut d = self.ports.get_mut(usize::from(root).checked_sub(1)?)?.dev.as_mut()?;
        for &p in rest {
            d = d.hub.as_mut()?.ports.get_mut(usize::from(p).checked_sub(1)?)?.dev.as_mut()?;
        }
        Some(d)
    }

    /// The hub port at `path` (its last element is the port number).
    fn hub_port(&mut self, path: &[u8]) -> Option<&mut HubPort> {
        let (&last, hub) = path.split_last()?;
        self.dev_path(hub)?.hub.as_mut()?.ports.get_mut(usize::from(last).checked_sub(1)?)
    }

    /// The device a slot context names (root port + route string), if every
    /// hub port on the way is powered and enabled and every hub on the way
    /// configured: what the bus can reach.
    fn reachable(&mut self, root: u8, route: u32) -> Option<&mut SimDevice> {
        let mut d = self.ports.get_mut(usize::from(root).checked_sub(1)?)?.dev.as_mut()?;
        for i in 0..route_depth(route) {
            let p = ((route >> (4 * i)) & 0xf) as usize;
            if d.configured == 0 {
                return None;
            }
            let port = d.hub.as_mut()?.ports.get_mut(p - 1)?;
            if !(port.power && port.enabled) {
                return None;
            }
            d = port.dev.as_mut()?;
        }
        Some(d)
    }

    /// What the xHCI rules give a device at (root, route): its speed and
    /// (TT hub slot, TT port, MTT); `None` if it cannot be reached or a hub
    /// on the way has not been given its hub fields.
    fn expected_place(&mut self, root: u8, route: u32) -> Option<(u8, (u8, u8, bool))> {
        let mut d: &SimDevice = self.ports.get(usize::from(root).checked_sub(1)?)?.dev.as_ref()?;
        let mut tt = (0u8, 0u8, false);
        for i in 0..route_depth(route) {
            let p = ((route >> (4 * i)) & 0xf) as u8;
            let h = d.hub.as_ref()?;
            let fields = self.slots.get(usize::from(d.address))?.as_ref()?.hub?;
            let port = h.ports.get(usize::from(p) - 1)?;
            if !(port.power && port.enabled) || d.configured == 0 {
                return None;
            }
            let child = port.dev.as_ref()?;
            if d.speed == 3 {
                tt = if child.speed == 1 || child.speed == 2 { (d.address, p, fields.2) } else { (0, 0, false) };
            }
            d = child;
        }
        Some((d.speed, tt))
    }

    // ---- IOMMU model: device-side accesses ----

    fn dev_read(&mut self, iova: u64, out: &mut [u8]) -> bool {
        let page = iova & !(PAGE - 1);
        let off = (iova - page) as usize;
        match self.mem.get(&page) {
            Some(p) if off + out.len() <= PAGE as usize => {
                out.copy_from_slice(&p[off..off + out.len()]);
                true
            }
            _ => {
                self.faults.push(iova);
                out.fill(0);
                false
            }
        }
    }

    fn dev_write(&mut self, iova: u64, data: &[u8]) -> bool {
        let page = iova & !(PAGE - 1);
        let off = (iova - page) as usize;
        match self.mem.get_mut(&page) {
            Some(p) if off + data.len() <= PAGE as usize => {
                p[off..off + data.len()].copy_from_slice(data);
                true
            }
            _ => {
                self.faults.push(iova);
                false
            }
        }
    }

    fn rd32(&mut self, iova: u64) -> u32 {
        let mut b = [0; 4];
        self.dev_read(iova, &mut b);
        u32::from_le_bytes(b)
    }

    fn rd64(&mut self, iova: u64) -> u64 {
        let mut b = [0; 8];
        self.dev_read(iova, &mut b);
        u64::from_le_bytes(b)
    }

    fn wr32(&mut self, iova: u64, v: u32) {
        self.dev_write(iova, &v.to_le_bytes());
    }

    fn read_trb(&mut self, at: u64) -> (u64, u32, u32) {
        (self.rd64(at), self.rd32(at + 8), self.rd32(at + 12))
    }

    // ---- events ----

    fn event(&mut self, param: u64, status: u32, control: u32) {
        if self.seg == 0 || self.usbcmd & 1 == 0 {
            return;
        }
        let deq_index = (self.erdp & !0xf).wrapping_sub(self.seg) / 16;
        if (self.ev_enq + 1) % self.seg_size == deq_index {
            self.ring_full += 1;
            return;
        }
        let at = self.seg + 16 * self.ev_enq;
        let mut t = [0u8; 16];
        t[..8].copy_from_slice(&param.to_le_bytes());
        t[8..12].copy_from_slice(&status.to_le_bytes());
        t[12..].copy_from_slice(&((control & !1) | u32::from(self.ev_cycle)).to_le_bytes());
        self.dev_write(at, &t);
        self.ev_enq += 1;
        if self.ev_enq == self.seg_size {
            self.ev_enq = 0;
            self.ev_cycle = !self.ev_cycle;
        }
        self.eint = true;
        if self.iman & 2 != 0 {
            self.iman |= 1;
            self.irqs += 1;
        }
    }

    fn port_event(&mut self, p: u8) {
        self.pcd = true;
        self.event(u64::from(p) << 24, u32::from(cc::SUCCESS) << 24, trb::with_kind(trb::PORT_STATUS_CHANGE));
    }

    fn completion(&mut self, ptr: u64, code: u8, slot: u8) {
        self.event(ptr, u32::from(code) << 24, trb::with_kind(trb::COMMAND_COMPLETION) | (u32::from(slot) << 24));
    }

    fn transfer_event(&mut self, ptr: u64, code: u8, residual: u32, slot: u8, dci: u8) {
        self.event(
            ptr,
            (u32::from(code) << 24) | residual,
            trb::with_kind(trb::TRANSFER_EVENT) | (u32::from(dci) << 16) | (u32::from(slot) << 24),
        );
    }

    // ---- registers ----

    fn portsc(&self, i: usize) -> u32 {
        let p = &self.ports[i];
        let ccs = p.dev.is_some();
        let speed = p.dev.as_ref().map_or(0, |d| u32::from(d.speed));
        u32::from(ccs) | (u32::from(p.ped) << 1) | (u32::from(p.pp) << 9) | (speed << 10) | p.changes
    }

    fn reset(&mut self) {
        let mem = core::mem::take(&mut self.mem);
        let keep = Hc {
            mem,
            free_iovas: core::mem::take(&mut self.free_iovas),
            next_iova: self.next_iova,
            faults: core::mem::take(&mut self.faults),
            clock: self.clock,
            legacy: self.legacy,
            legctl: self.legctl,
            bios_release: self.bios_release,
            no_legacy: self.no_legacy,
            absent: self.absent,
            wedged: self.wedged,
            ports: core::mem::take(&mut self.ports),
            ring_full: self.ring_full,
            irqs: self.irqs,
            ped_writes: self.ped_writes,
            commands: core::mem::take(&mut self.commands),
            requests: core::mem::take(&mut self.requests),
            slots: vec![None; 17],
            halted: true,
            cnr_reads: 2,
            ..Default::default()
        };
        *self = keep;
        for p in &mut self.ports {
            p.ped = p.usb3 && p.dev.is_some();
            p.changes = if p.dev.is_some() { crate::spec::port::CSC } else { 0 };
            if let Some(d) = p.dev.as_mut() {
                d.reset_tree();
            }
        }
    }

    fn start(&mut self) {
        // Scratchpads: every entry must be a page the controller may use.
        let array = self.rd64(self.dcbaap);
        let mut ok = array != 0;
        for i in 0..u64::from(SCRATCHPADS) {
            let p = self.rd64(array + 8 * i);
            let mut b = [0u8; 1];
            ok &= p != 0 && self.dev_read(p, &mut b);
        }
        self.scratch_checked = ok;
        self.halted = false;
        for i in 0..PORTS {
            if self.ports[i].changes != 0 {
                self.port_event(i as u8 + 1);
            }
        }
    }

    fn read(&mut self, off: u64) -> u32 {
        if self.absent {
            return u32::MAX;
        }
        let op = |o: u64| CAPLEN + o;
        match off {
            0x00 => CAPLEN as u32 | (0x0110 << 16),
            0x04 => 16 | (8 << 8) | ((PORTS as u32) << 24),
            0x08 => SCRATCHPADS << 27,
            0x10 => {
                let xecp: u32 = if self.no_legacy { 0x810 >> 2 } else { (LEGACY >> 2) as u32 };
                1 | (1 << 3) | (xecp << 16)
            }
            0x14 => DB as u32,
            0x18 => RT as u32,
            o if o == op(0x00) => self.usbcmd,
            o if o == op(0x04) => {
                let cnr = self.cnr_reads > 0;
                self.cnr_reads = self.cnr_reads.saturating_sub(1);
                u32::from(self.halted)
                    | (u32::from(self.hse) << 2)
                    | (u32::from(self.eint) << 3)
                    | (u32::from(self.pcd) << 4)
                    | (u32::from(cnr) << 11)
            }
            o if o == op(0x08) => 1,
            o if o == op(0x18) => 0, // CRCR reads as 0 except CRR
            o if o == op(0x38) => self.config,
            o if o >= op(0x400) && o < op(0x400 + 0x10 * PORTS as u64) => {
                let rel = o - op(0x400);
                if rel % 0x10 == 0 { self.portsc((rel / 0x10) as usize) } else { 0 }
            }
            LEGACY => {
                if self.legacy & (1 << 24) != 0
                    && let Some(n) = self.bios_release.as_mut()
                {
                    if *n == 0 {
                        self.legacy &= !(1 << 16);
                    } else {
                        *n -= 1;
                    }
                }
                self.legacy
            }
            0x804 => self.legctl,
            0x810 => 2 | (8 << 8) | (2 << 24),
            0x814 | 0x834 => u32::from_le_bytes(*b"USB "),
            0x818 => 1 | (4 << 8),
            0x830 => 2 | (3 << 24),
            0x838 => 5 | (4 << 8),
            0x81c | 0x83c => 0,
            o if o == RT + 0x20 => self.iman,
            o if o == RT + 0x24 => self.imod,
            o if o == RT + 0x28 => self.erstsz,
            o if o == RT + 0x38 => self.erdp as u32,
            _ => 0,
        }
    }

    fn write(&mut self, off: u64, v: u32) {
        if self.absent {
            return;
        }
        let op = |o: u64| CAPLEN + o;
        match off {
            o if o == op(0x00) => {
                if v & 2 != 0 {
                    self.reset();
                    return;
                }
                let was = self.usbcmd & 1;
                self.usbcmd = v;
                if v & 1 == 0 {
                    self.halted = true;
                } else if was == 0 {
                    self.start();
                }
            }
            o if o == op(0x04) => {
                if v & (1 << 2) != 0 {
                    self.hse = false;
                }
                if v & (1 << 3) != 0 {
                    self.eint = false;
                }
                if v & (1 << 4) != 0 {
                    self.pcd = false;
                }
            }
            o if o == op(0x18) => self.crcr_lo = v,
            o if o == op(0x1c) => {
                let p = u64::from(self.crcr_lo) | (u64::from(v) << 32);
                self.cmd_deq = p & !0x3f;
                self.cmd_cycle = p & 1 != 0;
            }
            o if o == op(0x30) => self.dcbaap_lo = v,
            o if o == op(0x34) => self.dcbaap = u64::from(self.dcbaap_lo) | (u64::from(v) << 32),
            o if o == op(0x38) => self.config = v,
            o if o >= op(0x400) && o < op(0x400 + 0x10 * PORTS as u64) => {
                let rel = o - op(0x400);
                if rel % 0x10 == 0 {
                    self.write_port((rel / 0x10) as usize, v);
                }
            }
            LEGACY => self.legacy = (self.legacy & 0xffff) | (v & ((1 << 24) | (1 << 16))),
            0x804 => self.legctl = (v & !(0x7 << 29)) | (self.legctl & !v & (0x7 << 29)),
            o if o == RT + 0x20 => {
                self.iman = (v & 2) | (self.iman & 1 & !(v & 1));
            }
            o if o == RT + 0x24 => self.imod = v,
            o if o == RT + 0x28 => self.erstsz = v,
            o if o == RT + 0x30 => self.erstba_lo = v,
            o if o == RT + 0x34 => {
                let erst = u64::from(self.erstba_lo) | (u64::from(v) << 32);
                self.seg = self.rd64(erst);
                self.seg_size = u64::from(self.rd32(erst + 8));
                self.ev_enq = 0;
                self.ev_cycle = true;
            }
            o if o == RT + 0x38 => self.erdp_lo = v,
            o if o == RT + 0x3c => self.erdp = u64::from(self.erdp_lo & !0x8) | (u64::from(v) << 32),
            o if (DB..DB + 4 * 17).contains(&o) => {
                let slot = ((o - DB) / 4) as u8;
                if self.usbcmd & 1 == 0 {
                    return;
                }
                if slot == 0 {
                    self.commands();
                } else {
                    self.transfers(slot, v as u8);
                }
            }
            _ => {}
        }
    }

    fn write_port(&mut self, i: usize, v: u32) {
        use crate::spec::port as ps;
        if v & ps::PED != 0 {
            self.ped_writes += 1;
            self.ports[i].ped = false;
        }
        self.ports[i].changes &= !(v & ps::CHANGES);
        self.ports[i].pp = v & ps::PP != 0;
        if v & (ps::PR | ps::WPR) != 0 && self.ports[i].dev.is_some() {
            if let Some(d) = self.ports[i].dev.as_mut() {
                d.reset_tree();
            }
            self.ports[i].ped = true;
            self.ports[i].resets += 1;
            self.ports[i].changes |= if v & ps::WPR != 0 { ps::WRC | ps::PRC } else { ps::PRC };
            self.port_event(i as u8 + 1);
        }
    }

    // ---- command ring ----

    fn commands(&mut self) {
        if self.wedged {
            return;
        }
        for _ in 0..1024 {
            let at = self.cmd_deq;
            let (param, _status, control) = self.read_trb(at);
            if (control & 1 != 0) != self.cmd_cycle {
                return;
            }
            let kind = trb::kind(control);
            if kind == trb::LINK {
                self.cmd_deq = param & !0xf;
                if control & trb::TOGGLE != 0 {
                    self.cmd_cycle = !self.cmd_cycle;
                }
                continue;
            }
            self.cmd_deq += 16;
            self.commands.push(kind);
            let slot = trb::slot(control);
            let (code, out_slot) = match kind {
                trb::NOOP_CMD => (cc::SUCCESS, 0),
                trb::ENABLE_SLOT => {
                    let max = (self.config & 0xff) as usize;
                    match (1..=max.min(16)).find(|&s| self.slots[s].is_none()) {
                        Some(s) => {
                            self.slots[s] = Some(Slot::default());
                            (cc::SUCCESS, s as u8)
                        }
                        None => (9, 0),
                    }
                }
                trb::DISABLE_SLOT => {
                    if let Some(Some(s)) = self.slots.get(usize::from(slot)) {
                        let (port, route) = (s.port, s.route);
                        let depth = route_depth(route);
                        let behind = self.slots.iter().flatten().any(|t| {
                            t.addressed
                                && t.port == port
                                && route_depth(t.route) > depth
                                && t.route & route_mask(depth) == route
                        });
                        if behind && s.hub.is_some() {
                            self.order_violations += 1;
                        }
                    }
                    match self.slots.get_mut(usize::from(slot)) {
                        Some(s @ Some(_)) => {
                            *s = None;
                            (cc::SUCCESS, slot)
                        }
                        _ => (11, slot),
                    }
                }
                trb::ADDRESS_DEVICE => (self.address_device(slot, param), slot),
                trb::EVALUATE_CONTEXT => (self.evaluate(slot, param), slot),
                trb::CONFIGURE_ENDPOINT => (self.configure(slot, param), slot),
                trb::RESET_ENDPOINT => {
                    let dci = trb::endpoint(control);
                    match self.ep(slot, dci) {
                        Some(e) if e.halted => {
                            e.halted = false;
                            e.stopped = true;
                            (cc::SUCCESS, slot)
                        }
                        Some(_) => (19, slot),
                        None => (12, slot),
                    }
                }
                trb::STOP_ENDPOINT => {
                    let dci = trb::endpoint(control);
                    match self.ep(slot, dci) {
                        Some(e) if !e.halted && !e.stopped => {
                            e.stopped = true;
                            self.stops += 1;
                            (cc::SUCCESS, slot)
                        }
                        Some(_) => (19, slot),
                        None => (12, slot),
                    }
                }
                trb::SET_TR_DEQUEUE => {
                    let dci = trb::endpoint(control);
                    match self.ep(slot, dci) {
                        Some(e) if e.stopped && !e.halted => {
                            e.deq = param & !0xf;
                            e.cycle = param & 1 != 0;
                            e.stopped = false;
                            (cc::SUCCESS, slot)
                        }
                        Some(_) => (19, slot),
                        None => (12, slot),
                    }
                }
                _ => (5, slot),
            };
            self.completion(at, code, out_slot);
        }
    }

    fn ep(&mut self, slot: u8, dci: u8) -> Option<&mut Ep> {
        self.slots.get_mut(usize::from(slot))?.as_mut()?.eps.get_mut(usize::from(dci))?.as_mut()
    }

    fn read_ep_ctx(&mut self, input: u64, dci: u8) -> Ep {
        let base = input + 32 * (u64::from(dci) + 1);
        let dw1 = self.rd32(base + 4);
        let deq = self.rd64(base + 8);
        Ep {
            deq: deq & !0xf,
            cycle: deq & 1 != 0,
            interrupt_in: (dw1 >> 3) & 7 == 7,
            kind: ((dw1 >> 3) & 7) as u8,
            max_packet: (dw1 >> 16) as u16,
            ..Default::default()
        }
    }

    fn address_device(&mut self, slot: u8, input: u64) -> u8 {
        if self.slots.get(usize::from(slot)).is_none_or(Option::is_none) {
            return 11;
        }
        let add = self.rd32(input + 4);
        if add & 3 != 3 {
            return 17;
        }
        let sc = self.slot_ctx(input);
        let (port, route) = (sc.root_port, sc.route);
        if port == 0 || usize::from(port) > PORTS || self.reachable(port, route).is_none() {
            return 4;
        }
        // The xHCI rules for where the device is: its speed, and the TT of
        // a low/full-speed device behind a high-speed hub.
        match self.expected_place(port, route) {
            Some((speed, tt)) if speed == sc.speed && tt == (sc.tt_slot, sc.tt_port, sc.mtt) => {}
            _ => {
                self.tt_refusals += 1;
                return 17;
            }
        }
        let ep0 = self.read_ep_ctx(input, 1);
        let output = self.rd64(self.dcbaap + 8 * u64::from(slot));
        if output == 0 {
            return 17;
        }
        if let Some(d) = self.reachable(port, route) {
            d.address = slot;
        }
        // Output context: the slot context as given, slot state Addressed
        // (2), address; EP0 running.
        let w = sc.dwords();
        for (i, x) in w.iter().take(3).enumerate() {
            self.wr32(output + 4 * i as u64, *x);
        }
        self.wr32(output + 12, (2 << 27) | u32::from(slot));
        self.wr32(output + 32, 1);
        let s = self.slots[usize::from(slot)].as_mut().expect("slot");
        s.port = port;
        s.route = route;
        s.mtt = sc.mtt;
        s.output = output;
        s.addressed = true;
        s.eps[1] = Some(ep0);
        cc::SUCCESS
    }

    fn evaluate(&mut self, slot: u8, input: u64) -> u8 {
        let add = self.rd32(input + 4);
        if add & 2 == 0 {
            return 17;
        }
        let ctx = self.read_ep_ctx(input, 1);
        match self.ep(slot, 1) {
            Some(e) => {
                e.max_packet = ctx.max_packet;
                cc::SUCCESS
            }
            None => 11,
        }
    }

    /// The slot context of an input context.
    fn slot_ctx(&mut self, input: u64) -> crate::spec::ctx::Slot {
        let mut w = [0u32; 4];
        for (i, x) in w.iter_mut().enumerate() {
            *x = self.rd32(input + 32 + 4 * i as u64);
        }
        crate::spec::ctx::Slot::from_dwords(w)
    }

    fn configure(&mut self, slot: u8, input: u64) -> u8 {
        let Some(Some(s)) = self.slots.get(usize::from(slot)) else { return 11 };
        let (output, port, route, addressed_mtt) = (s.output, s.port, s.route, s.mtt);
        let add = self.rd32(input + 4);
        let mut hub_fields = None;
        if add & 1 != 0 {
            // A0: the slot context must still say where the device is, and
            // a hub's fields must be what its descriptor and alternate
            // setting say.
            let sc = self.slot_ctx(input);
            if sc.root_port != port || sc.route != route {
                return 17;
            }
            if sc.hub {
                let Some(d) = self.reachable(port, route) else { return 4 };
                let Some(h) = d.hub.as_ref() else { return 17 };
                let ttt = if d.speed == 3 { ((h.characteristics >> 5) & 3) as u8 } else { 0 };
                // A high-speed hub: its own Multi-TT; any other hub keeps the
                // MTT of the TT it is behind.
                let mtt = if d.speed == 3 { h.alt == 1 } else { addressed_mtt };
                if d.configured == 0 || usize::from(sc.ports) != h.ports.len() || sc.ttt != ttt || sc.mtt != mtt {
                    return 17;
                }
                hub_fields = Some((sc.ports, sc.ttt, sc.mtt));
            }
        }
        let mut eps = Vec::new();
        for dci in 2..32u8 {
            if add & (1 << dci) != 0 {
                let e = self.read_ep_ctx(input, dci);
                if !matches!(e.kind, 2 | 6 | 7) || e.deq == 0 || e.max_packet == 0 {
                    return 17;
                }
                eps.push((dci, e));
            }
        }
        let s = self.slots[usize::from(slot)].as_mut().expect("slot");
        for (dci, e) in &eps {
            s.eps[usize::from(*dci)] = Some(*e);
        }
        if hub_fields.is_some() {
            s.hub = hub_fields;
        }
        if add & 1 != 0 {
            let w = self.slot_ctx(input).dwords();
            for (i, x) in w.iter().take(3).enumerate() {
                self.wr32(output + 4 * i as u64, *x);
            }
        }
        self.wr32(output + 12, (3 << 27) | u32::from(slot));
        for (dci, _) in eps {
            self.wr32(output + 32 * u64::from(dci), 1);
        }
        cc::SUCCESS
    }

    // ---- transfers ----

    fn device_of(&mut self, slot: u8) -> Option<&mut SimDevice> {
        let s = self.slots.get(usize::from(slot))?.as_ref()?;
        let (port, route) = (s.port, s.route);
        let d = self.reachable(port, route)?;
        // A slot whose device was replaced (a new one at the same place)
        // reaches nothing.
        (d.address == slot).then_some(d)
    }

    /// Next valid TRB of an endpoint, following Link TRBs.
    fn next_trb(&mut self, slot: u8, dci: u8) -> Option<(u64, u64, u32, u32)> {
        for _ in 0..4 {
            let e = *self.ep(slot, dci)?;
            if e.halted || e.stopped {
                return None;
            }
            let (param, status, control) = self.read_trb(e.deq);
            if (control & 1 != 0) != e.cycle {
                return None;
            }
            if trb::kind(control) == trb::LINK {
                let ep = self.ep(slot, dci)?;
                ep.deq = param & !0xf;
                if control & trb::TOGGLE != 0 {
                    ep.cycle = !ep.cycle;
                }
                continue;
            }
            return Some((e.deq, param, status, control));
        }
        None
    }

    fn advance(&mut self, slot: u8, dci: u8) {
        if let Some(e) = self.ep(slot, dci) {
            e.deq += 16;
        }
    }

    fn transfers(&mut self, slot: u8, dci: u8) {
        if dci == 1 {
            self.control(slot);
        } else if self.ep(slot, dci).is_some_and(|e| matches!(e.kind, 2 | 6)) {
            self.bulk(slot);
        } else {
            self.pump();
        }
    }

    /// The next whole TD (TRBs chained with CH) queued on an endpoint, or
    /// nothing (the endpoint left where it was) if none is complete.
    fn take_td(&mut self, slot: u8, dci: u8) -> Option<Vec<(u64, u64, u32, u32)>> {
        let saved = *self.ep(slot, dci)?;
        let mut td = Vec::new();
        loop {
            let Some((at, param, status, control)) = self.next_trb(slot, dci) else {
                if let Some(e) = self.ep(slot, dci) {
                    *e = saved;
                }
                return None;
            };
            self.advance(slot, dci);
            td.push((at, param, status & 0x1ffff, control));
            if control & trb::CHAIN == 0 {
                return Some(td);
            }
        }
    }

    /// Complete an IN TD with `data` (fewer bytes: a short packet).
    fn complete_in(&mut self, slot: u8, dci: u8, td: &[(u64, u64, u32, u32)], data: &[u8]) {
        let mut at = 0usize;
        for (i, &(ptr, buf, len, control)) in td.iter().enumerate() {
            let n = (len as usize).min(data.len() - at);
            self.dev_write(buf, &data[at..at + n]);
            at += n;
            let last = i + 1 == td.len();
            if n < len as usize {
                if control & (trb::ISP | trb::IOC) != 0 {
                    self.transfer_event(ptr, cc::SHORT_PACKET, len - n as u32, slot, dci);
                }
                if self.spurious_success && !last {
                    let (end, _, _, c) = td[td.len() - 1];
                    if c & trb::IOC != 0 {
                        self.transfer_event(end, cc::SUCCESS, 0, slot, dci);
                    }
                }
                return;
            }
            if last && control & trb::IOC != 0 {
                self.transfer_event(ptr, cc::SUCCESS, 0, slot, dci);
            }
        }
    }

    /// Halt an endpoint with a STALL on its next TD's first TRB.
    fn stall(&mut self, slot: u8, dci: u8, td: &[(u64, u64, u32, u32)]) {
        self.transfer_event(td[0].0, cc::STALL, 0, slot, dci);
        if let Some(e) = self.ep(slot, dci) {
            e.halted = true;
        }
    }

    /// Run a Bulk-Only disk as far as the queued TDs allow: CBWs on bulk
    /// OUT (DCI 4), data and CSWs on bulk IN (DCI 3).
    fn bulk(&mut self, slot: u8) {
        const IN: u8 = 3;
        const OUT: u8 = 4;
        for _ in 0..64 {
            let Some(m) = self.device_of(slot).and_then(|d| d.msc.as_ref()) else { return };
            let (state, halt_in, halt_out, hang) = (m.state.clone(), m.halt_in, m.halt_out, m.hang);
            match state {
                Bot::Idle => {
                    let Some(td) = self.take_td(slot, OUT) else { return };
                    let mut cbw = Vec::new();
                    for &(_, buf, len, _) in &td {
                        let mut b = vec![0u8; len as usize];
                        self.dev_read(buf, &mut b);
                        cbw.extend_from_slice(&b);
                    }
                    let ok = !halt_out
                        && cbw.len() == crate::msc::CBW_LEN
                        && cbw[0..4] == crate::msc::CBW_SIGNATURE.to_le_bytes();
                    if !ok {
                        // Invalid CBW: stall both (a reset recovery is due).
                        if let Some(m) = self.device_of(slot).and_then(|d| d.msc.as_mut()) {
                            m.halt_in = true;
                            m.halt_out = true;
                        }
                        self.stall(slot, OUT, &td);
                        return;
                    }
                    let (end, _, _, c) = td[td.len() - 1];
                    if c & trb::IOC != 0 {
                        self.transfer_event(end, cc::SUCCESS, 0, slot, OUT);
                    }
                    if let Some(m) = self.device_of(slot).and_then(|d| d.msc.as_mut()) {
                        m.command(&cbw);
                    }
                }
                Bot::DataOut { lba, expected, mut got, tag } => {
                    let Some(td) = self.take_td(slot, OUT) else { return };
                    if halt_out {
                        self.stall(slot, OUT, &td);
                        return;
                    }
                    let short = self.device_of(slot).and_then(|d| d.msc.as_mut()).is_some_and(|m| {
                        let s = m.short_write > 0;
                        if s {
                            m.short_write -= 1;
                        }
                        s
                    });
                    let room: usize = td.iter().map(|t| t.2 as usize).sum();
                    let take = if short { room / 2 } else { room.min(expected - got.len()) };
                    let mut left = take;
                    for &(_, buf, len, _) in &td {
                        let n = (len as usize).min(left);
                        let mut b = vec![0u8; n];
                        self.dev_read(buf, &mut b);
                        got.extend_from_slice(&b);
                        left -= n;
                    }
                    let (end, _, _, c) = td[td.len() - 1];
                    if c & trb::IOC != 0 {
                        // OUT transfers complete whole (no short packet from the host).
                        self.transfer_event(end, cc::SUCCESS, 0, slot, OUT);
                    }
                    let Some(m) = self.device_of(slot).and_then(|d| d.msc.as_mut()) else { return };
                    if short || got.len() >= expected {
                        // A short write took less: the residue says so.
                        let residue = (expected - got.len()) as u32;
                        if !short {
                            let at = (lba * u64::from(m.block)) as usize;
                            if m.disk.len() < at + got.len() {
                                m.disk.resize(at + got.len(), 0);
                            }
                            m.disk[at..at + got.len()].copy_from_slice(&got);
                            m.written.push((lba, (got.len() / m.block as usize) as u64));
                        }
                        m.state = Bot::Status(SimMsc::csw(tag, residue, 0));
                    } else {
                        m.state = Bot::DataOut { lba, expected, got, tag };
                    }
                }
                Bot::DataIn { data, at, csw } => {
                    if hang {
                        return;
                    }
                    let Some(td) = self.take_td(slot, IN) else { return };
                    if halt_in {
                        self.stall(slot, IN, &td);
                        return;
                    }
                    let room: usize = td.iter().map(|t| t.2 as usize).sum();
                    let n = room.min(data.len() - at);
                    self.complete_in(slot, IN, &td, &data[at..at + n]);
                    let next = if at + n >= data.len() || n < room {
                        Bot::Status(csw)
                    } else {
                        Bot::DataIn { data, at: at + n, csw }
                    };
                    if let Some(m) = self.device_of(slot).and_then(|d| d.msc.as_mut()) {
                        m.state = next;
                    }
                }
                Bot::Status(csw) => {
                    if hang {
                        return;
                    }
                    // A data stage the device refused (a failed WRITE): its
                    // halted bulk OUT stalls it; the CSW waits on bulk IN.
                    if halt_out && let Some(td) = self.take_td(slot, OUT) {
                        self.stall(slot, OUT, &td);
                        continue;
                    }
                    let Some(td) = self.take_td(slot, IN) else { return };
                    let stall_now = halt_in
                        || self.device_of(slot).and_then(|d| d.msc.as_mut()).is_some_and(|m| {
                            let s = m.stall_csw > 0;
                            if s {
                                m.stall_csw -= 1;
                                m.halt_in = true;
                            }
                            s
                        });
                    if stall_now {
                        self.stall(slot, IN, &td);
                        return;
                    }
                    self.complete_in(slot, IN, &td, &csw);
                    if let Some(m) = self.device_of(slot).and_then(|d| d.msc.as_mut()) {
                        m.state = Bot::Idle;
                    }
                }
            }
        }
    }

    /// Run queued control transfers (Setup [Data] Status) on EP0.
    fn control(&mut self, slot: u8) {
        loop {
            let Some((at, setup, _, control)) = self.next_trb(slot, 1) else { return };
            if trb::kind(control) != trb::SETUP {
                // Out of sync: TRB error, halt.
                self.transfer_event(at, 5, 0, slot, 1);
                if let Some(e) = self.ep(slot, 1) {
                    e.halted = true;
                }
                return;
            }
            self.advance(slot, 1);
            let Some((p2, param, status, c2)) = self.next_trb(slot, 1) else { return };
            let (data, status_at, status_ctl) = if trb::kind(c2) == trb::DATA {
                self.advance(slot, 1);
                let Some((p3, _, _, c3)) = self.next_trb(slot, 1) else { return };
                (Some((p2, param, status & 0x1ffff, c2)), p3, c3)
            } else {
                (None, p2, c2)
            };
            self.advance(slot, 1);
            let rt = setup as u8;
            let req = (setup >> 8) as u8;
            let value = (setup >> 16) as u16;
            let index = (setup >> 32) as u16;
            let length = (setup >> 48) as u16;
            self.requests.push((rt, req, value, index));
            let mp = self.ep(slot, 1).map_or(0, |e| e.max_packet);
            let Some(dev) = self.device_of(slot) else { return };
            let real_mp = if dev.speed >= 4 { 512 } else { u16::from(dev.max_packet0) };
            if rt & 0x60 == 0x20 {
                dev.class_requests += 1;
            }
            let configured = dev.configured != 0;
            let answer: Result<Vec<u8>, u8> = match (rt, req) {
                // Hub class requests: undefined (stalled) before
                // SET_CONFIGURATION.
                (0xa0 | 0x20 | 0xa3 | 0x23, _) if !configured || dev.hub.is_none() => Err(cc::STALL),
                (0xa0, usb::GET_DESCRIPTOR) if (value >> 8) as u8 == usb::HUB => {
                    Ok(dev.hub.as_ref().map(SimHub::descriptor).unwrap_or_default())
                }
                (0xa0 | 0x20 | 0xa3 | 0x23, _) => {
                    dev.hub.as_mut().map_or(Err(cc::STALL), |h| h.request(rt, req, value, index))
                }
                (0x01, usb::SET_INTERFACE) => match dev.hub.as_mut() {
                    Some(h) if configured && !h.stall_set_interface && (value == 0 || (value == 1 && h.mtt_alt)) => {
                        h.alt = value as u8;
                        Ok(Vec::new())
                    }
                    _ => Err(cc::STALL),
                },
                (0x80, usb::GET_DESCRIPTOR) if mp != real_mp && length > 8 => Err(cc::BABBLE),
                (0x80, usb::GET_DESCRIPTOR) => match (value >> 8) as u8 {
                    usb::DEVICE => Ok(dev.device_descriptor()),
                    usb::CONFIGURATION => Ok(dev.config_descriptor()),
                    usb::STRING => dev.string(value as u8).ok_or(cc::STALL),
                    _ => Err(cc::STALL),
                },
                (0x81, usb::GET_DESCRIPTOR) if (value >> 8) as u8 == usb::REPORT && dev.configured != 0 => {
                    dev.report_descs.get(&(index as u8)).cloned().ok_or(cc::STALL)
                }
                (0x00, usb::SET_CONFIGURATION) => {
                    dev.configured = value as u8;
                    Ok(Vec::new())
                }
                (0x21, usb::SET_PROTOCOL) => {
                    if value == 0 { &mut dev.boot_protocol } else { &mut dev.report_protocol }.push(index as u8);
                    Ok(Vec::new())
                }
                (0x02, usb::CLEAR_FEATURE) if value == 0 => match dev.msc.as_mut() {
                    Some(m) => {
                        if index as u8 & 0x80 != 0 {
                            m.halt_in = false;
                        } else {
                            m.halt_out = false;
                        }
                        m.clear_halts += 1;
                        Ok(Vec::new())
                    }
                    None => Err(cc::STALL),
                },
                (0xa1, 0xfe) if configured => match dev.msc.as_ref() {
                    Some(m) if !m.stall_max_lun => Ok(vec![m.max_lun]),
                    _ => Err(cc::STALL),
                },
                (0x21, 0xff) if configured => match dev.msc.as_mut() {
                    Some(m) => {
                        m.state = Bot::Idle;
                        m.resets += 1;
                        Ok(Vec::new())
                    }
                    None => Err(cc::STALL),
                },
                (0x21, usb::SET_IDLE) if dev.stall_set_idle => Err(cc::STALL),
                (0x21, usb::SET_IDLE) => {
                    dev.idle_set.push(index as u8);
                    Ok(Vec::new())
                }
                _ => Err(cc::STALL),
            };
            match answer {
                Ok(bytes) => {
                    if let Some((dat, buf, len, dctl)) = data {
                        let n = bytes.len().min(len as usize).min(usize::from(length));
                        if dctl & trb::DIR_IN != 0 {
                            self.dev_write(buf, &bytes[..n]);
                        }
                        if (n as u32) < len && dctl & trb::ISP != 0 {
                            self.transfer_event(dat, cc::SHORT_PACKET, len - n as u32, slot, 1);
                        }
                    }
                    if status_ctl & trb::IOC != 0 {
                        self.transfer_event(status_at, cc::SUCCESS, 0, slot, 1);
                    }
                }
                Err(code) => {
                    self.transfer_event(data.map_or(at, |d| d.0), code, 0, slot, 1);
                    if let Some(e) = self.ep(slot, 1) {
                        e.halted = true;
                    }
                    return;
                }
            }
        }
    }

    /// Hand queued reports to queued interrupt-IN TRBs.
    fn pump(&mut self) {
        if self.usbcmd & 1 == 0 {
            return;
        }
        for slot in 1..self.slots.len() as u8 {
            for dci in 2..32u8 {
                while let Some(e) = self.ep(slot, dci).copied() {
                    if !e.interrupt_in {
                        break;
                    }
                    let ep_addr = 0x80 | (dci / 2);
                    let has = self.device_of(slot).is_some_and(|d| {
                        d.configured != 0
                            && match &d.hub {
                                Some(h) => ep_addr == 0x81 && h.bitmap() != 0,
                                None => d.reports.get(&ep_addr).is_some_and(|q| !q.is_empty()),
                            }
                    });
                    if !has {
                        break;
                    }
                    let Some((at, buf, status, control)) = self.next_trb(slot, dci) else { break };
                    let report = self
                        .device_of(slot)
                        .and_then(|d| match &d.hub {
                            Some(h) => {
                                let n = (h.ports.len() + 1).div_ceil(8);
                                Some(h.bitmap().to_le_bytes()[..n.min(4)].to_vec())
                            }
                            None => d.reports.get_mut(&ep_addr)?.pop_front(),
                        })
                        .unwrap_or_default();
                    self.advance(slot, dci);
                    let len = status & 0x1ffff;
                    if report.len() as u32 > len || report.len() > usize::from(e.max_packet) {
                        self.transfer_event(at, cc::BABBLE, 0, slot, dci);
                        if let Some(e) = self.ep(slot, dci) {
                            e.halted = true;
                        }
                        break;
                    }
                    self.dev_write(buf, &report);
                    let residual = len - report.len() as u32;
                    let code = if residual > 0 { cc::SHORT_PACKET } else { cc::SUCCESS };
                    if control & (trb::IOC | trb::ISP) != 0 {
                        self.transfer_event(at, code, residual, slot, dci);
                    }
                }
            }
        }
    }
}

/// Register access.
#[derive(Debug)]
pub struct SimRegs(Sim);

impl Regs for SimRegs {
    fn read32(&self, off: u64) -> Option<u32> {
        (off < 0x4000 && off % 4 == 0).then(|| self.0.0.borrow_mut().read(off))
    }
    fn write32(&mut self, off: u64, v: u32) -> bool {
        if off >= 0x4000 || off % 4 != 0 {
            return false;
        }
        self.0.0.borrow_mut().write(off, v);
        true
    }
}

/// Driver-side DMA memory (the IOMMU domain's pages).
#[derive(Debug)]
pub struct SimDma(Sim);

impl SimDma {
    fn with<T>(&self, iova: u64, off: u64, len: u64, f: impl FnOnce(&[u8]) -> T) -> Option<T> {
        if off + len > PAGE {
            return None;
        }
        let hc = self.0.0.borrow();
        hc.mem.get(&iova).map(|p| f(&p[off as usize..(off + len) as usize]))
    }
    fn with_mut(&mut self, iova: u64, off: u64, data: &[u8]) -> bool {
        if off + data.len() as u64 > PAGE {
            return false;
        }
        let mut hc = self.0.0.borrow_mut();
        match hc.mem.get_mut(&iova) {
            Some(p) => {
                p[off as usize..off as usize + data.len()].copy_from_slice(data);
                true
            }
            None => false,
        }
    }
}

impl Dma for SimDma {
    fn alloc_page(&mut self) -> Option<u64> {
        let mut hc = self.0.0.borrow_mut();
        let iova = hc.free_iovas.pop().unwrap_or_else(|| {
            let i = hc.next_iova;
            hc.next_iova += PAGE;
            i
        });
        hc.mem.insert(iova, vec![0; PAGE as usize]);
        Some(iova)
    }
    fn free_page(&mut self, iova: u64) {
        let mut hc = self.0.0.borrow_mut();
        assert!(hc.mem.remove(&iova).is_some(), "free of an unmapped page {iova:#x}");
        hc.free_iovas.push(iova);
    }
    fn read_u32(&self, iova: u64, off: u64) -> Option<u32> {
        assert_eq!(off % 4, 0);
        self.with(iova, off, 4, |b| u32::from_le_bytes(b.try_into().expect("4")))
    }
    fn read_u64(&self, iova: u64, off: u64) -> Option<u64> {
        assert_eq!(off % 8, 0);
        self.with(iova, off, 8, |b| u64::from_le_bytes(b.try_into().expect("8")))
    }
    fn write_u32(&mut self, iova: u64, off: u64, v: u32) -> bool {
        assert_eq!(off % 4, 0);
        self.with_mut(iova, off, &v.to_le_bytes())
    }
    fn write_u64(&mut self, iova: u64, off: u64, v: u64) -> bool {
        assert_eq!(off % 8, 0);
        self.with_mut(iova, off, &v.to_le_bytes())
    }
    fn read_bytes(&self, iova: u64, off: u64, out: &mut [u8]) -> bool {
        self.with(iova, off, out.len() as u64, |b| out.copy_from_slice(b)).is_some()
    }
    fn write_bytes(&mut self, iova: u64, off: u64, data: &[u8]) -> bool {
        self.with_mut(iova, off, data)
    }
    fn mapped_pages(&self) -> usize {
        self.0.0.borrow().mem.len()
    }
}

/// A clock that advances 20 us per reading.
#[derive(Debug)]
pub struct SimClock(Sim);

impl Platform for SimClock {
    fn now_ns(&self) -> u64 {
        let mut hc = self.0.0.borrow_mut();
        hc.clock += 20_000;
        hc.clock
    }
}

/// An interrupt router that hands out vector 0x40.
#[derive(Debug, Default)]
pub struct SimRouter {
    pub routed: bool,
    pub released: bool,
}

impl InterruptRouter for SimRouter {
    fn route(&mut self, entry: u16) -> Option<u8> {
        (entry == 0).then(|| {
            self.routed = true;
            0x40
        })
    }
    fn release(&mut self) {
        self.released = true;
    }
}
