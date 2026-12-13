//! The xHCI host controller driver.
//!
//! Bring-up ([`Xhci::init`]), in order:
//! 1. Capabilities, then the extended capabilities: USB Legacy Support
//!    (BIOS → OS handoff: set *OS owned*, wait up to a second for *BIOS
//!    owned* to clear, force it on timeout; disable the SMIs as Linux does)
//!    and the Supported Protocol entries (which ports are USB2 / USB3).
//! 2. Halt (RS = 0, wait HCH), reset (HCRST, wait for it and CNR to clear).
//! 3. MaxSlotsEn, the device-context base array (entry 0 = scratchpad
//!    array when the controller asks for scratchpads), the command ring
//!    (CRCR with RCS), interrupter 0 (ERSTSZ, ERDP, ERSTBA, IMOD, IMAN.IE)
//!    and its MSI-X / MSI vector, then RS | INTE | HSEE.
//!
//! [`Xhci::enumerate`] resets every connected root port (USB2: PR, USB3:
//! warm reset when not enabled by link training), enables a slot,
//! addresses the device, fixes up the default control endpoint's packet
//! size, reads its device, string and configuration descriptors, and
//! configures the HID boot keyboards and mice it finds: Configure Endpoint
//! (interrupt IN), SET_CONFIGURATION, SET_PROTOCOL(boot), SET_IDLE(0) and
//! [`Config::transfers`] Normal TRBs (IOC | ISP) queued per endpoint. A
//! report-protocol HID interface (the extra interface of a keyboard with
//! media or assistant keys) is read once the device is configured: its
//! report descriptor is fetched and parsed ([`crate::report`]); only one
//! with Consumer page keys gets a second Configure Endpoint, SET_IDLE(0) and
//! transfers, anything else is released (the boot interfaces keep
//! working). Other devices (hubs included) are listed and their slots
//! released.
//!
//! [`Xhci::service`] consumes the event ring: HID reports become
//! [`Input`]s (and the TRB is re-queued); port status changes attach or
//! detach devices (hot plug, held keys released on unplug); halted
//! endpoints are reset and re-queued.
//!
//! Every wait is bounded by [`Platform::now_ns`]. A command that times out
//! marks the controller *broken*: nothing more is sent to it.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use crate::hid::{Consumer, Input, Keyboard, Mouse};
use crate::ring::{EventRing, Producer};
use crate::spec::{
    BootInterface, Configuration, DeviceDescriptor, Trb, cap, cc, ctx, ep_type, ext, op, port, rt, speed, string_ascii,
    trb, usb,
};
use crate::{Dma, InterruptRouter, PAGE, Platform, Regs, UsbError};

const MS: u64 = 1_000_000;
/// BIOS handoff (Linux waits a second, then forces).
const HANDOFF_MS: u64 = 1000;
/// Halt after RS = 0 (spec: 16 ms).
const HALT_MS: u64 = 100;
/// HCRST and CNR.
const RESET_MS: u64 = 1000;
/// One command.
const COMMAND_MS: u64 = 1000;
/// One control transfer.
const CONTROL_MS: u64 = 1000;
/// Port reset completion.
const PORT_RESET_MS: u64 = 500;
/// Reset recovery before addressing (USB 2.0 TRSTRCY).
const RESET_RECOVERY_MS: u64 = 10;
/// SET_ADDRESS recovery.
const ADDRESS_RECOVERY_MS: u64 = 2;
/// Events kept aside while waiting for a specific one.
const MAX_DEFERRED: usize = 1024;
/// Consecutive transfer errors before an endpoint is given up.
const MAX_EP_ERRORS: u32 = 8;
/// Bytes of a configuration descriptor read at most.
const MAX_CONFIG: u16 = 1024;

/// Driver options.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Device slots enabled at most.
    pub max_slots: u8,
    /// Normal TRBs kept queued per HID endpoint.
    pub transfers: usize,
    /// Interrupt moderation interval (250 ns units).
    pub imod: u16,
}

impl Default for Config {
    fn default() -> Self {
        Self { max_slots: 32, transfers: 4, imod: 4000 }
    }
}

/// One Supported Protocol capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protocol {
    /// Major revision (2 or 3).
    pub major: u8,
    /// Minor revision (BCD).
    pub minor: u8,
    /// First root port (1-based).
    pub first_port: u8,
    /// Ports.
    pub count: u8,
    /// Protocol slot type.
    pub slot_type: u8,
}

/// What the BIOS handoff did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handoff {
    /// No USB Legacy Support capability.
    NoLegacy,
    /// The firmware did not own the controller.
    NotOwned,
    /// The firmware released it.
    Released,
    /// The firmware did not release it in time: ownership taken anyway.
    Forced,
}

impl Handoff {
    /// Short text for the log.
    pub const fn name(self) -> &'static str {
        match self {
            Handoff::NoLegacy => "no legacy support",
            Handoff::NotOwned => "not BIOS-owned",
            Handoff::Released => "BIOS released it",
            Handoff::Forced => "BIOS did not release it: forced",
        }
    }
}

/// Controller facts.
#[derive(Clone, Debug)]
pub struct Info {
    /// HCIVERSION (BCD).
    pub version: u16,
    /// MaxSlots.
    pub max_slots: u8,
    /// Slots enabled.
    pub slots_enabled: u8,
    /// MaxPorts.
    pub max_ports: u8,
    /// MaxIntrs.
    pub max_interrupters: u16,
    /// 64-bit addressing.
    pub ac64: bool,
    /// Context size (32 or 64).
    pub context_size: u64,
    /// Scratchpad pages given.
    pub scratchpads: u32,
    /// Supported Protocol capabilities.
    pub protocols: Vec<Protocol>,
    /// BIOS handoff.
    pub handoff: Handoff,
    /// Interrupter 0's vector (MSI-X / MSI), if routed.
    pub vector: Option<u8>,
}

impl Info {
    /// Root ports of protocol major revision `major`.
    pub fn ports_of(&self, major: u8) -> usize {
        self.protocols.iter().filter(|p| p.major == major).map(|p| usize::from(p.count)).sum()
    }

    /// Protocol of root port `port`.
    pub fn protocol_of(&self, port: u8) -> Option<&Protocol> {
        self.protocols
            .iter()
            .find(|p| port >= p.first_port && u16::from(port) < u16::from(p.first_port) + u16::from(p.count))
    }
}

/// A device seen on a root port.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Root port (1-based).
    pub port: u8,
    /// Speed ID.
    pub speed: u8,
    /// Slot ID while the device is in use (0 once released).
    pub slot: u8,
    /// Vendor ID.
    pub vendor: u16,
    /// Product ID.
    pub product: u16,
    /// Device class, else the first interface's class.
    pub class: u8,
    /// Product string, if the device has one.
    pub name: Option<String>,
    /// HID boot keyboards configured.
    pub keyboards: u8,
    /// HID boot mice configured.
    pub mice: u8,
    /// Report-protocol interfaces read for Consumer page keys.
    pub consumer: u8,
    /// A hub (devices behind it are not enumerated).
    pub hub: bool,
    /// Why enumeration stopped, if it did.
    pub error: Option<UsbError>,
}

impl DeviceInfo {
    /// What it is, for the log.
    pub fn kind(&self) -> &'static str {
        match (self.keyboards > 0, self.mice > 0) {
            (true, true) => "keyboard + mouse",
            (true, false) => "keyboard",
            (false, true) => "mouse",
            _ if self.hub => "hub (not supported)",
            _ if self.consumer > 0 => "consumer keys",
            _ => usb::class_name(self.class),
        }
    }
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Commands completed successfully.
    pub commands: u64,
    /// Events consumed.
    pub events: u64,
    /// Event ring wraps.
    pub event_wraps: u64,
    /// Command ring wraps.
    pub command_wraps: u64,
    /// Control transfers completed.
    pub control: u64,
    /// HID reports decoded.
    pub reports: u64,
    /// Transfer errors (endpoint halts, bad completions).
    pub transfer_errors: u64,
    /// Port status change events.
    pub port_changes: u64,
    /// Endpoints reset after a halt.
    pub endpoint_resets: u64,
    /// Devices attached / detached after start-up.
    pub hotplug: u64,
    /// Events dropped because too many were deferred.
    pub deferred_dropped: u64,
    /// Events that matched nothing.
    pub stray: u64,
}

/// A HID boot endpoint.
#[derive(Debug)]
struct HidEp {
    iface: BootInterface,
    dci: u8,
    ring: Producer,
    buf: u64,
    stride: u64,
    buffers: u64,
    next_buf: u64,
    /// (TRB IOVA, buffer offset, length), oldest first.
    inflight: VecDeque<(u64, u64, u32)>,
    kbd: Keyboard,
    mouse: Mouse,
    consumer: Consumer,
    errors: u32,
    dead: bool,
}

/// A device on a root port.
#[derive(Debug)]
struct Dev {
    info: DeviceInfo,
    input: u64,
    output: u64,
    data: u64,
    ep0: Option<Producer>,
    hid: Vec<HidEp>,
}

/// The driver.
pub struct Xhci<R: Regs, D: Dma, P: Platform> {
    regs: R,
    dma: D,
    platform: P,
    cfg: Config,
    op: u64,
    rt: u64,
    db: u64,
    info: Info,
    dcbaa: Option<u64>,
    scratch_array: Option<u64>,
    scratch: Vec<u64>,
    cmd: Option<Producer>,
    events: Option<EventRing>,
    devices: Vec<Dev>,
    deferred: VecDeque<Trb>,
    dirty_ports: Vec<u8>,
    stats: Stats,
    running: bool,
    broken: bool,
}

impl<R: Regs, D: Dma, P: Platform> core::fmt::Debug for Xhci<R, D, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Xhci")
            .field("version", &self.info.version)
            .field("ports", &self.info.max_ports)
            .field("devices", &self.devices.len())
            .field("broken", &self.broken)
            .finish()
    }
}

/// What [`Xhci::init`] gives back on failure: the error, the registers and
/// the DMA memory (every page the driver took is freed again).
pub type InitFailed<R, D> = (UsbError, R, D);

impl<R: Regs, D: Dma, P: Platform> Xhci<R, D, P> {
    /// Take the controller from the firmware, reset it and start it.
    pub fn init(
        regs: R,
        dma: D,
        platform: P,
        router: &mut impl InterruptRouter,
        cfg: Config,
    ) -> Result<Self, InitFailed<R, D>> {
        let r = &regs;
        let caps = (|| {
            let v = r.read32(cap::CAPLENGTH)?;
            Some((
                v,
                r.read32(cap::HCSPARAMS1)?,
                r.read32(cap::HCSPARAMS2)?,
                r.read32(cap::HCCPARAMS1)?,
                r.read32(cap::DBOFF)?,
                r.read32(cap::RTSOFF)?,
            ))
        })();
        let Some((v, hcs1, hcs2, hcc1, dboff, rtsoff)) = caps else {
            return Err((UsbError::Mmio, regs, dma));
        };
        let caplen = u64::from(v & 0xff);
        if v == u32::MAX || caplen < 0x20 || (v >> 16) < 0x0090 {
            return Err((UsbError::NotSupported("no xHCI capability registers"), regs, dma));
        }
        let info = Info {
            version: (v >> 16) as u16,
            max_slots: hcs1 as u8,
            slots_enabled: 0,
            max_ports: (hcs1 >> 24) as u8,
            max_interrupters: ((hcs1 >> 8) & 0x7ff) as u16,
            ac64: hcc1 & cap::AC64 != 0,
            context_size: if hcc1 & cap::CSZ != 0 { 64 } else { 32 },
            scratchpads: cap::scratchpads(hcs2),
            protocols: Vec::new(),
            handoff: Handoff::NoLegacy,
            vector: None,
        };
        let mut x = Self {
            regs,
            dma,
            platform,
            cfg,
            op: caplen,
            rt: u64::from(rtsoff & !0x1f),
            db: u64::from(dboff & !0x3),
            info,
            dcbaa: None,
            scratch_array: None,
            scratch: Vec::new(),
            cmd: None,
            events: None,
            devices: Vec::new(),
            deferred: VecDeque::new(),
            dirty_ports: Vec::new(),
            stats: Stats::default(),
            running: false,
            broken: false,
        };
        match x.bring_up(u64::from(hcc1 >> 16) << 2, router) {
            Ok(()) => Ok(x),
            Err(e) => {
                router.release();
                let (regs, dma) = x.shutdown();
                Err((e, regs, dma))
            }
        }
    }

    fn bring_up(&mut self, xecp: u64, router: &mut impl InterruptRouter) -> Result<(), UsbError> {
        self.extended_caps(xecp)?;
        if self.info.max_ports == 0 || self.info.max_slots == 0 {
            return Err(UsbError::NotSupported("no ports or slots"));
        }
        if self.op_read(op::PAGESIZE)? & 1 == 0 {
            return Err(UsbError::NotSupported("no 4 KiB pages"));
        }
        self.wait_sts(op::STS_CNR, 0, RESET_MS, "controller not ready")?;
        self.halt()?;
        self.op_write(op::USBCMD, op::CMD_HCRST)?;
        self.delay_ms(1);
        self.wait_op(op::USBCMD, op::CMD_HCRST, 0, RESET_MS, "controller reset")?;
        self.wait_sts(op::STS_CNR, 0, RESET_MS, "controller not ready after reset")?;

        let slots = self.info.max_slots.min(self.cfg.max_slots).max(1);
        let config = self.op_read(op::CONFIG)?;
        self.op_write(op::CONFIG, (config & !0xff) | u32::from(slots))?;
        self.info.slots_enabled = slots;

        let dcbaa = self.dma.alloc_page().ok_or(UsbError::Dma)?;
        self.dcbaa = Some(dcbaa);
        let n = self.info.scratchpads;
        if n > (PAGE / 8) as u32 {
            return Err(UsbError::NotSupported("more than 512 scratchpad pages"));
        }
        if n > 0 {
            let array = self.dma.alloc_page().ok_or(UsbError::Dma)?;
            self.scratch_array = Some(array);
            for i in 0..u64::from(n) {
                let p = self.dma.alloc_page().ok_or(UsbError::Dma)?;
                self.scratch.push(p);
                if !self.dma.write_u64(array, 8 * i, p) {
                    return Err(UsbError::Dma);
                }
            }
            if !self.dma.write_u64(dcbaa, 0, array) {
                return Err(UsbError::Dma);
            }
        }
        self.op_write64(op::DCBAAP, dcbaa)?;

        let cmd = Producer::new(&mut self.dma)?;
        let crcr = cmd.dequeue_pointer();
        self.cmd = Some(cmd);
        self.op_write64(op::CRCR, crcr)?;

        let events = EventRing::new(&mut self.dma)?;
        let (table, erdp) = (events.table(), events.dequeue_pointer());
        self.events = Some(events);
        let ir = rt::ir(0);
        let sz = self.rt_read(ir + rt::ERSTSZ)?;
        self.rt_write(ir + rt::ERSTSZ, (sz & !0xffff) | 1)?;
        self.rt_write64(ir + rt::ERDP, erdp)?;
        self.rt_write64(ir + rt::ERSTBA, table)?;
        let imod = self.rt_read(ir + rt::IMOD)?;
        self.rt_write(ir + rt::IMOD, (imod & !0xffff) | u32::from(self.cfg.imod))?;
        self.info.vector = router.route(0);
        self.rt_write(ir + rt::IMAN, rt::IMAN_IE | rt::IMAN_IP)?;

        let inte = if self.info.vector.is_some() { op::CMD_INTE } else { 0 };
        self.op_write(op::USBCMD, op::CMD_RS | inte | op::CMD_HSEE)?;
        self.running = true;
        self.wait_sts(op::STS_HCH, 0, HALT_MS, "controller start")?;
        if self.op_read(op::USBSTS)? & (op::STS_HSE | op::STS_HCE) != 0 {
            return Err(UsbError::HostError);
        }
        Ok(())
    }

    /// Walk the extended capability list: BIOS handoff, protocols.
    fn extended_caps(&mut self, mut at: u64) -> Result<(), UsbError> {
        let mut seen = 0;
        while at != 0 && seen < 64 {
            seen += 1;
            let v = self.regs.read32(at).ok_or(UsbError::Mmio)?;
            match v as u8 {
                ext::LEGACY => self.handoff(at, v)?,
                ext::PROTOCOL => {
                    let ports = self.regs.read32(at + 8).ok_or(UsbError::Mmio)?;
                    let slot_type = self.regs.read32(at + 12).ok_or(UsbError::Mmio)? & 0x1f;
                    let p = Protocol {
                        major: (v >> 24) as u8,
                        minor: (v >> 16) as u8,
                        first_port: ports as u8,
                        count: (ports >> 8) as u8,
                        slot_type: slot_type as u8,
                    };
                    if p.first_port > 0 && p.count > 0 && self.info.protocols.len() < 16 {
                        self.info.protocols.push(p);
                    }
                }
                _ => {}
            }
            let next = u64::from((v >> 8) & 0xff) << 2;
            if next == 0 {
                break;
            }
            at += next;
        }
        Ok(())
    }

    /// USB Legacy Support: take ownership from the firmware, then turn the
    /// SMIs off and acknowledge pending SMI events.
    fn handoff(&mut self, at: u64, v: u32) -> Result<(), UsbError> {
        self.info.handoff = if v & ext::BIOS_OWNED == 0 {
            if v & ext::OS_OWNED == 0 && !self.regs.write32(at, v | ext::OS_OWNED) {
                return Err(UsbError::Mmio);
            }
            Handoff::NotOwned
        } else {
            if !self.regs.write32(at, v | ext::OS_OWNED) {
                return Err(UsbError::Mmio);
            }
            let start = self.platform.now_ns();
            loop {
                let now = self.regs.read32(at).ok_or(UsbError::Mmio)?;
                if now & ext::BIOS_OWNED == 0 {
                    break Handoff::Released;
                }
                if self.platform.now_ns().saturating_sub(start) > HANDOFF_MS * MS {
                    if !self.regs.write32(at, (now & !ext::BIOS_OWNED) | ext::OS_OWNED) {
                        return Err(UsbError::Mmio);
                    }
                    break Handoff::Forced;
                }
                core::hint::spin_loop();
            }
        };
        let ctl = self.regs.read32(at + 4).ok_or(UsbError::Mmio)?;
        if !self.regs.write32(at + 4, (ctl & ext::SMI_KEEP) | ext::SMI_EVENTS) {
            return Err(UsbError::Mmio);
        }
        Ok(())
    }

    // ---- register helpers ----

    fn op_read(&self, off: u64) -> Result<u32, UsbError> {
        self.regs.read32(self.op + off).ok_or(UsbError::Mmio)
    }
    fn op_write(&mut self, off: u64, v: u32) -> Result<(), UsbError> {
        self.regs.write32(self.op + off, v).then_some(()).ok_or(UsbError::Mmio)
    }
    fn op_write64(&mut self, off: u64, v: u64) -> Result<(), UsbError> {
        self.regs.write64(self.op + off, v).then_some(()).ok_or(UsbError::Mmio)
    }
    fn rt_read(&self, off: u64) -> Result<u32, UsbError> {
        self.regs.read32(self.rt + off).ok_or(UsbError::Mmio)
    }
    fn rt_write(&mut self, off: u64, v: u32) -> Result<(), UsbError> {
        self.regs.write32(self.rt + off, v).then_some(()).ok_or(UsbError::Mmio)
    }
    fn rt_write64(&mut self, off: u64, v: u64) -> Result<(), UsbError> {
        self.regs.write64(self.rt + off, v).then_some(()).ok_or(UsbError::Mmio)
    }
    fn port_off(p: u8) -> u64 {
        op::PORTS + op::PORT_STRIDE * (u64::from(p) - 1)
    }
    /// PORTSC of root port `p` (1-based).
    pub fn portsc(&self, p: u8) -> Option<u32> {
        if p == 0 || p > self.info.max_ports {
            return None;
        }
        self.regs.read32(self.op + Self::port_off(p))
    }
    fn port_write(&mut self, p: u8, v: u32) -> Result<(), UsbError> {
        self.op_write(Self::port_off(p), v)
    }
    fn doorbell(&mut self, slot: u8, target: u8) -> Result<(), UsbError> {
        self.regs.write32(self.db + 4 * u64::from(slot), u32::from(target)).then_some(()).ok_or(UsbError::Mmio)
    }

    fn delay_ms(&self, ms: u64) {
        let start = self.platform.now_ns();
        while self.platform.now_ns().saturating_sub(start) < ms * MS {
            core::hint::spin_loop();
        }
    }

    fn wait_op(&self, off: u64, mask: u32, want: u32, ms: u64, what: &'static str) -> Result<(), UsbError> {
        let start = self.platform.now_ns();
        loop {
            if self.op_read(off)? & mask == want {
                return Ok(());
            }
            if self.platform.now_ns().saturating_sub(start) > ms * MS {
                return Err(UsbError::Timeout(what));
            }
            core::hint::spin_loop();
        }
    }

    fn wait_sts(&self, mask: u32, want: u32, ms: u64, what: &'static str) -> Result<(), UsbError> {
        self.wait_op(op::USBSTS, mask, want, ms, what)
    }

    /// RS = 0 and wait for HCH.
    fn halt(&mut self) -> Result<(), UsbError> {
        let c = self.op_read(op::USBCMD)?;
        if c & op::CMD_RS != 0 {
            self.op_write(op::USBCMD, c & !(op::CMD_RS | op::CMD_INTE))?;
        }
        self.running = false;
        self.wait_sts(op::STS_HCH, op::STS_HCH, HALT_MS, "controller halt")
    }

    // ---- events and commands ----

    /// The next event: deferred ones first, then the ring.
    fn next_event(&mut self, deferred_first: bool) -> Option<Trb> {
        if deferred_first && let Some(e) = self.deferred.pop_front() {
            return Some(e);
        }
        let ev = self.events.as_mut()?.next(&self.dma)?;
        self.stats.events += 1;
        Some(ev)
    }

    fn defer(&mut self, e: Trb) {
        if self.deferred.len() >= MAX_DEFERRED {
            self.deferred.pop_front();
            self.stats.deferred_dropped += 1;
        }
        self.deferred.push_back(e);
    }

    /// Tell the controller how far the event ring was consumed (EHB
    /// cleared).
    fn update_dequeue(&mut self) -> Result<(), UsbError> {
        let Some(ev) = self.events.as_ref() else { return Ok(()) };
        let p = ev.dequeue_pointer() | rt::ERDP_EHB;
        self.rt_write64(rt::ir(0) + rt::ERDP, p)
    }

    /// Wait for the first new event `want` accepts; everything else is
    /// deferred for [`service`](Self::service).
    fn wait_event(&mut self, ms: u64, what: &'static str, want: impl Fn(&Trb) -> bool) -> Result<Trb, UsbError> {
        let start = self.platform.now_ns();
        loop {
            match self.next_event(false) {
                Some(e) if want(&e) => {
                    self.update_dequeue()?;
                    return Ok(e);
                }
                Some(e) => self.defer(e),
                None => {
                    if self.op_read(op::USBSTS)? & (op::STS_HSE | op::STS_HCE) != 0 {
                        self.broken = true;
                        return Err(UsbError::HostError);
                    }
                    if self.platform.now_ns().saturating_sub(start) > ms * MS {
                        let _ = self.update_dequeue();
                        return Err(UsbError::Timeout(what));
                    }
                    core::hint::spin_loop();
                }
            }
        }
    }

    /// Run one command; returns its completion event.
    fn command(&mut self, t: Trb, what: &'static str) -> Result<Trb, UsbError> {
        if self.broken || !self.running {
            return Err(UsbError::HostError);
        }
        let cmd = self.cmd.as_mut().ok_or(UsbError::Dma)?;
        let ptr = cmd.push(&mut self.dma, t)?;
        self.stats.command_wraps = cmd.wraps;
        self.doorbell(0, 0)?;
        let ev = self
            .wait_event(COMMAND_MS, what, |e| e.kind() == trb::COMMAND_COMPLETION && e.param & !0xf == ptr)
            .inspect_err(|e| {
                if matches!(e, UsbError::Timeout(_)) {
                    // A command the controller never completed: its ring
                    // state is unknown, so nothing more is sent.
                    self.broken = true;
                }
            })?;
        let code = trb::code(ev.status);
        if code != cc::SUCCESS {
            return Err(UsbError::Command(code));
        }
        self.stats.commands += 1;
        Ok(ev)
    }

    /// A No Op command (rings and events exercised end to end).
    pub fn noop(&mut self) -> Result<(), UsbError> {
        self.command(Trb { control: trb::with_kind(trb::NOOP_CMD), ..Default::default() }, "no-op").map(|_| ())
    }

    // ---- contexts ----

    fn zero_page(&mut self, iova: u64) -> Result<(), UsbError> {
        const ZERO: [u8; 512] = [0; 512];
        for i in 0..PAGE / 512 {
            if !self.dma.write_bytes(iova, i * 512, &ZERO) {
                return Err(UsbError::Dma);
            }
        }
        Ok(())
    }

    /// Write context `index` (0 = input control, 1 = slot, 1 + DCI) of the
    /// input context page.
    fn write_ctx(&mut self, page: u64, index: u64, dwords: &[u32]) -> Result<(), UsbError> {
        let base = index * self.info.context_size;
        for (i, &d) in dwords.iter().enumerate() {
            if !self.dma.write_u32(page, base + 4 * i as u64, d) {
                return Err(UsbError::Dma);
            }
        }
        Ok(())
    }

    // ---- transfers on the default control endpoint ----

    /// A control transfer on device `d`'s default endpoint. `data` is the
    /// data stage: (IOVA, length, IN). Returns the bytes transferred. A
    /// failed transfer halts the endpoint: it is reset and its dequeue
    /// pointer moved past the abandoned TRBs.
    fn control(&mut self, d: usize, setup: u64, data: Option<(u64, u16, bool)>) -> Result<usize, UsbError> {
        if self.broken {
            return Err(UsbError::HostError);
        }
        let slot = self.devices.get(d).ok_or(UsbError::NoDevice)?.info.slot;
        if slot == 0 {
            return Err(UsbError::NoDevice);
        }
        let trt = match data {
            None => 0,
            Some((_, _, true)) => 3,
            Some((_, _, false)) => 2,
        };
        let status_in = !matches!(data, Some((_, len, true)) if len > 0);
        let ep0 = self.devices[d].ep0.as_mut().ok_or(UsbError::NoDevice)?;
        ep0.push(
            &mut self.dma,
            Trb { param: setup, status: 8, control: trb::with_kind(trb::SETUP) | trb::IDT | (trt << 16) },
        )?;
        let mut data_ptr = None;
        if let Some((iova, len, inbound)) = data {
            let dir = if inbound { trb::DIR_IN } else { 0 };
            data_ptr = Some((
                ep0.push(
                    &mut self.dma,
                    Trb { param: iova, status: u32::from(len), control: trb::with_kind(trb::DATA) | trb::ISP | dir },
                )?,
                len,
            ));
        }
        let status_ptr = ep0.push(
            &mut self.dma,
            Trb {
                param: 0,
                status: 0,
                control: trb::with_kind(trb::STATUS) | trb::IOC | if status_in { trb::DIR_IN } else { 0 },
            },
        )?;
        self.doorbell(slot, 1)?;
        let mut actual = data_ptr.map_or(0, |(_, len)| usize::from(len));
        let start = self.platform.now_ns();
        loop {
            let left = (CONTROL_MS * MS).saturating_sub(self.platform.now_ns().saturating_sub(start)) / MS;
            let ev = self.wait_event(left.max(1), "control transfer", |e| {
                e.kind() == trb::TRANSFER_EVENT && trb::slot(e.control) == slot && trb::endpoint(e.control) == 1
            })?;
            let code = trb::code(ev.status);
            let residual = (ev.status & 0xff_ffff) as usize;
            match code {
                cc::SHORT_PACKET if data_ptr.is_some_and(|(p, _)| p == ev.param & !0xf) => {
                    actual = actual.saturating_sub(residual);
                }
                cc::SUCCESS if ev.param & !0xf == status_ptr => {
                    self.stats.control += 1;
                    return Ok(actual);
                }
                cc::SUCCESS | cc::SHORT_PACKET => {}
                _ => {
                    self.stats.transfer_errors += 1;
                    self.recover_endpoint(d, 1)?;
                    return Err(UsbError::Transfer(code));
                }
            }
        }
    }

    /// Reset a halted endpoint and point it past everything queued.
    fn recover_endpoint(&mut self, d: usize, dci: u8) -> Result<(), UsbError> {
        let slot = self.devices[d].info.slot;
        let ctl = |kind: u8| trb::with_kind(kind) | (u32::from(dci) << 16) | (u32::from(slot) << 24);
        // A context state error means it was not halted (stopped already).
        match self.command(Trb { control: ctl(trb::RESET_ENDPOINT), ..Default::default() }, "reset endpoint") {
            Ok(_) | Err(UsbError::Command(19)) => {}
            Err(e) => return Err(e),
        }
        let dev = &self.devices[d];
        let deq = if dci == 1 {
            dev.ep0.as_ref().map(Producer::dequeue_pointer)
        } else {
            dev.hid.iter().find(|h| h.dci == dci).map(|h| h.ring.dequeue_pointer())
        }
        .ok_or(UsbError::NoDevice)?;
        self.command(Trb { param: deq, status: 0, control: ctl(trb::SET_TR_DEQUEUE) }, "set dequeue pointer")?;
        self.stats.endpoint_resets += 1;
        Ok(())
    }

    /// GET_DESCRIPTOR into the device's data page.
    fn get_descriptor(&mut self, d: usize, kind: u8, index: u8, lang: u16, len: u16) -> Result<Vec<u8>, UsbError> {
        let page = self.devices[d].data;
        let setup = usb::setup(0x80, usb::GET_DESCRIPTOR, (u16::from(kind) << 8) | u16::from(index), lang, len);
        let n = self.control(d, setup, Some((page, len, true)))?.min(usize::from(len));
        let mut out = alloc::vec![0u8; n];
        if !self.dma.read_bytes(page, 0, &mut out) {
            return Err(UsbError::Dma);
        }
        Ok(out)
    }

    /// GET_DESCRIPTOR(DEVICE) with the data stage at an arbitrary IOVA:
    /// the IOMMU decides whether the controller may write there (the
    /// self-test's rogue DMA). Returns what the controller reported.
    pub fn control_in_at(&mut self, device: usize, iova: u64, len: u16) -> Result<usize, UsbError> {
        let setup = usb::setup(0x80, usb::GET_DESCRIPTOR, u16::from(usb::DEVICE) << 8, 0, len);
        self.control(device, setup, Some((iova, len, true)))
    }

    // ---- ports and enumeration ----

    /// Whether root port `p` is a USB3 port.
    fn is_usb3(&self, p: u8) -> bool {
        self.info.protocol_of(p).is_some_and(|pr| pr.major >= 3)
    }

    /// Acknowledge every change bit of port `p`; returns PORTSC before.
    fn clear_changes(&mut self, p: u8) -> Result<u32, UsbError> {
        let sc = self.portsc(p).ok_or(UsbError::Mmio)?;
        if sc & port::CHANGES != 0 {
            self.port_write(p, port::neutral(sc, sc & port::CHANGES))?;
        }
        Ok(sc)
    }

    /// Reset port `p` until it is enabled.
    fn reset_port(&mut self, p: u8) -> Result<u32, UsbError> {
        let sc = self.portsc(p).ok_or(UsbError::Mmio)?;
        if sc & port::PP == 0 {
            self.port_write(p, port::neutral(sc, port::PP))?;
            self.delay_ms(20);
        }
        let usb3 = self.is_usb3(p);
        let sc = self.portsc(p).ok_or(UsbError::Mmio)?;
        if usb3 && sc & port::PED != 0 {
            return Ok(sc);
        }
        let bit = if usb3 { port::WPR } else { port::PR };
        self.port_write(p, port::neutral(sc, bit))?;
        let start = self.platform.now_ns();
        loop {
            let sc = self.portsc(p).ok_or(UsbError::Mmio)?;
            let done = if usb3 { sc & (port::PRC | port::WRC) != 0 } else { sc & port::PRC != 0 };
            if done && sc & port::PR == 0 {
                self.port_write(p, port::neutral(sc, sc & port::CHANGES))?;
                if sc & port::PED == 0 {
                    return Err(UsbError::Timeout("port not enabled after reset"));
                }
                self.delay_ms(RESET_RECOVERY_MS);
                return self.portsc(p).ok_or(UsbError::Mmio);
            }
            if self.platform.now_ns().saturating_sub(start) > PORT_RESET_MS * MS {
                return Err(UsbError::Timeout("port reset"));
            }
            core::hint::spin_loop();
        }
    }

    /// Enumerate every connected root port without a device yet. Returns
    /// the devices attached.
    pub fn enumerate(&mut self) -> usize {
        let mut n = 0;
        for p in 1..=self.info.max_ports {
            if self.attach_port(p) {
                n += 1;
            }
        }
        n
    }

    /// Attach whatever is on root port `p`.
    fn attach_port(&mut self, p: u8) -> bool {
        if self.broken || self.devices.iter().any(|d| d.info.port == p) {
            return false;
        }
        let Ok(sc) = self.clear_changes(p) else { return false };
        if sc & port::CCS == 0 {
            return false;
        }
        let mut info = DeviceInfo { port: p, ..Default::default() };
        let sc = match self.reset_port(p) {
            Ok(sc) => sc,
            Err(e) => {
                info.speed = port::speed(sc);
                info.error = Some(e);
                self.devices.push(Dev { info, input: 0, output: 0, data: 0, ep0: None, hid: Vec::new() });
                return true;
            }
        };
        info.speed = port::speed(sc);
        self.devices.push(Dev { info, input: 0, output: 0, data: 0, ep0: None, hid: Vec::new() });
        let d = self.devices.len() - 1;
        if let Err(e) = self.setup_device(d) {
            self.devices[d].info.error = Some(e);
            self.release_slot(d);
        } else if self.devices[d].hid.is_empty() {
            // Nothing this driver uses: give the slot back.
            self.release_slot(d);
        }
        true
    }

    /// Enable a slot, address the device, read its descriptors and set up
    /// its HID boot interfaces.
    fn setup_device(&mut self, d: usize) -> Result<(), UsbError> {
        let (p, spd) = (self.devices[d].info.port, self.devices[d].info.speed);
        let slot_type = self.info.protocol_of(p).map_or(0, |pr| pr.slot_type);
        let ev = self.command(
            Trb { control: trb::with_kind(trb::ENABLE_SLOT) | (u32::from(slot_type) << 16), ..Default::default() },
            "enable slot",
        )?;
        let slot = trb::slot(ev.control);
        if slot == 0 || slot > self.info.slots_enabled {
            return Err(UsbError::Exhausted);
        }
        self.devices[d].info.slot = slot;
        for _ in 0..3 {
            let page = self.dma.alloc_page().ok_or(UsbError::Dma)?;
            let dev = &mut self.devices[d];
            if dev.input == 0 {
                dev.input = page;
            } else if dev.output == 0 {
                dev.output = page;
            } else {
                dev.data = page;
            }
        }
        let ep0 = Producer::new(&mut self.dma)?;
        let ring = ep0.base();
        self.devices[d].ep0 = Some(ep0);
        let (input, output) = (self.devices[d].input, self.devices[d].output);
        let dcbaa = self.dcbaa.ok_or(UsbError::Dma)?;
        if !self.dma.write_u64(dcbaa, 8 * u64::from(slot), output) {
            return Err(UsbError::Dma);
        }

        // Address Device: slot context + EP0.
        let mut mp0 = speed::ep0_packet(spd);
        self.write_ctx(input, 0, &[0, 0b11])?;
        self.write_ctx(input, 1, &ctx::slot(spd, p, 1))?;
        self.write_ctx(input, 2, &ctx::endpoint(ep_type::CONTROL, mp0, 0, 0, ring, 8))?;
        self.command(
            Trb { param: input, status: 0, control: trb::with_kind(trb::ADDRESS_DEVICE) | (u32::from(slot) << 24) },
            "address device",
        )?;
        self.delay_ms(ADDRESS_RECOVERY_MS);

        // The real EP0 packet size (full speed devices may differ from 8).
        let head = self.get_descriptor(d, usb::DEVICE, 0, 0, 8)?;
        if head.len() < 8 || head[1] != usb::DEVICE {
            return Err(UsbError::BadDescriptor("device descriptor"));
        }
        let probe = DeviceDescriptor { max_packet0: head[7], ..Default::default() };
        let real = probe.ep0_packet(spd).ok_or(UsbError::BadDescriptor("bMaxPacketSize0"))?;
        if real != mp0 {
            mp0 = real;
            let deq = self.devices[d].ep0.as_ref().map_or(0, Producer::dequeue_pointer);
            self.zero_page(input)?;
            self.write_ctx(input, 0, &[0, 0b10])?;
            self.write_ctx(input, 2, &ctx::endpoint(ep_type::CONTROL, mp0, 0, 0, deq & !0xf, 8))?;
            self.command(
                Trb {
                    param: input,
                    status: 0,
                    control: trb::with_kind(trb::EVALUATE_CONTEXT) | (u32::from(slot) << 24),
                },
                "evaluate context",
            )?;
        }
        let raw = self.get_descriptor(d, usb::DEVICE, 0, 0, 18)?;
        let desc = DeviceDescriptor::parse(&raw).ok_or(UsbError::BadDescriptor("device descriptor"))?;
        {
            let info = &mut self.devices[d].info;
            info.vendor = desc.vendor;
            info.product = desc.product;
            info.class = desc.class;
            info.hub = desc.class == usb::CLASS_HUB;
        }
        if desc.product_string != 0 {
            self.devices[d].info.name = self.string(d, desc.product_string);
        }
        if desc.configurations == 0 {
            return Err(UsbError::BadDescriptor("no configuration"));
        }
        let head = self.get_descriptor(d, usb::CONFIGURATION, 0, 0, 9)?;
        if head.len() < 4 {
            return Err(UsbError::BadDescriptor("configuration descriptor"));
        }
        let total = u16::from_le_bytes([head[2], head[3]]).clamp(9, MAX_CONFIG);
        let raw = self.get_descriptor(d, usb::CONFIGURATION, 0, 0, total)?;
        let config = Configuration::parse(&raw).ok_or(UsbError::BadDescriptor("configuration descriptor"))?;
        if self.devices[d].info.class == 0 {
            self.devices[d].info.class = config.first_class;
        }
        if self.devices[d].info.hub || (config.boot.is_empty() && config.report.is_empty()) {
            return Ok(());
        }
        self.configure_hid(d, &config)
    }

    /// GET_DESCRIPTOR(Report) of interface `iface` (at most
    /// [`crate::report::MAX_REPORT_DESC`] bytes).
    fn report_descriptor(&mut self, d: usize, iface: u8, len: u16) -> Result<Vec<u8>, UsbError> {
        let len = len.min(crate::report::MAX_REPORT_DESC as u16);
        let page = self.devices[d].data;
        let setup = usb::setup(0x81, usb::GET_DESCRIPTOR, u16::from(usb::REPORT) << 8, u16::from(iface), len);
        let n = self.control(d, setup, Some((page, len, true)))?.min(usize::from(len));
        let mut out = alloc::vec![0u8; n];
        if !self.dma.read_bytes(page, 0, &mut out) {
            return Err(UsbError::Dma);
        }
        Ok(out)
    }

    /// A transfer ring and report buffers for interface `b`.
    fn new_hid_ep(&mut self, b: BootInterface, consumer: Consumer) -> Result<HidEp, UsbError> {
        let ring = Producer::new(&mut self.dma)?;
        let Some(buf) = self.dma.alloc_page() else {
            ring.free(&mut self.dma);
            return Err(UsbError::Dma);
        };
        let stride = u64::from(b.max_packet).next_power_of_two().clamp(8, 1024);
        Ok(HidEp {
            iface: b,
            dci: ctx::dci(b.endpoint),
            ring,
            buf,
            stride,
            buffers: PAGE / stride,
            next_buf: 0,
            inflight: VecDeque::new(),
            kbd: Keyboard::default(),
            mouse: Mouse::default(),
            consumer,
            errors: 0,
            dead: false,
        })
    }

    /// Configure Endpoint adding device `d`'s HID endpoints from index
    /// `from` on (the slot context names every one it has).
    fn add_endpoints(&mut self, d: usize, from: usize) -> Result<(), UsbError> {
        let (slot, p, spd, input) =
            (self.devices[d].info.slot, self.devices[d].info.port, self.devices[d].info.speed, self.devices[d].input);
        let max_dci = self.devices[d].hid.iter().map(|h| h.dci).max().unwrap_or(1);
        let eps: Vec<(u8, BootInterface, u64)> =
            self.devices[d].hid[from..].iter().map(|h| (h.dci, h.iface, h.ring.base())).collect();
        let add = eps.iter().fold(1u32, |a, e| a | (1 << e.0));
        self.zero_page(input)?;
        self.write_ctx(input, 0, &[0, add])?;
        self.write_ctx(input, 1, &ctx::slot(spd, p, max_dci))?;
        for (dci, b, ring) in &eps {
            let interval = ctx::interval(spd, b.interval);
            let burst = if speed::is_super(spd) { b.burst } else { 0 };
            let e = ctx::endpoint(ep_type::INTERRUPT_IN, b.max_packet, burst, interval, *ring, b.max_packet);
            self.write_ctx(input, 1 + u64::from(*dci), &e)?;
        }
        self.command(
            Trb { param: input, status: 0, control: trb::with_kind(trb::CONFIGURE_ENDPOINT) | (u32::from(slot) << 24) },
            "configure endpoint",
        )
        .map(|_| ())
    }

    /// A string descriptor in the device's first language.
    fn string(&mut self, d: usize, index: u8) -> Option<String> {
        let langs = self.get_descriptor(d, usb::STRING, 0, 0, 4).ok()?;
        let lang = if langs.len() >= 4 { u16::from_le_bytes([langs[2], langs[3]]) } else { 0x0409 };
        let s = self.get_descriptor(d, usb::STRING, index, lang, 255).ok()?;
        string_ascii(&s, 40)
    }

    /// Configure Endpoint for the boot interfaces, SET_CONFIGURATION,
    /// boot protocol, idle 0; then the report-protocol interfaces whose
    /// report descriptor has Consumer page keys (a second Configure
    /// Endpoint, idle 0); transfers queued on all of them.
    fn configure_hid(&mut self, d: usize, config: &Configuration) -> Result<(), UsbError> {
        for b in &config.boot {
            let ep = self.new_hid_ep(*b, Consumer::default())?;
            self.devices[d].hid.push(ep);
        }
        if !config.boot.is_empty() {
            self.add_endpoints(d, 0)?;
        }
        self.control(d, usb::setup(0x00, usb::SET_CONFIGURATION, u16::from(config.value), 0, 0), None)?;
        for b in &config.boot {
            let iface = u16::from(b.interface);
            // Boot protocol (optional for devices that only speak it) and
            // no idle repeats; both may stall, which changes nothing.
            let _ = self.control(d, usb::setup(0x21, usb::SET_PROTOCOL, 0, iface, 0), None);
            let _ = self.control(d, usb::setup(0x21, usb::SET_IDLE, 0, iface, 0), None);
        }
        // Report-protocol interfaces: only ones whose report descriptor
        // reads and parses with Consumer keys; a stall, a malformed or an
        // unsupported descriptor releases that interface alone.
        let first_report = self.devices[d].hid.len();
        for r in &config.report {
            let desc = match self.report_descriptor(d, r.interface, r.report_len) {
                Ok(desc) => desc,
                Err(e) if self.broken => return Err(e),
                Err(_) => continue,
            };
            let Ok(map) = crate::report::parse_consumer(&desc) else { continue };
            let ep = self.new_hid_ep(*r, Consumer::new(map))?;
            self.devices[d].hid.push(ep);
        }
        if self.devices[d].hid.len() > first_report {
            match self.add_endpoints(d, first_report) {
                Ok(()) => {}
                Err(e) if self.broken => return Err(e),
                Err(_) => {
                    let refused: Vec<HidEp> = self.devices[d].hid.drain(first_report..).collect();
                    for h in refused {
                        h.ring.free(&mut self.dma);
                        self.dma.free_page(h.buf);
                    }
                }
            }
        }
        for r in self.devices[d].hid[first_report..].iter().map(|h| h.iface.interface).collect::<Vec<u8>>() {
            let _ = self.control(d, usb::setup(0x21, usb::SET_IDLE, 0, u16::from(r), 0), None);
        }
        for h in 0..self.devices[d].hid.len() {
            let proto = self.devices[d].hid[h].iface.protocol;
            let info = &mut self.devices[d].info;
            match proto {
                1 => info.keyboards += 1,
                2 => info.mice += 1,
                _ => info.consumer += 1,
            }
            self.fill_transfers(d, h)?;
        }
        Ok(())
    }

    /// Keep [`Config::transfers`] Normal TRBs queued on HID endpoint `h`.
    fn fill_transfers(&mut self, d: usize, h: usize) -> Result<(), UsbError> {
        let slot = self.devices[d].info.slot;
        let want = self.cfg.transfers.clamp(1, 64);
        let mut rang = false;
        let dci = {
            let ep = &mut self.devices[d].hid[h];
            if ep.dead {
                return Ok(());
            }
            while ep.inflight.len() < want.min(ep.buffers as usize) {
                let off = ep.next_buf * ep.stride;
                ep.next_buf = (ep.next_buf + 1) % ep.buffers;
                let len = u32::from(ep.iface.max_packet).min(ep.stride as u32);
                let t = Trb {
                    param: ep.buf + off,
                    status: len,
                    control: trb::with_kind(trb::NORMAL) | trb::IOC | trb::ISP,
                };
                let at = ep.ring.push(&mut self.dma, t)?;
                ep.inflight.push_back((at, off, len));
                rang = true;
            }
            ep.dci
        };
        if rang {
            self.doorbell(slot, dci)?;
        }
        Ok(())
    }

    /// Disable device `d`'s slot (if any) and free its memory; the record
    /// stays for the listing.
    fn release_slot(&mut self, d: usize) {
        let slot = self.devices[d].info.slot;
        if slot != 0 && !self.broken {
            let _ = self.command(
                Trb { control: trb::with_kind(trb::DISABLE_SLOT) | (u32::from(slot) << 24), ..Default::default() },
                "disable slot",
            );
        }
        if slot != 0
            && let Some(dcbaa) = self.dcbaa
        {
            let _ = self.dma.write_u64(dcbaa, 8 * u64::from(slot), 0);
        }
        let dev = &mut self.devices[d];
        dev.info.slot = 0;
        let pages = [dev.input, dev.output, dev.data];
        dev.input = 0;
        dev.output = 0;
        dev.data = 0;
        let ep0 = dev.ep0.take();
        let hid: Vec<HidEp> = core::mem::take(&mut dev.hid);
        for p in pages {
            if p != 0 {
                self.dma.free_page(p);
            }
        }
        if let Some(r) = ep0 {
            r.free(&mut self.dma);
        }
        for h in hid {
            h.ring.free(&mut self.dma);
            self.dma.free_page(h.buf);
        }
    }

    /// Detach device `d` entirely (unplugged): held keys and buttons are
    /// released into `out`.
    fn detach(&mut self, d: usize, out: &mut Vec<Input>) {
        for h in &mut self.devices[d].hid {
            match h.iface.protocol {
                1 => h.kbd.release_all(out),
                2 => h.mouse.release_all(out),
                _ => h.consumer.release_all(out),
            }
        }
        self.release_slot(d);
        self.devices.remove(d);
    }

    // ---- runtime ----

    /// Handle everything the controller reported: HID reports into `out`,
    /// hot plug, halted endpoints. Returns the events handled.
    pub fn service(&mut self, out: &mut Vec<Input>) -> usize {
        if self.broken || !self.running {
            return 0;
        }
        // Acknowledge the interrupt (IP is RW1C; MSI clears it anyway).
        let _ = self.rt_write(rt::ir(0) + rt::IMAN, rt::IMAN_IE | rt::IMAN_IP);
        if let Ok(s) = self.op_read(op::USBSTS) {
            let _ = self.op_write(op::USBSTS, s & (op::STS_EINT | op::STS_PCD));
            if s & (op::STS_HSE | op::STS_HCE) != 0 {
                self.broken = true;
                return 0;
            }
        }
        let mut handled = 0;
        while let Some(e) = self.next_event(true) {
            handled += 1;
            match e.kind() {
                trb::TRANSFER_EVENT => self.on_transfer(e, out),
                trb::PORT_STATUS_CHANGE => {
                    self.stats.port_changes += 1;
                    let p = (e.param >> 24) as u8;
                    if !self.dirty_ports.contains(&p) {
                        self.dirty_ports.push(p);
                    }
                }
                _ => self.stats.stray += 1,
            }
            if handled % 64 == 0 {
                let _ = self.update_dequeue();
            }
        }
        let _ = self.update_dequeue();
        // Port work issues commands, whose waits may defer more events:
        // those are handled on the next call.
        let ports = core::mem::take(&mut self.dirty_ports);
        for p in ports {
            self.port_changed(p, out);
        }
        handled
    }

    fn on_transfer(&mut self, e: Trb, out: &mut Vec<Input>) {
        let (slot, dci) = (trb::slot(e.control), trb::endpoint(e.control));
        let Some(d) = self.devices.iter().position(|x| x.info.slot == slot && slot != 0) else {
            self.stats.stray += 1;
            return;
        };
        let Some(h) = self.devices[d].hid.iter().position(|x| x.dci == dci) else {
            self.stats.stray += 1;
            return;
        };
        let code = trb::code(e.status);
        let ptr = e.param & !0xf;
        let ep = &mut self.devices[d].hid[h];
        // Completions arrive in order; anything older than this TRB is gone.
        let Some(pos) = ep.inflight.iter().position(|x| x.0 == ptr) else {
            self.stats.stray += 1;
            return;
        };
        let (_, off, len) = ep.inflight[pos];
        ep.inflight.drain(..=pos);
        if code == cc::SUCCESS || code == cc::SHORT_PACKET {
            ep.errors = 0;
            let n = len.saturating_sub(e.status & 0xff_ffff) as usize;
            let mut report = [0u8; 1 + crate::report::MAX_REPORT_BYTES];
            let n = n.min(report.len());
            if self.dma.read_bytes(ep.buf, off, &mut report[..n]) {
                match ep.iface.protocol {
                    1 => ep.kbd.report(&report[..n], out),
                    2 => ep.mouse.report(&report[..n], out),
                    _ => ep.consumer.report(&report[..n], out),
                }
                self.stats.reports += 1;
            }
            let _ = self.fill_transfers(d, h);
            return;
        }
        self.stats.transfer_errors += 1;
        ep.errors += 1;
        if ep.errors > MAX_EP_ERRORS {
            ep.dead = true;
            return;
        }
        if matches!(code, cc::STALL | cc::TRANSACTION | cc::BABBLE) {
            // Halted: reset it; queued TRBs are skipped by the new dequeue
            // pointer, so queue fresh ones.
            if self.recover_endpoint(d, dci).is_ok() {
                self.devices[d].hid[h].inflight.clear();
            }
        }
        let _ = self.fill_transfers(d, h);
    }

    fn port_changed(&mut self, p: u8, out: &mut Vec<Input>) {
        let Some(sc) = self.portsc(p) else { return };
        let have = self.devices.iter().position(|x| x.info.port == p);
        // Gone, or replaced (a new connection while one was recorded).
        if (sc & port::CCS == 0 || sc & port::CSC != 0)
            && let Some(d) = have
        {
            self.detach(d, out);
            self.stats.hotplug += 1;
        }
        let _ = self.clear_changes(p);
        if sc & port::CCS != 0 && self.devices.iter().all(|x| x.info.port != p) && self.attach_port(p) {
            self.stats.hotplug += 1;
        }
    }

    // ---- queries ----

    /// Controller facts.
    pub fn info(&self) -> &Info {
        &self.info
    }

    /// Devices seen on root ports (port order of discovery).
    pub fn devices(&self) -> impl Iterator<Item = &DeviceInfo> {
        self.devices.iter().map(|d| &d.info)
    }

    /// Index of the first device with a keyboard / mouse.
    pub fn find(&self, keyboard: bool) -> Option<usize> {
        self.devices.iter().position(|d| if keyboard { d.info.keyboards > 0 } else { d.info.mice > 0 })
    }

    /// Counters (ring wraps refreshed).
    pub fn stats(&self) -> Stats {
        let mut s = self.stats;
        if let Some(e) = &self.events {
            s.event_wraps = e.wraps;
        }
        if let Some(c) = &self.cmd {
            s.command_wraps = c.wraps;
        }
        s
    }

    /// Whether a command timed out or the controller signalled an error.
    pub fn broken(&self) -> bool {
        self.broken
    }

    /// The device memory.
    pub fn dma(&self) -> &D {
        &self.dma
    }

    /// Pages the driver holds: rings, contexts, buffers, scratchpads.
    pub fn pages(&self) -> usize {
        let mut n = self.scratch.len()
            + usize::from(self.scratch_array.is_some())
            + usize::from(self.dcbaa.is_some())
            + usize::from(self.cmd.is_some())
            + 2 * usize::from(self.events.is_some());
        for d in &self.devices {
            n += [d.input, d.output, d.data].iter().filter(|&&p| p != 0).count();
            n += usize::from(d.ep0.is_some());
            n += 2 * d.hid.len();
        }
        n
    }

    /// Slot state and USB address from device `d`'s output context (what
    /// the controller wrote back through the IOMMU).
    pub fn slot_state(&self, d: usize) -> Option<(u8, u8)> {
        let dev = self.devices.get(d)?;
        if dev.output == 0 {
            return None;
        }
        let dw3 = self.dma.read_u32(dev.output, 12)?;
        Some(((dw3 >> 27) as u8, dw3 as u8))
    }

    /// Endpoint state of HID endpoint `h` of device `d` (1 = running).
    pub fn endpoint_state(&self, d: usize, h: usize) -> Option<u8> {
        let dev = self.devices.get(d)?;
        let ep = dev.hid.get(h)?;
        let dw0 = self.dma.read_u32(dev.output, u64::from(ep.dci) * self.info.context_size)?;
        Some((dw0 & 7) as u8)
    }

    /// Stop the controller (RS = 0, HCRST so it forgets every pointer) and
    /// free every page. Returns the registers and DMA memory.
    pub fn shutdown(mut self) -> (R, D) {
        let halted = self.halt().is_ok();
        if halted && self.op_write(op::USBCMD, op::CMD_HCRST).is_ok() {
            self.delay_ms(1);
            let _ = self.wait_op(op::USBCMD, op::CMD_HCRST, 0, RESET_MS, "controller reset");
        }
        let _ = self.rt_write(rt::ir(0) + rt::IMAN, rt::IMAN_IP);
        // With the controller reset, the slots are gone: free directly.
        self.broken = true;
        for d in 0..self.devices.len() {
            self.release_slot(d);
        }
        self.devices.clear();
        if let Some(c) = self.cmd.take() {
            c.free(&mut self.dma);
        }
        if let Some(e) = self.events.take() {
            e.free(&mut self.dma);
        }
        for p in self.scratch.drain(..) {
            self.dma.free_page(p);
        }
        if let Some(a) = self.scratch_array.take() {
            self.dma.free_page(a);
        }
        if let Some(d) = self.dcbaa.take() {
            self.dma.free_page(d);
        }
        (self.regs, self.dma)
    }
}
