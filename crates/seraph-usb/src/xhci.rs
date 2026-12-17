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
//! addresses the device (slot context: root port, route string, speed and,
//! for a low/full-speed device behind a high-speed hub, its TT), fixes up
//! the default control endpoint's packet
//! size, reads its device, string and configuration descriptors, and
//! configures the HID boot keyboards and mice it finds: Configure Endpoint
//! (interrupt IN), SET_CONFIGURATION, SET_PROTOCOL, SET_IDLE(0) and
//! [`Config::transfers`] Normal TRBs (IOC | ISP) queued per endpoint.
//! Keyboards get boot protocol. A mouse whose report descriptor describes a
//! pointer report (relative X and Y) stays in report protocol and is
//! decoded through that layout (report ID, axis widths); any other mouse
//! gets boot protocol and the 3/4-byte boot layout. A
//! report-protocol HID interface (the extra interface of a keyboard with
//! media or assistant keys) is read once the device is configured: its
//! report descriptor is fetched and parsed ([`crate::report`]); only one
//! with Consumer page keys gets a second Configure Endpoint, SET_IDLE(0) and
//! transfers, anything else is released (the boot interfaces keep
//! working).
//!
//! USB 2.0 hubs (full or high speed) are enumerated: SET_CONFIGURATION, the
//! hub descriptor, Multi-TT through SET_INTERFACE when the hub offers it
//! (one TT if that stalls), one Configure Endpoint with the slot's hub
//! fields (Hub, Number of Ports, TTT, MTT) and the status-change endpoint;
//! then ports 1..=15 are powered (bPwrOn2PwrGood x 2 ms, at least 100 ms)
//! and scanned one at a time (debounce, PORT_RESET, the device's own
//! set-up). Devices are keyed by [`Topo`] (root port + route string, at
//! most 5 hub tiers); a low/full-speed device behind a high-speed hub gets
//! that hub's slot and port as its TT (and MTT when the hub runs one TT
//! per port), and a full-speed hub passes its own TT on. A SuperSpeed hub
//! is listed only (its USB2 half is enumerated on the companion port).
//! Other devices are listed and their slots released.
//!
//! Bulk-Only mass-storage disks (class 8, SCSI transparent, BOT) are set
//! up only when [`Config::storage`] asks for it: Configure Endpoint (bulk
//! IN + OUT), SET_CONFIGURATION, Get Max LUN, then on LUN 0 INQUIRY (a
//! direct-access device), TEST UNIT READY (retried with REQUEST SENSE while
//! the medium comes up) and READ CAPACITY(10), or (16) past 2^32 blocks.
//! [`Xhci::read_blocks`] reads them through a fixed set of
//! [`DISK_BUFFER_PAGES`] buffer pages (READ(10), READ(16) past 32-bit
//! LBAs; one chained TD per data stage). A stall in the data or status
//! stage clears the halt (Reset Endpoint + Set TR Dequeue on the
//! controller, CLEAR_FEATURE(ENDPOINT_HALT) on the device) and reads the
//! status; anything worse (a bad or mismatched CSW, a phase error, a
//! timeout, a stalled command block) gives the disk up: both endpoints
//! are stopped and nothing more is sent to it.
//!
//! The one write path is [`Xhci::write_blocks`] (WRITE(10), WRITE(16) past
//! 32-bit LBAs) and [`Xhci::sync_cache`] (SYNCHRONIZE CACHE). Both take a
//! [`WriteWindow`]: one disk id and the block extents writes may touch. A
//! write is refused (nothing sent) unless its whole range lies inside one
//! extent of the window *and* the window names this very disk; a disk that
//! was unplugged and plugged in again has a new id, so an old window never
//! reaches it. What goes into a window is the caller's policy (the kernel
//! builds it only for the verified boot disk's log record files).
//!
//! [`Xhci::service`] consumes the event ring: HID reports become
//! [`Input`]s (and the TRB is re-queued); root port status changes and
//! hub status-change reports attach or detach devices (hot plug; a hub
//! goes with everything behind it, deepest first, held keys released);
//! halted endpoints are reset and re-queued.
//!
//! Every wait is bounded by [`Platform::now_ns`]. A command that times out
//! marks the controller *broken*: nothing more is sent to it.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use crate::hid::{Consumer, Input, Keyboard, Mouse};
use crate::msc::{self, Inquiry, Sense, scsi};
use crate::ring::{EventRing, Producer};
use crate::spec::{
    BootInterface, BulkEndpoint, Configuration, DeviceDescriptor, InterfaceDescriptor, StorageInterface, Trb, cap, cc,
    ctx, ep_type, ext, hub, op, port, rt, speed, string_ascii, trb, usb,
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
/// SET_PROTOCOL wValue: boot protocol.
const PROTOCOL_BOOT: u16 = 0;
/// SET_PROTOCOL wValue: report protocol.
const PROTOCOL_REPORT: u16 = 1;
/// Events kept aside while waiting for a specific one.
const MAX_DEFERRED: usize = 1024;
/// Consecutive transfer errors before an endpoint is given up.
const MAX_EP_ERRORS: u32 = 8;
/// Bytes of a configuration descriptor read at most.
const MAX_CONFIG: u16 = 1024;
/// A hub's port power: at least this long, whatever bPwrOn2PwrGood says
/// (Linux waits 100 ms too).
const HUB_POWER_MIN_MS: u64 = 100;
/// Connection debounce before a hub port is reset (USB 2.0 TATTDB).
const HUB_DEBOUNCE_MS: u64 = 100;
/// A hub port reset.
const HUB_RESET_MS: u64 = 500;
/// Between GET_STATUS polls of a resetting hub port.
const HUB_POLL_MS: u64 = 10;
/// Bytes of a hub descriptor read at most (255 ports).
const MAX_HUB_DESC: u16 = 71;
/// A Command Block Wrapper on bulk OUT.
const CBW_MS: u64 = 1000;
/// A data or status stage of a disk command.
const BOT_MS: u64 = 5000;
/// TEST UNIT READY attempts while a disk's medium comes up.
const READY_TRIES: u32 = 10;
/// Between them.
const READY_WAIT_MS: u64 = 100;
/// Where the CSW lands in a disk's command page (the CBW is at 0).
const CSW_AT: u64 = 512;
/// Data buffer pages per disk: the largest data stage (64 KiB).
pub const DISK_BUFFER_PAGES: usize = 16;

/// Driver options.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Device slots enabled at most.
    pub max_slots: u8,
    /// Normal TRBs kept queued per HID endpoint.
    pub transfers: usize,
    /// Interrupt moderation interval (250 ns units).
    pub imod: u16,
    /// Set up Bulk-Only mass-storage disks for reading (off: they are
    /// listed and their slots released, like any other unused device).
    pub storage: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self { max_slots: 32, transfers: 4, imod: 4000, storage: false }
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

    /// Where root port `p` is as Linux numbers it: on the controller's
    /// USB3 root hub (else its USB2 one), and its port number there
    /// (1-based, counting only that root hub's ports in xHCI port order).
    /// `None`: no Supported Protocol names the port.
    pub fn linux_port(&self, p: u8) -> Option<(bool, u8)> {
        let usb3 = self.protocol_of(p)?.major >= 3;
        let before = (1..p).filter(|&q| self.protocol_of(q).is_some_and(|pr| (pr.major >= 3) == usb3)).count();
        Some((usb3, before as u8 + 1))
    }

    /// Root ports of the USB3 (else USB2) root hub.
    pub fn root_hub_ports(&self, usb3: bool) -> u8 {
        (1..=self.max_ports).filter(|&q| self.protocol_of(q).is_some_and(|pr| (pr.major >= 3) == usb3)).count() as u8
    }

    /// Whether the USB3 root hub runs SuperSpeedPlus (a USB 3.1+ protocol).
    pub fn super_plus(&self) -> bool {
        self.protocols.iter().any(|p| p.major >= 3 && p.minor >= 0x10)
    }

    /// Protocol of root port `port`.
    pub fn protocol_of(&self, port: u8) -> Option<&Protocol> {
        self.protocols
            .iter()
            .find(|p| port >= p.first_port && u16::from(port) < u16::from(p.first_port) + u16::from(p.count))
    }
}

/// Where a device sits: its root port and the route string of hub ports
/// below it (xHCI slot context; 4 bits per tier, tier 1 in bits 3:0).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Topo {
    /// Root port (1-based).
    pub root: u8,
    /// Route string.
    pub route: u32,
    /// Hubs between the root port and the device (0..=5).
    pub depth: u8,
}

impl Topo {
    /// A device on root port `port`.
    pub const fn root(port: u8) -> Self {
        Self { root: port, route: 0, depth: 0 }
    }

    /// The device on port `port` of the hub at `self`, if a route string
    /// can name it (ports 1..=15, at most 5 tiers).
    pub fn child(self, port: u8) -> Option<Self> {
        if self.depth >= hub::MAX_DEPTH || port == 0 || port > hub::MAX_ROUTED_PORTS {
            return None;
        }
        Some(Self {
            root: self.root,
            route: self.route | (u32::from(port) << (4 * u32::from(self.depth))),
            depth: self.depth + 1,
        })
    }

    /// The hub port the device is on (0 on a root port).
    pub fn hub_port(self) -> u8 {
        if self.depth == 0 { 0 } else { ((self.route >> (4 * u32::from(self.depth - 1))) & 0xf) as u8 }
    }

    /// The hub the device is behind.
    pub fn parent(self) -> Option<Self> {
        (self.depth > 0).then(|| Self {
            root: self.root,
            route: self.route & mask(self.depth - 1),
            depth: self.depth - 1,
        })
    }

    /// Whether the device is behind the hub at `hub` (at any depth).
    pub fn within(self, hub: Topo) -> bool {
        self.root == hub.root && self.depth > hub.depth && self.route & mask(hub.depth) == hub.route
    }
}

/// The route-string bits of the first `depth` tiers.
fn mask(depth: u8) -> u32 {
    (1u32 << (4 * u32::from(depth.min(hub::MAX_DEPTH)))) - 1
}

impl core::fmt::Display for Topo {
    /// `root.port.port...`, as QEMU and Linux name USB ports.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.root)?;
        for i in 0..u32::from(self.depth) {
            write!(f, ".{}", (self.route >> (4 * i)) & 0xf)?;
        }
        Ok(())
    }
}

/// The transaction translator of a low- or full-speed device behind a
/// high-speed hub.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tt {
    /// Slot of the high-speed hub whose TT serves the device.
    pub hub_slot: u8,
    /// That hub's port the device (or its full-speed hub) is on.
    pub port: u8,
    /// The hub runs one TT per port (Multi-TT).
    pub multi: bool,
}

/// A device seen on a root port or behind a hub.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Root port (1-based).
    pub port: u8,
    /// Route string below the root port (0 on a root port).
    pub route: u32,
    /// Hubs between the root port and the device.
    pub depth: u8,
    /// Its transaction translator (low/full speed behind a high-speed hub).
    pub tt: Option<Tt>,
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
    /// Of those, mice read through their report descriptor (report
    /// protocol); the rest send boot reports.
    pub report_mice: u8,
    /// Report-protocol interfaces read for Consumer page keys.
    pub consumer: u8,
    /// A hub.
    pub hub: bool,
    /// A hub's bNbrPorts.
    pub hub_total_ports: u8,
    /// A hub's ports in use (1..=15; 0: not enumerated).
    pub hub_ports: u8,
    /// A high-speed hub running Multi-TT.
    pub multi_tt: bool,
    /// A mass-storage disk set up for reading.
    pub disk: Option<DiskInfo>,
    /// Why enumeration stopped (or a disk was given up), if it did.
    pub error: Option<UsbError>,
    /// Device number on its bus, as Linux assigns `devnum`: the root hub
    /// is 1, devices get 2..=127 next-fit, never one in use on the bus
    /// (0: none was free).
    pub devnum: u8,
    /// What its descriptors say, for `/sys/bus/usb/devices` (all zero
    /// until the device descriptor was read).
    pub listing: Listing,
}

/// A device's descriptors as Linux's sysfs shows them. The serial number
/// is never read (it identifies the device, and so the machine).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    /// The device descriptor was read (else nothing below is known, and
    /// Linux would not list the device).
    pub described: bool,
    /// bcdUSB.
    pub usb: u16,
    /// bDeviceClass (0: per interface).
    pub class: u8,
    /// bDeviceSubClass.
    pub subclass: u8,
    /// bDeviceProtocol.
    pub protocol: u8,
    /// bMaxPacketSize0 as the descriptor gives it.
    pub max_packet0: u8,
    /// bcdDevice.
    pub release: u16,
    /// bNumConfigurations.
    pub configurations: u8,
    /// The first configuration's bConfigurationValue (0: not read).
    pub config: u8,
    /// Its bmAttributes.
    pub attributes: u8,
    /// Its bMaxPower (2 mA units, 8 mA at SuperSpeed).
    pub max_power: u8,
    /// Its interfaces (alternate setting 0).
    pub interfaces: Vec<InterfaceDescriptor>,
    /// Manufacturer string, if the device has one.
    pub manufacturer: Option<String>,
}

/// A Bulk-Only SCSI disk (LUN 0) ready for [`Xhci::read_blocks`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskInfo {
    /// Driver-assigned, never reused on this controller: a stick pulled
    /// and plugged in again is a new disk.
    pub id: u32,
    /// Highest LUN (Get Max LUN; only LUN 0 is used).
    pub max_lun: u8,
    /// INQUIRY data.
    pub inquiry: Inquiry,
    /// Bytes per block.
    pub block_size: u32,
    /// Blocks.
    pub blocks: u64,
}

impl DiskInfo {
    /// Bytes.
    pub fn bytes(&self) -> u64 {
        self.blocks.saturating_mul(u64::from(self.block_size))
    }

    /// `vendor product revision`, trailing spaces trimmed.
    pub fn model(&self) -> String {
        let t = |b: &[u8]| String::from(core::str::from_utf8(b).unwrap_or("?").trim_end());
        let mut s = t(&self.inquiry.vendor);
        for part in [t(&self.inquiry.product), t(&self.inquiry.revision)] {
            if !part.is_empty() {
                if !s.is_empty() {
                    s.push(' ');
                }
                s.push_str(&part);
            }
        }
        s
    }
}

impl DeviceInfo {
    /// Where it sits.
    pub fn topo(&self) -> Topo {
        Topo { root: self.port, route: self.route, depth: self.depth }
    }

    /// What it is, for the log.
    pub fn kind(&self) -> &'static str {
        match (self.keyboards > 0, self.mice > 0) {
            (true, true) => "keyboard + mouse",
            (true, false) => "keyboard",
            (false, true) => "mouse",
            _ if self.hub && self.hub_ports > 0 => "hub",
            _ if self.hub && speed::is_super(self.speed) => "USB3 hub (listed only)",
            _ if self.hub => "hub (not enumerated)",
            _ if self.consumer > 0 => "consumer keys",
            _ if self.disk.is_some() => "disk",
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
    /// Hubs enumerated (ports powered and scanned).
    pub hubs: u64,
    /// Hub status-change reports handled.
    pub hub_changes: u64,
    /// Over-current changes reported by hubs (logged only).
    pub over_current: u64,
    /// Disk commands completed (any status).
    pub disk_commands: u64,
    /// Blocks read from disks.
    pub blocks_read: u64,
    /// Blocks written to disks (inside a [`WriteWindow`]).
    pub blocks_written: u64,
    /// Writes refused before anything was sent (outside the window).
    pub writes_refused: u64,
    /// Disk stalls cleared.
    pub disk_stalls: u64,
    /// Disks given up (protocol errors, timeouts).
    pub disks_failed: u64,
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

/// A bulk endpoint in use.
#[derive(Debug)]
struct Bulk {
    ep: BulkEndpoint,
    dci: u8,
    ring: Producer,
}

/// A Bulk-Only disk: its endpoints, a command page (CBW at 0, CSW at
/// [`CSW_AT`]) and its data buffer pages.
#[derive(Debug)]
struct Msc {
    bulk_in: Bulk,
    bulk_out: Bulk,
    cmd: u64,
    buf: Vec<u64>,
    tag: u32,
    dead: bool,
}

/// A data stage of a disk command (bytes in the buffer pages from 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    None,
    In(u32),
    /// Host to device: the buffer pages hold the bytes.
    Out(u32),
}

/// Where writes to one disk may go: its id and sorted, disjoint block
/// extents `(first LBA, blocks)`. The only way to write a disk
/// ([`Xhci::write_blocks`]); a range that leaves the extent it starts in is
/// refused whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteWindow {
    disk: u32,
    extents: Vec<(u64, u64)>,
}

impl WriteWindow {
    /// A window on disk `disk` over `extents`. Refused (`None`) when there
    /// are none, one is empty or wraps, or two overlap; adjacent extents are
    /// kept apart (a write never spans two).
    pub fn new(disk: u32, mut extents: Vec<(u64, u64)>) -> Option<Self> {
        if extents.is_empty() || extents.iter().any(|&(a, n)| n == 0 || a.checked_add(n).is_none()) {
            return None;
        }
        extents.sort_unstable();
        if extents.windows(2).any(|w| w[0].0 + w[0].1 > w[1].0) {
            return None;
        }
        Some(Self { disk, extents })
    }

    /// The disk.
    pub fn disk(&self) -> u32 {
        self.disk
    }

    /// The extents, sorted.
    pub fn extents(&self) -> &[(u64, u64)] {
        &self.extents
    }

    /// Blocks writable in all.
    pub fn blocks(&self) -> u64 {
        self.extents.iter().map(|e| e.1).sum()
    }

    /// Whether blocks `lba..lba + count` (count > 0) lie inside one extent.
    pub fn allows(&self, lba: u64, count: u64) -> bool {
        let Some(end) = lba.checked_add(count) else { return false };
        count > 0 && self.extents.iter().any(|&(a, n)| lba >= a && end <= a + n)
    }
}

/// A command the disk completed: data bytes moved, residue, status.
#[derive(Clone, Copy, Debug)]
struct Done {
    moved: u32,
    residue: u32,
    passed: bool,
}

/// An endpoint for Configure Endpoint.
#[derive(Clone, Copy, Debug)]
struct EpCfg {
    dci: u8,
    kind: u32,
    max_packet: u16,
    burst: u8,
    interval: u8,
    ring: u64,
    avg_trb: u16,
}

/// A device on a root port or behind a hub.
#[derive(Debug, Default)]
struct Dev {
    info: DeviceInfo,
    /// Its slot context as last given to the controller.
    slot_ctx: ctx::Slot,
    input: u64,
    output: u64,
    data: u64,
    ep0: Option<Producer>,
    hid: Vec<HidEp>,
    /// A hub's status-change endpoint (one transfer queued at a time).
    hub_ep: Option<HidEp>,
    /// A mass-storage disk.
    msc: Option<Msc>,
}

impl Dev {
    fn new(info: DeviceInfo) -> Self {
        Self { info, ..Default::default() }
    }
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
    /// Hub ports with a reported change: (hub, port; 0 = the hub itself).
    dirty_hubs: Vec<(Topo, u8)>,
    /// Hubs whose status-change endpoint needs its transfer queued again.
    rearm: Vec<Topo>,
    stats: Stats,
    running: bool,
    broken: bool,
    /// The next [`DiskInfo::id`].
    next_disk: u32,
    /// The last `devnum` given on the USB2 / USB3 bus.
    devnums: [u8; 2],
    /// Bumped whenever a device record is added, set up or removed.
    generation: u64,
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
            dirty_hubs: Vec::new(),
            rearm: Vec::new(),
            stats: Stats::default(),
            running: false,
            broken: false,
            next_disk: 1,
            devnums: [1, 1],
            generation: 0,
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
            dev.hid.iter().chain(dev.hub_ep.as_ref()).find(|h| h.dci == dci).map(|h| h.ring.dequeue_pointer()).or_else(
                || {
                    let m = dev.msc.as_ref()?;
                    [&m.bulk_in, &m.bulk_out].into_iter().find(|b| b.dci == dci).map(|b| b.ring.dequeue_pointer())
                },
            )
        }
        .ok_or(UsbError::NoDevice)?;
        self.command(Trb { param: deq, status: 0, control: ctl(trb::SET_TR_DEQUEUE) }, "set dequeue pointer")?;
        self.stats.endpoint_resets += 1;
        Ok(())
    }

    /// GET_DESCRIPTOR into the device's data page.
    fn get_descriptor(&mut self, d: usize, kind: u8, index: u8, lang: u16, len: u16) -> Result<Vec<u8>, UsbError> {
        let setup = usb::setup(0x80, usb::GET_DESCRIPTOR, (u16::from(kind) << 8) | u16::from(index), lang, len);
        self.control_in(d, setup)
    }

    /// A control transfer with an IN data stage (the setup packet's
    /// wLength, at most a page) into the device's data page.
    fn control_in(&mut self, d: usize, setup: u64) -> Result<Vec<u8>, UsbError> {
        let len = ((setup >> 48) as u16).min(PAGE as u16);
        let page = self.devices[d].data;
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

    /// Enumerate every connected root port without a device yet (and,
    /// through each hub found, what is behind it). Returns the devices
    /// recorded, hubs and devices behind them included.
    pub fn enumerate(&mut self) -> usize {
        let before = self.devices.len();
        for p in 1..=self.info.max_ports {
            self.attach_port(p);
        }
        self.devices.len().saturating_sub(before)
    }

    /// Index of the device at `t`.
    fn dev_at(&self, t: Topo) -> Option<usize> {
        self.devices.iter().position(|d| d.info.topo() == t)
    }

    /// Attach whatever is on root port `p`.
    fn attach_port(&mut self, p: u8) -> bool {
        if self.broken || self.dev_at(Topo::root(p)).is_some() {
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
                self.record(info);
                return true;
            }
        };
        info.speed = port::speed(sc);
        let d = self.record(info);
        self.bring_up_device(d);
        true
    }

    /// Add a device record (its `devnum` given here, as Linux numbers a
    /// device before it addresses it); returns its index.
    fn record(&mut self, mut info: DeviceInfo) -> usize {
        info.devnum = self.next_devnum(info.port);
        if info.devnum != 0 {
            self.devnums[self.bus_of(info.port)] = info.devnum;
        }
        self.devices.push(Dev::new(info));
        self.generation += 1;
        self.devices.len() - 1
    }

    /// Which of the controller's two buses root port `p` is on (0 USB2,
    /// 1 USB3), as Linux registers a USB2 and a USB3 root hub per xHCI.
    fn bus_of(&self, p: u8) -> usize {
        usize::from(self.info.protocol_of(p).is_some_and(|pr| pr.major >= 3))
    }

    /// The next free `devnum` on root port `p`'s bus (next-fit over
    /// 2..=127, Linux's order; 0 when all are taken).
    fn next_devnum(&self, p: u8) -> u8 {
        let bus = self.bus_of(p);
        let mut n = self.devnums[bus];
        for _ in 2..=127u8 {
            n = if n >= 127 { 2 } else { n + 1 };
            if !self.devices.iter().any(|d| d.info.devnum == n && self.bus_of(d.info.port) == bus) {
                return n;
            }
        }
        0
    }

    /// Set up a freshly reset device record `d` (root port or hub port):
    /// on failure, or when nothing on it is used, its slot is released
    /// and the record stays for the listing.
    fn bring_up_device(&mut self, d: usize) {
        self.set_up(d);
        self.generation += 1;
    }

    /// [`Self::bring_up_device`]'s work.
    fn set_up(&mut self, d: usize) {
        if let Err(e) = self.setup_device(d) {
            // A hub that failed after its scan began: what was attached
            // behind it goes first (nothing can be held yet).
            let at = self.devices[d].info.topo();
            let behind: Vec<Topo> = self.devices.iter().map(|x| x.info.topo()).filter(|x| x.within(at)).collect();
            let mut none = Vec::new();
            for x in behind.iter().rev() {
                self.detach_tree(*x, &mut none);
            }
            let Some(d) = self.dev_at(at) else { return };
            self.devices[d].info.error = Some(e);
            self.release_slot(d);
        } else if self.devices[d].hid.is_empty() && self.devices[d].hub_ep.is_none() && self.devices[d].msc.is_none() {
            // Nothing this driver uses: give the slot back.
            self.release_slot(d);
        }
    }

    /// Enable a slot, address the device, read its descriptors and set up
    /// its HID boot interfaces.
    fn setup_device(&mut self, d: usize) -> Result<(), UsbError> {
        let (topo, spd, tt) = (self.devices[d].info.topo(), self.devices[d].info.speed, self.devices[d].info.tt);
        let slot_type = self.info.protocol_of(topo.root).map_or(0, |pr| pr.slot_type);
        let ev = self
            .command(
                Trb { control: trb::with_kind(trb::ENABLE_SLOT) | (u32::from(slot_type) << 16), ..Default::default() },
                "enable slot",
            )
            .map_err(|e| if e == UsbError::Command(cc::NO_SLOTS) { UsbError::Exhausted } else { e })?;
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

        // Address Device: slot context (route string, TT) + EP0.
        let slot_ctx = ctx::Slot {
            route: topo.route,
            speed: spd,
            mtt: tt.is_some_and(|t| t.multi),
            entries: 1,
            root_port: topo.root,
            tt_slot: tt.map_or(0, |t| t.hub_slot),
            tt_port: tt.map_or(0, |t| t.port),
            ..Default::default()
        };
        self.devices[d].slot_ctx = slot_ctx;
        let mut mp0 = speed::ep0_packet(spd);
        self.write_ctx(input, 0, &[0, 0b11])?;
        self.write_ctx(input, 1, &slot_ctx.dwords())?;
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
            info.listing = Listing {
                described: true,
                usb: desc.usb,
                class: desc.class,
                subclass: desc.subclass,
                protocol: desc.protocol,
                max_packet0: desc.max_packet0,
                release: desc.release,
                configurations: desc.configurations,
                ..Default::default()
            };
        }
        let [manufacturer, product] = self.strings(d, [desc.manufacturer_string, desc.product_string]);
        self.devices[d].info.name = product;
        self.devices[d].info.listing.manufacturer = manufacturer;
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
        {
            let info = &mut self.devices[d].info;
            if info.class == 0 {
                info.class = config.first_class;
            }
            info.listing.config = config.value;
            info.listing.attributes = config.attributes;
            info.listing.max_power = config.max_power;
            info.listing.interfaces = config.listed.clone();
        }
        if self.devices[d].info.hub {
            // A SuperSpeed hub is listed only: its USB2 half (on the
            // companion USB2 root port) is the one enumerated.
            if speed::is_super(spd) {
                return Ok(());
            }
            return self.configure_hub(d, &desc, &config);
        }
        if config.boot.is_empty() && config.report.is_empty() {
            if self.cfg.storage
                && let Some(st) = config.storage
            {
                return self.configure_storage(d, &config, st);
            }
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

    /// The Configure Endpoint entry of an interrupt-IN endpoint.
    fn interrupt_cfg(spd: u8, h: &HidEp) -> EpCfg {
        EpCfg {
            dci: h.dci,
            kind: ep_type::INTERRUPT_IN,
            max_packet: h.iface.max_packet,
            burst: if speed::is_super(spd) { h.iface.burst } else { 0 },
            interval: ctx::interval(spd, h.iface.interval),
            ring: h.ring.base(),
            avg_trb: h.iface.max_packet,
        }
    }

    /// The Configure Endpoint entry of a bulk endpoint (xHCI's suggested
    /// average TRB length for bulk: 3 KiB).
    fn bulk_cfg(spd: u8, b: &Bulk) -> EpCfg {
        EpCfg {
            dci: b.dci,
            kind: if b.ep.address & 0x80 != 0 { ep_type::BULK_IN } else { ep_type::BULK_OUT },
            max_packet: b.ep.max_packet,
            burst: if speed::is_super(spd) { b.ep.burst } else { 0 },
            interval: 0,
            ring: b.ring.base(),
            avg_trb: 3072,
        }
    }

    /// Configure Endpoint adding device `d`'s HID endpoints from index
    /// `from` on (the slot context names every one it has).
    fn add_endpoints(&mut self, d: usize, from: usize) -> Result<(), UsbError> {
        let spd = self.devices[d].info.speed;
        let eps: Vec<EpCfg> = self.devices[d].hid[from..].iter().map(|h| Self::interrupt_cfg(spd, h)).collect();
        self.configure_endpoints(d, &eps)
    }

    /// Configure Endpoint with the slot context (A0: context entries, the
    /// hub fields) and the endpoints `eps`.
    fn configure_endpoints(&mut self, d: usize, eps: &[EpCfg]) -> Result<(), UsbError> {
        let (slot, input) = (self.devices[d].info.slot, self.devices[d].input);
        let dev = &self.devices[d];
        let bulk = dev.msc.as_ref().map_or(0, |m| m.bulk_in.dci.max(m.bulk_out.dci));
        let max_dci = dev.hid.iter().chain(dev.hub_ep.as_ref()).map(|h| h.dci).max().unwrap_or(1).max(bulk);
        let mut slot_ctx = dev.slot_ctx;
        slot_ctx.entries = max_dci;
        let add = eps.iter().fold(1u32, |a, e| a | (1 << e.dci));
        self.zero_page(input)?;
        self.write_ctx(input, 0, &[0, add])?;
        self.write_ctx(input, 1, &slot_ctx.dwords())?;
        for c in eps {
            let e = ctx::endpoint(c.kind, c.max_packet, c.burst, c.interval, c.ring, c.avg_trb);
            self.write_ctx(input, 1 + u64::from(c.dci), &e)?;
        }
        self.command(
            Trb { param: input, status: 0, control: trb::with_kind(trb::CONFIGURE_ENDPOINT) | (u32::from(slot) << 24) },
            "configure endpoint",
        )?;
        self.devices[d].slot_ctx = slot_ctx;
        Ok(())
    }

    /// String descriptors `indices` (0: none) in the device's first
    /// language; the language list is read once, and only if one is named.
    fn strings<const N: usize>(&mut self, d: usize, indices: [u8; N]) -> [Option<String>; N] {
        let mut out = [const { None }; N];
        if indices.iter().all(|&i| i == 0) {
            return out;
        }
        let Ok(langs) = self.get_descriptor(d, usb::STRING, 0, 0, 4) else { return out };
        let lang = if langs.len() >= 4 { u16::from_le_bytes([langs[2], langs[3]]) } else { 0x0409 };
        for (o, &index) in out.iter_mut().zip(&indices) {
            if index != 0 {
                *o = self.get_descriptor(d, usb::STRING, index, lang, 255).ok().and_then(|s| string_ascii(&s, 40));
            }
        }
        out
    }

    /// Configure Endpoint for the boot interfaces, SET_CONFIGURATION,
    /// boot protocol (report protocol for a mouse whose report descriptor
    /// describes a pointer report), idle 0; then the report-protocol interfaces whose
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
            // A mouse is read through its report descriptor when it has a
            // pointer report (report protocol, as Linux reads it): many
            // gaming and wireless mice keep sending report-protocol reports
            // (a leading report ID, 12/16-bit axes) after SET_PROTOCOL(boot).
            // Without a usable descriptor, the boot layout.
            let mut protocol = PROTOCOL_BOOT;
            if b.protocol == 2 && b.report_len > 0 {
                match self.report_descriptor(d, b.interface, b.report_len) {
                    Ok(desc) => {
                        if let Ok(map) = crate::report::parse_mouse(&desc)
                            && let Some(h) = self.devices[d].hid.iter_mut().find(|h| h.iface.interface == b.interface)
                        {
                            h.mouse = Mouse::with_map(map);
                            protocol = PROTOCOL_REPORT;
                        }
                    }
                    Err(e) if self.broken => return Err(e),
                    Err(_) => {}
                }
            }
            // The protocol (optional for devices that only speak boot) and
            // no idle repeats; both may stall, which changes nothing.
            let _ = self.control(d, usb::setup(0x21, usb::SET_PROTOCOL, protocol, iface, 0), None);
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
            if proto == 2 && self.devices[d].hid[h].mouse.report_protocol() {
                self.devices[d].info.report_mice += 1;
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

    // ---- mass storage (Bulk-Only Transport, read-only) ----

    /// Set up Bulk-Only disk `d` on interface `st`: endpoints, command page
    /// and data buffers (all recorded at once, so a failure frees them with
    /// the slot), Configure Endpoint, SET_CONFIGURATION, Get Max LUN, then
    /// LUN 0's INQUIRY, readiness and capacity.
    fn configure_storage(&mut self, d: usize, config: &Configuration, st: StorageInterface) -> Result<(), UsbError> {
        let bulk_in = Bulk { ep: st.bulk_in, dci: ctx::dci(st.bulk_in.address), ring: Producer::new(&mut self.dma)? };
        let bulk_out = match Producer::new(&mut self.dma) {
            Ok(ring) => Bulk { ep: st.bulk_out, dci: ctx::dci(st.bulk_out.address), ring },
            Err(e) => {
                bulk_in.ring.free(&mut self.dma);
                return Err(e);
            }
        };
        let Some(cmd) = self.dma.alloc_page() else {
            bulk_in.ring.free(&mut self.dma);
            bulk_out.ring.free(&mut self.dma);
            return Err(UsbError::Dma);
        };
        self.devices[d].msc = Some(Msc { bulk_in, bulk_out, cmd, buf: Vec::new(), tag: 0, dead: false });
        for _ in 0..DISK_BUFFER_PAGES {
            let page = self.dma.alloc_page().ok_or(UsbError::Dma)?;
            if let Some(m) = self.devices[d].msc.as_mut() {
                m.buf.push(page);
            }
        }
        let spd = self.devices[d].info.speed;
        let eps: Vec<EpCfg> = {
            let m = self.devices[d].msc.as_ref().ok_or(UsbError::NoDevice)?;
            alloc::vec![Self::bulk_cfg(spd, &m.bulk_in), Self::bulk_cfg(spd, &m.bulk_out)]
        };
        self.configure_endpoints(d, &eps)?;
        self.control(d, usb::setup(0x00, usb::SET_CONFIGURATION, u16::from(config.value), 0, 0), None)?;
        // Get Max LUN: a stall means one LUN (BOT 3.2).
        let max_lun = match self.control_in(d, usb::setup(0xa1, msc::GET_MAX_LUN, 0, u16::from(st.interface), 1)) {
            Ok(b) => b.first().copied().filter(|&l| l <= 15).unwrap_or(0),
            Err(e) if self.broken => return Err(e),
            Err(_) => 0,
        };

        let inquiry = {
            let done = self.bot(d, &scsi::inquiry(), Stage::In(u32::from(scsi::INQUIRY_LEN)))?;
            let b = self.buffer(d, done.moved as usize)?;
            if !done.passed {
                return Err(UsbError::Storage("INQUIRY failed"));
            }
            msc::parse_inquiry(&b).ok_or(UsbError::Storage("INQUIRY data"))?
        };
        if inquiry.device_type != 0 {
            return Err(UsbError::NotSupported("not a direct-access block device"));
        }
        let mut ready = false;
        let mut sense = Sense::default();
        for i in 0..READY_TRIES {
            if self.bot(d, &scsi::test_unit_ready(), Stage::None)?.passed {
                ready = true;
                break;
            }
            sense = self.sense(d)?;
            if i + 1 < READY_TRIES && sense.key != Sense::UNIT_ATTENTION {
                self.delay_ms(READY_WAIT_MS);
            }
        }
        if !ready {
            return Err(UsbError::Scsi(sense));
        }
        let (last, block_size) = self.capacity(d)?;
        if !msc::block_size_ok(block_size) || last == u64::MAX {
            return Err(UsbError::Storage("capacity"));
        }
        let id = self.next_disk;
        self.next_disk = self.next_disk.wrapping_add(1).max(1);
        self.devices[d].info.disk = Some(DiskInfo { id, max_lun, inquiry, block_size, blocks: last + 1 });
        Ok(())
    }

    /// READ CAPACITY(10), then (16) when the disk has 2^32 blocks or more:
    /// (last LBA, block size).
    fn capacity(&mut self, d: usize) -> Result<(u64, u32), UsbError> {
        let done = self.bot(d, &scsi::read_capacity_10(), Stage::In(8))?;
        let b = self.buffer(d, done.moved as usize)?;
        if !done.passed {
            return Err(UsbError::Scsi(self.sense(d)?));
        }
        let (last, bs) = msc::parse_capacity_10(&b).ok_or(UsbError::Storage("READ CAPACITY data"))?;
        if last != u64::from(u32::MAX) {
            return Ok((last, bs));
        }
        let done = self.bot(d, &scsi::read_capacity_16(), Stage::In(u32::from(scsi::CAPACITY_16_LEN)))?;
        let b = self.buffer(d, done.moved as usize)?;
        if !done.passed {
            return Err(UsbError::Scsi(self.sense(d)?));
        }
        msc::parse_capacity_16(&b).ok_or(UsbError::Storage("READ CAPACITY(16) data"))
    }

    /// REQUEST SENSE.
    fn sense(&mut self, d: usize) -> Result<Sense, UsbError> {
        let done = self.bot(d, &scsi::request_sense(), Stage::In(u32::from(scsi::SENSE_LEN)))?;
        let b = self.buffer(d, done.moved as usize)?;
        Ok(msc::parse_sense(&b).filter(|_| done.passed).unwrap_or_default())
    }

    /// The first `n` bytes of disk `d`'s data buffers.
    fn buffer(&self, d: usize, n: usize) -> Result<Vec<u8>, UsbError> {
        let m = self.devices[d].msc.as_ref().ok_or(UsbError::NoDevice)?;
        let mut out = alloc::vec![0u8; n];
        for (chunk, page) in out.chunks_mut(PAGE as usize).zip(&m.buf) {
            if !self.dma.read_bytes(*page, 0, chunk) {
                return Err(UsbError::Dma);
            }
        }
        Ok(out)
    }

    /// One Bulk-Only command: CBW, the data stage into the buffer pages,
    /// CSW. A stalled data or status stage is cleared and the status read
    /// (once more for the status); a bad, mismatched or phase-error CSW, a
    /// residue past the data stage, a stalled CBW or any other transfer
    /// failure gives the disk up.
    fn bot(&mut self, d: usize, cdb: &[u8], stage: Stage) -> Result<Done, UsbError> {
        let r = self.bot_once(d, cdb, stage);
        match r {
            Ok(done) => {
                self.stats.disk_commands += 1;
                Ok(done)
            }
            Err(e) => {
                if !matches!(e, UsbError::NoDevice) {
                    self.fail_disk(d, e);
                }
                Err(e)
            }
        }
    }

    fn bot_once(&mut self, d: usize, cdb: &[u8], stage: Stage) -> Result<Done, UsbError> {
        if self.broken {
            return Err(UsbError::HostError);
        }
        let m = self.devices.get_mut(d).and_then(|x| x.msc.as_mut()).ok_or(UsbError::NoDevice)?;
        if m.dead {
            return Err(UsbError::Storage("disk given up"));
        }
        let (len, inbound) = match stage {
            Stage::None => (0, true),
            Stage::In(n) => (n, true),
            Stage::Out(n) => (n, false),
        };
        if u64::from(len) > m.buf.len() as u64 * PAGE {
            return Err(UsbError::OutOfRange);
        }
        m.tag = m.tag.wrapping_add(1);
        let (tag, cmd) = (m.tag, m.cmd);
        let cbw = msc::cbw(tag, len, inbound, 0, cdb);
        if !self.dma.write_bytes(cmd, 0, &cbw) {
            return Err(UsbError::Dma);
        }
        let n = self.bulk(d, false, &[(cmd, msc::CBW_LEN as u32)], CBW_MS)?;
        if n != msc::CBW_LEN as u32 {
            return Err(UsbError::Storage("short CBW"));
        }
        let mut moved = 0;
        if len > 0 {
            let segs: Vec<(u64, u32)> = {
                let m = self.devices[d].msc.as_ref().ok_or(UsbError::NoDevice)?;
                let mut left = len;
                m.buf
                    .iter()
                    .map_while(|&p| {
                        let n = left.min(PAGE as u32);
                        left -= n;
                        (n > 0).then_some((p, n))
                    })
                    .collect()
            };
            match self.bulk(d, inbound, &segs, BOT_MS) {
                Ok(n) => moved = n,
                Err(UsbError::Transfer(cc::STALL)) => self.clear_halt(d, inbound)?,
                Err(e) => return Err(e),
            }
        }
        let mut got = None;
        for attempt in 0..2 {
            match self.bulk(d, true, &[(cmd + CSW_AT, msc::CSW_LEN as u32)], BOT_MS) {
                Ok(n) => {
                    got = Some(n);
                    break;
                }
                Err(UsbError::Transfer(cc::STALL)) if attempt == 0 => self.clear_halt(d, true)?,
                Err(e) => return Err(e),
            }
        }
        let n = got.ok_or(UsbError::Storage("no CSW"))? as usize;
        let mut raw = [0u8; msc::CSW_LEN];
        if !self.dma.read_bytes(cmd, CSW_AT, &mut raw[..n.min(msc::CSW_LEN)]) {
            return Err(UsbError::Dma);
        }
        let csw = msc::parse_csw(&raw[..n.min(msc::CSW_LEN)])
            .filter(|c| n == msc::CSW_LEN && c.tag == tag)
            .ok_or(UsbError::Storage("bad CSW"))?;
        if csw.status == msc::Status::Phase {
            return Err(UsbError::Storage("phase error"));
        }
        if csw.residue > len {
            return Err(UsbError::Storage("residue past the data stage"));
        }
        Ok(Done { moved, residue: csw.residue, passed: csw.status == msc::Status::Passed })
    }

    /// One TD on disk `d`'s bulk IN (`inbound`) or OUT endpoint over the
    /// `(IOVA, length)` segments, chained, interrupt on the last TRB (and on
    /// a short packet); returns the bytes transferred. A stall leaves the
    /// endpoint halted (`Transfer(STALL)`).
    fn bulk(&mut self, d: usize, inbound: bool, segs: &[(u64, u32)], ms: u64) -> Result<u32, UsbError> {
        let slot = self.devices[d].info.slot;
        let m = self.devices[d].msc.as_mut().ok_or(UsbError::NoDevice)?;
        let b = if inbound { &mut m.bulk_in } else { &mut m.bulk_out };
        let dci = b.dci;
        let mp = u32::from(b.ep.max_packet.max(1));
        let total: u32 = segs.iter().map(|s| s.1).sum();
        let mut trbs: Vec<(u64, u32)> = Vec::with_capacity(segs.len());
        let mut sent = 0u32;
        for (i, &(iova, len)) in segs.iter().enumerate() {
            sent += len;
            let last = i + 1 == segs.len();
            // TD Size: packets still to come after this TRB (xHCI 4.11.2.4).
            let td_size = if last { 0 } else { (total - sent).div_ceil(mp).min(31) };
            let control = trb::with_kind(trb::NORMAL) | trb::ISP | if last { trb::IOC } else { trb::CHAIN };
            let at = b.ring.push(&mut self.dma, Trb { param: iova, status: len | (td_size << 17), control })?;
            trbs.push((at, len));
        }
        self.doorbell(slot, dci)?;
        let what = if inbound { "bulk IN transfer" } else { "bulk OUT transfer" };
        let ev = self.wait_event(ms, what, |e| {
            e.kind() == trb::TRANSFER_EVENT
                && trb::slot(e.control) == slot
                && trb::endpoint(e.control) == dci
                && trbs.iter().any(|t| t.0 == e.param & !0xf)
        })?;
        let code = trb::code(ev.status);
        let at = trbs.iter().position(|t| t.0 == ev.param & !0xf).unwrap_or(0);
        match code {
            cc::SUCCESS | cc::SHORT_PACKET => {
                let before: u32 = trbs[..at].iter().map(|t| t.1).sum();
                let residual = ev.status & 0xff_ffff;
                Ok(before + trbs[at].1.saturating_sub(residual))
            }
            _ => {
                self.stats.transfer_errors += 1;
                Err(UsbError::Transfer(code))
            }
        }
    }

    /// Clear a stalled bulk endpoint: the controller side (Reset Endpoint,
    /// dequeue past what was queued) and the device side
    /// (CLEAR_FEATURE(ENDPOINT_HALT)); both reset the data toggle.
    fn clear_halt(&mut self, d: usize, inbound: bool) -> Result<(), UsbError> {
        let (dci, addr) = {
            let m = self.devices[d].msc.as_ref().ok_or(UsbError::NoDevice)?;
            let b = if inbound { &m.bulk_in } else { &m.bulk_out };
            (b.dci, b.ep.address)
        };
        self.recover_endpoint(d, dci)?;
        self.control(d, usb::setup(0x02, usb::CLEAR_FEATURE, usb::ENDPOINT_HALT, u16::from(addr), 0), None)?;
        self.stats.disk_stalls += 1;
        Ok(())
    }

    /// Give disk `d` up after `why`: both bulk endpoints are stopped (so
    /// nothing queued on them ever runs) and nothing more is sent to it.
    fn fail_disk(&mut self, d: usize, why: UsbError) {
        let slot = self.devices[d].info.slot;
        let Some(m) = self.devices[d].msc.as_mut() else { return };
        if m.dead {
            return;
        }
        m.dead = true;
        let dcis = [m.bulk_in.dci, m.bulk_out.dci];
        self.stats.disks_failed += 1;
        self.devices[d].info.error = Some(why);
        if !self.broken && slot != 0 {
            for dci in dcis {
                let control = trb::with_kind(trb::STOP_ENDPOINT) | (u32::from(dci) << 16) | (u32::from(slot) << 24);
                let _ = self.command(Trb { control, ..Default::default() }, "stop endpoint");
            }
        }
    }

    /// Read `out.len()` bytes (a whole number of blocks) of disk `disk` from
    /// block `lba` on. Refused for a range outside the disk, a disk that is
    /// gone or was given up, and a buffer that is not a whole number of
    /// blocks. Nothing is written to the disk.
    pub fn read_blocks(&mut self, disk: u32, lba: u64, out: &mut [u8]) -> Result<(), UsbError> {
        let d = self.live_disk(disk)?;
        let info = self.devices[d].info.disk.ok_or(UsbError::NoDevice)?;
        let bs = info.block_size as usize;
        let count = (out.len() / bs) as u64;
        if out.is_empty() || !out.len().is_multiple_of(bs) || lba.checked_add(count).is_none_or(|end| end > info.blocks)
        {
            return Err(UsbError::OutOfRange);
        }
        let per = (DISK_BUFFER_PAGES * PAGE as usize / bs).max(1);
        for (i, chunk) in out.chunks_mut(per * bs).enumerate() {
            let at = lba + (i * per) as u64;
            let n = (chunk.len() / bs) as u32;
            let (cdb, len) = scsi::read(at, n);
            let done = self.bot(d, &cdb[..len], Stage::In(chunk.len() as u32))?;
            if !done.passed {
                return Err(UsbError::Scsi(self.sense(d)?));
            }
            if done.moved as usize != chunk.len() || done.residue != 0 {
                let e = UsbError::Storage("short read");
                self.fail_disk(d, e);
                return Err(e);
            }
            let data = self.buffer(d, chunk.len())?;
            chunk.copy_from_slice(&data);
            self.stats.blocks_read += u64::from(n);
        }
        Ok(())
    }

    /// Write `data` (a whole number of blocks) to blocks `lba..` of the
    /// window's disk. Refused before anything is sent (`NotWritable`) unless
    /// the whole range lies inside one extent of `window`; `OutOfRange`
    /// past the disk's end or for a partial block. A failed command answers
    /// its sense (`Scsi`: e.g. DATA PROTECT on a write-protected stick); a
    /// protocol violation or a short transfer gives the disk up. No FUA:
    /// follow a batch with [`sync_cache`](Self::sync_cache).
    pub fn write_blocks(&mut self, window: &WriteWindow, lba: u64, data: &[u8]) -> Result<(), UsbError> {
        let d = self.live_disk(window.disk)?;
        let info = self.devices[d].info.disk.ok_or(UsbError::NoDevice)?;
        let bs = info.block_size as usize;
        let count = (data.len() / bs) as u64;
        if data.is_empty()
            || !data.len().is_multiple_of(bs)
            || lba.checked_add(count).is_none_or(|end| end > info.blocks)
        {
            return Err(UsbError::OutOfRange);
        }
        if !window.allows(lba, count) {
            self.stats.writes_refused += 1;
            return Err(UsbError::NotWritable);
        }
        let per = (DISK_BUFFER_PAGES * PAGE as usize / bs).max(1);
        for (i, chunk) in data.chunks(per * bs).enumerate() {
            let at = lba + (i * per) as u64;
            let n = (chunk.len() / bs) as u32;
            {
                let m = self.devices[d].msc.as_ref().ok_or(UsbError::NoDevice)?;
                for (part, page) in chunk.chunks(PAGE as usize).zip(&m.buf) {
                    if !self.dma.write_bytes(*page, 0, part) {
                        return Err(UsbError::Dma);
                    }
                }
            }
            let (cdb, len) = scsi::write(at, n);
            let done = self.bot(d, &cdb[..len], Stage::Out(chunk.len() as u32))?;
            if !done.passed {
                return Err(UsbError::Scsi(self.sense(d)?));
            }
            if done.moved as usize != chunk.len() || done.residue != 0 {
                let e = UsbError::Storage("short write");
                self.fail_disk(d, e);
                return Err(e);
            }
            self.stats.blocks_written += u64::from(n);
        }
        Ok(())
    }

    /// SYNCHRONIZE CACHE on the window's disk. A disk that does not know
    /// the command (ILLEGAL REQUEST: many sticks have no volatile cache) is
    /// taken as synchronized.
    pub fn sync_cache(&mut self, window: &WriteWindow) -> Result<(), UsbError> {
        let d = self.live_disk(window.disk)?;
        if self.bot(d, &scsi::synchronize_cache(), Stage::None)?.passed {
            return Ok(());
        }
        match self.sense(d)? {
            s if s.key == Sense::ILLEGAL_REQUEST => Ok(()),
            s => Err(UsbError::Scsi(s)),
        }
    }

    /// The device index of disk `disk`, if it is attached and not given up.
    fn live_disk(&self, disk: u32) -> Result<usize, UsbError> {
        self.devices
            .iter()
            .position(|x| x.info.disk.is_some_and(|k| k.id == disk) && x.msc.as_ref().is_some_and(|m| !m.dead))
            .ok_or(UsbError::NoDevice)
    }

    /// Disks ready for [`read_blocks`](Self::read_blocks) (given-up ones
    /// excluded).
    pub fn disks(&self) -> impl Iterator<Item = &DeviceInfo> {
        self.devices
            .iter()
            .filter(|x| x.info.disk.is_some() && x.msc.as_ref().is_some_and(|m| !m.dead))
            .map(|x| &x.info)
    }

    // ---- hubs (USB 2.0 chapter 11) ----

    /// Set up hub `d`: SET_CONFIGURATION (class requests before it are
    /// undefined, and real hubs stall them), its hub descriptor, Multi-TT
    /// when it offers it (SET_INTERFACE to the protocol-2 alternate; a
    /// stall falls back to one TT), then one Configure Endpoint with the
    /// slot's hub fields and the status-change endpoint. Then its ports are
    /// powered and scanned, and the status-change endpoint is armed.
    fn configure_hub(&mut self, d: usize, desc: &DeviceDescriptor, config: &Configuration) -> Result<(), UsbError> {
        let topo = self.devices[d].info.topo();
        if topo.depth >= hub::MAX_DEPTH {
            return Err(UsbError::TooDeep);
        }
        let hi = config
            .hub
            .filter(|h| h.endpoint != 0 && h.max_packet != 0)
            .ok_or(UsbError::BadDescriptor("hub interface"))?;
        self.control(d, usb::setup(0x00, usb::SET_CONFIGURATION, u16::from(config.value), 0, 0), None)?;
        let raw =
            self.control_in(d, usb::setup(0xa0, usb::GET_DESCRIPTOR, u16::from(usb::HUB) << 8, 0, MAX_HUB_DESC))?;
        let hd = hub::Descriptor::parse(&raw).ok_or(UsbError::BadDescriptor("hub descriptor"))?;
        if hd.ports == 0 {
            return Err(UsbError::BadDescriptor("hub without ports"));
        }
        let high = self.devices[d].info.speed == speed::HIGH;
        let mut multi = false;
        if high
            && desc.protocol == 2
            && let Some(alt) = hi.mtt_alternate
        {
            let setup = usb::setup(0x01, usb::SET_INTERFACE, u16::from(alt), u16::from(hi.interface), 0);
            match self.control(d, setup, None) {
                Ok(_) => multi = true,
                Err(e) if self.broken => return Err(e),
                Err(_) => {}
            }
        }
        let iface = BootInterface {
            interface: hi.interface,
            endpoint: hi.endpoint,
            max_packet: hi.max_packet,
            interval: hi.interval,
            ..Default::default()
        };
        let ep = self.new_hid_ep(iface, Consumer::default())?;
        let eps = [Self::interrupt_cfg(self.devices[d].info.speed, &ep)];
        self.devices[d].hub_ep = Some(ep);
        {
            let sc = &mut self.devices[d].slot_ctx;
            sc.hub = true;
            sc.ports = hd.ports;
            sc.ttt = if high { hd.think_time() } else { 0 };
            // A high-speed hub: its own Multi-TT. A full-speed hub keeps the
            // MTT of the TT it is behind (set at Address Device).
            if high {
                sc.mtt = multi;
            }
        }
        self.configure_endpoints(d, &eps)?;
        let ports = hd.routed_ports();
        {
            let info = &mut self.devices[d].info;
            info.hub_total_ports = hd.ports;
            info.hub_ports = ports;
            info.multi_tt = multi;
        }
        self.stats.hubs += 1;
        // Power every routed port; ports past 15 stay unpowered.
        for p in 1..=ports {
            let setup = usb::setup(0x23, usb::SET_FEATURE, hub::feature::PORT_POWER, u16::from(p), 0);
            self.control(d, setup, None)?;
        }
        self.delay_ms((u64::from(hd.power_on_2ms) * 2).max(HUB_POWER_MIN_MS));
        for p in 1..=ports {
            if self.broken {
                return Err(UsbError::HostError);
            }
            self.hub_port_scan(topo, p);
        }
        // `d` is unchanged: the scan only appends records.
        self.fill_hub(d)
    }

    /// wPortStatus and wPortChange of port `p` of hub `h`.
    fn hub_port_status(&mut self, h: usize, p: u8) -> Result<(u16, u16), UsbError> {
        let b = self.control_in(h, usb::setup(0xa3, usb::GET_STATUS, 0, u16::from(p), 4))?;
        if b.len() < 4 {
            return Err(UsbError::BadDescriptor("hub port status"));
        }
        Ok((u16::from_le_bytes([b[0], b[1]]), u16::from_le_bytes([b[2], b[3]])))
    }

    /// Acknowledge the change bits `change` of port `p` of hub `h`.
    fn hub_clear_changes(&mut self, h: usize, p: u8, change: u16) {
        for (bit, feature) in hub::CHANGES {
            if change & bit != 0 {
                let _ = self.control(h, usb::setup(0x23, usb::CLEAR_FEATURE, feature, u16::from(p), 0), None);
            }
        }
    }

    /// Reset port `p` of hub `h` until it is enabled; returns wPortStatus.
    fn hub_port_reset(&mut self, h: usize, p: u8) -> Result<u16, UsbError> {
        self.control(h, usb::setup(0x23, usb::SET_FEATURE, hub::feature::PORT_RESET, u16::from(p), 0), None)?;
        let start = self.platform.now_ns();
        loop {
            self.delay_ms(HUB_POLL_MS);
            let (st, ch) = self.hub_port_status(h, p)?;
            if ch & hub::C_RESET != 0 && st & hub::status::RESET == 0 {
                self.hub_clear_changes(h, p, hub::C_RESET);
                if st & hub::status::CONNECTION == 0 {
                    return Err(UsbError::NoDevice);
                }
                if st & hub::status::ENABLE == 0 {
                    return Err(UsbError::Timeout("hub port not enabled after reset"));
                }
                self.delay_ms(RESET_RECOVERY_MS);
                return Ok(st);
            }
            if self.platform.now_ns().saturating_sub(start) > HUB_RESET_MS * MS {
                return Err(UsbError::Timeout("hub port reset"));
            }
        }
    }

    /// Look at port `p` of the hub at `hub_at` during its scan: clear its
    /// changes and attach what is connected there.
    fn hub_port_scan(&mut self, hub_at: Topo, p: u8) -> bool {
        let Some(h) = self.dev_at(hub_at) else { return false };
        let Ok((st, ch)) = self.hub_port_status(h, p) else { return false };
        self.hub_clear_changes(h, p, ch);
        let Some(child) = hub_at.child(p) else { return false };
        st & hub::status::CONNECTION != 0 && self.dev_at(child).is_none() && self.attach_child(hub_at, p)
    }

    /// Attach the device on port `p` of the hub at `hub_at`: debounce,
    /// reset, then the device's own set-up with its route string and TT.
    fn attach_child(&mut self, hub_at: Topo, p: u8) -> bool {
        let (Some(h), Some(child)) = (self.dev_at(hub_at), hub_at.child(p)) else { return false };
        if self.broken {
            return false;
        }
        self.delay_ms(HUB_DEBOUNCE_MS);
        let mut info = DeviceInfo { port: child.root, route: child.route, depth: child.depth, ..Default::default() };
        let reset = self.hub_port_reset(h, p);
        let parent = &self.devices[h].info;
        match reset {
            Ok(st) => {
                info.speed = hub::speed(st);
                info.tt = child_tt(parent, p, info.speed);
                let d = self.record(info);
                self.bring_up_device(d);
            }
            Err(UsbError::NoDevice) => return false,
            Err(e) => {
                info.error = Some(e);
                self.record(info);
            }
        }
        true
    }

    /// Queue the transfer of hub `d`'s status-change endpoint (one at a
    /// time: it is queued again only once the change it reported was
    /// handled and cleared).
    fn fill_hub(&mut self, d: usize) -> Result<(), UsbError> {
        let slot = self.devices[d].info.slot;
        let Some(ep) = self.devices[d].hub_ep.as_mut() else { return Ok(()) };
        if ep.dead || !ep.inflight.is_empty() || slot == 0 {
            return Ok(());
        }
        let len = u32::from(ep.iface.max_packet).min(ep.stride as u32);
        let t = Trb { param: ep.buf, status: len, control: trb::with_kind(trb::NORMAL) | trb::IOC | trb::ISP };
        let at = ep.ring.push(&mut self.dma, t)?;
        ep.inflight.push_back((at, 0, len));
        let dci = ep.dci;
        self.doorbell(slot, dci)
    }

    /// A completion on hub `d`'s status-change endpoint: the ports named in
    /// its bitmap are looked at after the event loop.
    fn on_hub_status(&mut self, d: usize, e: Trb) {
        let topo = self.devices[d].info.topo();
        let ports = self.devices[d].info.hub_ports;
        let code = trb::code(e.status);
        let ptr = e.param & !0xf;
        let Some(ep) = self.devices[d].hub_ep.as_mut() else { return };
        let Some(pos) = ep.inflight.iter().position(|x| x.0 == ptr) else {
            self.stats.stray += 1;
            return;
        };
        let (_, _, len) = ep.inflight[pos];
        ep.inflight.drain(..=pos);
        if code == cc::SUCCESS || code == cc::SHORT_PACKET {
            ep.errors = 0;
            let n = (len.saturating_sub(e.status & 0xff_ffff) as usize).min(4);
            let mut bitmap = [0u8; 4];
            let buf = ep.buf;
            if self.dma.read_bytes(buf, 0, &mut bitmap[..n]) {
                self.stats.hub_changes += 1;
                let bits = u32::from_le_bytes(bitmap);
                for p in 0..=ports {
                    if bits & (1 << p) != 0 && !self.dirty_hubs.contains(&(topo, p)) {
                        self.dirty_hubs.push((topo, p));
                    }
                }
            }
        } else {
            self.stats.transfer_errors += 1;
            ep.errors += 1;
            if ep.errors > MAX_EP_ERRORS {
                ep.dead = true;
                return;
            }
            let dci = ep.dci;
            if matches!(code, cc::STALL | cc::TRANSACTION | cc::BABBLE)
                && self.recover_endpoint(d, dci).is_ok()
                && let Some(ep) = self.devices[d].hub_ep.as_mut()
            {
                ep.inflight.clear();
            }
        }
        if !self.rearm.contains(&topo) {
            self.rearm.push(topo);
        }
    }

    /// Port `p` of the hub at `hub_at` reported a change: a disconnect (or a
    /// new connection over a recorded device) detaches what was there and
    /// everything behind it; a connection attaches.
    fn hub_port_changed(&mut self, hub_at: Topo, p: u8, out: &mut Vec<Input>) {
        let (Some(h), Some(child)) = (self.dev_at(hub_at), hub_at.child(p)) else { return };
        let Ok((st, ch)) = self.hub_port_status(h, p) else { return };
        if ch & hub::C_OVER_CURRENT != 0 {
            self.stats.over_current += 1;
        }
        if (st & hub::status::CONNECTION == 0 || ch & hub::C_CONNECTION != 0) && self.dev_at(child).is_some() {
            self.detach_tree(child, out);
            self.stats.hotplug += 1;
        }
        let Some(h) = self.dev_at(hub_at) else { return };
        self.hub_clear_changes(h, p, ch);
        if st & hub::status::CONNECTION != 0 && self.dev_at(child).is_none() && self.attach_child(hub_at, p) {
            self.stats.hotplug += 1;
        }
    }

    /// The hub at `hub_at` reported a change of its own (local power,
    /// over-current): acknowledged and counted.
    fn hub_changed(&mut self, hub_at: Topo) {
        let Some(h) = self.dev_at(hub_at) else { return };
        let Ok(b) = self.control_in(h, usb::setup(0xa0, usb::GET_STATUS, 0, 0, 4)) else { return };
        let change = if b.len() >= 4 { u16::from_le_bytes([b[2], b[3]]) } else { 0 };
        if change & 2 != 0 {
            self.stats.over_current += 1;
        }
        for (bit, feature) in [(1, hub::feature::C_HUB_LOCAL_POWER), (2, hub::feature::C_HUB_OVER_CURRENT)] {
            if change & bit != 0 {
                let _ = self.control(h, usb::setup(0x20, usb::CLEAR_FEATURE, feature, 0, 0), None);
            }
        }
    }

    /// Detach the device at `t` and everything behind it, deepest first (a
    /// low/full-speed device never outlives the TT hub slot its context
    /// names).
    fn detach_tree(&mut self, t: Topo, out: &mut Vec<Input>) {
        let mut gone: Vec<Topo> =
            self.devices.iter().map(|d| d.info.topo()).filter(|x| *x == t || x.within(t)).collect();
        gone.sort_by_key(|t| core::cmp::Reverse(t.depth));
        for x in gone {
            if let Some(d) = self.dev_at(x) {
                self.detach(d, out);
            }
        }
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
        let mut hid: Vec<HidEp> = core::mem::take(&mut dev.hid);
        hid.extend(dev.hub_ep.take());
        if let Some(m) = dev.msc.take() {
            m.bulk_in.ring.free(&mut self.dma);
            m.bulk_out.ring.free(&mut self.dma);
            self.dma.free_page(m.cmd);
            for p in m.buf {
                self.dma.free_page(p);
            }
        }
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
        self.generation += 1;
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
        // Then hub ports (a root-port change above may have taken the hub
        // away: entries are looked up again).
        let hubs = core::mem::take(&mut self.dirty_hubs);
        for (t, p) in hubs {
            if p == 0 {
                self.hub_changed(t);
            } else {
                self.hub_port_changed(t, p, out);
            }
        }
        for t in core::mem::take(&mut self.rearm) {
            if let Some(d) = self.dev_at(t) {
                let _ = self.fill_hub(d);
            }
        }
        handled
    }

    fn on_transfer(&mut self, e: Trb, out: &mut Vec<Input>) {
        let (slot, dci) = (trb::slot(e.control), trb::endpoint(e.control));
        let Some(d) = self.devices.iter().position(|x| x.info.slot == slot && slot != 0) else {
            self.stats.stray += 1;
            return;
        };
        if self.devices[d].hub_ep.as_ref().is_some_and(|h| h.dci == dci) {
            self.on_hub_status(d, e);
            return;
        }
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
        let at = Topo::root(p);
        // Gone, or replaced (a new connection while one was recorded): a
        // hub goes with everything behind it.
        if (sc & port::CCS == 0 || sc & port::CSC != 0) && self.dev_at(at).is_some() {
            self.detach_tree(at, out);
            self.stats.hotplug += 1;
        }
        let _ = self.clear_changes(p);
        if sc & port::CCS != 0 && self.dev_at(at).is_none() && self.attach_port(p) {
            self.stats.hotplug += 1;
        }
    }

    // ---- queries ----

    /// Controller facts.
    pub fn info(&self) -> &Info {
        &self.info
    }

    /// Devices on root ports and behind hubs (order of discovery; a hub
    /// before what is behind it).
    pub fn devices(&self) -> impl Iterator<Item = &DeviceInfo> {
        self.devices.iter().map(|d| &d.info)
    }

    /// Changes whenever a device record is added, set up or removed (the
    /// kernel republishes its `/sys/bus/usb` snapshot then).
    pub fn generation(&self) -> u64 {
        self.generation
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
            n += 2 * (d.hid.len() + usize::from(d.hub_ep.is_some()));
            n += d.msc.as_ref().map_or(0, |m| 3 + m.buf.len());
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

    /// Device `d`'s slot context as the driver last gave it to the
    /// controller (Address Device, then Configure Endpoint: the hub fields).
    pub fn given_slot_context(&self, d: usize) -> Option<ctx::Slot> {
        let dev = self.devices.get(d)?;
        (dev.output != 0).then_some(dev.slot_ctx)
    }

    /// Device `d`'s slot context as the controller wrote it back.
    pub fn slot_context(&self, d: usize) -> Option<ctx::Slot> {
        let dev = self.devices.get(d)?;
        if dev.output == 0 {
            return None;
        }
        let mut w = [0u32; 4];
        for (i, x) in w.iter_mut().enumerate() {
            *x = self.dma.read_u32(dev.output, 4 * i as u64)?;
        }
        Some(ctx::Slot::from_dwords(w))
    }

    /// Endpoint state of hub `d`'s status-change endpoint (1 = running).
    pub fn hub_endpoint_state(&self, d: usize) -> Option<u8> {
        let dev = self.devices.get(d)?;
        let ep = dev.hub_ep.as_ref()?;
        let dw0 = self.dma.read_u32(dev.output, u64::from(ep.dci) * self.info.context_size)?;
        Some((dw0 & 7) as u8)
    }

    /// Index of the device at `t`.
    pub fn device_at(&self, t: Topo) -> Option<usize> {
        self.dev_at(t)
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

/// The TT a device of speed `child_speed` on port `p` of hub `parent` uses:
/// a low/full-speed device behind a high-speed hub uses that hub's TT on
/// that port; behind a full-speed hub, whatever TT the hub itself uses
/// (none when it sits on a root port); a high-speed device none.
fn child_tt(parent: &DeviceInfo, p: u8, child_speed: u8) -> Option<Tt> {
    if child_speed != speed::LOW && child_speed != speed::FULL {
        return None;
    }
    if parent.speed == speed::HIGH {
        Some(Tt { hub_slot: parent.slot, port: p, multi: parent.multi_tt })
    } else {
        parent.tt
    }
}
