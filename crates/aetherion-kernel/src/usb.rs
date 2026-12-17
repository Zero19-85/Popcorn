//! USB: every xHCI (class 0C:03:30, up to [`MAX_CONTROLLERS`], address
//! order) attached behind its own IOMMU domain (`seraph_usb::hw::attach`:
//! refused without an enforcing IOMMU, fresh default-deny domain *before*
//! bus mastering, interrupter 0 on MSI-X entry 0 or MSI, on CPU 0), its
//! root ports and the USB 2.0 hubs behind them enumerated (route strings,
//! transaction translators; USB3 hubs listed only), HID boot keyboards and
//! mice read by the `usb_keeper` thread, which also follows hot plug on root
//! ports and hub ports alike.
//!
//! `usb_keeper` services every controller under `USB`, then (with `USB`
//! dropped) stamps what arrived with the TSC and queues it on `HID_QUEUE`,
//! which `attest`'s HID source drains: real input replaces the simulated
//! player whenever a controller is attached. The queue is bounded (oldest
//! dropped) because input is only collected while a sealed session has the
//! focus. Key presses are echoed on the console once boot is complete
//! ([`serve_console`]), never while a sealed session has the input focus
//! (`attest::input_sealed`).
//!
//! **USB disks, read-only (issue #27a).** Bulk-Only mass-storage sticks are
//! set up for reading (`Config::storage`; the driver has no write command)
//! and each one's GPT is read and validated (`seraph_hal::gpt`). The **boot
//! disk** is the one whose GPT disk GUID is the one Limine reported for the
//! kernel file (`BootMedium`), holding the partition whose GUID Limine
//! reported too; never "the first stick". Two disks with that GUID (a
//! cloned stick) make neither the boot disk.
//!
//! **The log partition, written in place (issue #27b).** Only when the boot
//! disk was identified uniquely, its GPT partition named `SOVLOGS` (basic
//! data type, FAT32) is read (`seraph_hal::logpart`) and its preallocated
//! record files' blocks become the one [`WriteWindow`] in the kernel
//! ([`LogDisk`]). Writes (`/dev/aetherion-logs/<file>`, [`log_write`]) are
//! read-modify-write of whole blocks inside one file's extents, followed by
//! SYNCHRONIZE CACHE; the driver refuses anything outside the window before
//! a command is sent. The GPT, the ESP, the FAT32 metadata and every other
//! disk are never written: no window names them.
//!
//! **The data partition, a second window (issue #27c-1).** On the same
//! uniquely identified boot disk, the GPT partition named `SOVDATA` with the
//! Aetherion data type (`seraph_hal::datapart`) becomes the second and last
//! [`WriteWindow`] ([`DataPart`]): exactly the partition's whole 4 KiB
//! blocks, checked inside the GPT's usable range and outside the boot
//! partition and every other partition. It carries the persistent `/data`
//! AetherionFS volume ([`crate::data`]), which reads and writes it through
//! [`data_read`] / [`data_write`] / [`data_flush`] with the controllers
//! borrowed for one volume operation ([`Borrowed`]).
//!
//! Lock order: `USB` (sleeping mutex) is never held with another sleeping
//! mutex but `DATA`, which takes it first (the `/data` volume borrows the
//! controllers for one operation); it is never taken under a spinlock;
//! `HID_QUEUE`, `TAP`, `DISKS`, `LOGS`, `DATA_PART` and `SYSFS` are leaves
//! (never held across anything else; `attest_keeper` drains `HID_QUEUE`
//! under `ATTEST`; the personality copies `SYSFS` under `LINUX`).
//!
//! **`/sys/bus/usb/devices` (issue #25).** [`SYSFS`] holds the devices as
//! Linux's sysfs shows them ([`virtue_linux::sysfs::UsbTree`]): one USB2
//! and one USB3 root hub per controller (bus numbers in controller order,
//! a root hub without ports skipped), each described device at its bus,
//! root-hub port and hub ports. It is rebuilt under `USB` whenever a
//! driver's generation moved (enumeration, hot plug: `usb_keeper`, attach,
//! detach) and read by the personality with `LINUX` held
//! (`KernelHost::usb`). Serial numbers are never read.
#![cfg_attr(not(feature = "selftest-xhci"), allow(dead_code))] // inspection API: first user is the xHCI self-test

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use ophanim_agent::sched::{self, Placement, Process, Tid};
use ophanim_agent::sync::Mutex;
use seraph_frame::boot::{BootMedium, MediaKind};
use seraph_frame::cpu;
use seraph_frame::pci::PciAddress;
use seraph_frame::sync::SpinLock;
use seraph_hal::datapart::{self, DataError, DataPlan};
use seraph_hal::gpt::{self, BootMatch, Gpt, GptError, Guid};
use seraph_hal::hid::{HidSource, RawInput};
use seraph_hal::logpart::{self, LogError, LogPlan};
use seraph_usb::UsbError;
use seraph_usb::hid::Input;
use seraph_usb::hw::{self, Binding, HwXhci};
use seraph_usb::spec::speed;
use seraph_usb::xhci::{Config, DeviceInfo, DiskInfo, Topo, WriteWindow};
use virtue_linux::sysfs::{UsbBus, UsbDevice, UsbInterface, UsbSpeed, UsbTree};

use crate::{attest, kprint, kprintln, platform};

/// Controllers attached at most.
pub const MAX_CONTROLLERS: usize = 8;
/// CPU the interrupts target.
const IRQ_CPU: usize = 0;
/// `usb_keeper` period with HID devices (a fallback to the interrupt) / without
/// (hot plug).
const HID_PERIOD_NS: u64 = 8_000_000;
const IDLE_PERIOD_NS: u64 = 100_000_000;
/// Stamped inputs kept for `attest_keeper` at most.
const QUEUE_MAX: usize = 512;

/// One controller.
pub struct Ctrl {
    /// The driver.
    pub x: HwXhci,
    /// Its PCI function, domain and interrupt.
    pub binding: Binding,
    /// Over-current reports from its hubs already logged.
    over_current: u64,
    /// The driver's [`HwXhci::generation`] last published to [`SYSFS`].
    listed: u64,
}

/// Every attached controller.
pub struct Usb {
    /// Controllers, address order.
    pub ctrls: Vec<Ctrl>,
}

/// A USB disk seen at boot.
#[derive(Clone, Debug)]
pub struct Disk {
    /// Its controller.
    pub ctrl: PciAddress,
    /// Where it sits.
    pub topo: Topo,
    /// What it said about itself.
    pub info: DiskInfo,
    /// Its partition table, or why there is none.
    pub gpt: Result<Gpt, GptError>,
    /// The boot disk (see [`boot_disk`]).
    pub boot: bool,
}

impl Disk {
    /// The partition Limine loaded the kernel from (the boot disk only).
    pub fn boot_partition(&self) -> Option<&gpt::Partition> {
        let m = boot_medium()?;
        self.gpt.as_ref().ok()?.partition(&Guid(m.gpt_part)).filter(|_| self.boot)
    }
}

/// How the boot disk search ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootSearch {
    /// Not searched (no controller, or not booted from a disk).
    NotDisk(Option<MediaKind>),
    /// The boot disk is the USB disk at this index of [`disks`].
    Found(usize),
    /// No USB disk carries the boot disk's GPT GUID (an NVMe or SATA boot).
    NotUsb,
    /// This many USB disks carry it: none is used.
    Ambiguous(usize),
    /// The USB disk at this index carries the disk GUID, not the partition.
    PartitionMissing(usize),
}

/// Disks seen at boot and the boot disk search (written once by [`init`]).
static DISKS: SpinLock<(Vec<Disk>, Option<BootSearch>)> = SpinLock::new((Vec::new(), None));

/// The boot disk's log partition: its record files and the only write
/// window the kernel ever builds.
pub struct LogDisk {
    /// The boot disk's controller.
    pub ctrl: PciAddress,
    /// Its block size.
    pub block_size: u32,
    /// The partition and its record files (extents as disk LBAs).
    pub plan: LogPlan,
    window: WriteWindow,
}

impl LogDisk {
    /// The boot disk's driver id (the window's disk).
    pub fn disk(&self) -> u32 {
        self.window.disk()
    }

    /// The write window's extents (sorted (LBA, blocks)).
    #[cfg_attr(not(feature = "selftest-usb"), allow(dead_code))]
    pub fn window_extents(&self) -> &[(u64, u64)] {
        self.window.extents()
    }
}

/// Self-test: send one block of zeroes to `lba` through the write window,
/// which must refuse it before any command (`lba` must lie outside it: this
/// never writes a block the window allows). Returns the driver's answer and
/// its (blocks written, writes refused) counters afterwards.
#[cfg(feature = "selftest-usb")]
pub fn window_probe(lba: u64) -> (Result<(), UsbError>, u64, u64) {
    let l = logs().expect("selftest: no log partition");
    assert!(!l.window.allows(lba, 1), "selftest: probe LBA {} lies inside the write window", lba);
    let zero = alloc::vec![0u8; l.block_size as usize];
    let mut counts = (0, 0);
    let r = with_log_ctrl(&l, |x| {
        let r = x.write_blocks(&l.window, lba, &zero);
        let st = x.stats();
        counts = (st.blocks_written, st.writes_refused);
        Ok(r)
    })
    .and_then(|r| r);
    (r, counts.0, counts.1)
}

/// The boot disk's data partition: the persistent `/data` volume's blocks
/// and the second (and last) write window the kernel builds.
#[derive(Debug)]
pub struct DataPart {
    /// The boot disk's controller.
    pub ctrl: PciAddress,
    /// The partition as AetherionFS blocks over disk LBAs.
    pub plan: DataPlan,
    window: WriteWindow,
}

impl DataPart {
    /// The boot disk's driver id (the window's disk).
    pub fn disk(&self) -> u32 {
        self.window.disk()
    }

    /// The write window's extent (LBA, blocks).
    #[cfg_attr(not(feature = "selftest-usb"), allow(dead_code))]
    pub fn window_extents(&self) -> &[(u64, u64)] {
        self.window.extents()
    }
}

/// The data partition, if the boot disk has one (written once by [`init`]).
static DATA_PART: SpinLock<Option<Arc<DataPart>>> = SpinLock::new(None);
/// How the data partition search ended, for the boot log and inventory.
static DATA_STATE: SpinLock<Option<Result<(), DataError>>> = SpinLock::new(None);

/// The controllers, borrowed by the `/data` volume for one operation: taken
/// (`USB`) before the registry spinlock, so no sleeping lock is ever taken
/// under it; given back on drop.
pub type Borrowed = ophanim_agent::sync::MutexGuard<'static, Option<Usb>>;

/// Borrow the controllers (sleeping: never under a spinlock).
pub fn borrow() -> Borrowed {
    USB.lock()
}

/// Self-test: send one block of zeroes to `lba` through the data window,
/// which must refuse it before any command (`lba` must lie outside it).
/// Returns the driver's answer and its (blocks written, writes refused).
#[cfg(feature = "selftest-usb")]
pub fn data_window_probe(lba: u64) -> (Result<(), UsbError>, u64, u64) {
    let d = data_part().expect("selftest: no data partition");
    assert!(!d.window.allows(lba, 1), "selftest: probe LBA {} lies inside the data window", lba);
    let zero = alloc::vec![0u8; d.plan.block_size as usize];
    let mut g = USB.lock();
    let Some(c) = g.as_mut().and_then(|u| u.ctrls.iter_mut().find(|c| c.binding.addr() == d.ctrl)) else {
        return (Err(UsbError::NoDevice), 0, 0);
    };
    let r = c.x.write_blocks(&d.window, lba, &zero);
    let st = c.x.stats();
    (r, st.blocks_written, st.writes_refused)
}

/// The data partition, if served.
pub fn data_part() -> Option<Arc<DataPart>> {
    DATA_PART.lock().clone()
}

/// How the data partition search ended (`None`: no boot disk identified).
pub fn data_state() -> Option<Result<(), DataError>> {
    *DATA_STATE.lock()
}

fn data_ctrl<'a>(usb: &'a mut Borrowed, d: &DataPart) -> Result<&'a mut HwXhci, UsbError> {
    let u = usb.as_mut().ok_or(UsbError::NoDevice)?;
    Ok(&mut u.ctrls.iter_mut().find(|c| c.binding.addr() == d.ctrl).ok_or(UsbError::NoDevice)?.x)
}

/// Read AetherionFS blocks `first..` of the data partition into `buf`
/// (whole 4 KiB blocks), with the controllers borrowed.
pub fn data_read(usb: &mut Borrowed, d: &DataPart, first: u64, buf: &mut [u8]) -> Result<(), UsbError> {
    let lba = data_lba(d, first, buf.len())?;
    data_ctrl(usb, d)?.read_blocks(d.disk(), lba, buf)
}

/// Write AetherionFS blocks `first..` of the data partition: through the
/// data window only (the driver refuses anything outside it before a
/// command).
pub fn data_write(usb: &mut Borrowed, d: &DataPart, first: u64, data: &[u8]) -> Result<(), UsbError> {
    let lba = data_lba(d, first, data.len())?;
    data_ctrl(usb, d)?.write_blocks(&d.window, lba, data)
}

/// Make the data partition's completed writes durable (SYNCHRONIZE CACHE).
pub fn data_flush(usb: &mut Borrowed, d: &DataPart) -> Result<(), UsbError> {
    data_ctrl(usb, d)?.sync_cache(&d.window)
}

/// The LBA of AetherionFS block `first`, the whole range checked.
fn data_lba(d: &DataPart, first: u64, len: usize) -> Result<u64, UsbError> {
    let n = (len as u64).div_ceil(datapart::FS_BLOCK);
    if len == 0 || !(len as u64).is_multiple_of(datapart::FS_BLOCK) {
        return Err(UsbError::OutOfRange);
    }
    first.checked_add(n).filter(|&e| e <= d.plan.fs_blocks).ok_or(UsbError::OutOfRange)?;
    d.plan.lba(first).ok_or(UsbError::OutOfRange)
}

/// The log partition, if the boot disk has one (written once by [`init`]).
static LOGS: SpinLock<Option<Arc<LogDisk>>> = SpinLock::new(None);
/// How the log partition search ended, for the boot log and inventory.
static LOG_STATE: SpinLock<Option<Result<(), LogError>>> = SpinLock::new(None);

impl Usb {
    fn hid_devices(&self) -> usize {
        self.ctrls.iter().flat_map(|c| c.x.devices()).filter(|d| d.keyboards + d.mice > 0).count()
    }
}

/// The controllers (sleeping mutex; see the module docs).
pub static USB: Mutex<Option<Usb>> = Mutex::new(None);
static USBD: AtomicU64 = AtomicU64::new(0);
static IRQS: AtomicU64 = AtomicU64::new(0);
static CONTROLLERS: AtomicUsize = AtomicUsize::new(0);
static ECHO: AtomicBool = AtomicBool::new(false);
static DROPPED: AtomicU64 = AtomicU64::new(0);
/// Stamped input for `attest_keeper` (leaf).
static HID_QUEUE: SpinLock<VecDeque<(RawInput, u64)>> = SpinLock::new(VecDeque::new());
/// Self-test tap: every decoded input with its TSC (leaf).
static TAP: SpinLock<Option<Vec<(Input, u64)>>> = SpinLock::new(None);
/// What `/sys/bus/usb/devices` lists (leaf; see the module docs).
static SYSFS: SpinLock<UsbTree> = SpinLock::new(UsbTree { buses: Vec::new(), devices: Vec::new() });
/// Readings handed out without a calibrated clock (1 us each).
static FALLBACK_NS: AtomicU64 = AtomicU64::new(0);

/// Interrupter 0's MSI-X / MSI handler (interrupt context): wake `usb_keeper`.
fn on_irq(_vector: u8, _cpu: usize) {
    IRQS.fetch_add(1, Ordering::Relaxed);
    kick();
}

/// Wake `usb_keeper`.
pub fn kick() {
    let t = USBD.load(Ordering::Acquire);
    if t != 0 {
        sched::wake(Tid(t));
    }
}

/// Interrupts taken.
pub fn irqs() -> u64 {
    IRQS.load(Ordering::Relaxed)
}

/// The driver's clock: calibrated TSC time, or (no calibration) a counter
/// that advances 1 us per reading, so every wait stays bounded.
fn clock() -> u64 {
    match platform::now_ns() {
        0 => FALLBACK_NS.fetch_add(1_000, Ordering::Relaxed),
        t => t,
    }
}

fn find() -> Vec<PciAddress> {
    hw::find(platform::devices().iter().map(|d| d.addr), MAX_CONTROLLERS)
}

fn version(v: u16) -> alloc::string::String {
    alloc::format!("{:x}.{:02x}", v >> 8, v & 0xff)
}

/// One device line: its port path (`root.hub-port...`), speed, kind, IDs.
pub fn describe(d: &DeviceInfo) -> alloc::string::String {
    let mut s =
        alloc::format!("port {} {} {} {:04x}:{:04x}", d.topo(), speed::name(d.speed), d.kind(), d.vendor, d.product);
    if let Some(n) = &d.name {
        s.push_str(&alloc::format!(" \"{}\"", n));
    }
    if d.hub_ports > 0 {
        if d.hub_total_ports > d.hub_ports {
            s.push_str(&alloc::format!(", {} ports, 1..={} used (the rest unpowered)", d.hub_total_ports, d.hub_ports));
        } else {
            s.push_str(&alloc::format!(", {} ports", d.hub_ports));
        }
        if d.multi_tt {
            s.push_str(", Multi-TT");
        }
    }
    if let Some(tt) = d.tt {
        s.push_str(&alloc::format!(" (TT: slot {} port {})", tt.hub_slot, tt.port));
    }
    if d.report_mice > 0 && d.keyboards + d.mice == d.report_mice {
        s.push_str(" (HID report protocol)");
    } else if d.report_mice > 0 {
        s.push_str(" (HID boot + report protocol)");
    } else if d.keyboards + d.mice > 0 {
        s.push_str(" (HID boot protocol)");
    }
    if let Some(e) = d.error {
        s.push_str(&alloc::format!(": \x1b[93m{}\x1b[0m", e));
    }
    s
}

fn attach(addr: PciAddress, log: bool) -> Option<Ctrl> {
    let frames = cherub_mm::frames()?;
    let cfg = Config { storage: true, ..Config::default() };
    let (mut x, binding) = match hw::attach(addr, frames, on_irq, IRQ_CPU, clock, cfg) {
        Ok(v) => v,
        Err(e) => {
            if log {
                kprintln!("  usb         {}: xHCI not attached: \x1b[93m{}\x1b[0m", addr, e);
            }
            return None;
        }
    };
    let found = x.enumerate();
    if log {
        let i = x.info();
        let id = platform::devices().iter().find(|d| d.addr == addr).map_or((0, 0), |d| (d.vendor, d.device));
        kprintln!(
            "  usb         {} xHCI {} {:04x}:{:04x}: IOMMU domain {}, {} vector {:?}, {} USB2 + {} USB3 ports, {} slots, {} scratchpads, handoff: {}; {} device(s)",
            addr,
            version(i.version),
            id.0,
            id.1,
            binding.domain(),
            binding.mode(),
            i.vector,
            i.ports_of(2),
            i.ports_of(3),
            i.slots_enabled,
            i.scratchpads,
            i.handoff.name(),
            found
        );
        for d in x.devices() {
            kprintln!("                {}", describe(d));
        }
    }
    let listed = x.generation();
    Some(Ctrl { x, binding, over_current: 0, listed })
}

/// `/sys/bus/usb/devices` for the controllers `ctrls` (address order).
fn listing(ctrls: &[Ctrl]) -> UsbTree {
    let mut t = UsbTree::default();
    let mut next_bus = 1u8;
    for c in ctrls {
        let i = c.x.info();
        // Bus number of the USB2 / USB3 root hub (0: it has no ports).
        let mut bus = [0u8; 2];
        for (half, usb3) in [false, true].into_iter().enumerate() {
            let ports = i.root_hub_ports(usb3);
            if ports == 0 {
                continue;
            }
            let speed = match (usb3, i.super_plus()) {
                (false, _) => UsbSpeed::High,
                (true, false) => UsbSpeed::Super,
                (true, true) => UsbSpeed::SuperPlus,
            };
            bus[half] = next_bus;
            t.buses.push(UsbBus { busnum: next_bus, usb3, speed, ports });
            next_bus = next_bus.saturating_add(1);
        }
        for d in c.x.devices().filter(|d| d.listing.described) {
            let Some((usb3, port)) = i.linux_port(d.port) else { continue };
            let busnum = bus[usize::from(usb3)];
            if busnum == 0 {
                continue;
            }
            let mut path = alloc::vec![port];
            path.extend((0..u32::from(d.depth)).map(|k| ((d.route >> (4 * k)) & 0xf) as u8));
            let l = &d.listing;
            t.devices.push(UsbDevice {
                busnum,
                path,
                devnum: d.devnum,
                speed: match d.speed {
                    speed::LOW => UsbSpeed::Low,
                    speed::FULL => UsbSpeed::Full,
                    speed::HIGH => UsbSpeed::High,
                    speed::SUPER => UsbSpeed::Super,
                    speed::SUPER_PLUS => UsbSpeed::SuperPlus,
                    _ => UsbSpeed::Unknown,
                },
                vendor: d.vendor,
                product: d.product,
                release: l.release,
                usb: l.usb,
                class: l.class,
                subclass: l.subclass,
                protocol: l.protocol,
                max_packet0: l.max_packet0,
                configurations: l.configurations,
                config: l.config,
                attributes: l.attributes,
                max_power_ma: u32::from(l.max_power) * if speed::is_super(d.speed) { 8 } else { 2 },
                maxchild: if d.hub { d.hub_total_ports } else { 0 },
                manufacturer: l.manufacturer.clone(),
                product_name: d.name.clone(),
                interfaces: l
                    .interfaces
                    .iter()
                    .map(|i| UsbInterface {
                        number: i.number,
                        endpoints: i.endpoints,
                        class: i.class,
                        subclass: i.subclass,
                        protocol: i.protocol,
                    })
                    .collect(),
            });
        }
    }
    t
}

/// Rebuild [`SYSFS`] if any controller changed since it was last built
/// (`USB` held by the caller; `force`: whatever the generations say).
fn publish(ctrls: &mut [Ctrl], force: bool) {
    if !force && ctrls.iter().all(|c| c.listed == c.x.generation()) {
        return;
    }
    let t = listing(ctrls);
    for c in ctrls.iter_mut() {
        c.listed = c.x.generation();
    }
    *SYSFS.lock() = t;
}

/// What `/sys/bus/usb/devices` lists now (a copy; cheap, callable with
/// `LINUX` held).
pub fn sysfs() -> UsbTree {
    SYSFS.lock().clone()
}

/// Attach every xHCI, enumerate, start `usb_keeper`.
pub fn init() {
    let found = find();
    if found.is_empty() {
        kprintln!("  usb         no xHCI");
        return;
    }
    let ctrls: Vec<Ctrl> = found.into_iter().filter_map(|a| attach(a, true)).collect();
    if ctrls.is_empty() {
        return;
    }
    CONTROLLERS.store(ctrls.len(), Ordering::Release);
    let mut usb = Usb { ctrls };
    publish(&mut usb.ctrls, true);
    find_boot_disk(&mut usb);
    let (kbd, mice) = usb
        .ctrls
        .iter()
        .flat_map(|c| c.x.devices())
        .fold((0, 0), |(k, m), d| (k + usize::from(d.keyboards), m + usize::from(d.mice)));
    *USB.lock() = Some(usb);
    let mut p = Process::kernel("usb");
    match p.spawn_on("usb-keeper", None, Placement::Any, usb_keeper) {
        Ok(t) => USBD.store(t.0, Ordering::Release),
        Err(e) => kprintln!("  usb         \x1b[91musb-keeper not started: {:?}\x1b[0m", e),
    }
    kprintln!(
        "  usb         {} keyboard(s), {} mouse/mice: boot reports TSC-stamped on arrival for attest (HID provenance), console echo after boot",
        kbd,
        mice
    );
}

/// Where Limine loaded the kernel from.
pub fn boot_medium() -> Option<BootMedium> {
    seraph_frame::boot::info().and_then(|b| b.boot_medium())
}

/// Read every USB disk's GPT (reads only) and pick the boot disk by the
/// GUIDs Limine reported. Logs one line per disk and the verdict.
fn find_boot_disk(usb: &mut Usb) {
    let mut disks = Vec::new();
    for c in &mut usb.ctrls {
        let found: Vec<(Topo, DiskInfo)> = c.x.disks().filter_map(|d| Some((d.topo(), d.disk?))).collect();
        for (topo, info) in found {
            let x = &mut c.x;
            let gpt = gpt::read(info.block_size, info.blocks, &mut |lba, buf| x.read_blocks(info.id, lba, buf).is_ok());
            disks.push(Disk { ctrl: c.binding.addr(), topo, info, gpt, boot: false });
        }
    }
    let medium = boot_medium();
    let search = match medium {
        Some(m) if m.kind == MediaKind::Generic && m.gpt_disk != [0; 16] => {
            let part = Guid(m.gpt_part);
            match gpt::find_boot_disk(disks.iter().map(|d| d.gpt.as_ref().ok()), &Guid(m.gpt_disk), Some(&part)) {
                BootMatch::Found(i) => BootSearch::Found(i),
                BootMatch::NotFound => BootSearch::NotUsb,
                BootMatch::Ambiguous(n) => BootSearch::Ambiguous(n),
                BootMatch::PartitionMissing(i) => BootSearch::PartitionMissing(i),
            }
        }
        _ => BootSearch::NotDisk(medium.map(|m| m.kind)),
    };
    if let BootSearch::Found(i) = search {
        disks[i].boot = true;
    }
    for d in &disks {
        kprintln!("  usb         {}", describe_disk(d));
    }
    // Writes exist only for a uniquely identified boot disk.
    if let BootSearch::Found(i) = search {
        plan_logs(usb, &disks[i]);
        plan_data(&disks[i]);
    }
    match (search, medium) {
        (BootSearch::Found(i), Some(m)) => {
            let d = &disks[i];
            let p = d.boot_partition();
            kprintln!(
                "  usb         \x1b[92mboot disk\x1b[0m: {} port {} (GPT disk {} and partition {} GUIDs match Limine's{}); {}, {} other USB disk(s) never written",
                d.ctrl,
                d.topo,
                Guid(m.gpt_disk),
                p.map_or(0, |p| p.index),
                if p.is_some_and(|p| p.index == m.partition) {
                    ""
                } else {
                    ", \x1b[93mpartition number differs\x1b[0m"
                },
                written(),
                disks.len() - 1
            );
        }
        (BootSearch::Ambiguous(n), Some(m)) => kprintln!(
            "  usb         \x1b[93m{} USB disks carry the boot disk's GPT GUID {} (cloned media?): none is treated as the boot disk\x1b[0m",
            n,
            Guid(m.gpt_disk)
        ),
        (BootSearch::PartitionMissing(i), Some(m)) => kprintln!(
            "  usb         \x1b[93mport {} carries the boot disk's GPT GUID {} but not its partition {}: not treated as the boot disk\x1b[0m",
            disks[i].topo,
            Guid(m.gpt_disk),
            Guid(m.gpt_part)
        ),
        (BootSearch::NotUsb, Some(m)) if !disks.is_empty() => {
            kprintln!(
                "  usb         boot disk (GPT {}) is not a USB disk: every USB disk is read-only",
                Guid(m.gpt_disk)
            );
        }
        _ => {}
    }
    *DISKS.lock() = (disks, Some(search));
}

/// What of the boot disk is ever written.
fn written() -> &'static str {
    match (logs().is_some(), data_part().is_some()) {
        (true, true) => "only its SOVLOGS record files and SOVDATA partition are ever written",
        (true, false) => "only its SOVLOGS record files are ever written",
        (false, true) => "only its SOVDATA partition is ever written",
        (false, false) => "read-only",
    }
}

/// Find the boot disk's data partition and build the second write window
/// over exactly its blocks (nothing is read or written here).
fn plan_data(d: &Disk) {
    let Ok(g) = &d.gpt else { return };
    let boot = d.boot_partition().map(|p| (p.first_lba, p.last_lba));
    let usable = (g.header.first_usable, g.header.last_usable);
    let r = datapart::plan(&g.partitions, d.info.block_size, usable, boot);
    let plan = match r {
        Ok(p) => p,
        Err(e) => {
            if e == DataError::Missing {
                kprintln!("  usb         no data partition on the boot disk ({})", e);
            } else {
                kprintln!("  usb         \x1b[93mdata partition not served: {}\x1b[0m", e);
            }
            *DATA_STATE.lock() = Some(Err(e));
            return;
        }
    };
    let Some(window) = WriteWindow::new(d.info.id, alloc::vec![plan.extent()]) else {
        *DATA_STATE.lock() = Some(Err(DataError::Outside(plan.index)));
        return;
    };
    kprintln!(
        "  usb         data {} (partition #{}, {}): LBA {}..={} writable ({} blocks); GPT, ESP and other partitions never written",
        datapart::NAME,
        plan.index,
        cherub_mm::Bytes(plan.fs_blocks * datapart::FS_BLOCK),
        plan.first_lba,
        plan.last_lba,
        window.blocks()
    );
    *DATA_PART.lock() = Some(Arc::new(DataPart { ctrl: d.ctrl, plan, window }));
    *DATA_STATE.lock() = Some(Ok(()));
}

/// Read the boot disk's log partition and build the write window over its
/// record files (nothing is written here).
fn plan_logs(usb: &mut Usb, d: &Disk) {
    let Ok(g) = &d.gpt else { return };
    let Some(c) = usb.ctrls.iter_mut().find(|c| c.binding.addr() == d.ctrl) else { return };
    let (id, bs) = (d.info.id, d.info.block_size);
    let x = &mut c.x;
    let r = logpart::plan(&g.partitions, bs, &mut |lba, buf| x.read_blocks(id, lba, buf).is_ok());
    // Belt and braces: never the partition Limine booted from, never the
    // GPT's own blocks (the partitions' usable range already excludes them).
    let boot = d.boot_partition().map(|p| (p.first_lba, p.last_lba));
    let (lo, hi) = (g.header.first_usable, g.header.last_usable);
    let r = r.and_then(|plan| {
        let clear = plan.extents().iter().all(|&(s, n)| {
            let e = s + n - 1;
            s >= lo && e <= hi && boot.is_none_or(|(a, b)| e < a || s > b)
        });
        if clear { Ok(plan) } else { Err(LogError::Outside) }
    });
    let plan = match r {
        Ok(plan) => plan,
        Err(e) => {
            if e != LogError::Missing {
                kprintln!("  usb         \x1b[93mlog partition not served: {}\x1b[0m", e);
            } else {
                kprintln!("  usb         no log partition on the boot disk ({})", e);
            }
            *LOG_STATE.lock() = Some(Err(e));
            return;
        }
    };
    let Some(window) = WriteWindow::new(id, plan.extents()) else {
        *LOG_STATE.lock() = Some(Err(LogError::Outside));
        return;
    };
    kprintln!(
        "  usb         logs {} (partition #{}, FAT32, {} B clusters): {} record file(s), {} writable in place ({} blocks); GPT, ESP, FAT metadata and other disks never written",
        logpart::NAME,
        plan.index,
        plan.cluster_bytes,
        plan.files.len(),
        cherub_mm::Bytes(window.blocks() * u64::from(bs)),
        window.blocks()
    );
    for f in plan.files.iter().take(8) {
        kprintln!(
            "                {} {} in {} extent(s) from LBA {}",
            f.name,
            cherub_mm::Bytes(f.size),
            f.extents.len(),
            f.extents[0].0
        );
    }
    if plan.files.len() > 8 {
        kprintln!("                +{} more", plan.files.len() - 8);
    }
    if plan.skipped > 0 {
        kprintln!("                {} other file(s) skipped (not preallocated)", plan.skipped);
    }
    *LOGS.lock() = Some(Arc::new(LogDisk { ctrl: d.ctrl, block_size: bs, plan, window }));
    *LOG_STATE.lock() = Some(Ok(()));
}

/// The boot disk's log partition, if served.
pub fn logs() -> Option<Arc<LogDisk>> {
    LOGS.lock().clone()
}

/// How the log partition search ended (`None`: no boot disk identified).
pub fn log_state() -> Option<Result<(), LogError>> {
    *LOG_STATE.lock()
}

/// Record files: (name, bytes), index order.
pub fn log_files() -> Vec<(String, u64)> {
    logs().map(|l| l.plan.files.iter().map(|f| (f.name.clone(), f.size)).collect()).unwrap_or_default()
}

/// Blocks of record file `file` holding bytes `off..off + len` (within its
/// size): the first file block and the block count.
fn covered(l: &LogDisk, file: usize, off: u64, len: usize) -> Result<(u64, u64), UsbError> {
    let f = l.plan.files.get(file).ok_or(UsbError::NoDevice)?;
    let end = off.checked_add(len as u64).filter(|&e| e <= f.size && len > 0).ok_or(UsbError::OutOfRange)?;
    let bs = u64::from(l.block_size);
    Ok((off / bs, end.div_ceil(bs) - off / bs))
}

/// Read the blocks of `file` from file block `first` into `buf`.
fn read_file_blocks(x: &mut HwXhci, l: &LogDisk, file: usize, first: u64, buf: &mut [u8]) -> Result<(), UsbError> {
    let bs = l.block_size as usize;
    let runs = l.plan.files[file].map(first, (buf.len() / bs) as u64).ok_or(UsbError::OutOfRange)?;
    let mut at = 0;
    for (lba, n) in runs {
        let len = n as usize * bs;
        x.read_blocks(l.disk(), lba, &mut buf[at..at + len])?;
        at += len;
    }
    Ok(())
}

fn with_log_ctrl<R>(l: &LogDisk, f: impl FnOnce(&mut HwXhci) -> Result<R, UsbError>) -> Result<R, UsbError> {
    let mut g = USB.lock();
    let usb = g.as_mut().ok_or(UsbError::NoDevice)?;
    let c = usb.ctrls.iter_mut().find(|c| c.binding.addr() == l.ctrl).ok_or(UsbError::NoDevice)?;
    f(&mut c.x)
}

/// Read bytes `off..off + out.len()` of record file `file`.
pub fn log_read(file: usize, off: u64, out: &mut [u8]) -> Result<(), UsbError> {
    let l = logs().ok_or(UsbError::NoDevice)?;
    let (first, count) = covered(&l, file, off, out.len())?;
    let bs = u64::from(l.block_size);
    let mut buf = alloc::vec![0u8; (count * bs) as usize];
    with_log_ctrl(&l, |x| read_file_blocks(x, &l, file, first, &mut buf))?;
    let skip = (off - first * bs) as usize;
    out.copy_from_slice(&buf[skip..skip + out.len()]);
    Ok(())
}

/// Write `data` into record file `file` at byte `off` (within its size), in
/// place: partial blocks are read first, then every covered block of the
/// file is written (one WRITE per run of its extents, all inside the write
/// window) and the disk's cache synchronized.
pub fn log_write(file: usize, off: u64, data: &[u8]) -> Result<(), UsbError> {
    let l = logs().ok_or(UsbError::NoDevice)?;
    let (first, count) = covered(&l, file, off, data.len())?;
    let bs = u64::from(l.block_size);
    let mut buf = alloc::vec![0u8; (count * bs) as usize];
    let skip = (off - first * bs) as usize;
    with_log_ctrl(&l, |x| {
        if skip != 0 || !(data.len() as u64).is_multiple_of(bs) {
            read_file_blocks(x, &l, file, first, &mut buf)?;
        }
        buf[skip..skip + data.len()].copy_from_slice(data);
        let runs = l.plan.files[file].map(first, count).ok_or(UsbError::OutOfRange)?;
        let mut at = 0;
        for (lba, n) in runs {
            let len = (n * bs) as usize;
            x.write_blocks(&l.window, lba, &buf[at..at + len])?;
            at += len;
        }
        x.sync_cache(&l.window)
    })
}

/// One disk: where, what, its table and whether it is the boot disk.
pub fn describe_disk(d: &Disk) -> alloc::string::String {
    let mut s = alloc::format!(
        "disk {} port {} \"{}\" {} ({} x {} B): ",
        d.ctrl,
        d.topo,
        d.info.model(),
        cherub_mm::Bytes(d.info.bytes()),
        d.info.blocks,
        d.info.block_size
    );
    match &d.gpt {
        Ok(g) => {
            s.push_str(&alloc::format!("GPT {}", g.header.disk_guid));
            match g.backup {
                gpt::Backup::Agrees => {}
                gpt::Backup::Differs => s.push_str(" (backup header differs)"),
                gpt::Backup::Bad(e) => s.push_str(&alloc::format!(" (backup header: {})", e)),
                gpt::Backup::InUse(e) => s.push_str(&alloc::format!(" (primary header: {}; backup used)", e)),
            }
            for p in g.partitions.iter().take(4) {
                s.push_str(&alloc::format!(
                    ", #{} {} {}",
                    p.index,
                    p.kind(),
                    cherub_mm::Bytes(p.blocks() * u64::from(d.info.block_size))
                ));
                let name = p.name();
                if !name.is_empty() {
                    s.push_str(&alloc::format!(" \"{}\"", name));
                }
            }
            if g.partitions.len() > 4 {
                s.push_str(&alloc::format!(", +{} more", g.partitions.len() - 4));
            }
        }
        Err(e) => s.push_str(&alloc::format!("no GPT ({})", e)),
    }
    s.push_str(if d.boot { " [boot disk]" } else { " [not the boot disk]" });
    s
}

/// USB disks seen at boot.
pub fn disks() -> Vec<Disk> {
    DISKS.lock().0.clone()
}

/// The boot disk search's outcome (`None` before [`init`] ran or without a
/// controller).
pub fn boot_search() -> Option<BootSearch> {
    DISKS.lock().1
}

/// The USB disk Limine booted from, identified by its GPT disk and
/// partition GUIDs (see the module docs).
pub fn boot_disk() -> Option<Disk> {
    DISKS.lock().0.iter().find(|d| d.boot).cloned()
}

/// Read blocks of USB disk `d` (self-tests and inspection; read-only).
pub fn read_disk(d: &Disk, lba: u64, out: &mut [u8]) -> Result<(), seraph_usb::UsbError> {
    let mut g = USB.lock();
    let usb = g.as_mut().ok_or(seraph_usb::UsbError::NoDevice)?;
    let c = usb.ctrls.iter_mut().find(|c| c.binding.addr() == d.ctrl).ok_or(seraph_usb::UsbError::NoDevice)?;
    c.x.read_blocks(d.info.id, lba, out)
}

/// Detach every controller (self-test): reverse of [`attach_all`].
pub fn detach_all() -> usize {
    let Some(usb) = USB.lock().take() else { return 0 };
    let n = usb.ctrls.len();
    for c in usb.ctrls {
        c.binding.detach(c.x);
    }
    *SYSFS.lock() = UsbTree::default();
    CONTROLLERS.store(0, Ordering::Release);
    HID_QUEUE.lock().clear();
    n
}

/// Attach every xHCI again (self-test); returns how many came up.
pub fn attach_all() -> usize {
    let mut ctrls: Vec<Ctrl> = find().into_iter().filter_map(|a| attach(a, false)).collect();
    let n = ctrls.len();
    publish(&mut ctrls, true);
    CONTROLLERS.store(n, Ordering::Release);
    *USB.lock() = Some(Usb { ctrls });
    kick();
    n
}

/// Run `f` on the controllers (`USB` held).
pub fn with<T>(f: impl FnOnce(&mut Usb) -> T) -> Option<T> {
    USB.lock().as_mut().map(f)
}

fn usb_keeper() {
    let mut inputs: Vec<Input> = Vec::new();
    loop {
        let (hid, stamped) = {
            let mut g = USB.lock();
            match g.as_mut() {
                Some(u) => {
                    for c in &mut u.ctrls {
                        c.x.service(&mut inputs);
                        // Hub over-current is only logged (no bus-power
                        // budgeting); the hub has switched the port off.
                        let oc = c.x.stats().over_current;
                        if oc > c.over_current {
                            c.over_current = oc;
                            kprintln!(
                                "  usb         {}: \x1b[93ma hub reported over-current\x1b[0m ({} so far)",
                                c.binding.addr(),
                                oc
                            );
                        }
                    }
                    publish(&mut u.ctrls, false);
                    (u.hid_devices() > 0, cpu::rdtsc())
                }
                None => (false, 0),
            }
        };
        if !inputs.is_empty() {
            deliver(&inputs, stamped);
            inputs.clear();
        }
        let period = if hid { HID_PERIOD_NS } else { IDLE_PERIOD_NS };
        sched::block(Some(platform::now_ns() + period));
    }
}

/// Queue for `attest_keeper`, feed the self-test tap, echo.
fn deliver(inputs: &[Input], tsc: u64) {
    {
        let mut q = HID_QUEUE.lock();
        for i in inputs {
            if q.len() >= QUEUE_MAX {
                q.pop_front();
                DROPPED.fetch_add(1, Ordering::Relaxed);
            }
            q.push_back((i.raw, tsc));
        }
    }
    if let Some(t) = TAP.lock().as_mut() {
        t.extend(inputs.iter().map(|i| (*i, tsc)));
    }
    if !attest::input_sealed() {
        to_linux(inputs);
    }
    // Typed text goes to a keyboard grabber alone: no echo (it may be a
    // password typed into a window).
    if ECHO.load(Ordering::Acquire) && !attest::input_sealed() && !crate::linux::keyboard_grabbed() {
        for c in inputs.iter().filter_map(|i| i.ascii) {
            match c {
                0x08 => kprint!("\x08 \x08"),
                b'\n' => kprintln!(),
                // Ctrl+letter, Esc: shown as ^X, never sent raw (an ESC
                // would start an escape sequence on the console).
                c if (c < 0x20 && c != b'\t') || c == 0x7f => kprint!("^{}", (c ^ 0x40) as char),
                c => kprint!("{}", c as char),
            }
        }
    }
}

/// Whether Ring-3 stdin / `/dev/tty` follow the USB keyboard (self-test
/// builds: only the `desktop` and `hub` cases, so other cases' programs
/// keep reading EOF from stdin).
const TTY_FOLLOWS_KEYBOARD: bool =
    cfg!(any(not(feature = "selftest"), feature = "selftest-desktop", feature = "selftest-hub"));

/// Hand input to the Linux personality (`USB` dropped; `LINUX` is taken
/// with nothing held): evdev events on `/dev/input/event0` (keyboard) and
/// `event1` (mouse), each run of one device's events closed by
/// `SYN_REPORT`, and typed keys for the terminal (Backspace as DEL, the
/// terminal's VERASE; Alt+key, and keys that type no character, as the
/// console's escape sequences: `virtue_linux::keymap`). Never while a sealed
/// session has the focus: its input goes only to it.
fn to_linux(inputs: &[Input]) {
    use virtue_linux::keymap::{TtyKey, sequence};
    let mut events = Vec::with_capacity(inputs.len() * 2);
    let mut text = Vec::new();
    let mut keyboard = false;
    for (n, i) in inputs.iter().enumerate() {
        let dev = match i.raw.device {
            ophanim_attest::hid::Device::Keyboard => 0u8,
            ophanim_attest::hid::Device::Mouse => 1,
            ophanim_attest::hid::Device::Gamepad => continue,
        };
        keyboard |= dev == 0;
        events.push((dev, i.raw.kind as u16, i.raw.code, i.raw.value));
        if inputs.get(n + 1).is_none_or(|next| next.raw.device != i.raw.device) {
            events.push((dev, 0, 0, 0)); // EV_SYN / SYN_REPORT
        }
        if let Some(c) = i.ascii {
            text.push(TtyKey::Text { byte: if c == 0x08 { 0x7f } else { c }, alt: i.alt });
        } else if dev == 0 && i.raw.value == 1 && sequence(i.raw.code, false).is_some() {
            text.push(TtyKey::Key(i.raw.code));
        }
    }
    if keyboard && TTY_FOLLOWS_KEYBOARD {
        crate::linux::attach_tty();
    }
    crate::linux::input(&events, &text);
}

/// Number of attached xHCI controllers.
pub fn controllers() -> usize {
    CONTROLLERS.load(Ordering::Acquire)
}

/// At personality start: Ring-3 stdin follows a keyboard that is already
/// attached (one plugged later attaches the terminal on its first key).
pub fn attach_tty_if_keyboard() {
    if TTY_FOLLOWS_KEYBOARD && keyboard_attached() {
        crate::linux::attach_tty();
    }
}

/// The real-hardware input source for `attest` (when any xHCI is up).
#[derive(Debug)]
struct UsbHid;

impl HidSource for UsbHid {
    fn name(&self) -> &'static str {
        "USB HID boot keyboards + mice (xHCI)"
    }
    fn poll(&mut self, out: &mut Vec<RawInput>) {
        out.extend(HID_QUEUE.lock().drain(..).map(|(r, _)| r));
    }
    fn poll_timed(&mut self, _now: u64, out: &mut Vec<(RawInput, u64)>) {
        out.extend(HID_QUEUE.lock().drain(..));
    }
}

/// `attest`'s input source: USB when a controller is attached.
pub fn hid_source() -> Option<Box<dyn HidSource + Send>> {
    (CONTROLLERS.load(Ordering::Acquire) > 0).then(|| Box::new(UsbHid) as Box<dyn HidSource + Send>)
}

/// Inputs dropped because the queue was full.
pub fn dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

/// Start (or stop and return) the self-test tap.
pub fn tap(on: bool) -> Vec<(Input, u64)> {
    let mut t = TAP.lock();
    let old = t.take().unwrap_or_default();
    if on {
        *t = Some(Vec::new());
    }
    old
}

/// Take what the tap collected so far (it stays on).
pub fn tap_take() -> Vec<(Input, u64)> {
    TAP.lock().as_mut().map(core::mem::take).unwrap_or_default()
}

/// One controller as the inventory shows it.
#[derive(Clone, Debug)]
pub struct Summary {
    /// PCI function.
    pub addr: PciAddress,
    /// Devices on root ports.
    pub devices: Vec<DeviceInfo>,
}

/// Every attached controller.
pub fn summaries() -> Vec<Summary> {
    USB.lock().as_ref().map_or_else(Vec::new, |u| {
        u.ctrls.iter().map(|c| Summary { addr: c.binding.addr(), devices: c.x.devices().cloned().collect() }).collect()
    })
}

/// Whether a USB keyboard is attached (a normal boot then serves the
/// console after boot instead of halting the BSP).
pub fn keyboard_attached() -> bool {
    USB.lock().as_ref().is_some_and(|u| u.ctrls.iter().flat_map(|c| c.x.devices()).any(|d| d.keyboards > 0))
}

#[cfg_attr(feature = "selftest", allow(dead_code))]
/// After boot: echo typed keys on the console and keep the BSP in the
/// scheduler (it runs `usb_keeper` and takes the controllers' interrupts).
pub fn serve_console() -> ! {
    ECHO.store(true, Ordering::Release);
    loop {
        sched::wait_until(|| false);
    }
}
