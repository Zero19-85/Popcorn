//! USB: every xHCI (class 0C:03:30, up to [`MAX_CONTROLLERS`], address
//! order) attached behind its own IOMMU domain (`popcorn_usb::hw::attach`:
//! refused without an enforcing IOMMU, fresh default-deny domain *before*
//! bus mastering, interrupter 0 on MSI-X entry 0 or MSI, on CPU 0), its
//! root ports enumerated, HID boot keyboards and mice read by the `usbd`
//! thread.
//!
//! `usbd` services every controller under `USB`, then (with `USB`
//! dropped) stamps what arrived with the TSC and queues it on `HID_QUEUE`,
//! which `attest`'s HID source drains: real input replaces the simulated
//! player whenever a controller is attached. The queue is bounded (oldest
//! dropped) because input is only collected while a sealed session has the
//! focus. Key presses are echoed on the console once boot is complete
//! ([`serve_console`]), never while a sealed session has the input focus
//! (`attest::input_sealed`).
//!
//! Lock order: `USB` (sleeping mutex) is never held with another sleeping
//! mutex and never taken under a spinlock; `HID_QUEUE` and `TAP` are
//! leaves (never held across anything else; `attestd` drains `HID_QUEUE`
//! under `ATTEST`).
#![cfg_attr(not(feature = "selftest-xhci"), allow(dead_code))] // inspection API: first user is the xHCI self-test

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use popcorn_agent::sched::{self, Placement, Process, Tid};
use popcorn_agent::sync::Mutex;
use popcorn_frame::cpu;
use popcorn_frame::pci::PciAddress;
use popcorn_frame::sync::SpinLock;
use popcorn_hal::hid::{HidSource, RawInput};
use popcorn_usb::hid::Input;
use popcorn_usb::hw::{self, Binding, HwXhci};
use popcorn_usb::spec::speed;
use popcorn_usb::xhci::{Config, DeviceInfo};

use crate::{attest, kprint, kprintln, platform};

/// Controllers attached at most.
pub const MAX_CONTROLLERS: usize = 8;
/// CPU the interrupts target.
const IRQ_CPU: usize = 0;
/// `usbd` period with HID devices (a fallback to the interrupt) / without
/// (hot plug).
const HID_PERIOD_NS: u64 = 8_000_000;
const IDLE_PERIOD_NS: u64 = 100_000_000;
/// Stamped inputs kept for `attestd` at most.
const QUEUE_MAX: usize = 512;

/// One controller.
pub struct Ctrl {
    /// The driver.
    pub x: HwXhci,
    /// Its PCI function, domain and interrupt.
    pub binding: Binding,
}

/// Every attached controller.
pub struct Usb {
    /// Controllers, address order.
    pub ctrls: Vec<Ctrl>,
}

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
/// Stamped input for `attestd` (leaf).
static HID_QUEUE: SpinLock<VecDeque<(RawInput, u64)>> = SpinLock::new(VecDeque::new());
/// Self-test tap: every decoded input with its TSC (leaf).
static TAP: SpinLock<Option<Vec<(Input, u64)>>> = SpinLock::new(None);
/// Readings handed out without a calibrated clock (1 us each).
static FALLBACK_NS: AtomicU64 = AtomicU64::new(0);

/// Interrupter 0's MSI-X / MSI handler (interrupt context): wake `usbd`.
fn on_irq(_vector: u8, _cpu: usize) {
    IRQS.fetch_add(1, Ordering::Relaxed);
    kick();
}

/// Wake `usbd`.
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

/// One device line.
pub fn describe(d: &DeviceInfo) -> alloc::string::String {
    let mut s =
        alloc::format!("port {} {} {} {:04x}:{:04x}", d.port, speed::name(d.speed), d.kind(), d.vendor, d.product);
    if let Some(n) = &d.name {
        s.push_str(&alloc::format!(" \"{}\"", n));
    }
    if d.keyboards + d.mice > 0 {
        s.push_str(" (HID boot protocol)");
    }
    if let Some(e) = d.error {
        s.push_str(&alloc::format!(": \x1b[93m{}\x1b[0m", e));
    }
    s
}

fn attach(addr: PciAddress, log: bool) -> Option<Ctrl> {
    let frames = popcorn_mm::frames()?;
    let (mut x, binding) = match hw::attach(addr, frames, on_irq, IRQ_CPU, clock, Config::default()) {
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
    Some(Ctrl { x, binding })
}

/// Attach every xHCI, enumerate, start `usbd`.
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
    let usb = Usb { ctrls };
    let (kbd, mice) = usb
        .ctrls
        .iter()
        .flat_map(|c| c.x.devices())
        .fold((0, 0), |(k, m), d| (k + usize::from(d.keyboards), m + usize::from(d.mice)));
    *USB.lock() = Some(usb);
    let mut p = Process::kernel("usb");
    match p.spawn_on("usbd", None, Placement::Any, usbd) {
        Ok(t) => USBD.store(t.0, Ordering::Release),
        Err(e) => kprintln!("  usb         \x1b[91musbd not started: {:?}\x1b[0m", e),
    }
    kprintln!(
        "  usb         {} keyboard(s), {} mouse/mice: boot reports TSC-stamped on arrival for attest (HID provenance), console echo after boot",
        kbd,
        mice
    );
}

/// Detach every controller (self-test): reverse of [`attach_all`].
pub fn detach_all() -> usize {
    let Some(usb) = USB.lock().take() else { return 0 };
    let n = usb.ctrls.len();
    for c in usb.ctrls {
        c.binding.detach(c.x);
    }
    CONTROLLERS.store(0, Ordering::Release);
    HID_QUEUE.lock().clear();
    n
}

/// Attach every xHCI again (self-test); returns how many came up.
pub fn attach_all() -> usize {
    let ctrls: Vec<Ctrl> = find().into_iter().filter_map(|a| attach(a, false)).collect();
    let n = ctrls.len();
    CONTROLLERS.store(n, Ordering::Release);
    *USB.lock() = Some(Usb { ctrls });
    kick();
    n
}

/// Run `f` on the controllers (`USB` held).
pub fn with<T>(f: impl FnOnce(&mut Usb) -> T) -> Option<T> {
    USB.lock().as_mut().map(f)
}

fn usbd() {
    let mut inputs: Vec<Input> = Vec::new();
    loop {
        let (hid, stamped) = {
            let mut g = USB.lock();
            match g.as_mut() {
                Some(u) => {
                    for c in &mut u.ctrls {
                        c.x.service(&mut inputs);
                    }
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

/// Queue for `attestd`, feed the self-test tap, echo.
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
    if ECHO.load(Ordering::Acquire) && !attest::input_sealed() {
        for c in inputs.iter().filter_map(|i| i.ascii) {
            match c {
                0x08 => kprint!("\x08 \x08"),
                b'\n' => kprintln!(),
                c => kprint!("{}", c as char),
            }
        }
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

#[cfg_attr(feature = "selftest", allow(dead_code))]
/// Whether a USB keyboard is attached (a normal boot then serves the
/// console after boot instead of halting the BSP).
pub fn keyboard_attached() -> bool {
    USB.lock().as_ref().is_some_and(|u| u.ctrls.iter().flat_map(|c| c.x.devices()).any(|d| d.keyboards > 0))
}

#[cfg_attr(feature = "selftest", allow(dead_code))]
/// After boot: echo typed keys on the console and keep the BSP in the
/// scheduler (it runs `usbd` and takes the controllers' interrupts).
pub fn serve_console() -> ! {
    ECHO.store(true, Ordering::Release);
    loop {
        sched::wait_until(|| false);
    }
}
