//! Host tests: the driver against the simulated xHCI, plus the pure
//! encodings.

use alloc::vec;
use alloc::vec::Vec;

use popcorn_hal::hid::{Device, Kind};

use crate::hid::{self, Input, Keyboard, Mouse};
use crate::sim::{Sim, SimClock, SimDevice, SimDma, SimRegs, SimRouter};
use crate::spec::{self, Configuration, DeviceDescriptor, cc, ctx, port, trb};
use crate::xhci::{Config, Handoff, Xhci};
use crate::{Dma, UsbError};

type X = Xhci<SimRegs, SimDma, SimClock>;

fn bring_up(sim: &Sim) -> (X, SimRouter) {
    let mut router = SimRouter::default();
    let x = Xhci::init(sim.regs(), sim.dma(), sim.clock(), &mut router, Config::default())
        .map_err(|(e, _, _)| e)
        .expect("init");
    (x, router)
}

fn keys(inputs: &[Input]) -> Vec<(u16, i32)> {
    inputs.iter().filter(|i| i.raw.kind == Kind::Key).map(|i| (i.raw.code, i.raw.value)).collect()
}

fn text(inputs: &[Input]) -> Vec<u8> {
    inputs.iter().filter_map(|i| i.ascii).collect()
}

#[test]
fn bring_up_hands_off_resets_and_starts() {
    let sim = Sim::new();
    let (x, router) = bring_up(&sim);
    let info = x.info().clone();
    assert_eq!(info.version, 0x0110);
    assert_eq!(info.max_ports, 8);
    assert_eq!(info.handoff, Handoff::Released);
    assert_eq!((info.ports_of(2), info.ports_of(3)), (4, 4));
    assert_eq!(info.protocol_of(5).map(|p| p.major), Some(3));
    assert_eq!(info.scratchpads, crate::sim::SCRATCHPADS);
    assert_eq!(info.context_size, 32);
    assert_eq!(info.slots_enabled, 16);
    assert_eq!(info.vector, Some(0x40));
    assert!(router.routed);
    let hc = sim.0.borrow();
    // OS owns it, BIOS let go; SMI enables cleared, events acknowledged.
    assert_eq!(hc.legacy & ((1 << 24) | (1 << 16)), 1 << 24);
    assert_eq!(hc.legctl & !spec::ext::SMI_KEEP, 0);
    assert!(hc.scratch_checked, "scratchpad array not reachable by the controller");
    assert_eq!(hc.usbcmd & 0b1101, 0b1101, "RS | INTE | HSEE");
    assert_eq!(hc.iman & 2, 2);
    assert_eq!(hc.config & 0xff, 16);
    assert!(hc.faults.is_empty());
    drop(hc);
    assert!(!x.broken());
}

#[test]
fn enumerates_root_ports() {
    let sim = Sim::new();
    let (mut x, _) = bring_up(&sim);
    assert_eq!(x.enumerate(), 5);
    let devs: Vec<_> = x.devices().cloned().collect();
    let on = |p: u8| devs.iter().find(|d| d.port == p).expect("device");
    let kbd = on(1);
    assert_eq!((kbd.keyboards, kbd.mice, kbd.vendor, kbd.product), (1, 0, 0x0627, 0x0001));
    assert_eq!(kbd.name.as_deref(), Some("QEMU USB Keyboard"));
    assert_eq!(kbd.speed, spec::speed::FULL);
    assert_eq!(kbd.kind(), "keyboard");
    assert!(kbd.slot != 0 && kbd.error.is_none());
    let mouse = on(2);
    assert_eq!((mouse.keyboards, mouse.mice), (0, 1));
    assert!(mouse.error.is_none(), "{:?}", mouse.error);
    let hub = on(3);
    assert!(hub.hub && hub.slot == 0);
    assert_eq!(hub.kind(), "hub (not supported)");
    let combo = on(4);
    assert_eq!((combo.keyboards, combo.mice), (1, 1));
    assert_eq!(combo.kind(), "keyboard + mouse");
    let stick = on(5);
    assert_eq!((stick.speed, stick.class, stick.slot), (spec::speed::SUPER, 8, 0));
    assert_eq!(stick.kind(), "mass storage");
    // USB2 ports were reset, the USB3 one trained on its own.
    assert_eq!((sim.port_resets(1), sim.port_resets(5)), (1, 0));
    // Released slots are gone from the controller.
    assert_eq!(sim.slots_in_use(), 3);
    // Contexts the controller wrote back: Configured, running endpoints.
    let d = x.find(true).expect("keyboard");
    assert_eq!(x.slot_state(d).map(|s| s.0), Some(3));
    assert_eq!(x.endpoint_state(d, 0), Some(1));
    // Boot protocol and idle on every boot interface (the mouse stalls
    // SET_IDLE: endpoint reset, enumeration continues).
    assert_eq!(sim.device(4).expect("combo").boot_protocol, vec![0, 1]);
    assert_eq!(sim.device(1).expect("kbd").boot_protocol, vec![0], "non-boot HID interface skipped");
    assert!(sim.device(2).expect("mouse").idle_set.is_empty());
    let s = x.stats();
    assert!(s.endpoint_resets >= 1, "SET_IDLE stall recovered");
    // The mouse's EP0 needed its packet size fixed.
    assert!(sim.0.borrow().commands.contains(&trb::EVALUATE_CONTEXT));
    // Every page the driver holds is mapped, and nothing else is.
    assert_eq!(x.pages(), x.dma().mapped_pages());
    let hc = sim.0.borrow();
    assert!(hc.faults.is_empty(), "IOMMU faults: {:x?}", hc.faults);
    assert_eq!(hc.ped_writes, 0, "PORTSC writes must never disable a port");
    assert_eq!(hc.ring_full, 0);
}

#[test]
fn keyboard_reports_become_keys_and_text() {
    let sim = Sim::new();
    let (mut x, _) = bring_up(&sim);
    x.enumerate();
    let mut out = Vec::new();
    x.service(&mut out);
    out.clear();
    // h, i, shift+1, Enter, with releases.
    for r in [
        [0, 0, 0x0b, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0x0c, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0],
        [0x02, 0, 0, 0, 0, 0, 0, 0],
        [0x02, 0, 0x1e, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 1, 1, 1, 1, 1], // rollover: ignored
        [0, 0, 0x28, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        sim.report(1, 0x81, &r);
        x.service(&mut out);
    }
    assert_eq!(text(&out), b"hi!\n");
    assert_eq!(
        keys(&out),
        vec![(35, 1), (35, 0), (23, 1), (23, 0), (42, 1), (2, 1), (42, 0), (2, 0), (28, 1), (28, 0)]
    );
    assert!(out.iter().all(|i| i.raw.device == Device::Keyboard));
    assert_eq!(x.stats().reports, 10);
    assert_eq!(sim.queued(1), 0);
}

#[test]
fn ctrl_letters_type_control_characters() {
    let sim = Sim::new();
    let (mut x, _) = bring_up(&sim);
    x.enumerate();
    let mut out = Vec::new();
    x.service(&mut out);
    out.clear();
    // LCtrl+c, RCtrl+d, LCtrl+LShift+u, Ctrl+[, Esc, then a plain c.
    for r in [
        [0x01, 0, 0, 0, 0, 0, 0, 0],
        [0x01, 0, 0x06, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0],
        [0x10, 0, 0x07, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0],
        [0x03, 0, 0x18, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0],
        [0x01, 0, 0x2f, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0x29, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0x06, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        sim.report(1, 0x81, &r);
        x.service(&mut out);
    }
    assert_eq!(text(&out), [0x03, 0x04, 0x15, 0x1b, 0x1b, b'c']);
    // The evdev view is unchanged: KEY_LEFTCTRL then KEY_C, and so on.
    let presses: Vec<u16> = keys(&out).into_iter().filter(|k| k.1 == 1).map(|k| k.0).collect();
    assert_eq!(presses, [29, 46, 97, 32, 29, 42, 22, 29, 26, 1, 46]);
}

#[test]
fn mouse_reports_become_motion_and_buttons() {
    let sim = Sim::new();
    let (mut x, _) = bring_up(&sim);
    x.enumerate();
    let mut out = Vec::new();
    sim.report(2, 0x81, &[1, 5, 0xfb, 0]);
    sim.report(2, 0x81, &[0, 0, 0, 0xff]);
    x.service(&mut out);
    let ev: Vec<_> = out.iter().map(|i| (i.raw.device, i.raw.kind, i.raw.code, i.raw.value)).collect();
    assert_eq!(
        ev,
        vec![
            (Device::Mouse, Kind::Key, hid::code::BTN_LEFT, 1),
            (Device::Mouse, Kind::Rel, hid::code::REL_X, 5),
            (Device::Mouse, Kind::Rel, hid::code::REL_Y, -5),
            (Device::Mouse, Kind::Key, hid::code::BTN_LEFT, 0),
            (Device::Mouse, Kind::Rel, hid::code::REL_WHEEL, -1),
        ]
    );
    // The combo's two interfaces decode independently.
    out.clear();
    sim.report(4, 0x81, &[0, 0, 0x04, 0, 0, 0, 0, 0]);
    sim.report(4, 0x82, &[2, 1, 1]);
    x.service(&mut out);
    assert_eq!(text(&out), b"a");
    assert!(out.iter().any(|i| i.raw.device == Device::Mouse && i.raw.code == hid::code::BTN_RIGHT));
}

#[test]
fn rings_wrap_with_cycle_toggles() {
    let sim = Sim::new();
    let (mut x, _) = bring_up(&sim);
    x.enumerate();
    let mut out = Vec::new();
    x.service(&mut out);
    let errors = x.stats().transfer_errors;
    for _ in 0..600 {
        x.noop().expect("no-op");
    }
    // 600 key reports through a 255-TRB transfer ring.
    for i in 0..600u32 {
        let usage = if i % 2 == 0 { 0x04 + (i / 2 % 26) as u8 } else { 0 };
        sim.report(1, 0x81, &[0, 0, usage, 0, 0, 0, 0, 0]);
        x.service(&mut out);
    }
    let s = x.stats();
    assert!(s.command_wraps >= 2, "{s:?}");
    assert!(s.event_wraps >= 4, "{s:?}");
    assert_eq!(s.reports, 600);
    assert_eq!(text(&out).len(), 300);
    assert_eq!(s.transfer_errors, errors, "only the mouse's SET_IDLE stall");
    let hc = sim.0.borrow();
    assert_eq!(hc.ring_full, 0);
    assert!(hc.faults.is_empty());
}

#[test]
fn hot_unplug_releases_keys_and_memory() {
    let sim = Sim::new();
    let (mut x, _) = bring_up(&sim);
    x.enumerate();
    let mut out = Vec::new();
    x.service(&mut out);
    let before = x.dma().mapped_pages();
    sim.report(1, 0x81, &[0x01, 0, 0x16, 0, 0, 0, 0, 0]); // LCtrl + s held
    x.service(&mut out);
    out.clear();
    sim.unplug(1);
    x.service(&mut out);
    assert_eq!(keys(&out), vec![(29, 0), (31, 0)], "held keys released on unplug");
    assert!(x.devices().all(|d| d.port != 1));
    // input + output + data pages, EP0 ring, HID ring + buffer.
    assert_eq!(x.dma().mapped_pages(), before - 6);
    assert_eq!(x.pages(), x.dma().mapped_pages());
    sim.plug(1, SimDevice::keyboard());
    x.service(&mut out);
    assert!(x.devices().any(|d| d.port == 1 && d.keyboards == 1));
    assert_eq!(x.dma().mapped_pages(), before);
    assert_eq!(x.stats().hotplug, 2);
    out.clear();
    sim.report(1, 0x81, &[0, 0, 0x05, 0, 0, 0, 0, 0]);
    x.service(&mut out);
    assert_eq!(text(&out), b"b");
}

#[test]
fn rogue_dma_is_stopped_by_the_iommu() {
    let sim = Sim::new();
    let (mut x, _) = bring_up(&sim);
    x.enumerate();
    let d = x.find(true).expect("keyboard");
    let mapped = x.dma().mapped_pages();
    // A freed page's IOVA stays unmapped: bait nothing there. The
    // controller's write to an IOVA the driver never mapped faults.
    let rogue = 0x7000_0000;
    let r = x.control_in_at(d, rogue, 18);
    assert!(r.is_ok());
    let hc = sim.0.borrow();
    assert_eq!(hc.faults, vec![rogue]);
    assert!(!hc.mem.contains_key(&rogue));
    drop(hc);
    assert_eq!(x.dma().mapped_pages(), mapped);
    // The device still works.
    let mut out = Vec::new();
    sim.report(1, 0x81, &[0, 0, 0x06, 0, 0, 0, 0, 0]);
    x.service(&mut out);
    assert_eq!(text(&out), b"c");
}

#[test]
fn shutdown_frees_everything() {
    let sim = Sim::new();
    let (mut x, _) = bring_up(&sim);
    x.enumerate();
    assert!(x.dma().mapped_pages() > 10);
    let (_regs, dma) = x.shutdown();
    assert_eq!(dma.mapped_pages(), 0);
    let hc = sim.0.borrow();
    assert_eq!(hc.usbcmd & 1, 0, "halted");
    assert_eq!(sim.slots_in_use(), 0, "reset forgot every slot");
    // A second bring-up on the same controller works.
    drop(hc);
    let (mut x, _) = bring_up(&sim);
    assert_eq!(x.enumerate(), 5);
    let (_, dma) = x.shutdown();
    assert_eq!(dma.mapped_pages(), 0);
}

#[test]
fn handoff_variants_and_refusals() {
    // The BIOS never lets go: forced after the timeout.
    let sim = Sim::new();
    sim.0.borrow_mut().bios_release = None;
    let (x, _) = bring_up(&sim);
    assert_eq!(x.info().handoff, Handoff::Forced);
    assert_eq!(sim.0.borrow().legacy & (1 << 16), 0);
    drop(x.shutdown());

    // No legacy capability.
    let sim = Sim::new();
    sim.0.borrow_mut().no_legacy = true;
    let (x, _) = bring_up(&sim);
    assert_eq!(x.info().handoff, Handoff::NoLegacy);
    assert_eq!(x.info().protocols.len(), 2);
    drop(x.shutdown());

    // Nothing behind the BAR.
    let sim = Sim::new();
    sim.0.borrow_mut().absent = true;
    let mut router = SimRouter::default();
    let Err((e, _, dma)) = Xhci::init(sim.regs(), sim.dma(), sim.clock(), &mut router, Config::default()) else {
        panic!("absent controller accepted")
    };
    assert!(matches!(e, UsbError::NotSupported(_)));
    assert_eq!(dma.mapped_pages(), 0);
}

#[test]
fn a_wedged_controller_times_out_without_panicking() {
    let sim = Sim::new();
    let (mut x, _) = bring_up(&sim);
    sim.0.borrow_mut().wedged = true;
    assert_eq!(x.noop(), Err(UsbError::Timeout("no-op")));
    assert!(x.broken());
    assert_eq!(x.enumerate(), 0);
    let mut out = Vec::new();
    assert_eq!(x.service(&mut out), 0);
    let (_, dma) = x.shutdown();
    assert_eq!(dma.mapped_pages(), 0);
}

#[test]
fn hid_tables() {
    assert_eq!(hid::linux_key(0x04), 30); // a
    assert_eq!(hid::linux_key(0x1d), 44); // z
    assert_eq!(hid::linux_key(0x27), 11); // 0
    assert_eq!(hid::linux_key(0x29), 1); // Esc
    assert_eq!(hid::linux_key(0x3a), 59); // F1
    assert_eq!(hid::linux_key(0x45), 88); // F12
    assert_eq!(hid::linux_key(0x52), 103); // Up
    assert_eq!(hid::linux_key(0x62), 82); // KP0
    assert_eq!(hid::linux_key(0x65), 127); // Compose
    assert_eq!(hid::linux_key(0xe1), 42); // LShift
    assert_eq!(hid::linux_key(0xe7), 126); // RMeta
    // Past the 101-key block, as Linux's hid_keyboard maps it.
    assert_eq!(hid::linux_key(0x66), 116); // Power
    assert_eq!(hid::linux_key(0x67), 117); // KP=
    let f13_f24: Vec<u16> = (0x68..=0x73).map(hid::linux_key).collect();
    assert_eq!(f13_f24, (183..=194).collect::<Vec<u16>>(), "F13..F24");
    assert_eq!(hid::linux_key(0x72), 193); // F23 (the Copilot key's usage)
    assert_eq!(hid::linux_key(0x7f), 113); // Mute
    assert_eq!(hid::linux_key(0x80), 115); // Volume Up
    assert_eq!(hid::linux_key(0x81), 114); // Volume Down
    assert_eq!(hid::linux_key(0x87), 89); // RO
    assert_eq!(hid::linux_key(0x89), 124); // Yen
    assert_eq!(hid::linux_key(0x90), 122); // Hangeul
    assert_eq!(hid::linux_key(0x9c), 111); // Clear -> Delete
    assert_eq!(hid::linux_key(0xb6), 179); // KP (
    assert_eq!(hid::linux_key(0xe8), 164); // Play/Pause
    for unk in [0x00, 0x01, 0x82, 0x84, 0x86, 0x95, 0xa4, 0xa5, 0xdf, 0xfc, 0xff] {
        assert_eq!(hid::linux_key(unk), 0, "usage {unk:#x} has no Linux key");
    }
    assert!((0..=255u8).all(|u| hid::linux_key(u) <= 248), "every code fits EVIOCGBIT's 1..=248");
    assert_eq!(hid::ascii(0x04, true), Some(b'A'));
    assert_eq!(hid::ascii(0x1f, true), Some(b'@'));
    assert_eq!(hid::ascii(0x38, false), Some(b'/'));
    assert_eq!(hid::ascii(0x34, true), Some(b'"'));
    assert_eq!(hid::ascii(0x2a, false), Some(0x08));
    assert_eq!(hid::ascii(0x3a, false), None);
    assert_eq!(hid::typed(0x04, hid::CTRL & 0x01), Some(0x01)); // ^A
    assert_eq!(hid::typed(0x1d, hid::CTRL & 0x10), Some(0x1a)); // ^Z
    assert_eq!(hid::typed(0x06, hid::CTRL | hid::SHIFT), Some(0x03), "Ctrl+Shift+C is still ^C");
    assert_eq!(hid::typed(0x30, 0x01), Some(0x1d)); // Ctrl+]
    assert_eq!(hid::typed(0x31, 0x01), Some(0x1c)); // Ctrl+\
    assert_eq!(hid::typed(0x1e, 0x01), Some(b'1'), "Ctrl+1 types 1");
    assert_eq!(hid::typed(0x28, 0x01), Some(b'\n'));
    assert_eq!(hid::typed(0x29, 0), Some(0x1b)); // Esc
    assert_eq!(hid::typed(0x04, hid::SHIFT), Some(b'A'));
    assert_eq!(hid::typed(0x04, 0x04), Some(b'a'), "Alt is not Ctrl");
    assert_eq!(hid::typed(0x3a, 0x01), None);

    let mut k = Keyboard::default();
    let mut out = Vec::new();
    k.report(&[0, 0, 4, 5], &mut out); // short report: two keys
    k.report(&[0], &mut out);
    assert_eq!(k.rollover, 1);
    k.release_all(&mut out);
    assert_eq!(keys(&out), vec![(30, 1), (48, 1), (30, 0), (48, 0)]);

    let mut m = Mouse::default();
    out.clear();
    m.report(&[7, 0x80, 0x7f], &mut out);
    m.release_all(&mut out);
    assert_eq!(out.len(), 3 + 2 + 3);
    assert_eq!(out[3].raw.value, -128);
    assert_eq!(out[4].raw.value, 127);
}

#[test]
fn encodings() {
    // Scratchpad count across the split field.
    assert_eq!(spec::cap::scratchpads((1 << 21) | (3 << 27)), 35);
    // Interrupt intervals: 10 ms at full speed -> 2^6 microframes; HS
    // bInterval 4 -> 2^3.
    assert_eq!(ctx::interval(spec::speed::FULL, 10), 6);
    assert_eq!(ctx::interval(spec::speed::LOW, 255), 10);
    assert_eq!(ctx::interval(spec::speed::FULL, 1), 3);
    assert_eq!(ctx::interval(spec::speed::HIGH, 4), 3);
    assert_eq!(ctx::interval(spec::speed::SUPER, 0), 0);
    assert_eq!(ctx::dci(0x81), 3);
    assert_eq!(ctx::dci(0x02), 4);
    let ep = ctx::endpoint(spec::ep_type::INTERRUPT_IN, 8, 0, 6, 0x1234_5000, 8);
    assert_eq!(ep[0] >> 16 & 0xff, 6);
    assert_eq!(ep[1] >> 3 & 7, 7);
    assert_eq!(ep[1] >> 16, 8);
    assert_eq!(ep[1] >> 1 & 3, 3, "CErr 3");
    assert_eq!(ep[2], 0x1234_5001);
    assert_eq!(ep[4], 8 | (8 << 16));
    assert_eq!(port::neutral(0xffff_ffff, port::PR), port::PRESERVE | port::PR);
    assert_eq!(port::neutral(0xffff_ffff, 0) & (port::PED | port::CHANGES), 0);
    assert_eq!(spec::completion_name(cc::STALL), "stall");
    assert_eq!(spec::usb::setup(0x80, 6, 0x0100, 0, 18), 0x0012_0000_0100_0680);

    // Device descriptor: SuperSpeed packet size is an exponent.
    let mut d = vec![18, 1, 0, 3, 0, 0, 0, 9, 1, 2, 3, 4, 0, 1, 1, 2, 0, 1];
    let dd = DeviceDescriptor::parse(&d).expect("device");
    assert_eq!((dd.vendor, dd.product, dd.ep0_packet(4)), (0x0201, 0x0403, Some(512)));
    assert_eq!(dd.ep0_packet(1), None);
    d[1] = 2;
    assert!(DeviceDescriptor::parse(&d).is_none());

    // Configuration: boot keyboard on a SuperSpeed device (companion
    // burst), a report-protocol HID interface skipped, a truncated
    // trailing descriptor ignored.
    let mut c = vec![9, 2, 0, 0, 2, 7, 0, 0x80, 50];
    c.extend_from_slice(&[9, 4, 0, 0, 1, 3, 1, 1, 0]);
    c.extend_from_slice(&[7, 5, 0x81, 3, 8, 0, 4]);
    c.extend_from_slice(&[6, 48, 2, 0, 0, 0]);
    c.extend_from_slice(&[9, 4, 1, 0, 1, 3, 0, 0, 0]);
    c.extend_from_slice(&[7, 5, 0x82, 3, 64, 0, 1]);
    c.extend_from_slice(&[9, 4, 2]); // truncated
    let total = c.len() as u16;
    c[2..4].copy_from_slice(&total.to_le_bytes());
    let cfg = Configuration::parse(&c).expect("configuration");
    assert_eq!(cfg.value, 7);
    assert_eq!(cfg.boot.len(), 1);
    assert_eq!(cfg.boot[0].burst, 2);
    assert_eq!(cfg.boot[0].interval, 4);
    assert_eq!(cfg.interfaces, 2);
    assert!(Configuration::parse(&[9, 4, 0, 0, 0, 0, 0, 0, 0]).is_none());

    assert_eq!(spec::string_ascii(&[8, 3, b'H', 0, b'i', 0, 0x41, 0x26], 10).as_deref(), Some("Hi?"));
    assert_eq!(spec::string_ascii(&[2, 3], 10), None);
}

/// The "Copilot" / AI key: Left Meta + Left Shift + F23 (usage 0x72).
#[test]
fn copilot_key_reports_meta_shift_f23() {
    use popcorn_hal::hid::Kind;
    let presses = |out: &[hid::Input]| -> Vec<(u16, i32)> {
        out.iter().filter(|i| i.raw.kind == Kind::Key).map(|i| (i.raw.code, i.raw.value)).collect()
    };
    // One report holding all three (bit order, as Linux's modifier field).
    let mut k = hid::Keyboard::default();
    let mut out = Vec::new();
    k.report(&[0x0a, 0, 0x72, 0, 0, 0, 0, 0], &mut out);
    assert_eq!(presses(&out), [(42, 1), (125, 1), (193, 1)]);
    assert!(out.iter().all(|i| i.ascii.is_none()), "F23 types nothing");
    out.clear();
    k.report(&[0; 8], &mut out);
    assert_eq!(presses(&out), [(42, 0), (125, 0), (193, 0)]);
    // Meta first, then Shift, then F23 in separate reports: 125, 42, 193.
    let mut k = hid::Keyboard::default();
    let mut out = Vec::new();
    k.report(&[0x08, 0, 0, 0, 0, 0, 0, 0], &mut out);
    k.report(&[0x0a, 0, 0, 0, 0, 0, 0, 0], &mut out);
    k.report(&[0x0a, 0, 0x72, 0, 0, 0, 0, 0], &mut out);
    k.release_all(&mut out);
    assert_eq!(presses(&out), [(125, 1), (42, 1), (193, 1), (42, 0), (125, 0), (193, 0)]);
}
