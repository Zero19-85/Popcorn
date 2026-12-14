//! Host tests: mouse reports in both protocols. Boot reports are
//! `[buttons, dx, dy, (wheel)]`; report-protocol mice (gaming, wireless)
//! are laid out by their report descriptor, often with a leading report ID
//! and 12- or 16-bit axes. Read as boot reports, `[ID, buttons, dx, dy]`
//! turns a click into motion right and horizontal motion into vertical
//! motion, and loses dy: the decoder must follow the descriptor.

use alloc::vec;
use alloc::vec::Vec;

use seraph_hal::hid::{Device, Kind};

use crate::Dma;
use crate::hid::{Input, Mouse, code};
use crate::report::{MouseMap, ReportError, Value, parse_mouse};
use crate::sim::{Sim, SimDevice, SimRouter};
use crate::spec::usb;
use crate::xhci::{Config, Xhci};

/// QEMU's usb-mouse: no report ID, 3 buttons + 5 bits of padding, then
/// X, Y, wheel as signed bytes (the boot layout).
const BOOT_LIKE: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, // GD Mouse, Pointer
    0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, // buttons
    0x95, 0x01, 0x75, 0x05, 0x81, 0x01, // padding
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x03, 0x81,
    0x06, // X, Y, wheel: relative
    0xc0, 0xc0,
];

/// The field report's layout: report ID 1, five buttons + 3 bits of
/// padding, X, Y, wheel as signed bytes: `[1, buttons, dx, dy, wheel]`.
const ID_8BIT: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x01, 0x09, 0x01, 0xa1, 0x00, // report ID 1
    0x05, 0x09, 0x19, 0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02, // 5 buttons
    0x95, 0x01, 0x75, 0x03, 0x81, 0x01, // padding
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x03, 0x81,
    0x06, // X, Y, wheel
    0xc0, 0xc0,
];

/// A gaming mouse: report ID 2, 16 buttons, 16-bit X / Y (-32767..32767),
/// a wheel byte and AC Pan (Consumer 0x238, not read); a second top-level
/// collection with report ID 3 (Consumer keys) on the same interface.
const ID_16BIT: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x02, 0x09, 0x01, 0xa1, 0x00, // report ID 2
    0x05, 0x09, 0x19, 0x01, 0x29, 0x10, 0x15, 0x00, 0x25, 0x01, 0x95, 0x10, 0x75, 0x01, 0x81, 0x02, // 16 buttons
    0x05, 0x01, 0x16, 0x01, 0x80, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x02, 0x09, 0x30, 0x09, 0x31, 0x81,
    0x06, // X, Y: 16 bits
    0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x01, 0x09, 0x38, 0x81, 0x06, // wheel
    0x05, 0x0c, 0x0a, 0x38, 0x02, 0x95, 0x01, 0x81, 0x06, // AC Pan
    0xc0, 0xc0, //
    0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x85, 0x03, 0x15, 0x00, 0x26, 0xff, 0x03, 0x19, 0x00, 0x2a, 0xff, 0x03, 0x75,
    0x10, 0x95, 0x01, 0x81, 0x00, 0xc0, // report ID 3: consumer array
];

/// A wireless receiver's mouse: report ID 2, 16 buttons, 12-bit X / Y
/// (-2047..2047) packed into three bytes, a wheel byte.
const ID_12BIT: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x02, 0x09, 0x01, 0xa1, 0x00, // report ID 2
    0x05, 0x09, 0x19, 0x01, 0x29, 0x10, 0x15, 0x00, 0x25, 0x01, 0x95, 0x10, 0x75, 0x01, 0x81, 0x02, // 16 buttons
    0x05, 0x01, 0x16, 0x01, 0xf8, 0x26, 0xff, 0x07, 0x75, 0x0c, 0x95, 0x02, 0x09, 0x30, 0x09, 0x31, 0x81,
    0x06, // X, Y: 12 bits
    0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x01, 0x09, 0x38, 0x81, 0x06, // wheel
    0xc0, 0xc0,
];

/// A combo interface: a keyboard in report 1, the mouse in report 2.
const COMBO: &[u8] = &[
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x85, 0x01, // keyboard, report ID 1
    0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, // modifiers
    0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x26, 0xff, 0x00, 0x19, 0x00, 0x2a, 0xff, 0x00, 0x81, 0x00, // keys
    0xc0, //
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x02, 0x09, 0x01, 0xa1, 0x00, // mouse, report ID 2
    0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, // buttons
    0x95, 0x01, 0x75, 0x05, 0x81, 0x01, // padding
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06, // X, Y
    0xc0, 0xc0,
];

/// A tablet: absolute X / Y only.
const TABLET: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, //
    0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, //
    0x95, 0x01, 0x75, 0x05, 0x81, 0x01, //
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02, //
    0xc0, 0xc0,
];

type Ev = (Kind, u16, i32);

fn events(out: &[Input]) -> Vec<Ev> {
    assert!(out.iter().all(|i| i.raw.device == Device::Mouse && i.ascii.is_none()));
    out.iter().map(|i| (i.raw.kind, i.raw.code, i.raw.value)).collect()
}

fn decode(m: &mut Mouse, reports: &[&[u8]]) -> Vec<Ev> {
    let mut out = Vec::new();
    for r in reports {
        m.report(r, &mut out);
    }
    events(&out)
}

const fn key(code: u16, v: i32) -> Ev {
    (Kind::Key, code, v)
}

const fn rel(code: u16, v: i32) -> Ev {
    (Kind::Rel, code, v)
}

#[test]
fn boot_reports_of_three_and_four_bytes() {
    let mut m = Mouse::default();
    assert!(!m.report_protocol());
    let ev = decode(&mut m, &[&[0x01, 0x05, 0xfb], &[0x00, 0xff, 0x00, 0x01], &[0x02, 0, 0], &[0x02, 0x80, 0x7f]]);
    assert_eq!(
        ev,
        vec![
            key(code::BTN_LEFT, 1),
            rel(code::REL_X, 5),
            rel(code::REL_Y, -5),
            key(code::BTN_LEFT, 0),
            rel(code::REL_X, -1),
            rel(code::REL_WHEEL, 1),
            key(code::BTN_RIGHT, 1),
            rel(code::REL_X, -128),
            rel(code::REL_Y, 127),
        ]
    );
    assert_eq!(decode(&mut m, &[&[0x02, 1]]), vec![], "a short report changes nothing");
    assert_eq!(m.short, 1);
    let mut out = Vec::new();
    m.release_all(&mut out);
    assert_eq!(events(&out), vec![key(code::BTN_RIGHT, 0)]);
}

#[test]
fn a_boot_like_descriptor_maps_to_the_boot_layout() {
    let map = parse_mouse(BOOT_LIKE).expect("QEMU's mouse");
    let byte = |offset: u32| Value { offset, size: 8, signed: true };
    let bit = |offset: u32| Some(Value { offset, size: 1, signed: false });
    assert_eq!(
        map,
        MouseMap {
            ids: false,
            report_id: 0,
            buttons: [bit(0), bit(1), bit(2)],
            x: byte(8),
            y: byte(16),
            wheel: Some(byte(24)),
        }
    );
    // Through the descriptor or as boot reports: the same events.
    let reports: [&[u8]; 3] = [&[0x01, 0x05, 0xfb, 0x00], &[0x00, 0x00, 0x00, 0xff], &[0x04, 0x80, 0x7f, 0x00]];
    let mut boot = Mouse::default();
    let mut desc = Mouse::with_map(map);
    assert!(desc.report_protocol());
    assert_eq!(decode(&mut desc, &reports), decode(&mut boot, &reports));
}

#[test]
fn a_leading_report_id_is_not_read_as_buttons() {
    let map = parse_mouse(ID_8BIT).expect("report ID mouse");
    assert!(map.ids);
    assert_eq!(map.report_id, 1);
    // Click, move right + down, release with a wheel notch, move up.
    let reports: [&[u8]; 4] = [&[1, 0x01, 0, 0, 0], &[1, 0x01, 7, 3, 0], &[1, 0x00, 0, 0, 0xff], &[1, 0, 0, 0xf6, 0]];
    let want = vec![
        key(code::BTN_LEFT, 1),
        rel(code::REL_X, 7),
        rel(code::REL_Y, 3),
        key(code::BTN_LEFT, 0),
        rel(code::REL_WHEEL, -1),
        rel(code::REL_Y, -10),
    ];
    assert_eq!(decode(&mut Mouse::with_map(map), &reports), want);
    // The bug this replaces: the same reports read as boot reports hold
    // "left" down for good (the ID), turn the click into X, X into Y and
    // drop Y.
    let wrong = decode(&mut Mouse::default(), &reports);
    assert_eq!(wrong[..3], [key(code::BTN_LEFT, 1), rel(code::REL_X, 1), rel(code::REL_X, 1)]);
    assert!(!wrong.contains(&rel(code::REL_Y, -10)));
}

#[test]
fn sixteen_bit_axes_and_other_reports_on_the_interface() {
    let map = parse_mouse(ID_16BIT).expect("gaming mouse");
    assert_eq!((map.ids, map.report_id), (true, 2));
    assert_eq!(
        (map.x, map.y),
        (Value { offset: 16, size: 16, signed: true }, Value { offset: 32, size: 16, signed: true })
    );
    assert_eq!(map.wheel, Some(Value { offset: 48, size: 8, signed: true }));
    let mut m = Mouse::with_map(map);
    // Right button, dx = -300, dy = +1000, wheel +1, pan 5 (not read).
    let ev = decode(&mut m, &[&[2, 0x02, 0x00, 0xd4, 0xfe, 0xe8, 0x03, 0x01, 0x05]]);
    assert_eq!(
        ev,
        vec![key(code::BTN_RIGHT, 1), rel(code::REL_X, -300), rel(code::REL_Y, 1000), rel(code::REL_WHEEL, 1)]
    );
    // Extremes, and buttons 4..16 (not reported) change nothing.
    let ev = decode(&mut m, &[&[2, 0x02, 0xff, 0x01, 0x80, 0xff, 0x7f, 0x00, 0x00]]);
    assert_eq!(ev, vec![rel(code::REL_X, -32767), rel(code::REL_Y, 32767)]);
    // A consumer report (ID 3) and a short pointer report: not motion.
    assert_eq!(decode(&mut m, &[&[3, 0xe9, 0x00], &[2, 0x00, 0x00, 0x10]]), vec![]);
    assert_eq!((m.other, m.short), (1, 1));
    let mut out = Vec::new();
    m.release_all(&mut out);
    assert_eq!(events(&out), vec![key(code::BTN_RIGHT, 0)]);
}

#[test]
fn twelve_bit_axes_packed_into_three_bytes() {
    let map = parse_mouse(ID_12BIT).expect("wireless mouse");
    assert_eq!(
        (map.x, map.y),
        (Value { offset: 16, size: 12, signed: true }, Value { offset: 28, size: 12, signed: true })
    );
    assert_eq!(map.wheel, Some(Value { offset: 40, size: 8, signed: true }));
    // Middle button, dx = -300 (0xed4), dy = +200 (0x0c8), wheel -1.
    let ev = decode(&mut Mouse::with_map(map), &[&[2, 0x04, 0x00, 0xd4, 0x8e, 0x0c, 0xff]]);
    assert_eq!(
        ev,
        vec![key(code::BTN_MIDDLE, 1), rel(code::REL_X, -300), rel(code::REL_Y, 200), rel(code::REL_WHEEL, -1)]
    );
}

#[test]
fn a_combo_interface_reads_only_the_pointer_report() {
    let map = parse_mouse(COMBO).expect("combo");
    assert_eq!((map.report_id, map.wheel), (2, None));
    let mut m = Mouse::with_map(map);
    let ev = decode(&mut m, &[&[1, 0x02, 0, 0x04, 0, 0, 0, 0, 0], &[2, 0x01, 0x02, 0xfe]]);
    assert_eq!(ev, vec![key(code::BTN_LEFT, 1), rel(code::REL_X, 2), rel(code::REL_Y, -2)]);
    assert_eq!(m.other, 1, "the keyboard report");
}

#[test]
fn descriptors_without_a_relative_pointer_are_refused() {
    assert_eq!(parse_mouse(TABLET), Err(ReportError::NoPointer));
    // Consumer keys only.
    assert_eq!(parse_mouse(&ID_16BIT[ID_16BIT.len() - 25..]), Err(ReportError::NoPointer));
    // X in one report, Y in another.
    let split = [
        &[0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x01][..],
        &[0x85, 0x01, 0x09, 0x30, 0x81, 0x06, 0x85, 0x02, 0x09, 0x31, 0x81, 0x06, 0xc0],
    ]
    .concat();
    assert_eq!(parse_mouse(&split), Err(ReportError::NoPointer));
    // The pointer past the 64 bytes decoded.
    let far = [
        &[0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x75, 0x08, 0x95, 0x40, 0x81, 0x01][..],
        &[0x15, 0x81, 0x25, 0x7f, 0x95, 0x02, 0x09, 0x30, 0x09, 0x31, 0x81, 0x06, 0xc0],
    ]
    .concat();
    assert_eq!(parse_mouse(&far), Err(ReportError::TooBig));
    assert_eq!(parse_mouse(&BOOT_LIKE[..BOOT_LIKE.len() - 1]), Err(ReportError::Unbalanced));
    // Arbitrary bytes after a real descriptor prefix, and arbitrary
    // reports through whatever parses: never a panic.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut parsed = 0;
    for round in 0..20_000 {
        let base = [BOOT_LIKE, ID_8BIT, ID_12BIT, ID_16BIT, COMBO][round % 5];
        let mut d: Vec<u8> = base[..(next() as usize % (base.len() + 1))].to_vec();
        d.extend((0..(next() % 24) as usize).map(|_| next() as u8));
        if let Ok(map) = parse_mouse(&d) {
            parsed += 1;
            let mut m = Mouse::with_map(map);
            let mut out = Vec::new();
            for _ in 0..8 {
                let r: Vec<u8> = (0..(next() % 70) as usize).map(|_| next() as u8).collect();
                m.report(&r, &mut out);
            }
            m.release_all(&mut out);
            assert!(out.iter().all(|i| i.raw.device == Device::Mouse));
        }
    }
    assert!(parsed > 0, "some descriptors parse");
}

/// A controller with `mouse` on root port 2, enumerated, its first
/// completions drained.
fn with_mouse(mouse: SimDevice) -> (Sim, Xhci<crate::sim::SimRegs, crate::sim::SimDma, crate::sim::SimClock>) {
    let sim = Sim::new();
    sim.unplug(2);
    sim.plug(2, mouse);
    let mut router = SimRouter::default();
    let mut x = Xhci::init(sim.regs(), sim.dma(), sim.clock(), &mut router, Config::default())
        .map_err(|(e, _, _)| e)
        .expect("init");
    x.enumerate();
    x.service(&mut Vec::new());
    (sim, x)
}

#[test]
fn a_report_id_mouse_stays_in_report_protocol_and_decodes() {
    let (sim, mut x) = with_mouse(SimDevice::report_mouse(ID_8BIT, 8));
    let dev = x.devices().find(|d| d.port == 2).cloned().expect("mouse");
    assert_eq!((dev.mice, dev.report_mice, dev.keyboards, dev.consumer), (1, 1, 0, 0));
    assert!(dev.error.is_none(), "{:?}", dev.error);
    let m = sim.device(2).expect("mouse");
    assert_eq!((m.report_protocol, m.boot_protocol), (vec![0], vec![]), "SET_PROTOCOL(report), never boot");
    let report_req = (0x81, usb::GET_DESCRIPTOR, u16::from(usb::REPORT) << 8, 0);
    assert!(sim.0.borrow().requests.contains(&report_req), "report descriptor read");
    let mut out = Vec::new();
    // Up, then left, then a click: the field report's three gestures.
    sim.report(2, 0x81, &[1, 0x00, 0x00, 0xf8, 0x00]);
    sim.report(2, 0x81, &[1, 0x00, 0xf8, 0x00, 0x00]);
    sim.report(2, 0x81, &[1, 0x01, 0x00, 0x00, 0x00]);
    x.service(&mut out);
    assert_eq!(events(&out), vec![rel(code::REL_Y, -8), rel(code::REL_X, -8), key(code::BTN_LEFT, 1)]);
    // Unplugged with the button held: released.
    out.clear();
    sim.unplug(2);
    x.service(&mut out);
    assert_eq!(events(&out), vec![key(code::BTN_LEFT, 0)]);
    assert_eq!(x.pages(), x.dma().mapped_pages());
    assert!(sim.0.borrow().faults.is_empty());
}

#[test]
fn a_wide_axis_mouse_through_the_controller() {
    let (sim, mut x) = with_mouse(SimDevice::report_mouse(ID_16BIT, 16));
    let mut out = Vec::new();
    sim.report(2, 0x81, &[2, 0x01, 0x00, 0x2c, 0x01, 0x9c, 0xff, 0x00, 0x00]);
    x.service(&mut out);
    assert_eq!(events(&out), vec![key(code::BTN_LEFT, 1), rel(code::REL_X, 300), rel(code::REL_Y, -100)]);
}

#[test]
fn a_mouse_without_a_usable_descriptor_gets_boot_protocol() {
    // A descriptor that does not parse, and a tablet: both fall back.
    for desc in [&BOOT_LIKE[..BOOT_LIKE.len() - 1], TABLET] {
        let (sim, mut x) = with_mouse(SimDevice::report_mouse(desc, 8));
        let m = sim.device(2).expect("mouse");
        assert_eq!((m.boot_protocol, m.report_protocol), (vec![0], vec![]));
        assert_eq!(x.devices().find(|d| d.port == 2).map(|d| (d.mice, d.report_mice)), Some((1, 0)));
        let mut out = Vec::new();
        sim.report(2, 0x81, &[0x02, 0x03, 0xfd]);
        x.service(&mut out);
        assert_eq!(events(&out), vec![key(code::BTN_RIGHT, 1), rel(code::REL_X, 3), rel(code::REL_Y, -3)]);
    }
}
