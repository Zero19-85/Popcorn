//! Host tests: USB 2.0 hubs against the simulated xHCI (route strings, TTs,
//! Multi-TT, depth, hot plug, teardown order, hostile hubs).
//!
//! QEMU's usb-hub is full speed only, so the high-speed paths (TT hub slot
//! and port, Multi-TT) are covered here alone: the simulator refuses an
//! Address Device whose speed, TT or MTT differs from what the xHCI rules
//! give for the device's place (`tt_refusals`), and checks a hub's slot
//! fields on Configure Endpoint.

use alloc::boxed::Box;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use seraph_hal::hid::Kind;

use crate::hid::Input;
use crate::sim::{Sim, SimClock, SimDevice, SimDma, SimRegs, SimRouter};
use crate::spec::{self, speed, usb};
use crate::xhci::{Config, DeviceInfo, Topo, Tt, Xhci};
use crate::{Dma, UsbError};

type X = Xhci<SimRegs, SimDma, SimClock>;

/// A controller with nothing plugged in.
fn bare() -> Sim {
    let sim = Sim::new();
    for p in 1..=5 {
        sim.unplug(p);
    }
    sim
}

fn bring_up(sim: &Sim) -> X {
    let mut router = SimRouter::default();
    Xhci::init(sim.regs(), sim.dma(), sim.clock(), &mut router, Config::default()).map_err(|(e, _, _)| e).expect("init")
}

/// `hub` with `children` on its ports (1-based).
fn with(mut hub: SimDevice, children: Vec<(usize, SimDevice)>) -> SimDevice {
    let h = hub.hub.as_mut().expect("a hub");
    for (p, d) in children {
        h.ports[p - 1].dev = Some(Box::new(d));
    }
    hub
}

fn low_speed_keyboard() -> SimDevice {
    let mut k = SimDevice::keyboard();
    k.speed = speed::LOW;
    k
}

fn keys(inputs: &[Input]) -> Vec<(u16, i32)> {
    inputs.iter().filter(|i| i.raw.kind == Kind::Key).map(|i| (i.raw.code, i.raw.value)).collect()
}

fn text(inputs: &[Input]) -> Vec<u8> {
    inputs.iter().filter_map(|i| i.ascii).collect()
}

/// Topology from a path (root port, then hub ports).
fn at(path: &[u8]) -> Topo {
    let mut t = Topo::root(path[0]);
    for &p in &path[1..] {
        t = t.child(p).expect("routable");
    }
    t
}

fn dev(x: &X, path: &[u8]) -> DeviceInfo {
    let t = at(path);
    x.devices().find(|d| d.topo() == t).cloned().unwrap_or_else(|| panic!("no device at {t}"))
}

/// Type one key on the boot keyboard at `path`; returns the text.
fn type_key(sim: &Sim, x: &mut X, path: &[u8], usage: u8) -> Vec<u8> {
    let mut out = Vec::new();
    x.service(&mut out);
    out.clear();
    sim.report_at(path, 0x81, &[0, 0, usage, 0, 0, 0, 0, 0]);
    x.service(&mut out);
    sim.report_at(path, 0x81, &[0; 8]);
    x.service(&mut out);
    text(&out)
}

fn clean(sim: &Sim, x: &X) {
    assert_eq!(x.pages(), x.dma().mapped_pages(), "the driver's pages are exactly the mapped ones");
    let hc = sim.0.borrow();
    assert!(hc.faults.is_empty(), "IOMMU faults: {:x?}", hc.faults);
    assert_eq!(hc.tt_refusals, 0, "an Address Device named the wrong place, speed or TT");
    assert_eq!(hc.order_violations, 0, "a hub slot was disabled before a slot behind it");
    assert_eq!(hc.ped_writes, 0);
}

#[test]
fn topology_keys_and_names() {
    let t = Topo::root(3);
    assert_eq!((format!("{t}"), t.hub_port(), t.parent()), ("3".into(), 0, None));
    let c = t.child(2).and_then(|t| t.child(15)).expect("two tiers");
    assert_eq!((c.route, c.depth, c.hub_port(), format!("{c}")), (0xf2, 2, 15, "3.2.15".into()));
    assert_eq!(c.parent(), t.child(2));
    assert!(c.within(t) && c.within(t.child(2).expect("tier 1")) && !t.within(c));
    assert!(!c.within(Topo::root(4)) && !c.within(t.child(1).expect("tier 1")));
    assert_eq!(t.child(16), None, "a route nibble names ports 1..=15");
    assert_eq!(t.child(0), None);
    let deep = (0..5).fold(t, |t, _| t.child(1).expect("tier"));
    assert_eq!((deep.route, deep.depth), (0x11111, 5));
    assert_eq!(deep.child(1), None, "five tiers at most");
    // Slot context encoding round-trips.
    let s = spec::ctx::Slot {
        route: 0x321,
        speed: speed::LOW,
        mtt: true,
        hub: false,
        entries: 3,
        root_port: 7,
        ports: 0,
        tt_slot: 9,
        tt_port: 4,
        ttt: 0,
    };
    let w = s.dwords();
    assert_eq!(w[0], 0x321 | (2 << 20) | (1 << 25) | (3 << 27));
    assert_eq!(w[1], 7 << 16);
    assert_eq!(w[2], 9 | (4 << 8));
    assert_eq!(spec::ctx::Slot::from_dwords(w), s);
    let h = spec::ctx::Slot { hub: true, ports: 4, ttt: 2, speed: speed::HIGH, entries: 3, root_port: 1, ..s };
    assert_eq!(spec::ctx::Slot::from_dwords(h.dwords()), h);
    // Hub descriptor and port status decoding.
    let d = spec::hub::Descriptor::parse(&[9, 0x29, 20, 0x40, 0x00, 50, 0, 0, 0xff]).expect("hub descriptor");
    assert_eq!((d.ports, d.think_time(), d.power_on_2ms, d.routed_ports()), (20, 2, 50, 15));
    assert_eq!(spec::hub::Descriptor::parse(&[6, 0x29, 4, 0, 0, 1]), None);
    assert_eq!(spec::hub::Descriptor::parse(&[9, 0x2a, 4, 0, 0, 1, 0, 0, 0]), None);
    assert_eq!(spec::hub::speed(spec::hub::status::LOW_SPEED), speed::LOW);
    assert_eq!(spec::hub::speed(spec::hub::status::HIGH_SPEED), speed::HIGH);
    assert_eq!(spec::hub::speed(spec::hub::status::CONNECTION), speed::FULL);
}

#[test]
fn a_full_speed_hub_like_qemus_brings_up_a_keyboard_and_a_mouse() {
    let sim = bare();
    sim.plug(1, with(SimDevice::fs_hub(8), vec![(1, SimDevice::keyboard()), (2, SimDevice::mouse())]));
    let mut x = bring_up(&sim);
    assert_eq!(x.enumerate(), 3, "the hub and both devices behind it");
    let hub = dev(&x, &[1]);
    assert_eq!((hub.kind(), hub.speed, hub.hub_total_ports, hub.hub_ports, hub.multi_tt), ("hub", 1, 8, 8, false));
    let kbd = dev(&x, &[1, 1]);
    let mouse = dev(&x, &[1, 2]);
    assert_eq!((kbd.kind(), kbd.route, kbd.depth, kbd.speed, kbd.tt), ("keyboard", 1, 1, speed::FULL, None));
    assert_eq!((mouse.kind(), mouse.route, mouse.tt), ("mouse", 2, None));
    assert!(kbd.slot != 0 && mouse.slot != 0 && kbd.error.is_none() && mouse.error.is_none());
    // What the controller holds: route string, root port, no TT (a
    // full-speed hub on a root port needs none); the hub's fields.
    let k = x.device_at(at(&[1, 1])).expect("keyboard");
    let sc = x.slot_context(k).expect("context");
    assert_eq!((sc.route, sc.root_port, sc.speed, sc.tt_slot, sc.tt_port, sc.mtt), (1, 1, 1, 0, 0, false));
    assert_eq!(x.slot_state(k).map(|s| s.0), Some(3));
    assert_eq!(x.endpoint_state(k, 0), Some(1));
    let h = x.device_at(at(&[1])).expect("hub");
    let hs = x.slot_context(h).expect("hub context");
    assert_eq!((hs.hub, hs.ports, hs.ttt, hs.mtt), (true, 8, 0, false));
    // What the driver gave is what the controller kept (QEMU's xHCI keeps
    // only Context Entries of it: the hub self-test reads the given one).
    assert_eq!(x.given_slot_context(h).map(|g| g.dwords()), Some(hs.dwords()));
    assert_eq!(x.hub_endpoint_state(h), Some(1));
    // SET_CONFIGURATION before any class request (the simulator stalls
    // them before it, as real hubs may); ports powered, then reset.
    let reqs = sim.0.borrow().requests.clone();
    let first_class = reqs.iter().position(|r| r.0 & 0x60 == 0x20).expect("class requests");
    let config = reqs.iter().position(|r| r.1 == usb::SET_CONFIGURATION).expect("SET_CONFIGURATION");
    assert!(config < first_class);
    assert_eq!(reqs[first_class], (0xa0, usb::GET_DESCRIPTOR, 0x2900, 0));
    let hub_dev = sim.device(1).expect("hub");
    let ports = &hub_dev.hub.as_ref().expect("hub").ports;
    assert!(ports.iter().all(|p| p.power));
    assert_eq!((ports[0].resets, ports[1].resets, ports[2].resets), (1, 1, 0));
    // Input behind the hub.
    assert_eq!(type_key(&sim, &mut x, &[1, 1], 0x0b), b"h");
    let mut out = Vec::new();
    sim.report_at(&[1, 2], 0x81, &[1, 5, 0xfb, 0]);
    x.service(&mut out);
    let rel: Vec<i32> = out.iter().filter(|i| i.raw.kind == Kind::Rel).map(|i| i.raw.value).collect();
    assert_eq!(rel, vec![5, -5]);
    assert_eq!(x.stats().hubs, 1);
    clean(&sim, &x);
}

#[test]
fn a_high_speed_hub_gives_low_and_full_speed_devices_its_tt() {
    let sim = bare();
    let mut hs_stick = SimDevice::storage();
    hs_stick.speed = speed::HIGH;
    hs_stick.max_packet0 = 64;
    sim.plug(
        2,
        with(SimDevice::hs_hub(4, false), vec![(1, hs_stick), (3, low_speed_keyboard()), (4, SimDevice::mouse())]),
    );
    let mut x = bring_up(&sim);
    x.enumerate();
    let hub = dev(&x, &[2]);
    assert_eq!((hub.speed, hub.hub_ports, hub.multi_tt), (speed::HIGH, 4, false));
    let h = x.device_at(at(&[2])).expect("hub");
    let hs = x.slot_context(h).expect("hub context");
    assert_eq!((hs.hub, hs.ports, hs.ttt, hs.mtt), (true, 4, 2, false), "TTT from wHubCharacteristics");
    let kbd = dev(&x, &[2, 3]);
    assert_eq!((kbd.speed, kbd.tt), (speed::LOW, Some(Tt { hub_slot: hub.slot, port: 3, multi: false })));
    let mouse = dev(&x, &[2, 4]);
    assert_eq!(mouse.tt, Some(Tt { hub_slot: hub.slot, port: 4, multi: false }));
    // A high-speed device behind it has no TT.
    let stick = dev(&x, &[2, 1]);
    assert_eq!((stick.speed, stick.tt, stick.kind()), (speed::HIGH, None, "mass storage"));
    let k = x.device_at(at(&[2, 3])).expect("keyboard");
    let sc = x.slot_context(k).expect("context");
    assert_eq!((sc.speed, sc.tt_slot, sc.tt_port, sc.mtt, sc.root_port), (2, hub.slot, 3, false, 2));
    assert_eq!(type_key(&sim, &mut x, &[2, 3], 0x0c), b"i");
    clean(&sim, &x);
}

#[test]
fn a_multi_tt_hub_runs_one_tt_per_port_or_falls_back_to_one() {
    for stall in [false, true] {
        let sim = bare();
        let mut hub = with(SimDevice::hs_hub(4, true), vec![(2, SimDevice::keyboard())]);
        hub.hub.as_mut().expect("hub").stall_set_interface = stall;
        sim.plug(1, hub);
        let mut x = bring_up(&sim);
        x.enumerate();
        let hub = dev(&x, &[1]);
        let multi = !stall;
        assert_eq!(hub.multi_tt, multi);
        assert!(sim.0.borrow().requests.contains(&(0x01, usb::SET_INTERFACE, 1, 0)), "Multi-TT selected");
        let alt = sim.device(1).expect("hub").hub.expect("hub").alt;
        assert_eq!(alt, u8::from(multi));
        let h = x.device_at(at(&[1])).expect("hub");
        assert_eq!(x.slot_context(h).map(|s| s.mtt), Some(multi));
        let kbd = dev(&x, &[1, 2]);
        assert_eq!(kbd.tt, Some(Tt { hub_slot: hub.slot, port: 2, multi }));
        let k = x.device_at(at(&[1, 2])).expect("keyboard");
        assert_eq!(x.slot_context(k).map(|s| s.mtt), Some(multi));
        if stall {
            assert!(x.stats().endpoint_resets >= 1, "the stalled SET_INTERFACE was recovered");
        }
        assert_eq!(type_key(&sim, &mut x, &[1, 2], 0x04), b"a");
        clean(&sim, &x);
    }
}

#[test]
fn a_full_speed_hub_behind_a_high_speed_hub_passes_the_tt_on() {
    let sim = bare();
    let inner = with(SimDevice::fs_hub(4), vec![(3, low_speed_keyboard())]);
    sim.plug(1, with(SimDevice::hs_hub(4, true), vec![(2, inner)]));
    let mut x = bring_up(&sim);
    x.enumerate();
    let outer = dev(&x, &[1]);
    let inner = dev(&x, &[1, 2]);
    let kbd = dev(&x, &[1, 2, 3]);
    let tt = Some(Tt { hub_slot: outer.slot, port: 2, multi: true });
    assert_eq!((inner.kind(), inner.speed, inner.tt), ("hub", speed::FULL, tt));
    assert_eq!((kbd.route, kbd.depth, kbd.tt, format!("{}", kbd.topo())), (0x32, 2, tt, "1.2.3".into()));
    let i = x.device_at(at(&[1, 2])).expect("inner hub");
    let is = x.slot_context(i).expect("context");
    assert_eq!((is.hub, is.ttt, is.mtt, is.tt_slot, is.tt_port), (true, 0, true, outer.slot, 2));
    assert_eq!(type_key(&sim, &mut x, &[1, 2, 3], 0x05), b"b");
    clean(&sim, &x);
}

#[test]
fn five_tiers_of_hubs_and_no_more() {
    let sim = bare();
    // Hubs at depths 0..=4; at depth 5 a keyboard (route 0x11111) and a
    // sixth hub, which nothing could address behind.
    let sixth = with(SimDevice::hs_hub(2, false), vec![(1, SimDevice::keyboard())]);
    let mut chain = with(SimDevice::hs_hub(2, false), vec![(1, SimDevice::keyboard()), (2, sixth)]);
    for _ in 0..4 {
        chain = with(SimDevice::hs_hub(2, false), vec![(1, chain)]);
    }
    sim.plug(1, chain);
    let mut x = bring_up(&sim);
    x.enumerate();
    let baseline_slots = sim.slots_in_use();
    assert_eq!(baseline_slots, 6, "five hubs and the keyboard");
    let kbd = dev(&x, &[1, 1, 1, 1, 1, 1]);
    assert_eq!((kbd.route, kbd.depth, kbd.keyboards), (0x11111, 5, 1));
    let top = dev(&x, &[1, 1, 1, 1, 1]);
    assert_eq!(kbd.tt, Some(Tt { hub_slot: top.slot, port: 1, multi: false }));
    let too_deep = dev(&x, &[1, 1, 1, 1, 1, 2]);
    assert_eq!((too_deep.hub, too_deep.slot, too_deep.error), (true, 0, Some(UsbError::TooDeep)));
    assert_eq!(too_deep.kind(), "hub (not enumerated)");
    assert_eq!(x.devices().count(), 7, "nothing behind the sixth hub");
    assert_eq!(type_key(&sim, &mut x, &[1, 1, 1, 1, 1, 1], 0x06), b"c");
    clean(&sim, &x);
    // The whole chain goes with its root port, deepest first.
    let mut out = Vec::new();
    sim.unplug(1);
    x.service(&mut out);
    assert_eq!(x.devices().count(), 0);
    assert_eq!(sim.slots_in_use(), 0);
    clean(&sim, &x);
}

#[test]
fn unplug_and_replug_behind_a_hub_release_keys_and_memory() {
    let sim = bare();
    let kbd = SimDevice::assistant_keyboard(crate::tests::CONSUMER_ARRAY, 2);
    sim.plug(1, with(SimDevice::hs_hub(4, false), vec![(1, kbd), (2, SimDevice::mouse())]));
    let mut x = bring_up(&sim);
    x.enumerate();
    let mut out = Vec::new();
    x.service(&mut out);
    let baseline = x.dma().mapped_pages();
    let slots = sim.slots_in_use();
    // LCtrl + s held, the assistant key held, then the keyboard is pulled.
    sim.report_at(&[1, 1], 0x81, &[0x01, 0, 0x16, 0, 0, 0, 0, 0]);
    sim.report_at(&[1, 1], 0x82, &[0xcb, 0x01]);
    x.service(&mut out);
    out.clear();
    sim.unplug_at(&[1, 1]);
    x.service(&mut out);
    assert_eq!(keys(&out), vec![(29, 0), (31, 0), (583, 0)], "held keys released on unplug");
    assert!(x.devices().all(|d| d.topo() != at(&[1, 1])));
    // input + output + data, EP0 ring, two HID rings + buffers.
    assert_eq!(x.dma().mapped_pages(), baseline - 8);
    assert_eq!(sim.slots_in_use(), slots - 1);
    clean(&sim, &x);
    sim.plug_at(&[1, 1], SimDevice::assistant_keyboard(crate::tests::CONSUMER_ARRAY, 2));
    x.service(&mut out);
    assert_eq!(dev(&x, &[1, 1]).consumer, 1);
    assert_eq!(x.dma().mapped_pages(), baseline);
    assert_eq!(x.stats().hotplug, 2);
    assert_eq!(type_key(&sim, &mut x, &[1, 1], 0x07), b"d");
    // Fifty cycles change nothing.
    for _ in 0..50 {
        sim.unplug_at(&[1, 1]);
        x.service(&mut out);
        sim.plug_at(&[1, 1], SimDevice::keyboard());
        x.service(&mut out);
    }
    assert_eq!(dev(&x, &[1, 1]).keyboards, 1);
    assert_eq!((x.dma().mapped_pages(), sim.slots_in_use()), (baseline - 2, slots), "a plain keyboard: one HID ep");
    assert_eq!(x.devices().count(), 3);
    // The hub pulled with a key held behind it: everything goes, children
    // first, keys released.
    sim.report_at(&[1, 1], 0x81, &[0, 0, 0x04, 0, 0, 0, 0, 0]);
    x.service(&mut out);
    out.clear();
    sim.unplug(1);
    x.service(&mut out);
    assert_eq!(keys(&out), vec![(30, 0)]);
    assert_eq!((x.devices().count(), sim.slots_in_use()), (0, 0));
    clean(&sim, &x);
    // And back.
    sim.plug(1, with(SimDevice::fs_hub(4), vec![(4, SimDevice::keyboard())]));
    x.service(&mut out);
    assert_eq!(type_key(&sim, &mut x, &[1, 4], 0x08), b"e");
    clean(&sim, &x);
}

#[test]
fn a_usb3_hub_is_listed_and_its_usb2_half_works() {
    let sim = bare();
    sim.plug(5, SimDevice::usb3_hub(4));
    sim.plug(1, with(SimDevice::hs_hub(4, false), vec![(2, low_speed_keyboard())]));
    let mut x = bring_up(&sim);
    assert_eq!(x.enumerate(), 3, "both hubs and the keyboard");
    let ss = dev(&x, &[5]);
    assert_eq!((ss.kind(), ss.slot, ss.hub_ports, ss.error), ("USB3 hub (listed only)", 0, 0, None));
    assert_eq!(sim.device(5).expect("usb3 hub").class_requests, 0, "nothing but descriptors to the USB3 half");
    assert_eq!(type_key(&sim, &mut x, &[1, 2], 0x09), b"f");
    clean(&sim, &x);
}

#[test]
fn hostile_hubs_are_refused_without_panicking() {
    // A short hub descriptor, and one with no ports: the hub is listed
    // with the error, its slot and pages released.
    for desc in [vec![5u8, 0x29, 4, 0, 0], vec![9, 0x29, 0, 0, 0, 10, 0, 0, 0xff]] {
        let sim = bare();
        let mut hub = with(SimDevice::fs_hub(4), vec![(1, SimDevice::keyboard())]);
        hub.hub.as_mut().expect("hub").desc_override = Some(desc);
        sim.plug(1, hub);
        let mut x = bring_up(&sim);
        x.enumerate();
        let h = dev(&x, &[1]);
        assert!(matches!(h.error, Some(UsbError::BadDescriptor(_))), "{:?}", h.error);
        assert_eq!((h.slot, x.devices().count(), sim.slots_in_use()), (0, 1, 0));
        clean(&sim, &x);
    }
    // 20 ports: 1..=15 used, the rest never powered.
    let sim = bare();
    let hub = with(SimDevice::hs_hub(20, false), vec![(3, SimDevice::keyboard()), (16, SimDevice::keyboard())]);
    sim.plug(1, hub);
    let mut x = bring_up(&sim);
    x.enumerate();
    let h = dev(&x, &[1]);
    assert_eq!((h.hub_total_ports, h.hub_ports), (20, 15));
    let ports = sim.device(1).expect("hub").hub.expect("hub").ports;
    assert!(ports[..15].iter().all(|p| p.power) && ports[15..].iter().all(|p| !p.power));
    assert_eq!(x.devices().count(), 2, "the keyboard on port 16 is not enumerated");
    assert_eq!(type_key(&sim, &mut x, &[1, 3], 0x0a), b"g");
    clean(&sim, &x);
    // A port whose reset never completes: listed with the timeout; the
    // hub and its other ports keep working.
    let sim = bare();
    let mut hub = with(SimDevice::fs_hub(4), vec![(2, SimDevice::keyboard()), (3, SimDevice::keyboard())]);
    hub.hub.as_mut().expect("hub").ports[1].reset_hangs = true;
    sim.plug(1, hub);
    let mut x = bring_up(&sim);
    x.enumerate();
    assert_eq!(dev(&x, &[1, 2]).error, Some(UsbError::Timeout("hub port reset")));
    assert_eq!(type_key(&sim, &mut x, &[1, 3], 0x0b), b"h");
    clean(&sim, &x);
    // Rogue DMA by a device behind a hub: the IOMMU model blocks it.
    let rogue = 0x7000_0000;
    let k = x.device_at(at(&[1, 3])).expect("keyboard");
    assert!(x.control_in_at(k, rogue, 18).is_ok());
    assert_eq!(sim.0.borrow().faults, vec![rogue]);
    sim.0.borrow_mut().faults.clear();
    assert_eq!(type_key(&sim, &mut x, &[1, 3], 0x0c), b"i");
    // Over-current on a port and on the hub: counted, acknowledged.
    sim.with_hub_port(&[1, 4], |p| p.change |= spec::hub::C_OVER_CURRENT);
    sim.with_device(&[1], |d| d.hub.as_mut().expect("hub").hub_change |= 2);
    // One report at a time: the second change is reported once the first
    // was handled and the status-change endpoint armed again.
    let mut out = Vec::new();
    x.service(&mut out);
    x.service(&mut out);
    assert_eq!(x.stats().over_current, 2);
    let hub = sim.device(1).expect("hub").hub.expect("hub");
    assert_eq!((hub.ports[3].change, hub.hub_change), (0, 0), "changes acknowledged");
    clean(&sim, &x);
}

#[test]
fn slots_run_out_behind_a_hub_without_leaking() {
    // 16 slots: a hub with 15 keyboards and one more keyboard on a root
    // port is one device too many.
    let sim = bare();
    let kids = (1..=15).map(|p| (p, SimDevice::keyboard())).collect();
    sim.plug(1, with(SimDevice::hs_hub(15, false), kids));
    sim.plug(2, SimDevice::keyboard());
    let mut x = bring_up(&sim);
    x.enumerate();
    let refused: Vec<_> = x.devices().filter(|d| d.error == Some(UsbError::Exhausted)).collect();
    assert_eq!(refused.len(), 1);
    assert_eq!(sim.slots_in_use(), 16);
    clean(&sim, &x);
    let mut out = Vec::new();
    sim.unplug(1);
    sim.unplug(2);
    x.service(&mut out);
    assert_eq!((x.devices().count(), sim.slots_in_use(), x.dma().mapped_pages()), (0, 0, x.pages()));
    clean(&sim, &x);
    let (_, dma) = x.shutdown();
    assert_eq!(dma.mapped_pages(), 0);
}

#[test]
fn shutdown_with_hubs_frees_everything() {
    let sim = bare();
    let inner = with(SimDevice::fs_hub(4), vec![(1, SimDevice::keyboard())]);
    sim.plug(1, with(SimDevice::hs_hub(4, true), vec![(1, inner), (2, SimDevice::mouse())]));
    let mut x = bring_up(&sim);
    x.enumerate();
    assert_eq!(x.devices().count(), 4);
    let (_, dma) = x.shutdown();
    assert_eq!(dma.mapped_pages(), 0);
    assert_eq!(sim.slots_in_use(), 0);
    // A second bring-up finds the same tree.
    let mut x = bring_up(&sim);
    x.enumerate();
    assert_eq!(x.devices().filter(|d| d.slot != 0).count(), 4);
    assert_eq!(type_key(&sim, &mut x, &[1, 1, 1], 0x0d), b"j");
    clean(&sim, &x);
}

/// What `/sys/bus/usb/devices` is built from: each device's descriptors
/// (never a serial number), Linux's per-bus `devnum` and the controller's
/// change generation that hot plug moves.
#[test]
fn listing_devnums_and_generation_follow_enumeration_and_hot_plug() {
    let sim = bare();
    sim.plug(1, with(SimDevice::fs_hub(8), vec![(1, SimDevice::keyboard()), (2, SimDevice::mouse())]));
    sim.plug(5, SimDevice::storage());
    let mut x = bring_up(&sim);
    let g0 = x.generation();
    x.enumerate();
    assert!(x.generation() > g0);
    // Linux's root-hub numbering: USB2 ports 1..=4, USB3 ports 5..=8 as
    // ports 1..=4 of the second root hub.
    let i = x.info();
    assert_eq!((i.linux_port(1), i.linux_port(4)), (Some((false, 1)), Some((false, 4))));
    assert_eq!((i.linux_port(5), i.linux_port(8)), (Some((true, 1)), Some((true, 4))));
    assert_eq!(i.linux_port(9), None);
    assert_eq!((i.root_hub_ports(false), i.root_hub_ports(true), i.super_plus()), (4, 4, false));

    // Numbered in discovery order per bus, from 2 (the root hub is 1).
    let (hub, kbd, mouse, disk) = (dev(&x, &[1]), dev(&x, &[1, 1]), dev(&x, &[1, 2]), dev(&x, &[5]));
    assert_eq!((hub.devnum, kbd.devnum, mouse.devnum, disk.devnum), (2, 3, 4, 2));
    let l = &kbd.listing;
    assert!(l.described);
    assert_eq!((kbd.vendor, kbd.product), (0x0627, 0x0001));
    assert_eq!((l.usb, l.class, l.subclass, l.protocol, l.max_packet0, l.release), (0x0200, 0, 0, 0, 8, 0x0100));
    assert_eq!((l.configurations, l.config, l.attributes, l.max_power), (1, 1, 0xa0, 50));
    assert_eq!(l.manufacturer.as_deref(), Some("QEMU"));
    assert_eq!(kbd.name.as_deref(), Some("QEMU USB Keyboard"));
    let ifaces: Vec<(u8, u8, u8, u8, u8)> =
        l.interfaces.iter().map(|i| (i.number, i.endpoints, i.class, i.subclass, i.protocol)).collect();
    assert_eq!(ifaces, vec![(0, 1, 3, 1, 1), (1, 1, 3, 0, 0)]);
    let m: Vec<(u8, u8, u8)> = mouse.listing.interfaces.iter().map(|i| (i.class, i.subclass, i.protocol)).collect();
    assert_eq!(m, vec![(3, 1, 2)], "a HID boot mouse");
    assert_eq!((hub.listing.class, hub.hub_ports), (9, 8));
    assert_eq!(
        disk.listing.interfaces.iter().map(|i| (i.class, i.subclass, i.protocol)).collect::<Vec<_>>(),
        vec![(8, 6, 0x50)]
    );
    assert_eq!(disk.listing.usb, 0x0300);

    // Unplugged behind the hub: gone, the generation moved.
    let mut out = Vec::new();
    x.service(&mut out);
    let g1 = x.generation();
    x.service(&mut out);
    assert_eq!(x.generation(), g1, "nothing changed, nothing moved");
    sim.unplug_at(&[1, 1]);
    x.service(&mut out);
    assert!(x.generation() > g1);
    assert!(x.devices().all(|d| d.topo() != at(&[1, 1])));
    // Plugged in again: the next number, not the freed one (next-fit).
    let g2 = x.generation();
    sim.plug_at(&[1, 1], SimDevice::keyboard());
    x.service(&mut out);
    assert!(x.generation() > g2);
    assert_eq!(dev(&x, &[1, 1]).devnum, 5);
    clean(&sim, &x);
}

/// `devnum` wraps from 127 back to 2 and skips numbers still in use.
#[test]
fn devnum_wraps_and_skips_numbers_in_use() {
    let sim = bare();
    sim.plug(1, with(SimDevice::fs_hub(8), vec![(1, SimDevice::keyboard())]));
    let mut x = bring_up(&sim);
    x.enumerate();
    assert_eq!((dev(&x, &[1]).devnum, dev(&x, &[1, 1]).devnum), (2, 3));
    let mut out = Vec::new();
    let mut last = 3;
    // 124 replugs walk the counter up to 127 (the unplugged keyboard's
    // number is free again, but next-fit moves on).
    for _ in 0..124 {
        sim.unplug_at(&[1, 1]);
        x.service(&mut out);
        sim.plug_at(&[1, 1], SimDevice::keyboard());
        x.service(&mut out);
        let n = dev(&x, &[1, 1]).devnum;
        assert_eq!(n, if last == 127 { 3 } else { last + 1 });
        last = n;
    }
    assert_eq!(last, 127);
    sim.unplug_at(&[1, 1]);
    x.service(&mut out);
    sim.plug_at(&[1, 1], SimDevice::keyboard());
    x.service(&mut out);
    assert_eq!(dev(&x, &[1, 1]).devnum, 3, "2 is the hub's");
    clean(&sim, &x);
}
