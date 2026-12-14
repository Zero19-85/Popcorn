//! `selftest-xhci`: QEMU's qemu-xhci with a usb-kbd and a usb-mouse,
//! under VT-d or AMD-Vi. Three runs, each from a fresh attach:
//!
//! 1. The controller was taken from the firmware, reset and started; the
//!    keyboard and the mouse are enumerated (slots Configured, interrupt-IN
//!    endpoints running) and the IOMMU domain maps exactly the driver's
//!    pages, all inside its IOVA window.
//! 2. 300 No Op commands: the command and event rings wrap (cycle bits).
//! 3. `xtask` sees the ready line and types `hi!` + Enter and moves and
//!    clicks the mouse over QMP: the reports arrive as Linux key codes,
//!    text and relative motion, TSC-stamped on arrival in order, and the
//!    attest HID source (which replaced the simulated player) hands them
//!    out with those stamps.
//!    Then Ctrl+C / Ctrl+D type control characters, and Left Meta + Left
//!    Shift + a function key past F12 (a keyboard usage past the 101-key
//!    block) arrives as Linux keys 125, 42 and one of 183..=194.
//! 4. Rogue DMA: GET_DESCRIPTOR with its data stage at a kernel page's
//!    physical address and at an unmapped IOVA: the IOMMU blocks both and
//!    logs faults from the controller; the page is unchanged.
//! 5. Detach (halt, reset, interrupts freed, bus mastering off, domain
//!    dropped).
//!
//! The third run must leave every count as the second.

use alloc::string::String;
use alloc::vec::Vec;

use ophanim_agent::sched;
use seraph_frame::addr::PageSize;
use seraph_frame::{iommu, mem};
use seraph_hal::hid::{Kind, Stamper};
use seraph_usb::hid::code;
use seraph_usb::hw::{IOVA_BASE, IOVA_LIMIT};
use seraph_usb::{Dma, UsbError};

use crate::{attest, kprintln, platform, usb};

/// What `xtask` waits for before injecting input (then the run number).
const READY: &str = "selftest: xhci ready for input, run";
/// xtask presses Ctrl+C, then Ctrl+D, when it sees this line.
const CTRL_READY: &str = "selftest: xhci ready for control keys, run";
/// xtask presses Left Meta + Left Shift + a key past F12 when it sees this
/// line (the shape of the "Copilot" chord, LMeta + LShift + F23; QEMU's
/// usb-kbd cannot send F23 itself: see `xtask::screen::inject_fkeys`).
const FKEY_READY: &str = "selftest: xhci ready for function keys, run";

fn wait(timeout_ms: u64, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = platform::now_ns() + timeout_ms * 1_000_000;
    let mut ok = false;
    sched::wait_until(|| {
        ok = cond();
        ok || platform::now_ns() > deadline
    });
    ok
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    threads: usize,
    queue_dropped: u64,
}

fn usage() -> Usage {
    let mut last = sample();
    for _ in 0..50 {
        let deadline = platform::now_ns() + 5_000_000;
        sched::wait_until(|| platform::now_ns() > deadline);
        let now = sample();
        if now == last {
            return now;
        }
        last = now;
    }
    last
}

fn sample() -> Usage {
    sched::reap();
    if let Some(h) = cherub_mm::heap() {
        h.trim(0);
    }
    let c = mem::census();
    let h = cherub_mm::heap().map(|h| h.stats()).unwrap_or_default();
    Usage {
        owned_frames: c.owned,
        page_tables: c.page_tables,
        heap_blocks: h.allocs - h.frees,
        threads: sched::live_threads(),
        queue_dropped: usb::dropped(),
    }
}

pub fn run() {
    let source = attest::hid_source_name();
    assert!(source.contains("USB"), "selftest: attest still reads {source:?}");
    kprintln!("selftest: xhci attest HID source: {} (the simulated player replaced)", source);
    let mut usages = Vec::new();
    for run in 1..=3 {
        if run > 1 {
            assert_eq!(usb::attach_all(), 1, "selftest: xHCI did not come back");
        }
        let start = platform::now_ns();
        one_run(run);
        assert_eq!(usb::detach_all(), 1);
        usages.push(usage());
        kprintln!("selftest: xhci run {}: OK in {} ms", run, (platform::now_ns() - start) / 1_000_000);
    }
    assert_eq!(usages[2], usages[1], "selftest: xHCI run 3 leaked: {:?} -> {:?}", usages[1], usages[2]);
    kprintln!(
        "selftest: xhci third run left every count as the second: zero leaks (frames {}, page tables {}, heap blocks {}, threads {}, queue drops {})",
        usages[2].owned_frames,
        usages[2].page_tables,
        usages[2].heap_blocks,
        usages[2].threads,
        usages[2].queue_dropped
    );
    // Leave the controller attached for the inventory.
    assert_eq!(usb::attach_all(), 1);
    kprintln!("selftest: xhci OK");
}

fn one_run(run: u32) {
    // 1. Bring-up, enumeration, confinement.
    let (addr, kbd, mouse) = usb::with(|u| {
        assert_eq!(u.ctrls.len(), 1, "selftest: one xHCI expected");
        let c = &u.ctrls[0];
        let x = &c.x;
        let i = x.info().clone();
        assert!(!x.broken());
        assert!(i.vector.is_some(), "selftest: no MSI-X/MSI vector");
        assert!(i.ports_of(2) > 0 && i.ports_of(3) > 0, "selftest: protocols {:?}", i.protocols);
        let kbd = x.find(true).expect("selftest: no USB keyboard enumerated");
        let mouse = x.find(false).expect("selftest: no USB mouse enumerated");
        let devs: Vec<_> = x.devices().cloned().collect();
        // QEMU's usb-mouse has a report descriptor with a relative pointer:
        // it is read through it (report protocol), as a gaming mouse is.
        assert_eq!(devs[mouse].report_mice, 1, "selftest: the mouse is not read through its report descriptor");
        assert_eq!(devs[kbd].report_mice, 0);
        for d in [kbd, mouse] {
            assert_eq!(x.slot_state(d).map(|s| s.0), Some(3), "selftest: slot not Configured");
            assert_eq!(x.endpoint_state(d, 0), Some(1), "selftest: interrupt endpoint not running");
            assert!(devs[d].error.is_none(), "selftest: {:?}", devs[d].error);
        }
        let space = x.dma().space();
        let mapped: Vec<u64> = space.domain().mappings().map(|(iova, _, _)| iova).collect();
        assert_eq!(mapped.len(), x.pages(), "selftest: domain maps other pages than the driver's");
        assert_eq!(x.dma().mapped_pages(), x.pages());
        assert!(mapped.iter().all(|&a| (IOVA_BASE..IOVA_LIMIT).contains(&a)), "selftest: IOVA outside the window");
        if run == 1 {
            kprintln!(
                "selftest: xhci {} xHCI {:x}.{:02x}: IOMMU domain {} ({} vector {:?}), handoff: {}, {} USB2 + {} USB3 ports, {} scratchpads; {} on port {} (slot {}), {} on port {} (slot {}): Configured, interrupt-IN endpoints running; the domain maps exactly the driver's {} pages, all in {:#x}..{:#x}",
                c.binding.addr(),
                i.version >> 8,
                i.version & 0xff,
                c.binding.domain(),
                c.binding.mode(),
                i.vector,
                i.handoff.name(),
                i.ports_of(2),
                i.ports_of(3),
                i.scratchpads,
                devs[kbd].kind(),
                devs[kbd].port,
                devs[kbd].slot,
                devs[mouse].kind(),
                devs[mouse].port,
                devs[mouse].slot,
                x.pages(),
                IOVA_BASE,
                IOVA_LIMIT,
            );
        }
        (c.binding.addr(), kbd, mouse)
    })
    .expect("selftest: USB not attached");

    // 2. Rings: 300 commands wrap the command ring (255 TRBs + Link) and
    // their completions the event ring (256).
    let (cmd_wraps, ev_wraps, events) = usb::with(|u| {
        let x = &mut u.ctrls[0].x;
        let before = x.stats();
        for _ in 0..300 {
            x.noop().expect("selftest: No Op command");
        }
        let s = x.stats();
        assert!(s.command_wraps > before.command_wraps, "selftest: command ring did not wrap");
        assert!(s.event_wraps > before.event_wraps, "selftest: event ring did not wrap");
        (s.command_wraps, s.event_wraps, s.events)
    })
    .expect("USB");
    if run == 1 {
        kprintln!(
            "selftest: xhci rings: 300 No Op commands completed; command ring wrapped {}x, event ring {}x ({} events), cycle bits toggled",
            cmd_wraps,
            ev_wraps,
            events
        );
    }

    // 3. Live input from QMP.
    let mut source = usb::hid_source().expect("selftest: no USB HID source");
    let mut drained = Vec::new();
    source.poll_timed(0, &mut drained);
    drained.clear();
    let _ = usb::tap(true);
    let irqs0 = usb::irqs();
    let t0 = seraph_frame::cpu::rdtsc();
    kprintln!("{} {}", READY, run);
    let mut got = Vec::new();
    let done = |got: &[(seraph_usb::hid::Input, u64)]| {
        let text: Vec<u8> = got.iter().filter_map(|(i, _)| i.ascii).collect();
        let clicks = got.iter().filter(|(i, _)| i.raw.code == code::BTN_LEFT && i.raw.kind == Kind::Key).count();
        text.ends_with(b"\n") && clicks >= 2
    };
    let ok = wait(30_000, || {
        got.extend(usb::tap_take());
        done(&got)
    });
    let _ = usb::tap(false);
    assert!(ok, "selftest: input not seen in time: {:?}", got.iter().map(|(i, _)| i.raw).collect::<Vec<_>>());
    let text: Vec<u8> = got.iter().filter_map(|(i, _)| i.ascii).collect();
    assert_eq!(text, b"hi!\n", "selftest: typed text");
    let keys: Vec<(u16, i32)> = got
        .iter()
        .filter(|(i, _)| i.raw.kind == Kind::Key && i.raw.code < 0x100 && i.raw.value == 1)
        .map(|(i, _)| (i.raw.code, i.raw.value))
        .collect();
    assert_eq!(keys, [(35, 1), (23, 1), (42, 1), (2, 1), (28, 1)], "selftest: key codes");
    let rel = |axis: u16| {
        got.iter().filter(|(i, _)| i.raw.kind == Kind::Rel && i.raw.code == axis).map(|(i, _)| i.raw.value).sum::<i32>()
    };
    let (dx, dy) = (rel(code::REL_X), rel(code::REL_Y));
    assert_eq!((dx, dy), (20, -10), "selftest: mouse motion");
    let stamps: Vec<u64> = got.iter().map(|(_, t)| *t).collect();
    assert!(stamps.windows(2).all(|w| w[0] <= w[1]) && stamps[0] >= t0, "selftest: TSC stamps out of order");
    // The attest source hands out the same events with their arrival TSCs.
    source.poll_timed(0, &mut drained);
    assert_eq!(drained.len(), got.len(), "selftest: attest HID source saw other events");
    let mut stamper = Stamper::default();
    for ((raw, tsc), (i, t)) in drained.iter().zip(&got) {
        assert_eq!((*raw, *tsc), (i.raw, *t));
        stamper.stamp(*raw, *tsc);
    }
    assert_eq!(stamper.clamped, 0);
    let irqs = usb::irqs() - irqs0;
    assert!(irqs > 0, "selftest: no interrupt from interrupter 0");
    if run == 1 {
        kprintln!(
            "selftest: xhci input: typed {:?} = Linux keys {:?} (+ releases), mouse dx {} dy {} + left click, {} events TSC-stamped on arrival (monotonic, {} clamped) and handed to the attest HID pipeline; {} interrupts",
            String::from_utf8_lossy(&text),
            keys.iter().map(|k| k.0).collect::<Vec<_>>(),
            dx,
            dy,
            got.len(),
            stamper.clamped,
            irqs
        );
    }

    // 3b. Ctrl+letter types control characters: Ctrl+C -> 0x03 and
    // Ctrl+D -> 0x04 (KEY_LEFTCTRL then the letter on the evdev side).
    let _ = usb::tap(true);
    kprintln!("{} {}", CTRL_READY, run);
    let mut got = Vec::new();
    let ok = wait(30_000, || {
        got.extend(usb::tap_take());
        got.iter().any(|(i, _)| i.ascii == Some(0x04))
    });
    let _ = usb::tap(false);
    source.poll_timed(0, &mut drained);
    assert!(ok, "selftest: Ctrl+C / Ctrl+D not seen in time: {:?}", got.iter().map(|(i, _)| i.raw).collect::<Vec<_>>());
    let ctrl_text: Vec<u8> = got.iter().filter_map(|(i, _)| i.ascii).collect();
    assert_eq!(ctrl_text, [0x03, 0x04], "selftest: Ctrl+C, Ctrl+D typed");
    let presses: Vec<u16> =
        got.iter().filter(|(i, _)| i.raw.kind == Kind::Key && i.raw.value == 1).map(|(i, _)| i.raw.code).collect();
    assert_eq!(presses, [29, 46, 29, 32], "selftest: Ctrl key codes");
    if run == 1 {
        kprintln!("selftest: xhci control keys: Ctrl+C -> 0x03, Ctrl+D -> 0x04 (Linux keys {:?})", presses);
    }

    // 3c. Usages past 0x65: Left Meta + Left Shift + one of F13..F24 (what
    // QEMU's usb-kbd can send of them; F23 itself is host-tested). QEMU may
    // merge the key events into one report (modifiers then come in bit
    // order) or send them one by one; the function key always comes last.
    let _ = usb::tap(true);
    kprintln!("{} {}", FKEY_READY, run);
    let mut got = Vec::new();
    let fkeys = code::KEY_F13..=code::KEY_F24;
    let ok = wait(30_000, || {
        got.extend(usb::tap_take());
        got.iter().any(|(i, _)| i.raw.kind == Kind::Key && fkeys.contains(&i.raw.code) && i.raw.value == 0)
    });
    let _ = usb::tap(false);
    source.poll_timed(0, &mut drained);
    assert!(ok, "selftest: F13..F24 not seen in time: {:?}", got.iter().map(|(i, _)| i.raw).collect::<Vec<_>>());
    let presses: Vec<u16> =
        got.iter().filter(|(i, _)| i.raw.kind == Kind::Key && i.raw.value == 1).map(|(i, _)| i.raw.code).collect();
    let mut sorted = presses.clone();
    sorted.sort_unstable();
    assert!(
        sorted.len() == 3 && sorted[..2] == [42, code::KEY_LEFTMETA] && fkeys.contains(&sorted[2]),
        "selftest: LMeta + LShift + F13..F24 key codes: {presses:?}"
    );
    assert!(
        presses.last().is_some_and(|c| fkeys.contains(c)),
        "selftest: the function key after its modifiers: {presses:?}"
    );
    assert!(got.iter().all(|(i, _)| i.ascii.is_none()), "selftest: the chord typed text");
    if run == 1 {
        kprintln!(
            "selftest: xhci function keys: LMeta + LShift + F{} -> Linux keys {:?} (usage past 0x65)",
            13 + presses[2] - code::KEY_F13,
            presses
        );
    }

    // 4. Rogue DMA.
    let frames = cherub_mm::frames().expect("frames");
    let victim = frames.alloc(PageSize::Size4K).expect("selftest: frame");
    const SENTINEL: u64 = 0x7573_62DE_AD5A_FE00;
    for i in 0..512 {
        victim.write_u64(i * 8, SENTINEL ^ i);
    }
    let rogue = [(kbd, victim.start()), (mouse, IOVA_LIMIT - 0x10_0000)];
    let mut faults: Vec<Vec<iommu::Fault>> = Vec::new();
    let mut answers: Vec<Result<usize, UsbError>> = Vec::new();
    for (dev, at) in rogue {
        let _ = iommu::drain_faults();
        answers.push(usb::with(|u| u.ctrls[0].x.control_in_at(dev, at, 18)).expect("USB"));
        let mut mine = Vec::new();
        wait(1000, || {
            mine.extend(iommu::drain_faults().into_iter().filter(|f| f.source == addr.bdf()));
            !mine.is_empty()
        });
        faults.push(mine);
    }
    let intact = (0..512).all(|i| victim.read_u64(i * 8) == Some(SENTINEL ^ i));
    let at = victim.start();
    frames.free(victim);
    assert!(intact, "selftest: xHCI DMA reached kernel RAM at {at:#x}");
    for ((_, a), f) in rogue.iter().zip(&faults) {
        assert!(!f.is_empty(), "selftest: no IOMMU fault logged for the rogue xHCI DMA at {a:#x}");
        assert!(
            f.iter().all(|f| f.address == 0 || f.address >> 12 == a >> 12),
            "selftest: IOMMU faults for {a:#x} name other addresses: {f:?}"
        );
    }
    let still = usb::with(|u| !u.ctrls[0].x.broken()).unwrap_or(false);
    if run == 1 {
        let kind = iommu::units().first().map_or(iommu::Kind::IntelVtd, |u| u.kind);
        let first = faults[0][0];
        kprintln!(
            "selftest: xhci DMA firewall: rogue GET_DESCRIPTOR data stages at kernel page {:#x} and unmapped IOVA {:#x} blocked by the IOMMU ({} + {} fault(s) from {}, first: {:#x} {}); controller answered {:?}, {}; page unchanged",
            at,
            rogue[1].1,
            faults[0].len(),
            faults[1].len(),
            addr,
            first.address,
            power_iommu::describe(kind, first.reason),
            answers,
            if still { "still running" } else { "stopped" },
        );
    }
}
