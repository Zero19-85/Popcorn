//! `selftest-hub`: QEMU's qemu-xhci with a usb-hub on a root port and a
//! usb-kbd + usb-mouse on its downstream ports 1 and 2, under VT-d or
//! AMD-Vi, with the Linux userland on NVMe. Three runs, each from a fresh
//! attach:
//!
//! 1. Topology: the hub is Configured with its status-change endpoint
//!    running and its slot context marked Hub with its port count; the
//!    keyboard and the mouse sit at `root.1` / `root.2` (route strings 1
//!    and 2, the hub's root port, full speed, no TT: QEMU's hub is full
//!    speed) with their interrupt-IN endpoints running; the IOMMU domain
//!    maps exactly the driver's pages.
//! 2. Hot plug behind the hub: `xtask` removes the keyboard over QMP
//!    (`device_del`) when it sees the unplug line, and adds it back to the
//!    same hub port (`device_add`) on the replug line. The hub reports both
//!    through its status-change endpoint: the slot is released (fewer
//!    pages, the mouse untouched), then the keyboard is enumerated again at
//!    `root.1` with exactly the pages it had.
//! 3. Ring 3: `lxtest hub` reads the injected `hi!` + Enter, mouse motion
//!    and a click from `/dev/input/event0` / `event1` and the same keys as
//!    one terminal line, then Ctrl+C ends its foreground child with SIGINT
//!    and Ctrl+D gives end of file: the replugged keyboard drives evdev and
//!    the terminal.
//!
//!    `lxtest usb` reads `/sys/bus/usb/devices` (issue #25) while the
//!    keyboard is out (its `1-1.1` entries gone, the hub and the mouse
//!    still there) and again after the replug: QEMU's ids, classes, speeds,
//!    interface classes and product strings at Linux's names (xHCI port 5
//!    is the USB2 root hub's port 1, bus 1, so the hub is `1-1`).
//! 4. Rogue DMA through the keyboard behind the hub: GET_DESCRIPTOR with
//!    its data stage at a kernel page's physical address is blocked by the
//!    IOMMU and logged; the page is unchanged.
//! 5. Detach (hubs and devices behind them included).
//!
//! The third run must leave every count as the second.

use alloc::vec::Vec;

use cherub_cap::Rights;
use ophanim_agent::{sched, with_registry};
use seraph_frame::addr::PageSize;
use seraph_frame::{iommu, mem};
use seraph_usb::Dma as _;
use seraph_usb::hw::{IOVA_BASE, IOVA_LIMIT};
use seraph_usb::spec::speed;
use seraph_usb::xhci::{DeviceInfo, Topo};
use virtue_linux::ExitStatus;

use crate::storage::STORAGE;
use crate::{kprintln, linux, platform, usb};

const ENV: &[&str] = &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"];
/// xtask removes the keyboard (`device_del kbd0`) when it sees this line.
const UNPLUG_READY: &str = "selftest: hub ready for unplug, run";
/// xtask adds the keyboard back on hub port 1 when it sees this line.
const REPLUG_READY: &str = "selftest: hub ready for replug, run";

/// What QEMU's command line puts on the bus, as `lxtest usb` expects it
/// in `/sys/bus/usb/devices` (`NAME=VID:PID:CLASS:SPEED:IFACES:PRODUCT`).
/// qemu-xhci numbers its USB3 ports first: the hub on xHCI port 5 is port 1
/// of the USB2 root hub (bus 1) for Linux.
const USB_ROOTS: [&str; 2] =
    ["usb1=1d6b:0002:09:480:09/00/00:xHCI Host Controller", "usb2=1d6b:0003:09:5000:09/00/00:xHCI Host Controller"];
const USB_HUB: &str = "1-1=0409:55aa:09:12:09/00/00:QEMU USB Hub";
const USB_KEYBOARD: &str = "1-1.1=0627:0001:00:12:03/01/01:QEMU USB Keyboard";
const USB_MOUSE: &str = "1-1.2=0627:0001:00:12:03/01/02:QEMU USB Mouse";

/// `lxtest usb` with `expect` (a reader: `/sys` needs no write right).
fn sys_usb(run: u32, when: &str, expect: &[&str]) {
    let mut argv = alloc::vec!["lxtest", "usb"];
    argv.extend_from_slice(&USB_ROOTS);
    argv.extend_from_slice(expect);
    let pid = linux::spawn("/bin/lxtest", &argv, ENV, Rights::READ)
        .unwrap_or_else(|e| panic!("selftest: spawn lxtest usb: {e}"));
    let status = linux::wait(pid);
    crate::selftest::wait_threads_gone();
    assert_eq!(status, Some(ExitStatus::Code(0)), "selftest: hub run {run}: lxtest usb ({when}) failed");
}

fn wait(timeout_ms: u64, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = platform::now_ns() + timeout_ms * 1_000_000;
    let mut ok = false;
    sched::wait_until(|| {
        ok = cond();
        ok || platform::now_ns() > deadline
    });
    ok
}

/// Resource counts that must not drift from one run to the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    threads: usize,
    agents: usize,
    caps: usize,
    queue_dropped: u64,
}

fn usage() -> Usage {
    {
        let mut st = STORAGE.lock();
        let fs = st.volume.as_mut().expect("selftest: volume").fs();
        fs.gc().expect("selftest: gc");
        fs.drop_caches();
    }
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
    let agent = linux::agent().expect("personality");
    let (agents, caps) = with_registry(|r| {
        let a = r.agent(agent).expect("linux agent");
        (r.agents().count(), r.caps().len(a.caps()))
    });
    Usage {
        owned_frames: c.owned,
        page_tables: c.page_tables,
        heap_blocks: h.allocs - h.frees,
        threads: sched::live_threads(),
        agents,
        caps,
        queue_dropped: usb::dropped(),
    }
}

/// Boot-time self-test entry.
pub fn run() {
    assert!(linux::agent().is_some(), "selftest: no Linux personality");
    let mut usages = Vec::new();
    for run in 1..=3 {
        if run > 1 {
            assert_eq!(usb::attach_all(), 1, "selftest: xHCI did not come back");
        }
        let start = platform::now_ns();
        one_run(run);
        assert_eq!(usb::detach_all(), 1);
        usages.push(usage());
        kprintln!("selftest: hub run {}: OK in {} ms", run, (platform::now_ns() - start) / 1_000_000);
    }
    let snap = linux::snapshot().expect("personality");
    assert_eq!(
        (snap.processes, snap.threads, snap.residue, snap.ptys),
        (0, 0, (0, 0, 0), 0),
        "selftest: hub personality residue"
    );
    assert_eq!(usages[2], usages[1], "selftest: hub run 3 leaked: {:?} -> {:?}", usages[1], usages[2]);
    let u = usages[2];
    kprintln!(
        "selftest: hub third run left every count as the second: zero leaks (frames {}, page tables {}, heap blocks {}, threads {}, agents {}, caps {}, queue drops {})",
        u.owned_frames,
        u.page_tables,
        u.heap_blocks,
        u.threads,
        u.agents,
        u.caps,
        u.queue_dropped
    );
    // Leave the controller attached for the inventory.
    assert_eq!(usb::attach_all(), 1);
    kprintln!("selftest: hub OK");
}

/// Where the hub, the keyboard and the mouse are: (hub, keyboard, mouse)
/// device indices, after checking the topology and the domain.
fn topology(run: u32, what: &str) -> (usize, usize, usize) {
    usb::with(|u| {
        assert_eq!(u.ctrls.len(), 1, "selftest: one xHCI expected");
        let c = &u.ctrls[0];
        let x = &c.x;
        assert!(!x.broken(), "selftest: controller broken");
        let devs: Vec<DeviceInfo> = x.devices().cloned().collect();
        let hub = devs.iter().position(|d| d.hub).expect("selftest: no hub enumerated");
        let kbd = x.find(true).expect("selftest: no keyboard behind the hub");
        let mouse = x.find(false).expect("selftest: no mouse behind the hub");
        let h = &devs[hub];
        assert!(h.error.is_none(), "selftest: hub: {:?}", h.error);
        assert_eq!((h.depth, h.route, h.speed), (0, 0, speed::FULL), "selftest: hub on a root port at full speed");
        assert!(h.hub_ports >= 2 && h.hub_ports == h.hub_total_ports.min(15), "selftest: hub ports {h:?}");
        assert_eq!(x.slot_state(hub).map(|s| s.0), Some(3), "selftest: hub slot not Configured");
        assert_eq!(x.hub_endpoint_state(hub), Some(1), "selftest: hub status-change endpoint not running");
        // The controller's copy: route, root port, speed, TT (QEMU's xHCI
        // keeps only Context Entries of a Configure Endpoint's slot
        // context); the driver's: the hub fields it gave with it.
        let hs = x.slot_context(hub).expect("selftest: hub slot context");
        assert_eq!(
            (hs.route, hs.root_port, hs.speed, hs.tt_slot),
            (0, h.port, h.speed, 0),
            "selftest: hub slot context {hs:?}"
        );
        let hs = x.given_slot_context(hub).expect("selftest: hub slot context");
        assert!(hs.hub && hs.ports == h.hub_ports && hs.ttt == 0, "selftest: hub slot context given {hs:?}");
        for (d, port) in [(kbd, 1u32), (mouse, 2)] {
            let i = &devs[d];
            assert!(i.error.is_none(), "selftest: {}: {:?}", i.topo(), i.error);
            assert_eq!((i.port, i.depth, i.route), (h.port, 1, port), "selftest: {} not on hub port {port}", i.topo());
            assert_eq!(x.device_at(i.topo()), Some(d));
            assert!(i.tt.is_none(), "selftest: a TT behind a full-speed hub: {:?}", i.tt);
            let sc = x.slot_context(d).expect("selftest: slot context");
            assert_eq!(
                (sc.route, sc.root_port, sc.speed, sc.hub, sc.tt_slot, sc.tt_port, sc.mtt),
                (port, h.port, i.speed, false, 0, 0, false),
                "selftest: {} slot context {sc:?}",
                i.topo()
            );
            assert_eq!(x.slot_state(d).map(|s| s.0), Some(3), "selftest: {} slot not Configured", i.topo());
            assert_eq!(x.endpoint_state(d, 0), Some(1), "selftest: {} interrupt endpoint not running", i.topo());
        }
        let space = x.dma().space();
        let mapped: Vec<u64> = space.domain().mappings().map(|(iova, _, _)| iova).collect();
        assert_eq!(mapped.len(), x.pages(), "selftest: domain maps other pages than the driver's");
        assert_eq!(x.dma().mapped_pages(), x.pages());
        assert!(mapped.iter().all(|&a| (IOVA_BASE..IOVA_LIMIT).contains(&a)), "selftest: IOVA outside the window");
        if run == 1 {
            let k = &devs[kbd];
            let m = &devs[mouse];
            kprintln!(
                "selftest: hub {}: {} hub {:04x}:{:04x} on root port {} (slot {}, {} ports, status-change endpoint running, slot context given Hub + {} ports); {} at {} (slot {}, route {:#x}) and {} at {} (slot {}, route {:#x}), {}, no TT: Configured, interrupt-IN endpoints running; the domain maps exactly the driver's {} pages",
                what,
                speed::name(h.speed),
                h.vendor,
                h.product,
                h.port,
                h.slot,
                h.hub_ports,
                hs.ports,
                k.kind(),
                k.topo(),
                k.slot,
                k.route,
                m.kind(),
                m.topo(),
                m.slot,
                m.route,
                speed::name(k.speed),
                x.pages(),
            );
        }
        (hub, kbd, mouse)
    })
    .expect("selftest: USB not attached")
}

/// The keyboard leaves hub port 1 and comes back (QMP `device_del` /
/// `device_add`): slot released and re-enumerated, the mouse untouched.
fn hotplug(run: u32, hub_port: u8) {
    let (pages, changes) = usb::with(|u| (u.ctrls[0].x.pages(), u.ctrls[0].x.stats().hub_changes)).expect("USB");
    let kbd_at = Topo::root(hub_port).child(1).expect("hub port 1");
    let mouse_at = Topo::root(hub_port).child(2).expect("hub port 2");
    kprintln!("{} {}", UNPLUG_READY, run);
    let gone = wait(15_000, || usb::with(|u| u.ctrls[0].x.find(true).is_none()).unwrap_or(false));
    assert!(gone, "selftest: the keyboard behind the hub was not seen leaving");
    let (after, mapped, mouse_ok, hub_ok) = usb::with(|u| {
        let x = &u.ctrls[0].x;
        let mouse = x.device_at(mouse_at);
        let hub = x.device_at(Topo::root(hub_port));
        (
            x.pages(),
            x.dma().space().domain().mappings().count(),
            mouse.is_some_and(|m| x.endpoint_state(m, 0) == Some(1)),
            hub.is_some_and(|h| x.hub_endpoint_state(h) == Some(1)),
        )
    })
    .expect("USB");
    assert!(after < pages, "selftest: unplugging the keyboard freed no page ({pages} -> {after})");
    assert_eq!(mapped, after, "selftest: the domain kept the keyboard's pages");
    assert!(mouse_ok && hub_ok, "selftest: unplugging the keyboard disturbed the mouse or the hub");
    // Ring 3 sees it gone (the snapshot is republished under `USB` in the
    // same pass that noticed the unplug).
    sys_usb(run, "keyboard unplugged", &[USB_HUB, "!1-1.1", USB_MOUSE]);
    kprintln!("{} {}", REPLUG_READY, run);
    let back = wait(15_000, || {
        usb::with(|u| {
            let x = &u.ctrls[0].x;
            x.device_at(kbd_at).is_some_and(|d| {
                x.devices().nth(d).is_some_and(|i| i.keyboards > 0) && x.endpoint_state(d, 0) == Some(1)
            })
        })
        .unwrap_or(false)
    });
    assert!(back, "selftest: the keyboard did not come back behind the hub");
    let (again, changes_now) = usb::with(|u| (u.ctrls[0].x.pages(), u.ctrls[0].x.stats().hub_changes)).expect("USB");
    assert_eq!(again, pages, "selftest: the replugged keyboard uses other pages than before");
    assert!(changes_now >= changes + 2, "selftest: the hub reported {} change(s)", changes_now - changes);
    if run == 1 {
        kprintln!(
            "selftest: hub hot plug: keyboard at {} removed over QMP (slot released, {} -> {} driver pages, the mouse at {} untouched) and added back ({} pages again); {} hub port change(s) reported",
            kbd_at,
            pages,
            after,
            mouse_at,
            again,
            changes_now - changes
        );
    }
}

/// Rogue DMA through the keyboard behind the hub: a GET_DESCRIPTOR data
/// stage at a kernel page's physical address.
fn rogue(run: u32, kbd: usize) {
    let addr = usb::with(|u| u.ctrls[0].binding.addr()).expect("USB");
    let frames = cherub_mm::frames().expect("frames");
    let victim = frames.alloc(PageSize::Size4K).expect("selftest: frame");
    const SENTINEL: u64 = 0x6875_62DE_AD5A_FE00;
    for i in 0..512 {
        victim.write_u64(i * 8, SENTINEL ^ i);
    }
    let _ = iommu::drain_faults();
    let answer = usb::with(|u| u.ctrls[0].x.control_in_at(kbd, victim.start(), 18)).expect("USB");
    let mut faults = Vec::new();
    wait(1000, || {
        faults.extend(iommu::drain_faults().into_iter().filter(|f| f.source == addr.bdf()));
        !faults.is_empty()
    });
    let intact = (0..512).all(|i| victim.read_u64(i * 8) == Some(SENTINEL ^ i));
    let at = victim.start();
    frames.free(victim);
    assert!(intact, "selftest: DMA through the hub reached kernel RAM at {at:#x}");
    assert!(!faults.is_empty(), "selftest: no IOMMU fault logged for the rogue DMA at {at:#x}");
    assert!(
        faults.iter().all(|f| f.address == 0 || f.address >> 12 == at >> 12),
        "selftest: IOMMU faults for {at:#x} name other addresses: {faults:?}"
    );
    if run == 1 {
        let kind = iommu::units().first().map_or(iommu::Kind::IntelVtd, |u| u.kind);
        kprintln!(
            "selftest: hub DMA firewall: rogue GET_DESCRIPTOR data stage through the keyboard behind the hub at kernel page {:#x} blocked by the IOMMU ({} fault(s) from {}, first: {}); controller answered {:?}; page unchanged",
            at,
            faults.len(),
            addr,
            power_iommu::describe(kind, faults[0].reason),
            answer,
        );
    }
}

fn one_run(run: u32) {
    // 1. Topology after attach.
    let (hub, _, _) = topology(run, "attach");
    let hub_port = usb::with(|u| u.ctrls[0].x.devices().nth(hub).map(|h| h.port)).flatten().expect("hub");
    // 2. Hot plug behind the hub, then the same checks.
    hotplug(run, hub_port);
    let (_, kbd, _) = topology(0, "replug");
    sys_usb(run, "after replug", &[USB_HUB, USB_KEYBOARD, USB_MOUSE]);
    // 3. Ring 3 reads the replugged keyboard and the mouse.
    let n = alloc::format!("{run}");
    let pid = linux::spawn("/bin/lxtest", &["lxtest", "hub", &n], ENV, Rights::READ | Rights::WRITE)
        .unwrap_or_else(|e| panic!("selftest: spawn lxtest hub: {e}"));
    let status = linux::wait(pid);
    crate::selftest::wait_threads_gone();
    assert_eq!(status, Some(ExitStatus::Code(0)), "selftest: hub run {run}: lxtest hub failed");
    // 4. Rogue DMA.
    rogue(run, kbd);
}
