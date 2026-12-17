//! Self-test: the OS-ready Linux ABI from Ring 3 on a desktop-shaped VM
//! (no VirtIO-GPU, so `/dev/dri/card0` is the GOP simpledrm fallback; a
//! qemu-xhci keyboard and mouse whose input xtask injects over QMP).
//!
//! Each run starts `lxtest desktop` (a dynamic PIE through its interpreter,
//! AF_UNIX + SCM_RIGHTS to children, named sockets, rename / renameat2, GOP
//! page flips and vblank waits read through epoll, evdev + the terminal fed
//! by the injected keys) and `nt-test shared` (MAP_SHARED file and memfd
//! mappings, coherent with read/write and another process, written back).
//! Between them, a client takes the screen (the GOP scanout) while kernel
//! writers on two other CPUs keep the console draining a backlog (one
//! holds the drain token while the other appends, as a boot log does): the
//! framebuffer must stay the client's picture, pixel for pixel, and giving
//! it back must repaint the console. `nt-test grab` then grabs the keyboard
//! as the terminal's foreground group: the injected keys (text, Ctrl+C,
//! Ctrl+D) must reach it through evdev only. `lxtest usb` reads the
//! keyboard and the mouse in `/sys/bus/usb/devices` (issue #25) at Linux's
//! names: high speed on the USB2 root hub's ports 1 and 2 (qemu-xhci's
//! ports 5 and 6), QEMU's ids, boot interfaces 03/01/01 and 03/01/02.
//! Three runs; the third must leave every count as the second.

#![cfg_attr(not(all(feature = "selftest-desktop", feature = "selftest-reboot")), allow(dead_code))]

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use cherub_cap::Rights;
use ophanim_agent::sched::{Placement, Process};
use ophanim_agent::{sched, with_registry};
use seraph_frame::framebuffer::{Framebuffer, Rgb};
use seraph_frame::mem;
use seraph_gpu::kms::GpuDevice;
use seraph_gpu::{Format, Rect};
use virtue_linux::ExitStatus;

use crate::gpu::{GPU, KGpu};
use crate::storage::STORAGE;
use crate::{kprintln, linux, platform};

const ENV: &[&str] = &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"];

/// Resource counts that must not drift from one run to the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    agents: usize,
    caps: usize,
    sched_threads: usize,
    kms: (usize, usize),
}

fn usage() -> Usage {
    {
        let mut st = STORAGE.lock();
        let fs = st.volume.as_mut().expect("selftest: volume").fs();
        fs.gc().expect("selftest: gc");
        fs.drop_caches();
    }
    let c = mem::census();
    let h = cherub_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let agent = linux::agent().expect("personality");
    let (agents, caps) = with_registry(|r| {
        let a = r.agent(agent).expect("linux agent");
        (r.agents().count(), r.caps().len(a.caps()))
    });
    let kms = GPU.lock().kms.as_ref().map_or((0, 0), |k| (k.stats().clients, k.stats().buffers));
    Usage {
        owned_frames: c.owned,
        page_tables: c.page_tables,
        heap_blocks: h.allocs - h.frees,
        agents,
        caps,
        sched_threads: sched::live_threads(),
        kms,
    }
}

fn run_one(run: u32, path: &str, argv: &[&str]) {
    let pid = linux::spawn(path, argv, ENV, Rights::READ | Rights::WRITE)
        .unwrap_or_else(|e| panic!("selftest: spawn {path}: {e}"));
    let status = linux::wait(pid);
    crate::selftest::wait_threads_gone();
    assert_eq!(status, Some(ExitStatus::Code(0)), "selftest: desktop run {run}: {path} {argv:?} failed");
}

/// Backlog lines the kernel writers printed this run.
static BACKLOG: AtomicU64 = AtomicU64::new(0);
/// Writers still running; they stop when told.
static WRITERS: AtomicU64 = AtomicU64::new(0);
static STOP: AtomicBool = AtomicBool::new(false);

/// A kernel writer: console lines in bursts until told to stop. Two of them
/// on two CPUs append faster than serial drains (about a line per
/// millisecond), so one CPU keeps draining for as long as they run (the
/// drain token's holder flushes what the other appends), like a boot log
/// still draining when a desktop takes the screen.
///
/// Each burst ends by *blocking* until the next tick, never by yielding
/// alone (CLAUDE.md: a background kernel thread must block): kernel threads
/// run with interrupts off, so a writer that only yields never acknowledges
/// a TLB shootdown. A CPU freeing a dead thread's stack meanwhile would then
/// wait for it while holding the paging lock, and the BSP, which needs that
/// lock to spawn the other writer or allocate the client's buffer, would
/// never get to stop the writers.
fn backlog(writer: usize) {
    let mut n = 0u32;
    while !STOP.load(Ordering::Acquire) {
        kprintln!("selftest: backlog {writer}:{n:6} drained while a client owns the screen ........");
        n += 1;
        BACKLOG.fetch_add(1, Ordering::Relaxed);
        if n.is_multiple_of(8) {
            sched::block(Some(platform::now_ns() + 1));
        }
    }
    WRITERS.fetch_sub(1, Ordering::AcqRel);
}

/// The picture a client shows (XRGB8888), as `lxtest drm` draws it.
fn pattern(x: u32, y: u32, w: u32, h: u32) -> u32 {
    let r = x * 255 / (w - 1).max(1);
    let g = y * 255 / (h - 1).max(1);
    let b = if (x / 40 + y / 40) % 2 == 0 { 0x30 } else { 0xd0 };
    (r << 16) | (g << 8) | b
}

fn busy_wait_ms(ms: u64) {
    let until = platform::now_ns() + ms * 1_000_000;
    while platform::now_ns() < until {
        core::hint::spin_loop();
    }
}

/// Pixels of the framebuffer that do not show the pattern.
fn off_pattern(fb: &Framebuffer, w: u32, h: u32) -> u64 {
    let mut bad = 0;
    for y in 0..h {
        let row = fb.row(y as usize).expect("selftest: framebuffer row");
        for x in 0..w {
            if row[x as usize].load(Ordering::Relaxed) != fb.encode(Rgb::hex(pattern(x, y, w, h))) {
                bad += 1;
            }
        }
    }
    bad
}

/// A client takes the screen (the GOP device's scanout, the path SETCRTC
/// takes) while two other CPUs keep the console draining a backlog: after
/// 300 ms of it the framebuffer must still be the client's picture, pixel
/// for pixel; giving the screen back repaints the console.
fn screen(run: u32) {
    let cpus = seraph_frame::smp::cpu_count();
    assert!(cpus >= 3, "selftest: the screen test needs 3 CPUs, have {cpus}");
    BACKLOG.store(0, Ordering::Relaxed);
    STOP.store(false, Ordering::Release);
    WRITERS.store(2, Ordering::Release);
    let mut p = Process::kernel("backlog");
    for w in 0..2 {
        p.spawn_on("backlog", None, Placement::Pinned(cpus - 1 - w), move || backlog(w)).expect("selftest: backlog");
    }
    busy_wait_ms(20);

    let fb = seraph_frame::boot::info().and_then(|b| b.framebuffer()).expect("selftest: framebuffer");
    let mut g = GPU.lock();
    let dev = g.kms.as_mut().expect("selftest: GPU").device_mut();
    let (w, h) = dev.displays().expect("selftest: displays").first().map(|d| (d.width, d.height)).expect("display");
    let mem = GpuDevice::alloc(dev, u64::from(w) * u64::from(h) * 4).expect("selftest: buffer");
    let mut i = 0u64;
    for chunk in &mem {
        for word in chunk.words() {
            let px = |k: u64| {
                let k = (i * 2 + k) as u32;
                if k < w * h { u64::from(pattern(k % w, k / w, w, h)) } else { 0 }
            };
            word.store(px(0) | (px(1) << 32), Ordering::Relaxed);
            i += 1;
        }
    }
    let res = dev.create(w, h, Format::Xrgb8888, &mem).expect("selftest: create");
    let all = Rect::new(0, 0, w, h);
    dev.scanout(0, Some((res, all))).expect("selftest: scanout");
    dev.flush(res, all, w * 4).expect("selftest: flush");
    for i in 0..3 {
        kprintln!("selftest: desktop screen: a line logged while the client owns the screen ({i})");
    }
    busy_wait_ms(300);
    STOP.store(true, Ordering::Release);
    while WRITERS.load(Ordering::Acquire) != 0 {
        core::hint::spin_loop();
    }
    let drawn_over = off_pattern(&fb, w, h);
    dev.scanout(0, None).expect("selftest: scanout off");
    let repainted = off_pattern(&fb, w, h);
    dev.destroy(res).expect("selftest: destroy");
    drop(mem);
    drop(g);
    crate::selftest::wait_threads_gone();
    sched::reap(); // the writers' records
    assert_eq!(drawn_over, 0, "selftest: the console drew {drawn_over} pixels over a client's scanout");
    assert!(repainted > u64::from(w * h) / 2, "selftest: the console was not repainted ({repainted} pixels changed)");
    if run == 1 {
        kprintln!(
            "selftest: desktop screen: {w}x{h} scanout untouched, pixel for pixel, while 2 CPUs drained {} backlog lines; console repainted on release",
            BACKLOG.load(Ordering::Relaxed)
        );
    }
}

fn one_run(run: u32) {
    let n = alloc::format!("{run}");
    run_one(run, "/bin/lxtest", &["lxtest", "desktop", &n]);
    screen(run);
    run_one(run, "/bin/nt-test", &["nt-test", "grab"]);
    run_one(run, "/bin/nt-test", &["nt-test", "shared"]);
    run_one(
        run,
        "/bin/lxtest",
        &[
            "lxtest",
            "usb",
            "usb1=1d6b:0002:09:480:09/00/00:xHCI Host Controller",
            "usb2=1d6b:0003:09:5000:09/00/00:xHCI Host Controller",
            "1-1=0627:0001:00:480:03/01/01:QEMU USB Keyboard",
            "1-2=0627:0001:00:480:03/01/02:QEMU USB Mouse",
        ],
    );
    let snap = linux::snapshot().expect("personality");
    assert_eq!(
        (snap.processes, snap.threads, snap.residue, snap.sockets, snap.shm, snap.net_lanes, snap.ptys, snap.epolls),
        (0, 0, (0, 0, 0), (0, 0), (0, 0), 0, 0, 0),
        "selftest: desktop personality residue"
    );
    assert!(!crate::gpu::GOP_ACTIVE.load(core::sync::atomic::Ordering::Acquire), "selftest: GOP scanout left on");
    kprintln!(
        "selftest: desktop run {}: OK (0 processes, sockets, memfds, caches, lanes, ptys left; console back)",
        run
    );
}

/// Boot-time self-test entry.
pub fn run() {
    assert!(linux::agent().is_some(), "selftest: no Linux personality");
    let gop = GPU.lock().kms.as_ref().is_some_and(|k| matches!(k.device(), KGpu::Gop(_)));
    assert!(gop, "selftest: /dev/dri is not the GOP fallback");
    assert!(linux::snapshot().is_some());
    kprintln!(
        "selftest: desktop: /dev/dri/card0 = GOP simpledrm, /dev/input from qemu-xhci, terminal on the USB keyboard"
    );
    one_run(1);
    one_run(2);
    let second = usage();
    one_run(3);
    let third = usage();
    kprintln!(
        "selftest: desktop counts: frames {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, caps {} -> {}, threads {} -> {}, KMS clients/buffers {:?} -> {:?}",
        second.owned_frames,
        third.owned_frames,
        second.page_tables,
        third.page_tables,
        second.heap_blocks,
        third.heap_blocks,
        second.agents,
        third.agents,
        second.caps,
        third.caps,
        second.sched_threads,
        third.sched_threads,
        second.kms,
        third.kms,
    );
    assert_eq!(second, third, "selftest: desktop resources leaked between runs");
    kprintln!("selftest: desktop third run left every count as the second: zero leaks");
    kprintln!("selftest: desktop OK");
}

/// The `reboot` self-test: refusals, then a real restart from Ring 3 (QEMU
/// runs with `-no-reboot`, so the reset ends it with status 0).
pub fn reboot() {
    assert!(linux::agent().is_some(), "selftest: no Linux personality");
    // A read-only process gets no power capability: EPERM.
    let pid = linux::spawn("/bin/lxtest", &["lxtest", "reboot", "denied"], ENV, Rights::READ).expect("spawn");
    assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: unprivileged reboot was not refused");
    crate::selftest::wait_threads_gone();
    kprintln!("selftest: reboot refused without the power capability (EPERM); restarting from Ring 3");
    let pid = linux::spawn("/bin/lxtest", &["lxtest", "reboot"], ENV, Rights::READ | Rights::WRITE).expect("spawn");
    let status = linux::wait(pid);
    panic!("selftest: the machine did not restart (lxtest reboot ended {status:?})");
}
