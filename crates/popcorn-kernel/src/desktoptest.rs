//! Self-test: the OS-ready Linux ABI from Ring 3 on a desktop-shaped VM
//! (no VirtIO-GPU, so `/dev/dri/card0` is the GOP simpledrm fallback; a
//! qemu-xhci keyboard and mouse whose input xtask injects over QMP).
//!
//! Each run starts `lxtest desktop` (a dynamic PIE through its interpreter,
//! AF_UNIX + SCM_RIGHTS to children, named sockets, rename / renameat2, GOP
//! page flips and vblank waits read through epoll, evdev + the terminal fed
//! by the injected keys) and `nt-test shared` (MAP_SHARED file and memfd
//! mappings, coherent with read/write and another process, written back).
//! Three runs; the third must leave every count as the second.

#![cfg_attr(not(all(feature = "selftest-desktop", feature = "selftest-reboot")), allow(dead_code))]

use popcorn_agent::{sched, with_registry};
use popcorn_cap::Rights;
use popcorn_frame::mem;
use popcorn_linux_abi::ExitStatus;

use crate::gpu::{GPU, KGpu};
use crate::storage::STORAGE;
use crate::{kprintln, linux};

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
    let h = popcorn_mm::heap().map(|h| h.stats()).unwrap_or_default();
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

fn one_run(run: u32) {
    let n = alloc::format!("{run}");
    run_one(run, "/bin/lxtest", &["lxtest", "desktop", &n]);
    run_one(run, "/bin/nt-test", &["nt-test", "shared"]);
    let snap = linux::snapshot().expect("personality");
    assert_eq!(
        (snap.processes, snap.threads, snap.residue, snap.sockets, snap.shm, snap.net_lanes),
        (0, 0, (0, 0, 0), (0, 0), (0, 0), 0),
        "selftest: desktop personality residue"
    );
    assert!(!crate::gpu::GOP_ACTIVE.load(core::sync::atomic::Ordering::Acquire), "selftest: GOP scanout left on");
    kprintln!("selftest: desktop run {}: OK (0 processes, sockets, memfds, caches, lanes left; console back)", run);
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
