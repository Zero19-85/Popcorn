//! Windows execution primitives self-test (feature `selftest-win`), driven
//! from Ring 3 by `/bin/nt-test` (an unmodified static musl program) under
//! the Linux personality:
//!
//! 1. `nt-test ntsync 8 2000`: `/dev/ntsync` under eight contending threads
//!    (WAIT_ANY / WAIT_ALL, mutual exclusion checked on a shared counter),
//!    events, abandonment, timeouts, alerts.
//! 2. `nt-test sud 2000`: Syscall User Dispatch: "Windows" system calls are
//!    redirected to the SIGSYS handler and resumed through `rt_sigreturn`;
//!    the exclusion range and the ALLOW selector pass through; per-thread
//!    GS bases and FS (TLS) survive preemption. The kernel side reports the
//!    personality's dispatch / sigreturn counters and the frame's FS/GS
//!    MSR fast path (writes skipped when the same context resumes).
//! 3. `nt-test lanes` (READ | WRITE) and `nt-test lanes ro` (READ): batched
//!    zero-copy NVMe I/O through `/dev/nvme-lane` (namespace 2, data areas
//!    mapped into the controller's IOMMU domain) and batched GPU flushes;
//!    writes refused per entry without WRITE.
//!
//! Each round runs all of them; round 1 warms lazily sized tables, round 3
//! must leave every count (frames, page tables, heap blocks, agents,
//! capabilities, threads, NVMe and GPU DMA mappings, ntsync objects, lanes,
//! rings) exactly as round 2. Finally `init` revokes its block-lane
//! capability, which cascades to the personality and every process:
//! `/dev/nvme-lane` must then refuse to open.

use popcorn_agent::{sched, with_registry};
use popcorn_cap::Rights;
use popcorn_frame::{mem, smp};
use popcorn_linux_abi::{BlockLanes, ExitStatus};

use crate::gpu::GPU;
use crate::storage::STORAGE;
use crate::{ipc, kprintln, linux, platform};

const ENV: &[&str] = &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"];
const NT: &str = "/bin/nt-test";

/// Counts that must not drift.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    agents: usize,
    personality_caps: usize,
    sched_threads: usize,
    nvme_mappings: usize,
    lane_regions: usize,
    gpu_mapped_pages: usize,
    kms_clients: usize,
    kms_buffers: usize,
    ntsync: (usize, usize),
    lanes: (usize, usize),
    residue: (usize, usize, usize),
}

fn usage() -> Usage {
    let (nvme_mappings, lane_regions) = {
        let mut st = STORAGE.lock();
        if let Some(vol) = st.volume.as_mut() {
            let fs = vol.fs();
            fs.gc().expect("selftest: gc");
            fs.drop_caches();
        }
        let lanes = st.lanes.as_ref().expect("selftest: no lane namespace");
        (lanes.nvme().domain_mappings(), lanes.attached())
    };
    let (gpu_mapped_pages, kms_clients, kms_buffers) = {
        let g = GPU.lock();
        g.kms.as_ref().map_or((0, 0, 0), |k| (k.device().mapped_pages(), k.stats().clients, k.stats().buffers))
    };
    sched::reap();
    let c = mem::census();
    let h = popcorn_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let (agents, personality_caps) = with_registry(|r| {
        let caps = linux::agent().and_then(|a| r.agent(a).map(|a| r.caps().len(a.caps()))).unwrap_or(0);
        (r.agents().count(), caps)
    });
    let snap = linux::snapshot().expect("personality");
    Usage {
        owned_frames: c.owned,
        page_tables: c.page_tables,
        heap_blocks: h.allocs - h.frees,
        agents,
        personality_caps,
        sched_threads: sched::live_threads(),
        nvme_mappings,
        lane_regions,
        gpu_mapped_pages,
        kms_clients,
        kms_buffers,
        ntsync: snap.ntsync,
        lanes: snap.lanes,
        residue: snap.residue,
    }
}

/// Run `nt-test args...` with `rights` to completion; its exit code.
fn nt(args: &[&str], rights: Rights) -> Option<ExitStatus> {
    let mut argv = alloc::vec!["nt-test"];
    argv.extend_from_slice(args);
    let pid = linux::spawn(NT, &argv, ENV, rights).expect("selftest: spawn /bin/nt-test");
    let status = linux::wait(pid);
    sched::wait_until(|| sched::live_threads() == 0);
    status
}

fn lane_counts() -> (u64, u64) {
    STORAGE.lock().lanes.as_ref().map_or((0, 0), |l| (l.batches, l.commands))
}

fn run_once(run: u32) {
    let rw = Rights::READ | Rights::WRITE;
    let start = platform::now_ns();
    let s0 = linux::snapshot().expect("personality").stats;
    let (writes0, skips0) = smp::segment_base_stats();
    let (batches0, commands0) = lane_counts();
    let flushes0 = GPU.lock().kms.as_ref().map_or(0, |k| k.stats().flushes);

    assert_eq!(nt(&["ntsync", "8", "2000"], rw), Some(ExitStatus::Code(0)), "selftest: nt-test ntsync run {run}");
    assert_eq!(nt(&["sud", "2000"], rw), Some(ExitStatus::Code(0)), "selftest: nt-test sud run {run}");
    let s1 = linux::snapshot().expect("personality").stats;
    let (writes1, skips1) = smp::segment_base_stats();
    assert!(s1.dispatched - s0.dispatched >= 2000, "selftest: SIGSYS deliveries not counted");
    assert!(s1.sigreturns - s0.sigreturns >= 2000, "selftest: rt_sigreturns not counted");
    if run == 1 {
        kprintln!(
            "selftest: win sud: {} system calls dispatched to SIGSYS, {} rt_sigreturn(s) validated and resumed; FS/GS base MSRs: {} written, {} skipped (same context resumed on the same CPU)",
            s1.dispatched - s0.dispatched,
            s1.sigreturns - s0.sigreturns,
            writes1 - writes0,
            skips1 - skips0,
        );
    }

    assert_eq!(nt(&["lanes"], rw), Some(ExitStatus::Code(0)), "selftest: nt-test lanes run {run}");
    assert_eq!(nt(&["lanes", "ro"], Rights::READ), Some(ExitStatus::Code(0)), "selftest: nt-test lanes ro run {run}");
    let s2 = linux::snapshot().expect("personality").stats;
    let (batches1, commands1) = lane_counts();
    let flushes1 = GPU.lock().kms.as_ref().map_or(0, |k| k.stats().flushes);
    assert!(commands1 - commands0 >= 4 * 16 * 2, "selftest: lane commands did not reach the controller");
    if run == 1 {
        let u = usage();
        kprintln!(
            "selftest: win lanes: data areas IOMMU-mapped zero copy; {} lane(s), {} ENTER batch(es), {} entries; {} NVMe batch(es) / {} command(s) on ns{} (one doorbell per batch), {} GPU flush(es); after exit: lanes {:?}, lane regions {}, NVMe domain pages {}",
            s2.lanes_created - s0.lanes_created,
            s2.lane_batches - s0.lane_batches,
            s2.lane_entries - s0.lane_entries,
            batches1 - batches0,
            commands1 - commands0,
            crate::storage::LANE_NSID,
            flushes1 - flushes0,
            u.lanes,
            u.lane_regions,
            u.nvme_mappings,
        );
    }
    kprintln!(
        "selftest: win run {}: ntsync + sud + lanes exit code 0 in {} ms",
        run,
        (platform::now_ns() - start) / 1_000_000
    );
}

/// `init` revokes its original block-lane capability: the personality's
/// copy and every process's go with it.
fn revoke() {
    let cap = STORAGE.lock().lane_cap.take().expect("selftest: lane cap");
    let init = ipc::init_agent();
    let n = with_registry(|r| {
        let n = r.revoke(init, cap).expect("selftest: revoke");
        r.delete(init, cap).expect("selftest: delete");
        n
    });
    assert_eq!(nt(&["lanes", "denied"], Rights::READ | Rights::WRITE), Some(ExitStatus::Code(0)));
    let u = usage();
    assert_eq!((u.lanes, u.lane_regions), ((0, 0), 0), "selftest: lanes left after revocation");
    kprintln!(
        "selftest: win revocation: init revoked the block-lane capability ({} derived cap(s) gone): /dev/nvme-lane -> EACCES from Ring 3; lanes {:?}, lane regions {}",
        n,
        u.lanes,
        u.lane_regions
    );
}

/// Boot-time self-test entry.
pub fn run() {
    assert!(linux::agent().is_some(), "selftest: no Linux personality (is a PopcornFS volume attached?)");
    assert!(STORAGE.lock().lanes.is_some(), "selftest: no NVMe namespace 2 for lanes");
    run_once(1);
    run_once(2);
    let first = usage();
    run_once(3);
    let second = usage();
    assert_eq!((second.ntsync, second.lanes, second.lane_regions), ((0, 0), (0, 0), 0), "selftest: win residue");
    assert_eq!((second.kms_clients, second.kms_buffers), (0, 0), "selftest: GPU objects left");
    kprintln!(
        "selftest: win teardown: frames owned {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, personality caps {} -> {}, NVMe domain pages {} -> {}, GPU DMA pages {} -> {}, ntsync {:?}, lanes {:?}",
        first.owned_frames,
        second.owned_frames,
        first.page_tables,
        second.page_tables,
        first.heap_blocks,
        second.heap_blocks,
        first.agents,
        second.agents,
        first.personality_caps,
        second.personality_caps,
        first.nvme_mappings,
        second.nvme_mappings,
        first.gpu_mapped_pages,
        second.gpu_mapped_pages,
        second.ntsync,
        second.lanes,
    );
    assert_eq!(first, second, "selftest: resources leaked between runs");
    kprintln!("selftest: win third run left every count as the second: zero leaks");
    revoke();
    kprintln!("selftest: win OK");
}
