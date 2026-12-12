//! GPU self-test (feature `selftest-gpu`): the VirtIO-GPU behind the IOMMU,
//! driven by the kernel and by an unmodified Linux program.
//!
//! 1. Driver: the device is confined (its domain, bus mastering only under
//!    an enforcing IOMMU), its control queue completes through MSI-X, and a
//!    *rogue* scatter list (the physical address of a kernel page, an
//!    unmapped IOVA) is refused by the device because the IOMMU blocked the
//!    DMA: the fault is logged and the page is unchanged.
//! 2. KMS from the kernel: a dumb buffer shown on the CRTC and flushed, then
//!    closed; the device's DMA mappings return to their baseline.
//! 3. Ring 3 (if a Linux volume is attached): `/bin/lxtest drm` opens
//!    `/dev/dri/card0`, maps a dumb buffer, draws the pattern, shows and
//!    flushes it, prints `lxtest-drm: ready` (xtask takes a screenshot of
//!    `gpu0` then) and tears down. Run three times: the third run must
//!    leave every count exactly as the second.
//! 4. Detach (bus mastering off, MSI-X masked, domain dropped) and re-attach
//!    in a new domain, with no frame or heap drift.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use popcorn_agent::{sched, with_registry};
use popcorn_cap::Rights;
use popcorn_frame::addr::PageSize;
use popcorn_frame::pci::{self, PciAddress};
use popcorn_frame::{iommu, mem};
use popcorn_gpu::kms::{FbRequest, Kms, Node};
use popcorn_gpu::proto::{FORMAT_B8G8R8X8, MemEntry, Response};
use popcorn_gpu::{Format, Rect, hw};
use popcorn_linux_abi::ExitStatus;

use crate::gpu::{self, GPU};
use crate::storage::STORAGE;
use crate::{kprintln, linux, platform};

const ENV: &[&str] = &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"];
/// How long the first Ring-3 run keeps its picture up for the screenshot.
const HOLD_MS: &str = "6000";

fn wait_until(ms: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = platform::now_ns() + ms * 1_000_000;
    while platform::now_ns() < end {
        if f() {
            return true;
        }
        core::hint::spin_loop();
    }
    f()
}

/// Counts that must not drift.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    agents: usize,
    personality_caps: usize,
    sched_threads: usize,
    gpu_mapped_pages: usize,
    gpu_resources: usize,
    kms_clients: usize,
    kms_buffers: usize,
}

fn usage() -> Usage {
    // PopcornFS's caches to a canonical state (the program is read from it).
    if let Some(vol) = STORAGE.lock().volume.as_mut() {
        let fs = vol.fs();
        fs.gc().expect("selftest: gc");
        fs.drop_caches();
    }
    let (gpu_mapped_pages, gpu_resources, kms_clients, kms_buffers) = {
        let g = GPU.lock();
        g.kms.as_ref().map_or((0, 0, 0, 0), |k| {
            let s = k.stats();
            (
                k.device().mapped_pages(),
                k.device().virtio().map_or(0, |v| v.driver_ref().stats().resources),
                s.clients,
                s.buffers,
            )
        })
    };
    // Exited threads' scheduler records are dropped lazily.
    sched::reap();
    let c = mem::census();
    let h = popcorn_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let (agents, personality_caps) = with_registry(|r| {
        let caps = linux::agent().and_then(|a| r.agent(a).map(|a| r.caps().len(a.caps()))).unwrap_or(0);
        (r.agents().count(), caps)
    });
    Usage {
        owned_frames: c.owned,
        page_tables: c.page_tables,
        heap_blocks: h.allocs - h.frees,
        agents,
        personality_caps,
        sched_threads: sched::live_threads(),
        gpu_mapped_pages,
        gpu_resources,
        kms_clients,
        kms_buffers,
    }
}

/// Confinement, MSI-X, rogue DMA.
fn driver_checks(addr: PciAddress) {
    assert!(iommu::guards(addr), "selftest: GPU not guarded by the IOMMU");
    let mut g = GPU.lock();
    let kms = g.kms.as_mut().expect("selftest: no GPU attached at boot");
    let dev = kms.device_mut().virtio_mut().expect("selftest: VirtIO-GPU");
    assert_eq!(dev.routes().len(), 1, "selftest: one MSI-X vector (controlq)");
    let domain = dev.domain();
    let drv = dev.driver();
    let irq0 = gpu::interrupts();
    let waited0 = drv.stats().waited;
    let displays = drv.display_info().expect("selftest: GET_DISPLAY_INFO");
    let d = displays.iter().find(|d| d.enabled).cloned().expect("selftest: no enabled display");
    for _ in 0..8 {
        drv.display_info().expect("selftest: GET_DISPLAY_INFO");
    }
    let irqs = gpu::interrupts() - irq0;
    assert!(irqs > 0, "selftest: no MSI-X completion interrupt");
    kprintln!(
        "selftest: gpu {} confined to IOMMU domain {}; display {}x{} on scanout {}; 9 controlq commands, {} MSI-X completion interrupts (vector {:?}), {} interrupt-driven waits",
        addr,
        domain,
        d.width,
        d.height,
        d.scanout,
        irqs,
        drv.msix_vector(),
        drv.stats().waited - waited0,
    );

    // The device reaches only what the driver mapped. Hand it a scatter list
    // naming a kernel page by its physical address (not mapped in the
    // domain), then an unmapped IOVA inside the domain's window: the IOMMU
    // must block both reads and log a fault at each address. (QEMU may still
    // answer OK_NODATA: a failed translation is bounce-buffered, so the
    // device never learns its DMA was dropped. The fault log and the page
    // are the proof, as for NVMe.)
    let frames = popcorn_mm::frames().expect("frames");
    let victim = frames.alloc(PageSize::Size4K).expect("selftest: frame");
    const SENTINEL: u64 = 0x6770_75DE_AD5A_FE00;
    for i in 0..512 {
        victim.write_u64(i * 8, SENTINEL ^ i);
    }
    let _ = iommu::drain_faults();
    let res = drv.create_2d(64, 64, FORMAT_B8G8R8X8).expect("selftest: RESOURCE_CREATE_2D");
    let rogue = [victim.start(), hw::IOVA_BASE + (1 << 30)];
    let mut answers = Vec::new();
    // Faults per attempt (drained before each): QEMU's AMD-Vi reports
    // IO_PAGE_FAULT addresses as 0, so attribution is by time and source;
    // a reported address must be the rogue one.
    let mut faults: Vec<Vec<iommu::Fault>> = Vec::new();
    for a in rogue {
        let _ = iommu::drain_faults();
        answers.push(drv.attach_raw(res, vec![MemEntry { addr: a, length: 4096 }]).expect("selftest: rogue command"));
        // Pulling (copying) from the rogue backing is the read the IOMMU must stop.
        let _ = drv.flush(res, Rect::new(0, 0, 64, 64), 256);
        let _ = drv.submit(&popcorn_gpu::proto::Command::ResourceDetachBacking { resource: res });
        let mut mine = Vec::new();
        wait_until(1000, || {
            mine.extend(iommu::drain_faults().into_iter().filter(|f| f.source == addr.bdf()));
            !mine.is_empty()
        });
        faults.push(mine);
    }
    drv.destroy(res).expect("selftest: RESOURCE_UNREF after the rogue attach");
    let intact = (0..512).all(|i| victim.read_u64(i * 8) == Some(SENTINEL ^ i));
    let at = victim.start();
    frames.free(victim);
    assert!(intact, "selftest: GPU DMA reached kernel RAM at {at:#x}");
    for (a, f) in rogue.iter().zip(&faults) {
        assert!(!f.is_empty(), "selftest: no IOMMU fault logged for the rogue GPU DMA at {a:#x}");
        assert!(
            f.iter().all(|f| f.address == 0 || f.address >> 12 == a >> 12),
            "selftest: IOMMU faults for {a:#x} name other addresses: {f:?}"
        );
    }
    let first = faults[0][0];
    let answer = |r: &Response| match r {
        Response::Err(c) => alloc::format!("error {c:#x}"),
        _ => alloc::string::String::from("OK (device unaware)"),
    };
    let kind = iommu::units().first().map_or(iommu::Kind::IntelVtd, |u| u.kind);
    kprintln!(
        "selftest: DMA firewall: rogue GPU backing at kernel page {:#x} and unmapped IOVA {:#x} blocked by the IOMMU ({} + {} fault(s) logged from {}, first: {:#x} {}); device answered {:?}; page unchanged",
        at,
        rogue[1],
        faults[0].len(),
        faults[1].len(),
        addr,
        first.address,
        popcorn_iommu::describe(kind, first.reason),
        answers.iter().map(answer).collect::<Vec<_>>(),
    );
}

/// A kernel KMS client: dumb buffer -> framebuffer -> CRTC -> flush -> close.
fn kernel_client() {
    let mut g = GPU.lock();
    let kms = g.kms.as_mut().expect("selftest: GPU");
    let base = kms.device().mapped_pages();
    let c = kms.open(Node::Primary, Rights::ALL).expect("selftest: open");
    let r = kms.resources(c).expect("selftest: resources");
    let (crtc, conn) = (r.crtcs[0], r.connectors[0]);
    let mode = kms.connector(c, conn).expect("selftest: connector").modes[0];
    let (w, h) = (u32::from(mode.hdisplay), u32::from(mode.vdisplay));
    let d = kms.create_dumb(c, w, h, 32).expect("selftest: create_dumb");
    let off = kms.map_dumb(c, d.handle).expect("selftest: map_dumb");
    let mem = kms.mmap(c, off, d.size).expect("selftest: mmap");
    // A horizontal gradient, written word by word through the shared pages.
    let mut word = 0usize;
    for chunk in &mem {
        for wd in chunk.words() {
            let px = (word * 2) as u64;
            let x = (px % u64::from(d.pitch / 4)) as u32;
            let v = |x: u32| u64::from(x * 255 / w.max(2)) << 16;
            wd.store(v(x) | (v(x + 1) << 32), Ordering::Relaxed);
            word += 1;
        }
    }
    let req = FbRequest { width: w, height: h, format: Format::Xrgb8888, pitch: d.pitch, offset: 0, handle: d.handle };
    let fb = kms.add_fb(c, req).expect("selftest: add_fb");
    kms.set_crtc(c, crtc, Some(fb), (0, 0), &[conn], Some(mode)).expect("selftest: set_crtc");
    kms.dirty_fb(c, fb, &[Rect::new(0, 0, w, h)]).expect("selftest: dirty_fb");
    let mapped = kms.device().mapped_pages() - base;
    let shown = kms.stats().active_crtcs;
    kms.close(c);
    drop(mem);
    let s = kms.stats();
    assert_eq!((s.clients, s.buffers, s.framebuffers, s.active_crtcs), (0, 0, 0, 0), "selftest: KMS state left");
    assert_eq!(kms.device().mapped_pages(), base, "selftest: GPU DMA mappings left after close");
    assert_eq!(
        kms.device().virtio().map_or(0, |v| v.driver_ref().stats().resources),
        0,
        "selftest: device resources left"
    );
    kprintln!(
        "selftest: kernel KMS client: {}x{} dumb buffer ({} pages mapped read-only for the device) on {} CRTC, flushed; close released every mapping, resource and handle",
        w,
        h,
        mapped,
        shown
    );
}

/// `/bin/lxtest drm` once.
fn linux_run(run: u32, hold: &str) {
    let start = platform::now_ns();
    let flushes0 = GPU.lock().kms.as_ref().map_or(0, |k| k.stats().flushes);
    let pid = linux::spawn("/bin/lxtest", &["lxtest", "drm", hold], ENV, Rights::READ | Rights::WRITE)
        .expect("selftest: spawn /bin/lxtest drm");
    let status = linux::wait(pid);
    crate::selftest::wait_threads_gone();
    let ms = (platform::now_ns() - start) / 1_000_000;
    assert_eq!(status, Some(ExitStatus::Code(0)), "selftest: lxtest drm run {run} failed");
    let (flushes, opened) =
        GPU.lock().kms.as_ref().map_or((0, 0), |k| (k.stats().flushes - flushes0, k.stats().opened));
    kprintln!(
        "selftest: gpu linux run {}: lxtest drm exit code 0 in {} ms; {} flush(es); {} DRM opens so far",
        run,
        ms,
        flushes,
        opened
    );
}

/// No rights to the GPU: `/dev/dri/card0` must be refused (the program
/// fails its first step).
fn refusal() {
    let pid = linux::spawn("/bin/lxtest", &["lxtest", "drm"], ENV, Rights::READ).expect("selftest: spawn");
    let status = linux::wait(pid);
    crate::selftest::wait_threads_gone();
    // READ-only GPU authority may open and query but not create buffers.
    assert_eq!(status, Some(ExitStatus::Code(1)), "selftest: a read-only process drew on the GPU");
    kprintln!("selftest: gpu linux refused: process with READ-only rights cannot create dumb buffers (exit 1)");
}

fn reattach(addr: PciAddress) {
    let kms = gpu::take().expect("selftest: GPU");
    let dev = kms.into_device();
    let old = dev.virtio().expect("selftest: VirtIO-GPU").domain();
    dev.detach();
    let master = pci::command(addr).is_some_and(|c| c & 0x4 != 0);
    assert!(!master, "selftest: bus mastering still on after detach");
    assert!(iommu::guards(addr), "selftest: no longer guarded after detach");
    // Two full cycles; the second must leave the counts exactly as the first
    // (the first may grow lazily-sized kernel tables once).
    let cycle = || {
        let dev = gpu::attach(addr).expect("selftest: re-attach");
        let domain = dev.virtio().expect("selftest: VirtIO-GPU").domain();
        let mut kms = Kms::try_new(dev).map_err(|(e, _)| e).expect("selftest: KMS after re-attach");
        let displays = kms
            .device_mut()
            .virtio_mut()
            .expect("selftest: VirtIO-GPU")
            .driver()
            .display_info()
            .expect("selftest: display info after re-attach");
        kms.into_device().detach();
        (domain, displays.len())
    };
    let (domain, displays) = cycle();
    let before = usage();
    let (domain2, _) = cycle();
    let after = usage();
    assert_eq!(before, after, "selftest: attach/detach leaked");
    kprintln!(
        "selftest: gpu detached (device reset, MSI-X masked, bus mastering off, domain {} dropped) and re-attached (new domain {}, then {}): {} display(s); second cycle: frames owned {} -> {}, heap blocks {} -> {}",
        old,
        domain,
        domain2,
        displays,
        before.owned_frames,
        after.owned_frames,
        before.heap_blocks,
        after.heap_blocks,
    );
}

/// Boot-time self-test entry.
pub fn run() {
    let addr = gpu::find().expect("selftest: no VirtIO-GPU (add -device virtio-gpu-pci,iommu_platform=on)");
    driver_checks(addr);
    kernel_client();
    if linux::agent().is_some() {
        refusal();
        // Run 1 holds its picture for the screenshot and warms lazily sized
        // kernel tables (per-CPU run queues grow on first use, depending on
        // timing); runs 2 and 3 must then leave every count identical.
        linux_run(1, HOLD_MS);
        linux_run(2, "0");
        let first = usage();
        linux_run(3, "0");
        let second = usage();
        assert_eq!(
            (second.kms_clients, second.kms_buffers, second.gpu_resources),
            (0, 0, 0),
            "selftest: GPU objects left"
        );
        kprintln!(
            "selftest: gpu teardown: frames owned {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, personality caps {} -> {}, GPU DMA pages {} -> {}, device resources {}, DRM clients {}",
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
            first.gpu_mapped_pages,
            second.gpu_mapped_pages,
            second.gpu_resources,
            second.kms_clients,
        );
        assert_eq!(first, second, "selftest: resources leaked between runs");
        kprintln!("selftest: gpu third Ring-3 run left every count as the second: zero leaks");
    } else {
        kprintln!("selftest: gpu: no Linux volume, Ring-3 part skipped");
    }
    reattach(addr);
    kprintln!("selftest: gpu OK");
}
