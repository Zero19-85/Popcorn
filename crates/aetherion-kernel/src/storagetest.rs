//! Storage self-test (feature `selftest-nvme`): an NVMe controller behind
//! the IOMMU and AetherionFS on it. `cargo xtask selftest nvme` boots it twice
//! on the same disk image.
//!
//! Boot 1 (blank image): DMA confinement, concurrent I/O on per-CPU queues
//! with MSI-X completions on the owning CPU, format + mount, files through
//! the capability service, an agent on the bus (`file.open`, snapshot,
//! refused rollback), mutation + a raw on-disk bit flip detected by BLAKE3,
//! rollback, then controller detach / re-attach (new IOMMU domain) and
//! remount.
//!
//! Boot 2 (the volume is mounted at boot): everything boot 1 left must be
//! there, verified.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use cherub_cap::{CapId, Rights};
use cherub_fs::service::{Volume, open};
use cherub_fs::{AetherionFs, BlockDevice, FsError, blake3};
use dominion_bus::{Connection, Inbound};
use ophanim_agent::{AgentId, AuditKind, Budget, Registry, with_registry};
use seraph_frame::addr::PageSize;
use seraph_frame::shm::SharedMemory;
use seraph_frame::sync::SpinLock;
use seraph_frame::{iommu, smp};
use seraph_nvme::hw::PciNvme;

use crate::storage::{self, NSID, NvmeDisk, RootDisk, STORAGE};
use crate::{ipc, kprintln, platform};

const MARKER: &str = "/selftest/marker";
const MARKER_DATA: &[u8] = b"aetherion phase 3.2: persisted through NVMe";
const DATA: &str = "/selftest/data.bin";
const DATA_LEN: usize = 1 << 20;
const ROLLED: &str = "/selftest/rolled-back";
const EVIL: &str = "/selftest/evil";
const ATTR: &str = "aetherion.attested";
const SNAP: &str = "pre-agent";

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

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

/// Run `f` on the served volume with the registry (lock order STORAGE -> registry).
fn with_volume<R>(f: impl FnOnce(&mut Volume<RootDisk>, &mut Registry) -> R) -> R {
    let mut st = STORAGE.lock();
    let vol = st.volume.as_mut().expect("selftest: no volume served");
    with_registry(|r| f(vol, r))
}

pub fn run() {
    let mounted = STORAGE.lock().volume.is_some();
    if mounted {
        second_boot();
    } else {
        first_boot();
    }
}

// ----------------------------------------------------------------------
// Controller: DMA firewall and per-CPU queues
// ----------------------------------------------------------------------

static NVME: SpinLock<Option<Arc<PciNvme>>> = SpinLock::new(None);
static FAIL: AtomicU64 = AtomicU64::new(0);
const ROUNDS: u64 = 48;
const IO_BYTES: usize = 16 * 1024;

fn fail(code: u64) {
    let _ = FAIL.compare_exchange(0, code, Ordering::AcqRel, Ordering::Relaxed);
}

/// Write and read back `ROUNDS` 16 KiB transfers in this CPU's region,
/// through this CPU's queue.
fn io_worker(cpu: usize) {
    let Some(nvme) = NVME.lock().clone() else { return fail(1) };
    let c = nvme.controller();
    let Ok(ns) = c.namespace(NSID) else { return fail(2) };
    let per = (IO_BYTES / ns.lba_size as usize) as u64;
    let region = per * ROUNDS;
    let base = ns.blocks - region * (smp::cpu_count() as u64) + region * cpu as u64;
    let q = c.queue_for_cpu(cpu);
    let mut back = alloc::vec![0u8; IO_BYTES];
    for i in 0..ROUNDS {
        let data = pattern((cpu as u64) << 32 | i, IO_BYTES);
        if c.write(q, NSID, base + i * per, &data).is_err() {
            return fail(0x10 + cpu as u64);
        }
        if c.read(q, NSID, base + i * per, &mut back).is_err() || back != data {
            return fail(0x20 + cpu as u64);
        }
    }
}

fn controller_checks(nvme: &Arc<PciNvme>) {
    let c = nvme.controller();
    let cpus = smp::cpu_count();
    assert!(iommu::guards(nvme.addr()), "selftest: NVMe not guarded by the IOMMU");
    assert_eq!(c.queue_count(), cpus, "selftest: one I/O queue per CPU");
    assert_eq!(nvme.routes().len(), cpus + 1, "selftest: admin + one MSI-X vector per queue");
    kprintln!(
        "selftest: nvme {} confined to IOMMU domain {}; {} I/O queues + admin, {} MSI-X vectors",
        nvme.addr(),
        nvme.domain(),
        c.queue_count(),
        nvme.routes().len()
    );

    // The controller can only reach pages the driver mapped into its
    // domain. Aim a read at the *physical* address of a kernel-owned page
    // (an IOVA the domain does not map): the page must stay untouched and
    // the IOMMU must log the fault. (QEMU's controller still completes the
    // command successfully: the device never learns its DMA was dropped.)
    let victim = cherub_mm::frames().expect("frames").alloc(PageSize::Size4K).expect("selftest: frame");
    const SENTINEL: u64 = 0xA5A5_5A5A_DEAD_BEEF;
    for i in 0..512 {
        victim.write_u64(i * 8, SENTINEL ^ i);
    }
    let _ = iommu::drain_faults();
    let status = c.probe_dma(0, NSID, victim.start());
    let mut faults = Vec::new();
    wait_until(500, || {
        faults.extend(iommu::drain_faults().into_iter().filter(|f| f.source == nvme.addr().bdf()));
        !faults.is_empty()
    });
    let intact = (0..512).all(|i| victim.read_u64(i * 8) == Some(SENTINEL ^ i));
    let at = victim.start();
    cherub_mm::frames().expect("frames").free(victim);
    assert!(intact, "selftest: NVMe DMA reached kernel RAM at {at:#x} outside its domain");
    let fault = faults.first().copied().expect("selftest: no IOMMU fault logged for the blocked NVMe DMA");
    kprintln!(
        "selftest: DMA firewall: NVMe read into kernel page {:#x} (not in its domain) blocked by the IOMMU, page unchanged; fault at {:#x} ({}); completion {}",
        at,
        fault.address,
        power_iommu::describe(iommu::units().first().map_or(iommu::Kind::IntelVtd, |u| u.kind), fault.reason),
        match status {
            Ok(()) => "success (device unaware)",
            Err(e) => e.describe(),
        }
    );
    let mut probe = alloc::vec![0u8; 4096];
    c.read(0, NSID, 0, &mut probe).expect("selftest: queue 0 after the blocked DMA");

    // Every CPU drives its own queue concurrently.
    *NVME.lock() = Some(nvme.clone());
    let before: Vec<u64> = c.queue_stats().iter().map(|s| s.completed).collect();
    let tickets: Vec<_> = (1..cpus).map(|cpu| smp::post(cpu, io_worker, cpu).expect("selftest: post")).collect();
    io_worker(0);
    for t in tickets {
        assert!(smp::wait(t), "selftest: NVMe worker did not finish");
    }
    *NVME.lock() = None;
    let f = FAIL.swap(0, Ordering::AcqRel);
    assert_eq!(f, 0, "selftest: NVMe worker failed with code {f:#x}");
    let landed = wait_until(1000, || c.queue_stats().iter().all(|s| s.interrupts > 0 && s.last_cpu == Some(s.cpu)));
    let stats = c.queue_stats();
    for (s, b) in stats.iter().zip(&before) {
        assert!(s.completed - b >= 2 * ROUNDS, "selftest: queue {} completed {}", s.qid, s.completed - b);
        assert_eq!(s.cpu, s.qid as usize - 1, "selftest: queue {} owned by CPU {}", s.qid, s.cpu);
    }
    assert!(landed, "selftest: MSI-X completions not on the owning CPU: {stats:?}");
    let total: u64 = stats.iter().zip(&before).map(|(s, b)| s.completed - b).sum();
    kprintln!(
        "selftest: multi-queue I/O: {} CPUs x {} x 16 KiB write+verify, {} commands; MSI-X landed on each queue's CPU ({})",
        cpus,
        ROUNDS,
        total,
        stats.iter().map(|s| alloc::format!("q{}->cpu{}:{}", s.qid, s.cpu, s.interrupts)).collect::<Vec<_>>().join(" ")
    );
}

// ----------------------------------------------------------------------
// Bus helpers: the agent's connections
// ----------------------------------------------------------------------

struct Line {
    conn: Connection,
    inbound: Inbound,
}

fn line(app: AgentId, app_intent: CapId, service: AgentId, intent: CapId) -> Line {
    let memory = SharedMemory::new(2).expect("selftest: shared memory");
    let mut bus = ipc::BUS.lock();
    with_registry(|r| {
        let conn = bus.connect(r, app, app_intent, Arc::new(memory), 4).expect("selftest: connect");
        let inbound = bus.listen(r, service, intent).expect("selftest: listen").accept().expect("selftest: accept");
        Line { conn, inbound }
    })
}

/// Invoke what is written at offset 0 (`n` bytes), let the service handle
/// it, return the reply.
fn round_trip(l: &mut Line, n: usize) -> i64 {
    {
        let bus = ipc::BUS.lock();
        with_registry(|r| bus.invoke(r, &mut l.conn, 0, n, 1)).expect("selftest: invoke");
    }
    let served = with_volume(|vol, r| l.inbound.serve(1, |d| vol.handle(r, d))).expect("selftest: serve");
    assert_eq!(served, 1);
    l.conn.reap().expect("selftest: reap").expect("selftest: reply").result
}

fn open_call(l: &mut Line, volume: u64, path: &str, flags: u64) -> i64 {
    let n = l.conn.writer(0).u64("volume", volume).str("path", path).u64("flags", flags).finish().expect("message");
    round_trip(l, n)
}

fn snapshot_call(l: &mut Line, volume: u64, name: &str) -> i64 {
    let n = l.conn.writer(0).u64("volume", volume).str("name", name).finish().expect("message");
    round_trip(l, n)
}

// ----------------------------------------------------------------------
// Boot 1
// ----------------------------------------------------------------------

fn first_boot() {
    let nvme = STORAGE.lock().nvme.take().expect("selftest: no NVMe controller attached at boot (IOMMU present?)");
    controller_checks(&nvme);

    // Format and serve.
    let mut disk = RootDisk::Nvme(NvmeDisk::new(nvme, NSID).expect("selftest: disk"));
    let uuid: [u8; 16] = blake3::hash(&platform::now_ns().to_le_bytes()).as_bytes()[..16].try_into().expect("16");
    AetherionFs::format(&mut disk, uuid).expect("selftest: format");
    let blocks = disk.block_count();
    let fs = AetherionFs::mount(disk, *storage::volume_key(uuid)).expect("selftest: mount");
    let generation = fs.info().generation;
    let root = storage::serve(fs);
    kprintln!(
        "selftest: AetherionFS formatted on ns{} ({} x 4 KiB blocks), mounted at generation {}",
        NSID,
        blocks,
        generation
    );

    // Files through init's volume capability.
    let init = ipc::init_agent();
    let data = pattern(1, DATA_LEN);
    let (digest, generation) = with_volume(|vol, r| {
        vol.mkdir(r, init, root, "/selftest").expect("mkdir");
        let m = vol.open(r, init, root, MARKER, open::WRITE | open::CREATE).expect("open marker");
        vol.write(r, init, m, 0, MARKER_DATA).expect("write marker");
        let d = vol.open(r, init, root, DATA, open::WRITE | open::CREATE).expect("open data");
        vol.write(r, init, d, 0, &data).expect("write data");
        vol.set_xattr(r, init, root, DATA, ATTR, b"selftest: content attested by the kernel").expect("xattr");
        let g = vol.sync(r, init, root).expect("sync");
        (vol.stat(r, init, root, DATA).expect("stat").digest, g)
    });
    assert_eq!(digest, expected_digest(), "selftest: content digest differs from an in-memory volume's");
    with_volume(|vol, _| {
        assert_eq!(vol.fs().read_file(DATA).expect("read back"), data, "selftest: data read back");
        assert_eq!(vol.fs().read_file(MARKER).expect("read marker"), MARKER_DATA);
    });
    kprintln!(
        "selftest: wrote {} and {} (1 MiB = 16 BLAKE3-verified extents, digest {}); committed generation {}",
        MARKER,
        DATA,
        digest.short(8),
        generation
    );

    // An agent with READ + EXECUTE on the volume, over the bus.
    let svc = STORAGE.lock().service.expect("selftest: file service");
    let (app, app_vol, app_intents) = with_registry(|r| {
        let auth = r.agent(init).expect("init").self_cap();
        let (app, to_app) = r.spawn(init, auth, "fsapp", Budget::ZERO, Rights::READ).expect("spawn");
        let app_vol = r.delegate(init, root, to_app, Rights::READ | Rights::EXECUTE).expect("delegate volume");
        // The service hands out EXECUTE on its intents (init lets it grant to the app).
        let svc_to_app = r.delegate(init, to_app, svc.to_service, Rights::GRANT).expect("delegate grant");
        let intents = svc
            .intents
            .map(|(_, cap)| r.delegate(svc.agent, cap, svc_to_app, Rights::EXECUTE).expect("delegate intent"));
        (app, app_vol, intents)
    });
    let mut opener = line(app, app_intents[0], svc.agent, svc.intents[0].1);
    let mut snapper = line(app, app_intents[1], svc.agent, svc.intents[1].1);
    let mut roller = line(app, app_intents[2], svc.agent, svc.intents[2].1);
    let h = app_vol.handle();
    let fh = open_call(&mut opener, h, DATA, open::READ);
    assert!(fh >= 0, "selftest: file.open failed: {fh}");
    let file = with_registry(|r| r.resolve_handle(app, fh as u64)).expect("selftest: file handle");
    let mut buf = alloc::vec![0u8; 4096];
    let n = with_volume(|vol, r| vol.read(r, app, file, 4096, &mut buf)).expect("selftest: app read");
    assert_eq!(&buf[..n], &data[4096..8192]);
    let denied_write = open_call(&mut opener, h, DATA, open::WRITE);
    assert_eq!(denied_write, -13, "selftest: read-only agent opened for writing");
    let snap = snapshot_call(&mut snapper, h, SNAP);
    assert_eq!(snap, 1, "selftest: snapshot id");
    let denied_rollback = snapshot_call(&mut roller, h, SNAP);
    assert_eq!(denied_rollback, -13, "selftest: rollback without WRITE");
    let bogus = snapshot_call(&mut snapper, (77 << 32) | 1, "x");
    assert_eq!(bogus, -13, "selftest: forged volume handle");
    let (denied, created) = with_registry(|r| {
        let a = r.agent(app).expect("app").audit();
        (a.count(AuditKind::FsDenied), a.count(AuditKind::SnapshotCreated))
    });
    assert_eq!((denied, created), (3, 1), "selftest: app audit");
    kprintln!(
        "selftest: agent 'fsapp' over the bus: file.open(READ) -> handle {:#x}, open(WRITE) {}, snapshot '{}' #{}, rollback {}, forged handle {}; {} refusals audited",
        fh,
        denied_write,
        SNAP,
        snap,
        denied_rollback,
        bogus,
        denied
    );

    // The agent's run goes wrong: files overwritten and removed...
    with_volume(|vol, r| {
        let d = vol.open(r, init, root, DATA, open::WRITE).expect("open");
        vol.write(r, init, d, 0, &pattern(99, 64 * 1024)).expect("clobber");
        vol.unlink(r, init, root, MARKER).expect("unlink");
        let e = vol.open(r, init, root, EVIL, open::WRITE | open::CREATE).expect("create");
        vol.write(r, init, e, 0, b"unwanted").expect("write");
        vol.sync(r, init, root).expect("sync");
    });
    // ...and a bit flips on the medium, behind the filesystem's back.
    let block = with_volume(|vol, _| {
        let fs = vol.fs();
        let obj = fs.lookup(DATA).expect("lookup");
        let (block, _) = fs.locate(obj, 0).expect("locate").expect("extent");
        let disk = fs.device();
        let disk = disk.nvme().expect("selftest: NVMe root");
        let (lba, c) = (disk.lba(block), disk.nvme().controller());
        let mut raw = alloc::vec![0u8; 4096];
        c.read(0, NSID, lba, &mut raw).expect("raw read");
        raw[1234] ^= 0x20;
        c.write(0, NSID, lba, &raw).expect("raw write");
        c.flush(0, NSID).expect("raw flush");
        assert_eq!(fs.read_file(DATA), Err(FsError::Corrupt { block }), "selftest: corruption not detected");
        let scrub = fs.scrub().expect("scrub");
        assert_eq!(scrub.corrupt, [block], "selftest: scrub");
        block
    });
    kprintln!(
        "selftest: mutated (overwrite, unlink, create) + raw NVMe bit flip in extent at block {}: read -> Corrupt (BLAKE3 mismatch), scrub found it",
        block
    );

    // Roll back to the snapshot.
    let generation = with_volume(|vol, r| {
        let g = vol.rollback(r, init, root, SNAP).expect("rollback");
        let fs = vol.fs();
        assert_eq!(fs.read_file(DATA).expect("data after rollback"), data);
        assert_eq!(fs.read_file(MARKER).expect("marker after rollback"), MARKER_DATA);
        assert_eq!(fs.stat(EVIL), Err(FsError::NotFound));
        let f = vol.open(r, init, root, ROLLED, open::WRITE | open::CREATE).expect("open");
        vol.write(r, init, f, 0, b"yes").expect("write");
        vol.sync(r, init, root).expect("sync");
        let gc = vol.fs().gc().expect("gc");
        let scrub = vol.fs().scrub().expect("scrub");
        assert!(scrub.corrupt.is_empty(), "selftest: damage still reachable after rollback: {scrub:?}");
        assert_eq!(r.agent(init).expect("init").audit().count(AuditKind::SnapshotRolledBack), 1);
        kprintln!(
            "selftest: rollback to '{}' (generation {}): every file restored and verified; gc freed {} blocks; scrub clean ({} nodes, {} extents)",
            SNAP,
            g,
            gc.freed,
            scrub.nodes,
            scrub.extents
        );
        vol.fs().info().generation
    });

    // Detach the controller entirely, attach it again, remount.
    let fs = storage::unserve().expect("selftest: unserve");
    assert!(
        with_registry(|r| r.lookup(app, file, Rights::READ)).is_err(),
        "selftest: file capability outlived the volume"
    );
    let nvme = fs.unmount().expect("selftest: unmount").into_nvme().expect("selftest: NVMe root").into_nvme();
    let nvme = Arc::try_unwrap(nvme).unwrap_or_else(|_| panic!("selftest: controller still shared"));
    let (addr, old_domain) = (nvme.addr(), nvme.domain());
    nvme.detach().expect("selftest: detach");
    assert!(iommu::guards(addr), "selftest: still guarded after detach");
    let dev = storage::find_nvme().expect("selftest: NVMe");
    let nvme = storage::attach(&dev).expect("selftest: re-attach");
    let new_domain = nvme.domain();
    let mut fs = storage::mount(nvme).unwrap_or_else(|(e, _)| panic!("selftest: remount: {e:?}"));
    assert_eq!(fs.info().generation, generation);
    verify_volume(&mut fs, digest, true);
    storage::serve(fs);
    kprintln!(
        "selftest: controller detached (domain {} dropped) and re-attached (new domain {}); remounted at generation {}, contents verified",
        old_domain,
        new_domain,
        generation
    );
    kprintln!("selftest: nvme boot 1 OK");
}

/// What boot 1 leaves on the volume. `same_key`: the volume key is the one
/// boot 1 MAC'd the attribute with (always within a boot; across a reboot
/// only if the machine key is persistent, i.e. sealed in TPM NV).
fn verify_volume(fs: &mut AetherionFs<RootDisk>, digest: cherub_fs::Digest, same_key: bool) {
    assert_eq!(fs.read_file(MARKER).expect("selftest: marker"), MARKER_DATA);
    assert_eq!(fs.read_file(DATA).expect("selftest: data"), pattern(1, DATA_LEN));
    assert_eq!(fs.read_file(ROLLED).expect("selftest: rolled-back marker"), b"yes");
    assert_eq!(fs.stat(EVIL), Err(FsError::NotFound));
    let obj = fs.lookup(DATA).expect("selftest: lookup");
    assert_eq!(fs.stat_obj(obj).expect("stat").digest, digest);
    if !same_key {
        // A per-boot machine key: boot 1's MAC cannot verify under this
        // boot's volume key. The attribute is refused, never trusted.
        assert_eq!(fs.get_xattr(obj, ATTR).map(|_| ()), Err(FsError::Tampered), "selftest: old-key attribute");
        fs.set_xattr(obj, ATTR, b"selftest: content attested by the kernel").expect("selftest: re-attest");
        fs.commit().expect("selftest: commit");
    }
    let x = fs.get_xattr(obj, ATTR).expect("selftest: attribute");
    assert!(x.current && x.bound == digest, "selftest: attribute not bound to the current content");
    let snaps = fs.snapshots().expect("selftest: snapshots");
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].name, SNAP);
    let scrub = fs.scrub().expect("selftest: scrub");
    assert!(scrub.corrupt.is_empty(), "selftest: scrub: {scrub:?}");
}

// ----------------------------------------------------------------------
// Boot 2
// ----------------------------------------------------------------------

fn second_boot() {
    let expected = expected_digest();
    let same_key = matches!(crate::attest::key_source(), crate::attest::KeySource::TpmNv { created: false });
    let (generation, verified) = with_volume(|vol, _| {
        let fs = vol.fs();
        verify_volume(fs, expected, same_key);
        (fs.info().generation, fs.stats().verified_reads)
    });
    kprintln!(
        "selftest: persistence across reboot: generation {}, {} and {} intact, attribute {}, snapshot '{}' kept, scrub clean ({} verified reads)",
        generation,
        MARKER,
        DATA,
        if same_key {
            "current (sealed machine key)"
        } else {
            "MAC'd under boot 1's per-boot key refused as Tampered, re-attested under this boot's key"
        },
        SNAP,
        verified
    );
    kprintln!("selftest: nvme boot 2 OK");
}

/// The digest `DATA` must have, computed independently: the same content
/// written to a scratch in-memory volume (digests depend only on content).
fn expected_digest() -> cherub_fs::Digest {
    let mut disk = cherub_fs::MemDisk::new(512);
    AetherionFs::format(&mut disk, [0; 16]).expect("scratch format");
    let mut scratch = AetherionFs::mount(disk, [0; 32]).expect("scratch mount");
    scratch.write_file("/d", &pattern(1, DATA_LEN)).expect("scratch write");
    scratch.stat("/d").expect("scratch stat").digest
}
