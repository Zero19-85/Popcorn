//! The Linux personality in the kernel: binds `virtue-linux` to the
//! frame's user address spaces, cherub-mm frames, the scheduler's Ring-3
//! threads, the agent registry and the boot AetherionFS volume.
//!
//! * The personality runs as agent `linux` (a child of `init`) holding a
//!   volume capability delegated by `init` (READ | WRITE | GRANT); every
//!   Linux process is an agent below it holding its own attenuated copy.
//! * Every Linux thread is a floating scheduler thread running
//!   [`ophanim_agent::user::run_thread`] with a [`LinuxThread`] handler.
//! * `LINUX` (IRQ-safe spinlock) guards the personality's *bookkeeping*
//!   only: processes, threads, descriptors, pipes, futexes, address-space
//!   slots. It is held for short, bounded in-memory work and never across
//!   anything slow:
//!   - volume I/O, program loading, fork copies and GPU commands are jobs
//!     ([`virtue_linux::jobs`]): the thread drops `LINUX`, runs the job
//!     with interrupts on (taking `STORAGE` / `GPU`, sleeping mutexes, as
//!     needed), then re-enters to replay the call with the result;
//!   - slow teardown (committing closed files, freeing dead address spaces,
//!     closing DRM clients, detaching bypass lanes from the NVMe domain) is
//!     deferred and run right after `LINUX` drops;
//!   - bypass-lane batches are jobs too: block lanes run under `STORAGE`,
//!     GPU lanes under `GPU`;
//!   - a fork's copy checks the parent's address space out of `LINUX`:
//!     siblings that need it sleep in the scheduler until it is back.
//! * Lock order. Sleeping mutexes (may block, interrupts on, never taken
//!   under a spinlock and never nested in each other): `STORAGE`, `GPU`,
//!   `ATTEST` (attestation work, program measurement and session teardown
//!   are jobs / deferred work, see [`virtue_linux::Host::attest`]),
//!   `EXT` (never held with another lock but a registry lookup), `SNAP`
//!   (table operations only; `snap_keeper` takes `LINUX` and `STORAGE` one at a
//!   time, never under `SNAP`), `ADAPT` (the soft-start service: taken by
//!   shim jobs and `adapt_keeper`, never with `LINUX`; the personality's
//!   soft-start events leave `with_linux` after `LINUX` drops).
//!   Spinlocks (short, interrupts off): `LINUX` before the agent registry
//!   before `SCHED`; `STORAGE` before `BUS` before the registry. `LINUX` and
//!   the sleeping mutexes are never held together. Nothing is held across
//!   a context switch: a blocking call returns `Step::Block` and the thread
//!   sleeps after the lock is released (the scheduler's `wake_pending`
//!   closes the gap).

use alloc::boxed::Box;
use alloc::format;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use cherub_cap::Rights;
use cherub_fs::blake3;
use cherub_fs::service::Volume;
use ophanim_agent::sched::{self, Pid, Placement, Tid};
use ophanim_agent::user::{self, Step, UserHandler};
use ophanim_agent::{Budget, Object, Registry, with_registry};
use seraph_frame::addr::PageSize;
use seraph_frame::mem::{self, PhysFrame};
use seraph_frame::paging::{AddressSpace, UserAccess, UserRmwError};
use seraph_frame::shm::SharedMemory;
use seraph_frame::sync::SpinLock;
use seraph_frame::user::{Refusal, UserContext};
use seraph_frame::{cpu, smp};
use seraph_hal::topology::{CacheKind, cache_sharers};
use virtue_linux::errno::{self, Errno};
use virtue_linux::sysfs;
use virtue_linux::{
    Config, CpuTime, Deferred, Dispatch, ExitStatus, Host, Linux, Progress, Prot, Rmw, RmwFault, SystemInfo, UserSpace,
};

use crate::gpu::{GPU, KGpu};
use crate::storage::{NvmeLanes, RootDisk, STORAGE};
use crate::{console, ipc, kprintln, platform};

/// Scheduler process ids of Linux processes (kept apart from native ones).
const PID_BASE: u64 = 1 << 32;

/// A user address space of the frame, filled with cherub-mm frames (a
/// clone is another handle to the same space).
#[derive(Clone, Debug)]
pub struct KSpace(AddressSpace);

/// The frame reserve user pages may not take, computed once from the
/// memory map (`cherub_mm::user_reserve_frames`).
fn user_reserve() -> u64 {
    static RESERVE: AtomicU64 = AtomicU64::new(0);
    match RESERVE.load(Ordering::Relaxed) {
        0 => {
            let ram =
                seraph_frame::boot::info().map_or(0, |b| cherub_mm::MemoryStats::from_map(b.memory_map()).ram_total());
            let r = cherub_mm::user_reserve_frames(ram);
            RESERVE.store(r, Ordering::Relaxed);
            r
        }
        r => r,
    }
}

/// User pages refused because only the reserve was left.
static USER_REFUSED: AtomicU64 = AtomicU64::new(0);

/// (reserve frames, user pages refused at the reserve).
#[cfg_attr(not(feature = "selftest"), allow(dead_code))]
pub fn user_reserve_stats() -> (u64, u64) {
    (user_reserve(), USER_REFUSED.load(Ordering::Relaxed))
}

fn free(frame: PhysFrame) {
    if let Some(a) = cherub_mm::frames() {
        a.free(frame);
    }
}

impl UserSpace for KSpace {
    type Page = PhysFrame;
    type Shared = SharedMemory;

    fn alloc_page(&self, init: &[u8]) -> Result<PhysFrame, Errno> {
        // The kernel's reserve first (PUI-43): user memory never takes the
        // last frames the heap, page tables and drivers need.
        let a = cherub_mm::frames().ok_or(errno::ENOMEM)?;
        if a.bitmap().free_frames() <= user_reserve() {
            USER_REFUSED.fetch_add(1, Ordering::Relaxed);
            return Err(errno::ENOMEM);
        }
        // Claimed frames are zero (`mem::claim`).
        let f = a.alloc(PageSize::Size4K).ok_or(errno::ENOMEM)?;
        if !init.is_empty() && !f.write_bytes(0, init) {
            free(f);
            return Err(errno::EINVAL);
        }
        Ok(f)
    }

    fn free_page(&self, page: PhysFrame) {
        free(page);
    }

    fn page_bytes(&self, page: &PhysFrame, out: &mut [u8]) {
        page.read_bytes(0, out);
    }

    fn map(&self, va: u64, page: PhysFrame, prot: Prot) -> Result<(), Errno> {
        let access = if prot.is_wx() {
            // PUI-42: refused by the frame unless the space opted in.
            UserAccess::ReadWriteExecute
        } else if prot.contains(Prot::EXEC) && !prot.contains(Prot::WRITE) {
            UserAccess::ReadExecute
        } else if prot.contains(Prot::WRITE) && !prot.contains(Prot::EXEC) {
            UserAccess::ReadWrite
        } else if prot == Prot::READ {
            UserAccess::ReadOnly
        } else {
            free(page);
            return Err(errno::EACCES);
        };
        if access == UserAccess::ReadWriteExecute && !self.0.user_wx() {
            free(page);
            return Err(errno::EACCES);
        }
        self.0.map_user_frame(va, page, access).map_err(|(_, f)| {
            free(f);
            errno::ENOMEM
        })
    }

    fn unmap(&self, va: u64) -> Option<PhysFrame> {
        self.0.unmap_user(va).ok().flatten()
    }

    fn read(&self, va: u64, buf: &mut [u8]) -> Result<(), u64> {
        self.0.read_user(va, buf).map_err(|f| f.addr)
    }

    fn write(&self, va: u64, data: &[u8]) -> Result<(), u64> {
        self.0.write_user(va, data).map_err(|f| f.addr)
    }

    fn rmw_u32(&self, va: u64, op: Rmw) -> Result<u32, RmwFault> {
        let op = match op {
            Rmw::Set(v) => mem::Rmw::Swap(v),
            Rmw::Add(v) => mem::Rmw::Add(v),
            Rmw::Or(v) => mem::Rmw::Or(v),
            Rmw::AndNot(v) => mem::Rmw::AndNot(v),
            Rmw::Xor(v) => mem::Rmw::Xor(v),
        };
        self.0.rmw_user_u32(va, op).map_err(|e| match e {
            UserRmwError::Fault(f) => RmwFault::Fault(f.addr),
            UserRmwError::Contended => RmwFault::Contended,
        })
    }

    fn map_shared(&self, va: u64, mem: &SharedMemory, writable: bool) -> Result<(), Errno> {
        self.0.map_user_shared(va, mem, writable).map_err(|_| errno::ENOMEM)
    }

    fn unmap_shared(&self, va: u64) {
        // The handle is dropped only after every CPU stopped seeing the pages.
        let _ = self.0.unmap_user(va);
    }

    fn set_ldt(&self, index: usize, d: seraph_frame::seg::Descriptor) -> Result<(), Errno> {
        self.0.set_ldt_entry(index, d).map_err(ldt_errno)
    }

    fn ldt(&self, out: &mut [u64]) -> usize {
        self.0.ldt_entries(out)
    }

    fn copy_ldt(&self, src: &Self) -> Result<(), Errno> {
        self.0.copy_ldt_from(&src.0).map_err(ldt_errno)
    }

    fn enable_wx(&self) -> Result<(), Errno> {
        self.0.enable_user_wx().map_err(|_| errno::EACCES)
    }
}

fn ldt_errno(e: seraph_frame::paging::MapError) -> Errno {
    match e {
        seraph_frame::paging::MapError::Unsupported(_) => errno::EINVAL,
        _ => errno::ENOMEM,
    }
}

static ENTROPY: AtomicU64 = AtomicU64::new(0);

/// Random bytes: BLAKE3 over RDRAND (when present), the TSC, the clock and
/// a counter. Good enough for ASLR-free AT_RANDOM and hash seeds; not a
/// vetted CSPRNG.
pub(crate) fn random(buf: &mut [u8]) {
    for chunk in buf.chunks_mut(32) {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&cpu::rdrand64().unwrap_or(0).to_le_bytes());
        seed[8..16].copy_from_slice(&cpu::rdtsc().to_le_bytes());
        seed[16..24].copy_from_slice(&platform::now_ns().to_le_bytes());
        seed[24..].copy_from_slice(&ENTROPY.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        let d = blake3::derive_key("aetherion linux personality random bytes", &seed);
        chunk.copy_from_slice(&d[..chunk.len()]);
    }
}

/// The kernel side of the personality. Stateless: its volume access takes
/// `STORAGE` (a sleeping mutex), so it is only used by jobs and deferred
/// work, with `LINUX` dropped.
struct KernelHost;

impl Host for KernelHost {
    type Space = KSpace;
    type Disk = RootDisk;
    type Gpu = KGpu;
    type Blk = NvmeLanes;

    fn new_space(&mut self) -> Result<KSpace, Errno> {
        AddressSpace::new().map(KSpace).map_err(|_| errno::ENOMEM)
    }

    fn now_ns(&self) -> u64 {
        platform::now_ns()
    }

    fn bus(&mut self, job: virtue_linux::bus::BusJob) -> Result<virtue_linux::bus::BusVal, Errno> {
        virtue_linux::bus::run(&mut ipc::KernelBus, job)
    }

    fn realtime_ns(&self) -> u64 {
        // The CMOS RTC read at boot (UTC), or 2026-01-01 without one.
        platform::realtime_ns()
    }

    fn random(&mut self, buf: &mut [u8]) {
        random(buf);
    }

    fn console(&mut self, data: &[u8]) {
        console::write_bytes(data);
    }

    fn log(&mut self, msg: core::fmt::Arguments<'_>) {
        kprintln!("{}", msg);
    }

    fn fs<R>(&mut self, f: impl FnOnce(&mut Volume<RootDisk>, &mut Registry) -> R) -> Option<R> {
        let mut st = STORAGE.lock();
        let vol = st.volume.as_mut()?;
        Some(with_registry(|r| f(vol, r)))
    }

    fn registry<R>(&mut self, f: impl FnOnce(&mut Registry) -> R) -> R {
        with_registry(f)
    }

    fn data_volume(&self) -> Option<u64> {
        // Served while locked too: its paths then answer `ENOENT` (`data`
        // has no volume to run on), and `/dev/aetherion-data` unlocks it.
        crate::data::served().then_some(crate::data::DATA_VOLUME)
    }

    fn data_status(&self) -> (u32, u32, u64) {
        crate::data::status()
    }

    fn usb(&self) -> virtue_linux::sysfs::UsbTree {
        // A copy of a leaf spinlock's snapshot: fine under `LINUX`.
        crate::usb::sysfs()
    }

    fn data_unlock(
        &mut self,
        agent: ophanim_agent::AgentId,
        cap: cherub_cap::CapId,
        passphrase: &[u8],
    ) -> Result<(), Errno> {
        let allowed = with_registry(|r| {
            matches!(r.lookup(agent, cap, Rights::EXECUTE), Ok(Object::Volume(crate::data::DATA_VOLUME)))
        });
        if !allowed {
            return Err(errno::EACCES);
        }
        use crate::data::UnlockError as U;
        crate::data::unlock(passphrase).map_err(|e| match e {
            U::NoVolume => errno::ENODEV,
            U::Already => errno::EALREADY,
            U::Backoff => errno::EAGAIN,
            U::WrongKey => errno::EKEYREJECTED,
            U::Params => errno::EINVAL,
            U::NoMemory => errno::ENOMEM,
            U::Io => errno::EIO,
        })
    }

    fn data<R>(&mut self, f: impl FnOnce(&mut Volume<RootDisk>, &mut Registry) -> R) -> Option<R> {
        crate::data::with(f)
    }

    fn gpu<R>(&mut self, f: impl FnOnce(&mut seraph_gpu::kms::Kms<KGpu>) -> R) -> Option<R> {
        let mut g = GPU.lock();
        let kms = g.kms.as_mut()?;
        let r = f(kms);
        // Only atomics + a wake-up: safe under `GPU`.
        crate::kv::gpu_pressure(kms.stats().buffer_bytes, kms.master_owner());
        Some(r)
    }

    fn blk<R>(&mut self, f: impl FnOnce(&mut NvmeLanes) -> R) -> Option<R> {
        let mut st = STORAGE.lock();
        st.lanes.as_mut().map(f)
    }

    fn new_shared(&mut self, pages: usize) -> Result<SharedMemory, Errno> {
        SharedMemory::new(pages).map_err(|_| errno::ENOMEM)
    }

    fn system(&self) -> SystemInfo {
        // The memory map's usable RAM, not the bitmap's span (which runs from
        // 0 to the top of RAM, holes included).
        let total =
            seraph_frame::boot::info().map_or(0, |b| cherub_mm::MemoryStats::from_map(b.memory_map()).ram_total());
        let free = cherub_mm::frames().map_or(0, |a| a.bitmap().free_frames() * 4096);
        SystemInfo { cpus: smp::cpu_count().max(1), mem_total: total, mem_free: free, uptime_ns: platform::now_ns() }
    }

    fn attest<R>(&mut self, f: impl FnOnce(&mut ophanim_attest::Attestor) -> R) -> Option<R> {
        crate::attest::with(f)
    }

    fn tsc(&self) -> u64 {
        cpu::rdtsc()
    }

    fn shim(&mut self, pid: i32, shim: u64, args: &[u64]) -> Result<u64, i64> {
        crate::adapt::call(pid, shim, args)
    }

    fn power(&mut self, cmd: virtue_linux::power::PowerCmd) -> Result<(), Errno> {
        power(cmd)
    }

    fn membarrier(&mut self) {
        seraph_frame::smp::barrier_all();
    }

    fn klog_bounds(&self) -> (u64, u64) {
        crate::console::kmsg().bounds()
    }

    fn klog_read(&self, seq: u64, text: &mut [u8]) -> virtue_linux::kmsg::KlogRead {
        use seraph_console::kmsg::Read;
        use virtue_linux::kmsg::KlogRead;
        match crate::console::kmsg().read(seq, text) {
            Read::Record { seq, level, usec, len } => KlogRead::Record { seq, level, usec, len },
            Read::Gone { first } => KlogRead::Gone { first },
            Read::End => KlogRead::End,
        }
    }

    fn log_read(
        &mut self,
        agent: ophanim_agent::AgentId,
        cap: cherub_cap::CapId,
        file: u32,
        off: u64,
        len: usize,
    ) -> Result<Vec<u8>, Errno> {
        logs_allowed(agent, cap, Rights::READ)?;
        let mut out = alloc::vec![0u8; len];
        crate::usb::log_read(file as usize, off, &mut out).map_err(log_errno)?;
        Ok(out)
    }

    fn log_write(
        &mut self,
        agent: ophanim_agent::AgentId,
        cap: cherub_cap::CapId,
        file: u32,
        off: u64,
        data: &[u8],
    ) -> Result<(), Errno> {
        logs_allowed(agent, cap, Rights::WRITE)?;
        crate::usb::log_write(file as usize, off, data).map_err(|e| {
            kprintln!("  usb         \x1b[91mlog write to record file {} at {} failed: {}\x1b[0m", file, off, e);
            log_errno(e)
        })
    }

    fn net_open(
        &mut self,
        agent: ophanim_agent::AgentId,
        net: cherub_cap::CapId,
        spec: &virtue_linux::netdev::NetSpec,
    ) -> Result<virtue_linux::netdev::NetLane<SharedMemory>, Errno> {
        crate::net::open_user(agent, net, spec).map_err(|e| Errno::try_from(-e).unwrap_or(errno::EIO))
    }

    fn net_close(&mut self, _agent: ophanim_agent::AgentId, stream: u64) {
        crate::net::close_user(stream);
    }

    fn net_status(&mut self, agent: ophanim_agent::AgentId, net: cherub_cap::CapId) -> Result<[u64; 3], Errno> {
        crate::net::status_for(agent, net).ok_or(errno::EACCES)
    }

    fn net_kick(&mut self) {
        crate::net::kick();
    }

    fn net_nic_info(
        &mut self,
        agent: ophanim_agent::AgentId,
        net: cherub_cap::CapId,
        nic: u32,
    ) -> Result<virtue_linux::netdev::NicFacts, Errno> {
        crate::net::nic_facts(agent, net, nic).map_err(|e| Errno::try_from(-e).unwrap_or(errno::EIO))
    }

    fn net_policy(
        &mut self,
        agent: ophanim_agent::AgentId,
        pol: cherub_cap::CapId,
        op: virtue_linux::netdev::PolicyOp,
    ) -> Result<virtue_linux::netdev::PolicyOut, Errno> {
        crate::net::policy_user(agent, pol, op).map_err(|e| Errno::try_from(-e).unwrap_or(errno::EIO))
    }

    fn net_set_ipv4(
        &mut self,
        agent: ophanim_agent::AgentId,
        net: cherub_cap::CapId,
        stream: u64,
        ip: [u8; 4],
        gw: Option<[u8; 6]>,
    ) -> Result<(), Errno> {
        crate::net::set_ipv4_user(agent, net, stream, ip, gw).map_err(|e| Errno::try_from(-e).unwrap_or(errno::EIO))
    }

    fn thread_time(&self, host: u64) -> CpuTime {
        sched::thread_times(sched::Tid(host)).map_or_else(CpuTime::default, cpu_time)
    }

    fn cpu_times(&self) -> alloc::vec::Vec<CpuTime> {
        sched::cpu_times().into_iter().map(cpu_time).collect()
    }

    fn load(&self) -> ([u32; 3], u64) {
        sched::load()
    }
}

fn cpu_time(t: ophanim_agent::acct::Times) -> CpuTime {
    CpuTime { user_ns: t.user, system_ns: t.system, idle_ns: t.idle }
}

/// `reboot(2)` the personality authorised (a job: no lock held). The volume
/// is committed first; restart, halt and power-off never return. Soft-off
/// reads `\_S5_` from the DSDT (or an SSDT); without it, or without a PM1
/// control block, the machine halts instead.
fn power(cmd: virtue_linux::power::PowerCmd) -> Result<(), Errno> {
    use virtue_linux::power::PowerCmd;
    let (committed, ram) = {
        let mut st = STORAGE.lock();
        let ram = st.volume.as_mut().is_some_and(|v| v.fs().device().ram().is_some());
        (st.volume.as_mut().map(|v| v.fs().commit()), ram)
    };
    if let Some(Err(e)) = committed {
        kprintln!("  power       volume commit failed: {:?}; refusing", e);
        return Err(errno::EIO);
    }
    // `/data` after the root (`STORAGE` dropped: never both).
    if let Some(Err(e)) = crate::data::commit() {
        kprintln!("  power       /data commit failed: {:?}; refusing", e);
        return Err(errno::EIO);
    }
    if ram {
        // A RAM root (boot module) is committed to its RAM copy only: the
        // module and the stick it came from are never written.
        kprintln!("  power       RAM root: committed in RAM only; its contents end with this boot");
    }
    match cmd {
        PowerCmd::Restart => {
            kprintln!("  power       restarting (volume committed)");
            seraph_frame::power::reset()
        }
        PowerCmd::Halt => {
            kprintln!("  power       halting every CPU (volume committed)");
            seraph_frame::power::halt_all()
        }
        PowerCmd::PowerOff => {
            let s5 = seraph_frame::acpi::tables().ok().and_then(|t| {
                t.tables
                    .iter()
                    .filter(|x| matches!(&x.signature(), b"DSDT" | b"SSDT"))
                    .find_map(|x| seraph_hal::acpi::parse_s5(x.bytes()))
            });
            match s5 {
                Some(t) => {
                    kprintln!("  power       ACPI S5 (SLP_TYP {}/{}), volume committed", t.a, t.b);
                    let Err(e) = seraph_frame::power::power_off(t.a, t.b);
                    kprintln!("  power       soft-off unavailable ({:?}): halting", e);
                }
                None => kprintln!("  power       no \\_S5_ package: halting"),
            }
            seraph_frame::power::halt_all()
        }
    }
}

static LINUX: SpinLock<Option<Linux<KSpace>>> = SpinLock::new(None);
/// `init`'s capability naming the personality's agent (late delegations).
static TO_LINUX: SpinLock<Option<cherub_cap::CapId>> = SpinLock::new(None);

/// Run `f` on the personality, then start / wake the threads it asked for
/// (still under the lock, so a new thread is attached before it can run),
/// then drop the lock and run the deferred teardown.
fn with_linux<R>(f: impl FnOnce(&mut Linux<KSpace>, &mut KernelHost) -> R) -> Option<R> {
    let (r, deferred, events) = {
        let mut g = LINUX.lock();
        let l = g.as_mut()?;
        let mut host = KernelHost;
        let r = f(l, &mut host);
        start_and_wake(l, &mut host);
        (r, l.take_deferred(), l.take_adapt_events())
    };
    run_deferred(deferred);
    // Soft-start events go to `adapt_keeper` with no personality lock held.
    crate::adapt::post(events);
    Some(r)
}

/// Deferred teardown, with no personality lock held.
fn run_deferred(d: Deferred<KSpace>) {
    if !d.is_empty() {
        d.run(&mut KernelHost);
    }
}

fn start_and_wake(l: &mut Linux<KSpace>, host: &mut KernelHost) {
    loop {
        let fx = l.take_effects();
        if fx.spawn.is_empty() && fx.wake.is_empty() && fx.interrupt.is_empty() {
            break;
        }
        for t in fx.spawn {
            let handler = Box::new(LinuxThread { tid: t.tid });
            let pid = Pid(PID_BASE + t.pid as u64);
            match user::spawn_user(pid, &t.name, Some(t.agent), Placement::Any, t.ctx, handler) {
                Ok(tid) => l.attach(t.tid, tid.0),
                Err(e) => {
                    kprintln!("linux: cannot start thread {} of pid {}: {:?}", t.tid, t.pid, e);
                    l.thread_gone(host, t.tid);
                }
            }
        }
        for w in fx.wake {
            sched::wake(Tid(w));
        }
        for w in fx.interrupt {
            sched::interrupt(Tid(w));
        }
    }
}

/// One Linux thread.
struct LinuxThread {
    tid: i32,
}

/// This kernel thread's scheduler id.
fn me() -> u64 {
    sched::current().0
}

impl LinuxThread {
    /// Run `f` on the personality if this kernel thread is still thread
    /// `tid` (a checkpoint restore replaces a process's threads with new ones
    /// under the same tids: the old kernel threads must then exit without
    /// touching them). `None`: exit.
    fn with<R>(&self, f: impl FnOnce(&mut Linux<KSpace>, &mut KernelHost) -> R) -> Option<R> {
        let tid = self.tid;
        with_linux(|l, h| l.owns(tid, me()).then(|| f(l, h))).flatten()
    }

    /// A preemption or fault parked this thread for a checkpoint
    /// (`Step::Wait` while its process is frozen): sleep until it is thawed
    /// (`Resume`), killed or replaced (`Exit`). Spurious wake-ups sleep again,
    /// so a frozen thread never re-enters Ring 3.
    fn hold(&self, step: Step) -> Step {
        let tid = self.tid;
        if !matches!(step, Step::Wait { .. }) || !self.with(|l, _| l.is_parked(tid)).unwrap_or(false) {
            return step;
        }
        loop {
            sched::block(None);
            match self.with(|l, h| l.resume_parked(h, tid)) {
                None => return Step::Exit,
                Some(None) => {}
                Some(Some(s)) => return s,
            }
        }
    }
}

impl UserHandler for LinuxThread {
    fn space(&mut self) -> Option<AddressSpace> {
        let g = LINUX.lock();
        let l = g.as_ref()?;
        if !l.owns(self.tid, me()) {
            return None;
        }
        l.space(self.tid).map(|s| s.0.clone())
    }

    fn syscall(&mut self, ctx: &mut UserContext) -> Step {
        let tid = self.tid;
        let mut next = self.with(|l, h| l.syscall(h, tid, ctx));
        loop {
            match next {
                None => return Step::Exit,
                Some(Dispatch::Step(step)) => return step,
                Some(Dispatch::Job(job)) => {
                    // The slow part, with `LINUX` dropped and interrupts on.
                    let out = job.run(&mut KernelHost);
                    next = with_linux(|l, h| {
                        // A replaced thread's job result is released unread.
                        l.job_done(tid, out);
                        l.owns(tid, me()).then(|| l.syscall(h, tid, ctx))
                    })
                    .flatten();
                }
            }
        }
    }

    fn fault(&mut self, ctx: &mut UserContext, vector: u8, error_code: u64, cr2: u64) -> Step {
        let tid = self.tid;
        let mut next = self.with(|l, h| l.fault(h, tid, ctx, vector, error_code, cr2));
        let step = loop {
            match next {
                None => break Step::Exit,
                Some(Dispatch::Step(step)) => break step,
                Some(Dispatch::Job(job)) => {
                    // A file-backed page: read it with `LINUX` dropped, then
                    // take the fault again (it finds the page, or asks again).
                    let out = job.run(&mut KernelHost);
                    next = with_linux(|l, h| {
                        l.job_done(tid, out);
                        l.owns(tid, me()).then(|| l.fault(h, tid, ctx, vector, error_code, cr2))
                    })
                    .flatten();
                }
            }
        };
        self.hold(step)
    }

    fn preempted(&mut self, ctx: &mut UserContext) -> Step {
        let tid = self.tid;
        let step = self.with(|l, h| l.preempted(h, tid, ctx)).unwrap_or(Step::Exit);
        self.hold(step)
    }

    fn refused(&mut self, ctx: &mut UserContext, why: Refusal) -> Step {
        kprintln!("linux: thread {} cannot enter Ring 3 ({:?}, rip {:#x}); killed", self.tid, why, ctx.regs.rip);
        // E.g. a signal handler's ucontext named a kernel-half RIP: the
        // process ends by SIGSEGV, as on Linux.
        let (tid, rip) = (self.tid, ctx.regs.rip);
        self.with(|l, h| l.unenterable(h, tid, rip)).unwrap_or(Step::Exit)
    }

    fn exited(&mut self) {
        let tid = self.tid;
        self.with(|l, h| l.thread_gone(h, tid));
    }
}

/// Personality counters and state, for reports and self-tests.
#[derive(Clone, Debug, Default)]
#[cfg_attr(not(feature = "selftest"), allow(dead_code))]
pub struct Snapshot {
    /// Counters.
    pub stats: virtue_linux::Stats,
    /// Processes (live and zombie).
    pub processes: usize,
    /// Threads.
    pub threads: usize,
    /// (open files, pipes, address spaces).
    pub residue: (usize, usize, usize),
    /// NT-sync (objects, queued waits).
    pub ntsync: (usize, usize),
    /// Bypass (lanes, rings).
    pub lanes: (usize, usize),
    /// Native Win32 (processes with state, handles).
    pub win32: (usize, usize),
    /// AF_UNIX and AF_INET (sockets, bound names and ports).
    pub sockets: (usize, usize),
    /// Shared memory (memfds and file caches, pages).
    pub shm: (usize, usize),
    /// Ring-3 mesh lanes.
    pub net_lanes: usize,
    /// Pseudo-terminal pairs.
    pub ptys: usize,
    /// epoll interest left in closed descriptions ((watched, epoll) pairs).
    pub epolls: usize,
    /// File backings still held (program images, file mappings).
    pub backings: usize,
    /// `/dev/aetherion-bus` (descriptors, served intents, calls).
    pub bus: (usize, usize, usize),
    /// `/dev/aetherion-inet` (provider registered, rings, queued events).
    pub inet: (bool, usize, usize),
    /// Record locks held and `F_SETLKW` callers blocked.
    pub locks: (usize, usize),
    /// Futex wait queues (private and shared).
    pub futexes: usize,
}

/// Current counters (`None`: no personality).
#[cfg_attr(not(feature = "selftest"), allow(dead_code))]
pub fn snapshot() -> Option<Snapshot> {
    let g = LINUX.lock();
    let l = g.as_ref()?;
    Some(Snapshot {
        stats: l.stats().clone(),
        processes: l.processes().len(),
        threads: l.thread_count(),
        residue: l.residue(),
        ntsync: l.ntsync_residue(),
        lanes: l.lane_residue(),
        win32: l.win32_residue(),
        sockets: l.socket_residue(),
        shm: l.shm_residue(),
        net_lanes: l.net_residue(),
        ptys: l.pty_residue(),
        epolls: l.epoll_residue(),
        backings: l.backing_residue(),
        bus: l.bus_residue(),
        inet: l.inet_residue(),
        locks: l.lock_residue(),
        futexes: l.futex_residue(),
    })
}

/// Start the personality if a volume is served: agent `linux` with a
/// READ | WRITE | GRANT volume capability, plus (READ | WRITE | GRANT) the
/// GPU (and EXECUTE), NT-sync and block-lane capabilities `init` holds.
/// Returns whether it is up.
pub fn init() -> bool {
    let (init_vol, init_blk) = {
        let st = STORAGE.lock();
        (st.volume_cap, st.lane_cap)
    };
    let Some(init_vol) = init_vol else {
        kprintln!("  linux       no volume: personality not started");
        return false;
    };
    let init = ipc::init_agent();
    let init_gpu = crate::gpu::cap();
    // `DATA` (sleeping) before the registry.
    let data_cap = crate::data::init_cap();
    let cfg = with_registry(|r| {
        let auth = r.agent(init).expect("init").self_cap();
        let half = u64::MAX / 2;
        let budget = Budget::new(half, half, half, half);
        let (agent, to_linux) = r.spawn(init, auth, "linux", budget, Rights::SPAWN | Rights::BUDGET | Rights::READ)?;
        // EXECUTE: processes that may write snapshot their directories.
        let vol_rights = Rights::READ | Rights::WRITE | Rights::EXECUTE | Rights::GRANT;
        let vol = r.delegate(init, init_vol, to_linux, vol_rights)?;
        let gpu = match init_gpu {
            Some(c) => {
                Some(r.delegate(init, c, to_linux, Rights::READ | Rights::WRITE | Rights::EXECUTE | Rights::GRANT)?)
            }
            None => None,
        };
        let rwg = Rights::READ | Rights::WRITE | Rights::GRANT;
        // NT synchronization is pure kernel state: `init` mints the
        // original and keeps it (all rights, REVOKE included).
        let init_nt = r.grant_original(init, Object::NtSync(1), Rights::ALL)?;
        let ntsync = Some(r.delegate(init, init_nt, to_linux, rwg)?);
        let blk = match init_blk {
            Some(c) => Some(r.delegate(init, c, to_linux, rwg)?),
            None => None,
        };
        // Attestation: READ (quotes, input batches) | EXECUTE (sealing) for
        // `/dev/aetherion-attest`; `init` keeps the original.
        let attest = match crate::attest::init_cap() {
            Some(c) => Some(r.delegate(init, c, to_linux, Rights::READ | Rights::EXECUTE | Rights::GRANT)?),
            None => None,
        };
        // Input (`/dev/input/event*`, READ) when a USB controller is up (HID
        // devices may be plugged later); power (`reboot`, EXECUTE) always.
        // `init` keeps both originals. The mesh capability comes later
        // (`attach_net`): the mesh starts after the personality.
        let input = if crate::usb::controllers() > 0 {
            let c = r.grant_original(init, Object::Input(1), Rights::ALL)?;
            Some(r.delegate(init, c, to_linux, Rights::READ | Rights::GRANT)?)
        } else {
            None
        };
        let init_power = r.grant_original(init, Object::Power(1), Rights::ALL)?;
        let power = Some(r.delegate(init, init_power, to_linux, Rights::EXECUTE | Rights::GRANT)?);
        // The boot disk's log record files (`/dev/aetherion-logs`), only
        // when `usb::init` found the boot disk uniquely and a log partition
        // on it; `init` keeps the original.
        let logs = match crate::usb::logs() {
            Some(_) => {
                let c = r.grant_original(init, Object::Logs(1), Rights::ALL)?;
                Some(r.delegate(init, c, to_linux, rwg)?)
            }
            None => None,
        };
        // The network-provider seat (`/dev/aetherion-inet`, EXECUTE): the
        // process registered there carries every non-loopback AF_INET
        // socket; `init` keeps the original.
        let init_inet = r.grant_original(init, Object::InetProvider(1), Rights::ALL)?;
        let inet = Some(r.delegate(init, init_inet, to_linux, Rights::EXECUTE | Rights::GRANT)?);
        // The kernel's record log (`/dev/kmsg`, `syslog`: READ); `init`
        // keeps the original.
        let init_klog = r.grant_original(init, Object::KernelLog(1), Rights::ALL)?;
        let klog = Some(r.delegate(init, init_klog, to_linux, Rights::READ | Rights::GRANT)?);
        // PUI-42: the W^X compatibility opt-in (`PR_AETHERION_WX`); `init`
        // keeps the original, so revoking it ends every grant at once.
        let init_wx = r.grant_original(init, Object::WxCompat(1), Rights::ALL)?;
        let wx = Some(r.delegate(init, init_wx, to_linux, Rights::EXECUTE | Rights::GRANT)?);
        // The persistent `/data` volume (capability kind 14), when the boot
        // disk's data partition is mounted; `init` keeps the original.
        let data = match data_cap {
            Some(c) => {
                Some(r.delegate(init, c, to_linux, Rights::READ | Rights::WRITE | Rights::EXECUTE | Rights::GRANT)?)
            }
            None => None,
        };
        // The bus (`/dev/aetherion-bus`): WRITE on `app` (writers register
        // `app.*` intents) and EXECUTE on the kernel's own intents.
        let mut app = None;
        let mut kintents = [None; virtue_linux::KINTENTS];
        if let Some(b) = ipc::boot_caps() {
            app = Some(r.delegate(init, b.namespaces[ipc::APP], to_linux, Rights::WRITE | Rights::GRANT)?);
            let xg = Rights::EXECUTE | Rights::GRANT;
            kintents[0] = Some(r.delegate(init, b.sys_status.1, to_linux, xg)?);
            kintents[1] = Some(r.delegate(init, b.agent_query.1, to_linux, xg)?);
        }
        *TO_LINUX.lock() = Some(to_linux);
        let auth = r.agent(agent).expect("just spawned").self_cap();
        Ok::<_, ophanim_agent::AgentError>(Config {
            agent,
            auth,
            vol: Some(vol),
            gpu,
            ntsync,
            blk,
            attest,
            input,
            power,
            net: None,
            netpolicy: None,
            app,
            logs,
            inet,
            klog,
            data,
            wx,
            kintents,
        })
    })
    .unwrap_or_else(|e| panic!("linux personality agent: {e:?}"));
    let mut linux = Linux::new(cfg);
    if let Some((rows, cols, xpixel, ypixel)) = crate::console::grid() {
        linux.set_console_size(rows, cols, xpixel, ypixel);
    }
    // `GPU` (sleeping) is taken inside, `LINUX` is not held yet.
    linux.set_inventory(inventory());
    linux.set_log_files(crate::usb::log_files());
    linux.set_data_locked(crate::data::locked());
    *LINUX.lock() = Some(linux);
    crate::usb::attach_tty_if_keyboard();
    sched::install_idle_hook();
    kprintln!(
        "  linux       personality agent {} (volume cap READ|WRITE|EXECUTE|GRANT{}, NT-sync cap -> /dev/ntsync{}{}{}{}); x86-64 syscall ABI, static ELF64 + static-pie",
        cfg.agent,
        if cfg.gpu.is_some() { ", GPU cap -> /dev/dri" } else { "" },
        if cfg.blk.is_some() { ", block-lane cap -> /dev/nvme-lane" } else { "" },
        if cfg.attest.is_some() { ", attest cap -> /dev/aetherion-attest" } else { "" },
        if cfg.app.is_some() { ", app namespace + kernel intents -> /dev/aetherion-bus" } else { "" },
        if cfg.logs.is_some() { ", logs cap -> /dev/aetherion-logs" } else { "" },
    );
    kprintln!("  linux       inet provider cap -> /dev/aetherion-inet (AF_INET beyond 127.0.0.0/8)");
    kprintln!(
        "  linux       kernel log cap -> /dev/kmsg + syslog (read-only, {} KiB record log)",
        crate::console::kmsg().capacity() / 1024
    );
    true
}

/// Give the personality the mesh: a READ | WRITE | EXECUTE | GRANT copy of
/// `init`'s `Object::Net` capability (`/dev/aetherion-net`) and a READ |
/// WRITE | GRANT copy of its `Object::NetPolicy` (the policy ioctls: Ring 3
/// adds block rules only), once `net::init` attached a NIC. Processes
/// spawned from then on get attenuated copies.
pub fn attach_net() {
    let Some((init_net, init_pol)) = crate::net::init_caps() else { return };
    let Some(to_linux) = *TO_LINUX.lock() else { return };
    let init = ipc::init_agent();
    let rights = Rights::READ | Rights::WRITE | Rights::EXECUTE | Rights::GRANT;
    let (cap, pol) = with_registry(|r| {
        let net = r.delegate(init, init_net, to_linux, rights).ok();
        let pol = r.delegate(init, init_pol, to_linux, Rights::READ | Rights::WRITE | Rights::GRANT).ok();
        (net, pol)
    });
    // `NET` is taken (and dropped) for each NIC before `LINUX`.
    let nics: Vec<sysfs::Nic> = (0..)
        .map_while(crate::net::nic_info)
        .map(|i| sysfs::Nic { mac: i.mac, mtu: u32::from(crate::net::MTU) })
        .collect();
    with_linux(|l, _| l.set_nics(nics));
    if let Some(cap) = cap {
        with_linux(|l, _| l.set_net(Some(cap), pol));
        kprintln!(
            "  linux       mesh cap -> /dev/aetherion-net (Ring-3 stream + raw lanes){}",
            if pol.is_some() { ", policy cap -> blackhole rules (block only)" } else { "" }
        );
    }
}

/// The hardware inventory for `/sys` and `/proc/cpuinfo`: CPUID, every CPU's
/// placement and caches, the PCI functions, the NVMe controller holding the
/// volume and the boot GPU (NICs follow in [`attach_net`]). Takes `GPU`.
fn inventory() -> sysfs::Inventory {
    let cpu = sysfs::identify(|leaf, sub| {
        let r = cpu::cpuid(leaf, sub);
        [r.eax, r.ebx, r.ecx, r.edx]
    });
    let records = platform::cpu_records();
    let cpus = platform::topology().map_or_else(Vec::new, |t| {
        t.cpus
            .iter()
            .map(|p| {
                let mut thread_siblings: Vec<u32> = p.siblings.iter().map(|&s| s as u32).collect();
                thread_siblings.push(p.cpu as u32);
                thread_siblings.sort_unstable();
                let package_cpus = t.cpus.iter().filter(|o| o.package == p.package).map(|o| o.cpu as u32).collect();
                let caches = records.iter().find(|r| r.cpu == p.cpu).map_or_else(Vec::new, |me| {
                    me.caches()
                        .map(|c| sysfs::CacheNode {
                            level: c.level,
                            kind: match c.kind {
                                CacheKind::Data => sysfs::CacheType::Data,
                                CacheKind::Instruction => sysfs::CacheType::Instruction,
                                CacheKind::Unified => sysfs::CacheType::Unified,
                            },
                            size: c.size,
                            line: c.line,
                            ways: c.ways,
                            shared: cache_sharers(records, me, c).into_iter().map(|x| x as u32).collect(),
                        })
                        .collect()
                });
                sysfs::CpuNode {
                    apic_id: p.x2apic_id,
                    package: p.package as u32,
                    core: p.core as u32,
                    thread_siblings,
                    package_cpus,
                    caches,
                }
            })
            .collect()
    });
    let pci = platform::devices()
        .iter()
        .map(|d| {
            // Subsystem IDs live at 0x2C in a type-0 header only.
            let sub = if d.header_type & 0x7f == 0 { seraph_frame::pci::read32(d.addr, 0x2c).unwrap_or(0) } else { 0 };
            sysfs::PciFunction {
                addr: (d.addr.segment(), d.addr.bus(), d.addr.device(), d.addr.function()),
                vendor: d.vendor,
                device: d.device,
                class: u32::from(d.class) << 16 | u32::from(d.subclass) << 8 | u32::from(d.prog_if),
                revision: d.revision,
                subsystem_vendor: sub as u16,
                subsystem_device: (sub >> 16) as u16,
            }
        })
        .collect();
    sysfs::Inventory {
        cpu: Some(cpu),
        tsc_khz: platform::clock().map_or(0, |c| c.tsc_hz / 1000),
        cpus,
        pci,
        nvme: crate::storage::served_nvme().into_iter().collect(),
        gpu: crate::gpu::card(),
        nics: Vec::new(),
    }
}

/// Wake pollers of Ring-3 mesh lanes (`net_keeper` completed entries).
pub fn net_wake() {
    with_linux(|l, _| l.net_wake());
}

/// A keyboard is attached: Ring-3 stdin and `/dev/tty` read it from now on.
pub fn attach_tty() {
    with_linux(|l, _| l.attach_tty());
}

/// Whether a Ring-3 description grabs the keyboard (`EVIOCGRAB`): typed
/// text is then its alone (the terminal and the kernel's key echo get none).
pub fn keyboard_grabbed() -> bool {
    LINUX.lock().as_ref().is_some_and(|l| l.keyboard_grabbed())
}

/// Deliver USB input: evdev events (`dev` 0 keyboard, 1 mouse) and typed
/// text for the terminal (dropped by the personality while a description
/// grabs the keyboard). Called by `usb_keeper` with `USB` dropped.
pub fn input(events: &[(u8, u16, u16, i32)], keys: &[virtue_linux::keymap::TtyKey]) {
    if events.is_empty() && keys.is_empty() {
        return;
    }
    with_linux(|l, h| {
        for &(dev, ty, code, value) in events {
            l.input_event(h, dev, ty, code, value);
        }
        if !keys.is_empty() && l.tty_attached() {
            l.tty_keys(h, keys);
        }
    });
}

/// The personality's agent, once it is up.
#[cfg_attr(not(feature = "selftest"), allow(dead_code))]
pub fn agent() -> Option<ophanim_agent::AgentId> {
    LINUX.lock().as_ref().map(|l| l.config().agent)
}

/// Start `path` as a new process with volume rights `rights`; returns its
/// pid. The program is loaded with the personality lock dropped.
pub fn spawn(path: &str, argv: &[&str], envp: &[&str], rights: Rights) -> Result<i32, Errno> {
    loop {
        match with_linux(|l, h| l.spawn(h, path, argv, envp, rights)) {
            None => return Err(errno::ENOSYS),
            Some(Progress::Done(r)) => return r,
            Some(Progress::Job(job)) => {
                let out = job.run(&mut KernelHost);
                with_linux(|l, _| l.job_done(0, out));
            }
        }
    }
}

/// Run kernel-launched process `pid` to completion (this CPU runs threads
/// while waiting) and collect its status.
pub fn wait(pid: i32) -> Option<ExitStatus> {
    sched::wait_until(|| LINUX.lock().as_ref().is_none_or(|l| l.exit_status(pid).is_some()));
    // Through `with_linux`: what the reap lets go (the last process takes
    // the fill buffer pool with it) is released before this returns.
    with_linux(|l, _| l.reap(pid)).flatten()
}

/// Boot path: run `/sbin/init` if the volume has one.
#[cfg_attr(feature = "selftest", allow(dead_code))]
pub fn run_init() {
    if LINUX.lock().is_none() {
        return;
    }
    let pid = match spawn(
        "/sbin/init",
        &["init"],
        &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"],
        Rights::READ | Rights::WRITE,
    ) {
        Ok(p) => p,
        Err(e) if e == errno::ENOENT => {
            kprintln!("  linux       no /sbin/init on the volume");
            return;
        }
        Err(e) => {
            kprintln!("  linux       \x1b[91m/sbin/init failed to start: errno {}\x1b[0m", e);
            return;
        }
    };
    kprintln!("  linux       /sbin/init started as pid {}", pid);
    let status = wait(pid);
    let s = match status {
        Some(ExitStatus::Code(c)) => format!("exit code {c}"),
        Some(ExitStatus::Signal(s)) => format!("killed by signal {s}"),
        None => "lost".into(),
    };
    kprintln!("  linux       /sbin/init (pid {}) finished: {}", pid, s);
}

// ---- checkpoints (kernel/snap.rs) ---------------------------------------------

/// Freeze Linux process `pid` and wait (up to `timeout_ns`) until every
/// thread is parked. On timeout it is thawed again and `EBUSY` returned.
pub fn freeze(pid: i32, timeout_ns: u64) -> Result<(), Errno> {
    with_linux(|l, _| l.freeze(pid)).ok_or(errno::ENOSYS)??;
    let deadline = platform::now_ns() + timeout_ns;
    loop {
        match with_linux(|l, _| l.all_parked(pid)).flatten() {
            Some(true) => return Ok(()),
            None => return Err(errno::ESRCH),
            Some(false) if platform::now_ns() > deadline => {
                thaw(pid);
                return Err(errno::EBUSY);
            }
            // Running threads park at their next tick.
            Some(false) => sched::block(Some(platform::now_ns() + 1_000_000)),
        }
    }
}

/// Let a frozen process run again.
pub fn thaw(pid: i32) {
    with_linux(|l, _| l.thaw(pid));
}

/// Capture frozen process `pid` as checkpoint `ckpt`: `copy` sees its state
/// and every page with the personality lock dropped (its address space is
/// checked out meanwhile), then it is checked back in.
pub fn capture<R>(pid: i32, ckpt: u64, copy: impl FnOnce(&virtue_linux::Captured<KSpace>) -> R) -> Result<R, Errno> {
    let c = with_linux(|l, _| l.capture(pid, ckpt)).ok_or(errno::ENOSYS)??;
    let r = copy(&c);
    with_linux(|l, _| l.finish_capture(c));
    Ok(r)
}

/// File bytes for pages a checkpoint copies that were never filled (no
/// lock held: takes `STORAGE`).
pub fn fill_pages(req: &virtue_linux::mm::FillReq) -> Result<alloc::vec::Vec<u8>, Errno> {
    virtue_linux::jobs::run_fill(&mut KernelHost, req)
}

/// A fresh address space for a checkpoint's rebuilt memory.
pub fn new_space() -> Result<KSpace, Errno> {
    KernelHost.new_space()
}

/// Replace frozen process `pid`'s image with checkpoint `ckpt` (`mm` its
/// rebuilt memory).
pub fn restore(
    pid: i32,
    ckpt: u64,
    cp: &ophanim_snap::Checkpoint<PhysFrame>,
    mm: virtue_linux::mm::Mm<KSpace>,
) -> Result<(), Errno> {
    with_linux(|l, h| l.restore(h, pid, ckpt, &cp.threads, &cp.handles, &cp.process, mm)).ok_or(errno::ENOSYS)?
}

/// Start a new process from checkpoint `ckpt`; its pid. It is reaped by the
/// personality when it exits (nobody waits for it).
pub fn fork_checkpoint(
    ckpt: u64,
    cp: &ophanim_snap::Checkpoint<PhysFrame>,
    mm: virtue_linux::mm::Mm<KSpace>,
) -> Result<i32, Errno> {
    with_linux(|l, h| l.fork_checkpoint(h, ckpt, cp.meta.pid, &cp.threads, &cp.handles, &cp.process, mm))
        .ok_or(errno::ENOSYS)?
}

/// Drop checkpoint `ckpt`'s references to open file descriptions.
pub fn release_checkpoint(ckpt: u64) {
    with_linux(|l, h| l.release_checkpoint(h, ckpt));
}

/// Whether process `pid` exists and has not exited.
#[cfg_attr(not(feature = "selftest-snap"), allow(dead_code))]
pub fn alive(pid: i32) -> bool {
    LINUX.lock().as_ref().is_some_and(|l| l.processes().iter().any(|p| p.pid == pid && p.exit.is_none()))
}

/// Checkpoints holding file descriptions.
#[cfg_attr(not(feature = "selftest-snap"), allow(dead_code))]
pub fn checkpoint_holds() -> usize {
    LINUX.lock().as_ref().map_or(0, |l| l.checkpoint_holds())
}

// ---- native Win32 soft-start (kernel/adapt.rs) --------------------------------

/// Let missing Win32 symbols block for the soft-start service.
pub fn set_adapt(on: bool) {
    with_linux(|l, _| l.set_adapt(on));
}

/// Bind `shim` to `symbol` in `pid` only, sandbox it and wake its waiters.
pub fn win32_bind(pid: i32, symbol: &virtue_win32::MissingSymbol, shim: virtue_win32::ShimRef) -> Result<(), Errno> {
    with_linux(|l, _| l.win32_bind(pid, symbol, shim)).ok_or(errno::ENOSYS)?
}

/// Unbind shim `id` from `pid`.
pub fn win32_unbind(pid: i32, id: u64) {
    with_linux(|l, _| l.win32_unbind(pid, id));
}

/// Take `pid` out of the sandbox (a contained process runs on).
pub fn win32_leave(pid: i32) {
    with_linux(|l, _| l.win32_leave(pid));
}

/// `pid`'s calls to `symbol` fail cleanly from now on.
pub fn win32_give_up(pid: i32, symbol: &virtue_win32::MissingSymbol) {
    with_linux(|l, _| l.win32_give_up(pid, symbol));
}

/// Serve `symbol` with `shim` in every process.
pub fn win32_promote(symbol: &virtue_win32::MissingSymbol, shim: virtue_win32::ShimRef) {
    with_linux(|l, _| l.win32_promote(symbol, shim));
}

/// Stop serving shim `id` anywhere.
pub fn win32_retire(id: u64) {
    with_linux(|l, _| l.win32_retire(id));
}

/// Kill process `pid` (SIGKILL).
pub fn kill(pid: i32) {
    with_linux(|l, h| l.kill(h, pid, 9));
}

/// What identifies `pid` (program, working directory, name, arguments).
pub fn identifiers(pid: i32) -> Option<alloc::vec::Vec<alloc::string::String>> {
    LINUX.lock().as_ref()?.identifiers(pid)
}

/// `pid`'s working directory.
pub fn cwd_of(pid: i32) -> Option<alloc::string::String> {
    LINUX.lock().as_ref()?.cwd_of(pid)
}

/// The kernel's own check of a process's `Object::Logs` capability (the
/// personality checked it too, before the job).
fn logs_allowed(agent: ophanim_agent::AgentId, cap: cherub_cap::CapId, needed: Rights) -> Result<(), Errno> {
    match with_registry(|r| r.lookup(agent, cap, needed)) {
        Ok(Object::Logs(_)) => Ok(()),
        _ => Err(errno::EACCES),
    }
}

/// A log record I/O error as an errno.
fn log_errno(e: seraph_usb::UsbError) -> Errno {
    use seraph_usb::UsbError as U;
    match e {
        U::NoDevice => errno::ENODEV,
        U::OutOfRange => errno::EINVAL,
        U::NotWritable => errno::EPERM,
        U::Scsi(s) if s.key == seraph_usb::msc::Sense::DATA_PROTECT => errno::EROFS,
        _ => errno::EIO,
    }
}
