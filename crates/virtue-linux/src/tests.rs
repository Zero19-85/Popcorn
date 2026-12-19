//! Personality tests: real system calls against AetherionFS on a `MemDisk`, a
//! capability registry and a hash-map user space.

use std::collections::{BTreeMap, BTreeSet};
use std::string::{String, ToString};
use std::vec::Vec;

use cherub_cap::{CapId, Rights};
use cherub_fs::service::{Volume, open};
use cherub_fs::{AetherionFs, MemDisk};
use ophanim_agent::{AgentId, AuditKind, Budget, Object, Registry, Step};
use seraph_frame::user::UserContext;
use seraph_gpu::kms::Kms;
use seraph_gpu::soft::{SoftGpu, SoftMemory};

use crate::errno::*;
use crate::linux::Id;
use crate::mm::mock::MockSpace;
use crate::stack::at;
use crate::syscalls::nr;
use crate::{Config, Dispatch, ExitStatus, Host, Linux, SystemInfo};

// ---- host ----------------------------------------------------------------

struct TestHost {
    vol: Option<Volume<MemDisk>>,
    reg: Registry,
    now: u64,
    seed: u8,
    console: Vec<u8>,
    logs: Vec<String>,
    spaces: Vec<MockSpace>,
    kms: Option<Kms<SoftGpu>>,
    blk: Option<SoftBlk>,
    /// The attestor, when a test starts one ([`World::start_attest`]).
    attest: Option<ophanim_attest::Attestor>,
    tsc: u64,
    /// `reboot` requests the host carried out.
    power: Vec<crate::power::PowerCmd>,
    /// Ring-3 mesh streams open (stream id -> opening agent), and kicks.
    net: BTreeMap<u64, AgentId>,
    net_next: u64,
    net_kicks: u64,
    /// The mesh's blackhole table (rule 1 built in) and NIC 0's address
    /// and gateway as raw lanes set them.
    net_rules: Vec<crate::netdev::NetRule>,
    net_ipv4: ([u8; 4], Option<[u8; 6]>),
    /// Log record files (`/dev/aetherion-logs`) as the host's disk holds
    /// them, and the jobs that reached it.
    log_disk: Vec<(String, Vec<u8>)>,
    log_jobs: u32,
    /// `membarrier` barriers run.
    barriers: u64,
    /// CPU time per host thread, per CPU, and the scheduler's load (what
    /// a test sets is what the personality reports).
    thread_time: BTreeMap<u64, crate::CpuTime>,
    cpu_times: Vec<crate::CpuTime>,
    load: ([u32; 3], u64),
    /// The intent bus (`/dev/aetherion-bus`): root, `app` and `sys`
    /// namespaces owned by the personality; `sys.status` answered by the
    /// host with [`SYS_STATUS`].
    bus: dominion_bus::Bus,
    /// The kernel's record log: (oldest sequence number, records as
    /// (level, microseconds, text)).
    klog: (u64, Vec<(u8, u64, Vec<u8>)>),
    /// The persistent `/data` volume (volume 2), when a test mounts one.
    data: Option<Volume<MemDisk>>,
    /// An encrypted `/data` volume still locked (`/dev/aetherion-data`):
    /// its disk, wrong passphrases so far, and whether the next attempt
    /// must wait.
    data_locked: Option<MemDisk>,
    data_failures: u32,
    data_backoff: bool,
    /// The USB snapshot `/sys/bus/usb` reads (tests replace it to model
    /// hot plug).
    pub(crate) usb: crate::sysfs::UsbTree,
}

/// What the test host's `sys.status` answers.
const SYS_STATUS: i64 = 4242;

impl crate::bus::BusHost for TestHost {
    fn with_bus(&mut self, f: &mut dyn FnMut(&mut dominion_bus::Bus, &mut Registry)) {
        f(&mut self.bus, &mut self.reg)
    }
    fn with_registry(&mut self, f: &mut dyn FnMut(&mut Registry)) {
        f(&mut self.reg)
    }
    fn answer(&mut self, name: &str, _caller: AgentId, _msg: &dominion_bus::MessageView<'_>) -> Option<i64> {
        (name == "sys.status").then_some(SYS_STATUS)
    }
}

/// A memory-only block-lane device: "DMA" is a copy between its disk and
/// the attached shared memory, as the IOMMU-mapped NVMe path is in place.
#[derive(Debug, Default)]
struct SoftBlk {
    disk: Vec<u8>,
    attached: BTreeMap<u64, SoftMemory>,
    next: u64,
    /// Operations per `run` (one per lane batch).
    batches: Vec<usize>,
}

impl crate::BlockLanes for SoftBlk {
    type Memory = SoftMemory;
    fn geometry(&self) -> crate::BlockGeometry {
        crate::BlockGeometry { block: 512, blocks: self.disk.len() as u64 / 512, max_transfer: 16 * 4096 }
    }
    fn attach(&mut self, data: &SoftMemory) -> Result<u64, Errno> {
        self.next += 1;
        self.attached.insert(self.next, data.clone());
        Ok(self.next)
    }
    fn detach(&mut self, token: u64) {
        self.attached.remove(&token);
    }
    fn run(&mut self, token: u64, ops: &[crate::BlockOp]) -> Vec<i64> {
        use crate::BlockOpKind as K;
        self.batches.push(ops.len());
        let mem = self.attached[&token].clone();
        ops.iter()
            .map(|o| {
                let (d, n) = (o.dev as usize, o.bytes as usize);
                match o.kind {
                    K::Flush => 0,
                    K::Read => {
                        assert!(mem.write_bytes(o.offset, &self.disk[d..d + n]));
                        n as i64
                    }
                    K::Write => {
                        assert!(mem.read_bytes(o.offset, &mut self.disk[d..d + n]));
                        n as i64
                    }
                }
            })
            .collect()
    }
    fn attached(&self) -> usize {
        self.attached.len()
    }
}

impl Host for TestHost {
    type Space = MockSpace;
    type Disk = MemDisk;
    type Gpu = SoftGpu;
    type Blk = SoftBlk;
    fn blk<R>(&mut self, f: impl FnOnce(&mut SoftBlk) -> R) -> Option<R> {
        self.blk.as_mut().map(f)
    }
    fn new_shared(&mut self, pages: usize) -> Result<SoftMemory, Errno> {
        Ok(SoftMemory::new(pages))
    }
    fn new_space(&mut self) -> Result<MockSpace, Errno> {
        let s = MockSpace::default();
        self.spaces.push(s.clone());
        Ok(s)
    }
    fn now_ns(&self) -> u64 {
        self.now
    }
    fn random(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.seed = self.seed.wrapping_mul(17).wrapping_add(29);
            *b = self.seed;
        }
    }
    fn console(&mut self, data: &[u8]) {
        self.console.extend_from_slice(data);
    }
    fn log(&mut self, msg: core::fmt::Arguments<'_>) {
        self.logs.push(msg.to_string());
    }
    fn fs<R>(&mut self, f: impl FnOnce(&mut Volume<MemDisk>, &mut Registry) -> R) -> Option<R> {
        let v = self.vol.as_mut()?;
        Some(f(v, &mut self.reg))
    }
    fn data_volume(&self) -> Option<u64> {
        self.data.as_ref().map(|v| v.id()).or(self.data_locked.as_ref().map(|_| 2))
    }
    fn usb(&self) -> crate::sysfs::UsbTree {
        self.usb.clone()
    }
    fn data_status(&self) -> (u32, u32, u64) {
        use crate::datadev::state;
        match (&self.data, &self.data_locked) {
            (_, Some(_)) => (state::LOCKED, self.data_failures, if self.data_backoff { 1000 } else { 0 }),
            // Unlocked by a test, or a plain volume from the start.
            (Some(_), None) if self.data_failures == u32::MAX => (state::PLAIN, 0, 0),
            (Some(_), None) => (state::UNLOCKED, 0, 0),
            _ => (state::NONE, 0, 0),
        }
    }
    fn data_unlock(&mut self, agent: AgentId, cap: CapId, passphrase: &[u8]) -> Result<(), Errno> {
        if !matches!(self.reg.lookup(agent, cap, Rights::EXECUTE), Ok(Object::Volume(2))) {
            return Err(EACCES);
        }
        let disk = self.data_locked.as_mut().ok_or(if self.data.is_some() { EALREADY } else { ENODEV })?;
        if self.data_backoff {
            return Err(EAGAIN);
        }
        match AetherionFs::unlock(disk, passphrase, &mut || {}) {
            Ok(vk) => {
                let disk = self.data_locked.take().expect("locked");
                let fs = AetherionFs::mount_unlocked(disk, &vk).map_err(|_| EIO)?;
                self.data = Some(Volume::new(2, fs));
                self.data_failures = 0;
                Ok(())
            }
            Err(cherub_fs::FsError::WrongKey) => {
                self.data_failures += 1;
                self.data_backoff = true;
                Err(EKEYREJECTED)
            }
            Err(_) => Err(EINVAL),
        }
    }
    fn data<R>(&mut self, f: impl FnOnce(&mut Volume<MemDisk>, &mut Registry) -> R) -> Option<R> {
        let v = self.data.as_mut()?;
        Some(f(v, &mut self.reg))
    }
    fn bus(&mut self, job: crate::bus::BusJob) -> Result<crate::bus::BusVal, Errno> {
        crate::bus::run(self, job)
    }
    fn registry<R>(&mut self, f: impl FnOnce(&mut Registry) -> R) -> R {
        f(&mut self.reg)
    }
    fn gpu<R>(&mut self, f: impl FnOnce(&mut Kms<SoftGpu>) -> R) -> Option<R> {
        self.kms.as_mut().map(f)
    }
    fn system(&self) -> SystemInfo {
        SystemInfo { cpus: 4, mem_total: 1 << 30, mem_free: 1 << 29, uptime_ns: self.now }
    }
    fn attest<R>(&mut self, f: impl FnOnce(&mut ophanim_attest::Attestor) -> R) -> Option<R> {
        self.attest.as_mut().map(f)
    }
    fn tsc(&self) -> u64 {
        self.tsc
    }
    /// Shim 99 traps (out of fuel); others add their arguments to 1000 x id.
    fn shim(&mut self, _pid: Id, shim: u64, args: &[u64]) -> Result<u64, i64> {
        if shim == 99 { Err(-62) } else { Ok(args.iter().sum::<u64>() + 1000 * shim) }
    }
    fn power(&mut self, cmd: crate::power::PowerCmd) -> Result<(), Errno> {
        self.power.push(cmd);
        Ok(())
    }
    fn membarrier(&mut self) {
        self.barriers += 1;
    }
    fn klog_bounds(&self) -> (u64, u64) {
        (self.klog.0, self.klog.0 + self.klog.1.len() as u64)
    }
    fn klog_read(&self, seq: u64, text: &mut [u8]) -> crate::kmsg::KlogRead {
        use crate::kmsg::KlogRead;
        let (first, recs) = (&self.klog.0, &self.klog.1);
        if seq < *first {
            return KlogRead::Gone { first: *first };
        }
        let Some((level, usec, t)) = recs.get((seq - first) as usize) else { return KlogRead::End };
        let n = t.len().min(text.len());
        text[..n].copy_from_slice(&t[..n]);
        KlogRead::Record { seq, level: *level, usec: *usec, len: t.len() }
    }
    /// The kernel re-checks the process's capability as `usb.rs` does.
    fn log_read(&mut self, agent: AgentId, cap: CapId, file: u32, off: u64, len: usize) -> Result<Vec<u8>, Errno> {
        if !matches!(self.reg.lookup(agent, cap, Rights::READ), Ok(Object::Logs(_))) {
            return Err(EACCES);
        }
        self.log_jobs += 1;
        let f = &self.log_disk.get(file as usize).ok_or(ENODEV)?.1;
        let (s, e) = (off as usize, off as usize + len);
        f.get(s..e).map(<[u8]>::to_vec).ok_or(EIO)
    }
    fn log_write(&mut self, agent: AgentId, cap: CapId, file: u32, off: u64, data: &[u8]) -> Result<(), Errno> {
        if !matches!(self.reg.lookup(agent, cap, Rights::WRITE), Ok(Object::Logs(_))) {
            return Err(EACCES);
        }
        self.log_jobs += 1;
        let f = &mut self.log_disk.get_mut(file as usize).ok_or(ENODEV)?.1;
        f.get_mut(off as usize..off as usize + data.len()).ok_or(EIO)?.copy_from_slice(data);
        Ok(())
    }
    /// A mesh with one NIC: the stream's capability must be the process's
    /// `Object::Net` with READ | WRITE | EXECUTE (as the kernel's service checks).
    fn net_open(
        &mut self,
        agent: AgentId,
        net: CapId,
        spec: &crate::netdev::NetSpec,
    ) -> Result<crate::netdev::NetLane<SoftMemory>, Errno> {
        let needed = Rights::READ | Rights::WRITE | Rights::EXECUTE;
        if !matches!(self.reg.lookup(agent, net, needed), Ok(Object::Net(_))) {
            return Err(EACCES);
        }
        if spec.nic != 0 {
            return Err(ENODEV);
        }
        self.net_next += 1;
        self.net.insert(self.net_next, agent);
        let config = dominion_ring::RingConfig::new(16, Some(16), false).unwrap();
        let ring = SoftMemory::new(1);
        let words = seraph_gpu::Memory::words(&ring);
        dominion_ring::RingView::new(&words[config.sq_offset()..], config.sq).unwrap().init();
        dominion_ring::RingView::new(&words[config.cq_offset()..], config.cq.unwrap()).unwrap().init();
        Ok(crate::netdev::NetLane {
            stream: self.net_next,
            ring,
            config,
            tx: SoftMemory::new(4),
            rx: spec.receive.then(|| SoftMemory::new(4)),
            raw: spec.raw,
        })
    }
    fn net_nic_info(&mut self, agent: AgentId, net: CapId, nic: u32) -> Result<crate::netdev::NicFacts, Errno> {
        if !matches!(self.reg.lookup(agent, net, Rights::READ), Ok(Object::Net(_))) {
            return Err(EACCES);
        }
        if nic != 0 {
            return Err(ENODEV);
        }
        Ok(crate::netdev::NicFacts {
            link_up: true,
            raw: false,
            receiving: false,
            mac: [0x52, 0x54, 0, 0x12, 0x34, 0x56],
            mtu: 1500,
            speed_mbps: 0,
            ipv4: self.net_ipv4.0,
            driver: "virtio-net",
        })
    }
    fn net_policy(
        &mut self,
        agent: AgentId,
        pol: CapId,
        op: crate::netdev::PolicyOp,
    ) -> Result<crate::netdev::PolicyOut, Errno> {
        use crate::netdev::{PolicyOp, PolicyOut, rule_flags};
        let needed = if op == PolicyOp::List { Rights::READ } else { Rights::WRITE };
        if !matches!(self.reg.lookup(agent, pol, needed), Ok(Object::NetPolicy(_))) {
            return Err(EACCES);
        }
        match op {
            PolicyOp::Add(mut r) => {
                let id = self.net_rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
                let first = r.flags & rule_flags::FIRST != 0;
                r.id = id;
                r.flags = rule_flags::USER;
                if first {
                    self.net_rules.insert(0, r);
                } else {
                    self.net_rules.push(r);
                }
                Ok(PolicyOut::Added(id))
            }
            PolicyOp::Del(id) => {
                let i = self.net_rules.iter().position(|r| r.id == id).ok_or(ENOENT)?;
                if self.net_rules[i].flags & rule_flags::USER == 0 {
                    return Err(EPERM);
                }
                self.net_rules.remove(i);
                Ok(PolicyOut::Removed)
            }
            PolicyOp::List => Ok(PolicyOut::Rules(self.net_rules.clone())),
        }
    }
    fn net_set_ipv4(
        &mut self,
        agent: AgentId,
        net: CapId,
        stream: u64,
        ip: [u8; 4],
        gw: Option<[u8; 6]>,
    ) -> Result<(), Errno> {
        let needed = Rights::READ | Rights::WRITE | Rights::EXECUTE;
        if !matches!(self.reg.lookup(agent, net, needed), Ok(Object::Net(_))) || self.net.get(&stream) != Some(&agent) {
            return Err(EACCES);
        }
        self.net_ipv4 = (ip, gw);
        Ok(())
    }
    fn net_close(&mut self, _agent: AgentId, stream: u64) {
        assert!(self.net.remove(&stream).is_some(), "stream {stream} closed twice");
    }
    fn net_status(&mut self, agent: AgentId, net: CapId) -> Result<[u64; 3], Errno> {
        match self.reg.lookup(agent, net, Rights::READ) {
            Ok(Object::Net(_)) => Ok([1, self.net.len() as u64, 0]),
            _ => Err(EACCES),
        }
    }
    fn net_kick(&mut self) {
        self.net_kicks += 1;
    }
    fn thread_time(&self, host: u64) -> crate::CpuTime {
        self.thread_time.get(&host).copied().unwrap_or_default()
    }
    fn cpu_times(&self) -> Vec<crate::CpuTime> {
        self.cpu_times.clone()
    }
    fn load(&self) -> ([u32; 3], u64) {
        self.load
    }
}

// ---- programs -------------------------------------------------------------

const ENTRY: u64 = 0x40_1000;

fn prog() -> Vec<u8> {
    use crate::elf::build;
    build(
        2,
        ENTRY,
        &[
            (1, 4, 0, 0x40_0000, 0x200, 0x200),
            (1, 5, 0x1000, 0x40_1000, 0x800, 0x800),
            (1, 6, 0x2000, 0x40_2000, 0x100, 0x3000),
            (0x6474_e551, 6, 0, 0, 0, 0),
        ],
    )
}

fn rwx_prog() -> Vec<u8> {
    crate::elf::build(2, ENTRY, &[(1, 7, 0x1000, 0x40_1000, 0x800, 0x800)])
}

// ---- world ----------------------------------------------------------------

/// How a call ended.
#[derive(Debug, PartialEq, Eq)]
enum Out {
    Val(i64),
    Blocked(Option<u64>),
    Exit,
    Yield,
}

struct World {
    l: Linux<MockSpace>,
    h: TestHost,
    me: AgentId,
    ctx: BTreeMap<Id, UserContext>,
    woken: BTreeSet<u64>,
    /// Jobs run without the "lock" so far.
    jobs: u64,
    agents0: usize,
    caps0: usize,
}

fn put_file(vol: &mut Volume<MemDisk>, reg: &mut Registry, me: AgentId, root: CapId, path: &str, data: &[u8]) {
    let f = vol.open(reg, me, root, path, open::WRITE | open::CREATE | open::TRUNCATE).unwrap();
    vol.write(reg, me, f, 0, data).unwrap();
    reg.delete(me, f).unwrap();
}

fn world() -> World {
    world_with(true)
}

/// Display size of the test GPU.
const SCREEN: (u32, u32) = (64, 48);

/// A world; `gpu`: the machine has a (software) GPU and the personality
/// holds an `Object::Gpu` capability for it.
fn world_with(gpu: bool) -> World {
    world_cfg(gpu, true)
}

/// A world; `ntsync`: the personality holds an `Object::NtSync` capability.
fn world_cfg(gpu: bool, ntsync: bool) -> World {
    let mut disk = MemDisk::new(2048);
    AetherionFs::format(&mut disk, [1; 16]).unwrap();
    let fs = AetherionFs::mount(disk, [7; 32]).unwrap();
    let mut vol = Volume::new(1, fs);
    let mut reg = Registry::new();
    let me = reg.bootstrap("linux", Budget::unlimited()).unwrap();
    let auth = reg.agent(me).unwrap().self_cap();
    let root = vol.grant(&mut reg, me, Rights::ALL).unwrap();
    for d in ["/bin", "/tmp", "/etc"] {
        vol.mkdir(&mut reg, me, root, d).unwrap();
    }
    put_file(&mut vol, &mut reg, me, root, "/bin/prog", &prog());
    put_file(&mut vol, &mut reg, me, root, "/bin/rwx", &rwx_prog());
    put_file(&mut vol, &mut reg, me, root, "/bin/junk", b"MZ this is not an ELF file at all, not even close");
    put_file(&mut vol, &mut reg, me, root, "/bin/script", b"#!/bin/prog -a\necho hi\n");
    put_file(&mut vol, &mut reg, me, root, "/etc/motd", b"hello aetherion\n");
    vol.sync(&mut reg, me, root).unwrap();
    let gpu_cap = gpu.then(|| {
        let all = Rights::READ | Rights::WRITE | Rights::EXECUTE | Rights::GRANT;
        reg.grant_original(me, Object::Gpu(1), all).unwrap()
    });
    let kms = gpu.then(|| Kms::new(SoftGpu::new(&[SCREEN])).unwrap());
    let nt_rights = Rights::READ | Rights::WRITE | Rights::GRANT | Rights::REVOKE;
    let nt_cap = ntsync.then(|| reg.grant_original(me, Object::NtSync(1), nt_rights).unwrap());
    let blk_cap = reg.grant_original(me, Object::BlockLane(2), nt_rights).unwrap();
    let att_cap = reg.grant_original(me, Object::Attest(1), nt_rights | Rights::EXECUTE).unwrap();
    let input_cap = reg.grant_original(me, Object::Input(1), Rights::READ | Rights::GRANT).unwrap();
    let power_cap = reg.grant_original(me, Object::Power(1), Rights::EXECUTE | Rights::GRANT).unwrap();
    let net_cap = reg.grant_original(me, Object::Net(1), Rights::ALL).unwrap();
    let pol_cap = reg.grant_original(me, Object::NetPolicy(1), Rights::READ | Rights::WRITE | Rights::GRANT).unwrap();
    let inet_cap = reg.grant_original(me, Object::InetProvider(1), Rights::EXECUTE | Rights::GRANT).unwrap();
    let klog_cap = reg.grant_original(me, Object::KernelLog(1), Rights::READ | Rights::GRANT).unwrap();
    let wx_cap = reg.grant_original(me, Object::WxCompat(1), Rights::EXECUTE | Rights::GRANT).unwrap();
    // The bus: the kernel's namespaces are init's there; here the
    // personality owns them (it only needs the delegated copies).
    let mut bus = dominion_bus::Bus::new();
    let bus_root = bus.create_root(&mut reg, me).unwrap();
    let app_ns = bus.create_namespace(&mut reg, me, bus_root, "app").unwrap();
    let sys_ns = bus.create_namespace(&mut reg, me, bus_root, "sys").unwrap();
    let status =
        dominion_bus::Schema::new("sys.status", 1, &[("verbose", dominion_bus::FieldType::Bool, false)]).unwrap();
    let (_, status_cap) = bus.register(&mut reg, me, sys_ns, status).unwrap();
    let l = Linux::new(Config {
        agent: me,
        auth,
        vol: Some(root),
        gpu: gpu_cap,
        ntsync: nt_cap,
        blk: Some(blk_cap),
        attest: Some(att_cap),
        input: Some(input_cap),
        power: Some(power_cap),
        net: Some(net_cap),
        netpolicy: Some(pol_cap),
        logs: None,
        inet: Some(inet_cap),
        klog: Some(klog_cap),
        data: None,
        wx: Some(wx_cap),
        app: Some(app_ns),
        kintents: [Some(status_cap), None, None, None],
    });
    let agents0 = reg.agents().count();
    let caps0 = reg.caps().len(reg.agent(me).unwrap().caps());
    let h = TestHost {
        vol: Some(vol),
        reg,
        now: 1_000_000,
        seed: 1,
        console: Vec::new(),
        logs: Vec::new(),
        spaces: Vec::new(),
        kms,
        blk: Some(SoftBlk { disk: std::vec![0; 1 << 20], ..SoftBlk::default() }),
        attest: None,
        tsc: 1_000,
        power: Vec::new(),
        net: BTreeMap::new(),
        net_next: 0,
        net_kicks: 0,
        net_rules: vec![crate::netdev::NetRule {
            id: 1,
            dir: 0,
            action: 1,
            proto: 0,
            prefix: 0,
            remote: [0; 4],
            ports: (4317, 4318),
            flags: crate::netdev::rule_flags::BUILTIN,
            pattern: Vec::new(),
            hits: 0,
        }],
        net_ipv4: ([10, 77, 0, 1], None),
        thread_time: BTreeMap::new(),
        cpu_times: Vec::new(),
        load: ([0; 3], 0),
        log_disk: Vec::new(),
        log_jobs: 0,
        barriers: 0,
        bus,
        klog: (0, Vec::new()),
        data: None,
        data_locked: None,
        data_failures: 0,
        data_backoff: false,
        usb: crate::sysfs::UsbTree::default(),
    };
    World { l, h, me, ctx: BTreeMap::new(), woken: BTreeSet::new(), jobs: 0, agents0, caps0 }
}

impl World {
    /// Apply what the last call left: threads to start / wake (under the
    /// "lock"), then the deferred teardown (after it, as the kernel does).
    fn pump(&mut self) {
        let fx = self.l.take_effects();
        for t in fx.spawn {
            self.l.attach(t.tid, t.tid as u64);
            self.ctx.insert(t.tid, t.ctx);
        }
        self.woken.extend(fx.wake);
        self.woken.extend(fx.interrupt);
        self.l.take_deferred().run(&mut self.h);
    }

    fn start(&mut self, path: &str, argv: &[&str], rights: Rights) -> Id {
        let pid = self.l.spawn_now(&mut self.h, path, argv, &["HOME=/", "TERM=aetherion"], rights).unwrap();
        self.pump();
        pid
    }

    /// Dispatch a new system call on `tid`.
    fn sys(&mut self, tid: Id, n: u64, a: &[u64]) -> Out {
        let c = self.ctx.get_mut(&tid).expect("no such thread");
        let r = &mut c.regs;
        r.rax = n;
        let mut args = [0u64; 6];
        args[..a.len()].copy_from_slice(a);
        [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9] = args;
        self.resume(tid)
    }

    /// Run whatever call `tid`'s context holds (a restart after a block).
    fn resume(&mut self, tid: Id) -> Out {
        let mut c = self.ctx.remove(&tid).expect("no such thread");
        let step = loop {
            match self.l.syscall(&mut self.h, tid, &mut c) {
                Dispatch::Step(s) => break s,
                Dispatch::Job(job) => {
                    self.jobs += 1;
                    let out = job.run(&mut self.h);
                    self.l.job_done(tid, out);
                }
            }
        };
        let out = match step {
            Step::Resume => Out::Val(c.regs.rax as i64),
            Step::Block { deadline } | Step::Wait { deadline } => Out::Blocked(deadline),
            Step::Exit => Out::Exit,
            Step::Yield => Out::Yield,
        };
        if out != Out::Exit {
            self.ctx.insert(tid, c);
        }
        self.pump();
        out
    }

    /// Raise exception `vector` on `tid` (context `c`) as the kernel does:
    /// file-backed pages are filled (jobs) and the fault is taken again.
    fn fault_on(&mut self, tid: Id, c: &mut UserContext, vector: u8, error: u64, cr2: u64) -> Step {
        loop {
            match self.l.fault(&mut self.h, tid, c, vector, error, cr2) {
                Dispatch::Step(s) => return s,
                Dispatch::Job(job) => {
                    self.jobs += 1;
                    let out = job.run(&mut self.h);
                    self.l.job_done(tid, out);
                }
            }
        }
    }

    /// Start a call that must need a job: the job, not yet run (the
    /// "lock" is dropped; other threads may act before [`World::finish`]).
    fn begin(&mut self, tid: Id, n: u64, a: &[u64]) -> crate::Job<MockSpace> {
        let c = self.ctx.get_mut(&tid).expect("no such thread");
        let r = &mut c.regs;
        r.rax = n;
        let mut args = [0u64; 6];
        args[..a.len()].copy_from_slice(a);
        [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9] = args;
        let mut c = self.ctx.remove(&tid).expect("present");
        let d = self.l.syscall(&mut self.h, tid, &mut c);
        self.ctx.insert(tid, c);
        self.pump();
        match d {
            Dispatch::Job(j) => j,
            Dispatch::Step(s) => panic!("syscall {n} on {tid} needed no job: {s:?}"),
        }
    }

    /// Run `job` (begun on `tid`), hand it back and finish the call.
    fn finish(&mut self, tid: Id, job: crate::Job<MockSpace>) -> Out {
        let out = job.run(&mut self.h);
        self.l.job_done(tid, out);
        self.resume(tid)
    }

    /// A call that must complete: its result.
    fn call(&mut self, tid: Id, n: u64, a: &[u64]) -> i64 {
        match self.sys(tid, n, a) {
            Out::Val(v) => v,
            other => panic!("syscall {n} on {tid}: {other:?}"),
        }
    }

    fn exit(&mut self, tid: Id, code: u64) {
        assert_eq!(self.sys(tid, nr::EXIT_GROUP, &[code]), Out::Exit);
    }

    fn take_woken(&mut self, tid: Id) -> bool {
        self.woken.remove(&(tid as u64))
    }

    /// Fresh read-write scratch memory.
    fn scratch(&mut self, tid: Id, len: u64) -> u64 {
        let a = self.call(tid, nr::MMAP, &[0, len, 3, 0x22, u64::MAX, 0]);
        assert!(a > 0, "mmap: {a}");
        a as u64
    }

    fn poke(&mut self, tid: Id, addr: u64, data: &[u8]) {
        self.l.mm(tid).unwrap().copy_out(addr, data).unwrap();
    }

    /// Run the fill a kernel copy asked for (as a system call would).
    fn run_fill(&mut self) -> bool {
        match self.l.take_fill() {
            Some(job) => {
                self.jobs += 1;
                let out = job.run(&mut self.h);
                self.l.job_done(0, out);
                true
            }
            None => false,
        }
    }

    fn peek(&mut self, tid: Id, addr: u64, len: usize) -> Vec<u8> {
        let mut b = vec![0u8; len];
        loop {
            match self.l.mm(tid).unwrap().copy_in(addr, &mut b) {
                Err(crate::mm::EFILL) if self.run_fill() => {}
                r => break r.unwrap(),
            }
        }
        b
    }

    fn u64_at(&mut self, tid: Id, addr: u64) -> u64 {
        u64::from_le_bytes(self.peek(tid, addr, 8).try_into().unwrap())
    }

    /// A NUL-terminated string in fresh scratch memory.
    fn cstr(&mut self, tid: Id, s: &str) -> u64 {
        let a = self.scratch(tid, 4096);
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        self.poke(tid, a, &b);
        a
    }

    fn open(&mut self, tid: Id, path: &str, flags: u64) -> i64 {
        let p = self.cstr(tid, path);
        self.call(tid, nr::OPENAT, &[(-100i64) as u64, p, flags, 0o644])
    }

    /// Read a whole file through the personality.
    fn slurp(&mut self, tid: Id, path: &str) -> Vec<u8> {
        let fd = self.open(tid, path, 0);
        assert!(fd >= 0, "open {path}: {fd}");
        let buf = self.scratch(tid, 65536);
        let mut out = Vec::new();
        loop {
            let n = self.call(tid, nr::READ, &[fd as u64, buf, 65536]);
            assert!(n >= 0, "read {path}: {n}");
            if n == 0 {
                break;
            }
            out.extend(self.peek(tid, buf, n as usize));
        }
        assert_eq!(self.call(tid, nr::CLOSE, &[fd as u64]), 0);
        out
    }

    fn write_str(&mut self, tid: Id, fd: i64, s: &[u8]) -> i64 {
        let b = self.scratch(tid, 4096);
        self.poke(tid, b, s);
        self.call(tid, nr::WRITE, &[fd as u64, b, s.len() as u64])
    }

    /// Everything a finished run must have given back.
    fn assert_no_leaks(&mut self) {
        assert_eq!(self.l.residue(), (0, 0, 0), "files, pipes, address spaces");
        assert_eq!(self.l.ntsync_residue(), (0, 0), "NT-sync objects, queued waits");
        assert_eq!(self.l.lane_residue(), (0, 0), "lanes, rings");
        self.l.shm_note();
        self.l.shm_sweep();
        self.pump();
        assert_eq!(self.l.socket_residue(), (0, 0), "sockets, bound names");
        assert_eq!(self.l.shm_residue(), (0, 0), "shared objects, pages");
        assert_eq!(self.l.net_residue(), 0, "Ring-3 mesh lanes");
        assert_eq!(self.l.pty_residue(), 0, "pseudo-terminal pairs");
        assert_eq!(self.l.epoll_residue(), 0, "epoll interest in closed descriptions");
        assert_eq!(self.l.bus_residue(), (0, 0, 0), "bus descriptors, served intents, calls");
        assert_eq!(self.l.inet_residue(), (false, 0, 0), "network provider, rings, events");
        assert_eq!(self.l.lock_residue(), (0, 0), "record locks, F_SETLKW waiters");
        assert_eq!(self.h.bus.schema_count(), 1, "only the kernel's sys.status is registered");
        assert!(self.h.net.is_empty(), "mesh streams left open");
        assert_eq!(self.h.blk.as_ref().map_or(0, |b| b.attached.len()), 0, "lane memory still device-visible");
        assert_eq!(self.l.thread_count(), 0);
        assert_eq!(self.l.checkpoint_holds(), 0, "checkpoints still hold file descriptions");
        assert_eq!(self.l.backing_residue(), 0, "file backings still open");
        for v in [&mut self.h.vol, &mut self.h.data].into_iter().flatten() {
            assert!(v.fs().orphans().is_empty(), "unlinked files still held");
        }
        assert!(self.l.futexes.is_empty());
        for (i, s) in self.h.spaces.iter().enumerate() {
            assert_eq!(s.live(), 0, "pages still allocated in space {i}");
            assert!(s.0.borrow().pages.is_empty(), "pages still mapped in space {i}");
        }
        for (i, s) in self.h.spaces.iter().enumerate() {
            assert_eq!(s.shared_maps(), 0, "device memory still mapped in space {i}");
        }
        if let Some(k) = &self.h.kms {
            let s = k.stats();
            assert_eq!((s.clients, s.buffers, s.framebuffers, s.active_crtcs), (0, 0, 0, 0), "GPU objects left behind");
        }
        let reg = &self.h.reg;
        assert_eq!(reg.agents().count(), self.agents0, "process agents left behind");
        assert_eq!(reg.caps().len(reg.agent(self.me).unwrap().caps()), self.caps0, "capabilities left behind");
    }
}

fn dirents(raw: &[u8]) -> Vec<(String, u8)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let reclen = u16::from_le_bytes([raw[i + 16], raw[i + 17]]) as usize;
        let ty = raw[i + 18];
        let name = &raw[i + 19..i + reclen];
        let end = name.iter().position(|&b| b == 0).unwrap();
        out.push((String::from_utf8(name[..end].to_vec()).unwrap(), ty));
        assert_eq!(reclen % 8, 0);
        i += reclen;
    }
    out
}

fn rw() -> Rights {
    Rights::READ | Rights::WRITE
}
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_CLOEXEC: u64 = 0o2000000;

// ---- tests ----------------------------------------------------------------

#[test]
fn spawn_builds_the_linux_initial_stack() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog", "-x"], rw());
    let ctx = w.ctx[&pid].clone();
    assert_eq!(ctx.regs.rip, ENTRY);
    let sp = ctx.regs.rsp;
    assert_eq!(sp % 16, 0, "rsp is 16-byte aligned at entry");
    assert_eq!(w.u64_at(pid, sp), 2, "argc");
    let argv0 = w.u64_at(pid, sp + 8);
    assert_eq!(w.l.mm(pid).unwrap().read_cstr(argv0, 64).unwrap(), b"prog");
    assert_eq!(w.u64_at(pid, sp + 24), 0, "argv terminator");
    let env0 = w.u64_at(pid, sp + 32);
    assert_eq!(w.l.mm(pid).unwrap().read_cstr(env0, 64).unwrap(), b"HOME=/");
    assert_eq!(w.u64_at(pid, sp + 48), 0, "envp terminator");
    let mut aux = BTreeMap::new();
    let mut p = sp + 56;
    loop {
        let (k, v) = (w.u64_at(pid, p), w.u64_at(pid, p + 8));
        if k == at::NULL {
            break;
        }
        aux.insert(k, v);
        p += 16;
    }
    assert_eq!(aux[&at::PHDR], 0x40_0040);
    assert_eq!(aux[&at::PHNUM], 4);
    assert_eq!(aux[&at::PHENT], 56);
    assert_eq!(aux[&at::ENTRY], ENTRY);
    assert_eq!(aux[&at::PAGESZ], 4096);
    let random = w.peek(pid, aux[&at::RANDOM], 16);
    assert!(random.iter().any(|&b| b != 0));
    assert_eq!(w.l.mm(pid).unwrap().read_cstr(aux[&at::EXECFN], 64).unwrap(), b"/bin/prog");
    // The image is mapped with its segment permissions; the stack is rw-.
    let maps = String::from_utf8(w.slurp(pid, "/proc/self/maps")).unwrap();
    assert!(maps.contains("00400000-00401000 r--p"), "{maps}");
    assert!(maps.contains("00401000-00402000 r-xp"), "{maps}");
    assert!(maps.contains("[stack]") && !maps.contains("[heap]"), "{maps}");
    let brk = w.call(pid, nr::BRK, &[0]) as u64;
    w.call(pid, nr::BRK, &[brk + 4096]);
    let maps = String::from_utf8(w.slurp(pid, "/proc/self/maps")).unwrap();
    assert!(maps.contains("00405000-00406000 rw-p 00000000 00:00 0 [heap]"), "{maps}");
    assert!(!maps.contains("rwx") && !maps.contains("-wx"), "W^X: {maps}");
    w.exit(pid, 0);
}

#[test]
fn errors_map_to_linux_errno_values() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.call(pid, nr::GETPID, &[]), i64::from(pid));
    assert_eq!(w.call(pid, nr::GETTID, &[]), i64::from(pid));
    assert_eq!(w.call(pid, nr::GETPPID, &[]), 0);
    assert_eq!(w.call(pid, 999, &[]), -ENOSYS);
    assert_eq!(w.call(pid, 999, &[]), -ENOSYS);
    assert_eq!(w.h.logs.iter().filter(|l| l.contains("system call 999")).count(), 1, "logged once");
    assert_eq!(w.l.stats().unknown[&999], 2);
    assert_eq!(w.call(pid, nr::CLOSE, &[77]), -EBADF);
    assert_eq!(w.call(pid, nr::WRITE, &[1, 0x10, 5]), -EFAULT, "unmapped user buffer");
    assert_eq!(w.call(pid, nr::WRITE, &[1, ENTRY + 0x10_0000_0000, 5]), -EFAULT);
    assert_eq!(w.open(pid, "/nope", 0), -ENOENT);
    assert_eq!(w.open(pid, "/bin", O_WRONLY), -EISDIR);
    assert_eq!(w.open(pid, "/bin/prog/x", 0), -ENOTDIR);
    assert_eq!(w.open(pid, "/bin/prog", O_CREAT | 0o200), -EEXIST);
    let p = w.cstr(pid, "/etc/motd");
    assert_eq!(w.call(pid, nr::RENAME, &[p, p]), 0, "renaming a file onto itself changes nothing");
    let procp = w.cstr(pid, "/proc/motd");
    assert_eq!(w.call(pid, nr::RENAME, &[p, procp]), -EXDEV, "across file systems");
    // W^X is absolute: no writable+executable mapping, ever.
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, 7, 0x22, u64::MAX, 0]), -EACCES);
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, 6, 0x22, u64::MAX, 0]), -EACCES);
    assert_eq!(w.call(pid, nr::MPROTECT, &[0x40_1000, 4096, 7]), -EACCES, "text cannot become writable");
    assert_eq!(w.call(pid, nr::MPROTECT, &[0x40_2000, 4096, 6]), -EACCES, "data cannot become executable");
    assert_eq!(w.call(pid, nr::MPROTECT, &[0x40_1000, 4096, 0x100]), -EINVAL);
    assert_eq!(w.call(pid, nr::MMAP, &[0x40_1001, 4096, 3, 0x32, u64::MAX, 0]), -EINVAL);
    // A thread may drop execute and then get it back without write.
    assert_eq!(w.call(pid, nr::MPROTECT, &[0x40_1000, 4096, 1]), 0);
    assert_eq!(w.call(pid, nr::MPROTECT, &[0x40_1000, 4096, 5]), 0);
    assert_eq!(w.call(pid, nr::ARCH_PRCTL, &[0x1002, 1 << 47]), -EPERM, "FS base must be a user address");
    assert_eq!(w.call(pid, nr::ARCH_PRCTL, &[0x1002, 0x7000_0000]), 0);
    assert_eq!(w.ctx[&pid].fs_base, 0x7000_0000);
    assert_eq!(w.call(pid, nr::ARCH_PRCTL, &[0x9999, 0]), -EINVAL);
    assert_eq!(w.call(pid, nr::IOCTL, &[1, 0x5413, w.ctx[&pid].regs.rsp - 64]), 0, "TIOCGWINSZ on the console");
    let fd = w.open(pid, "/etc/motd", 0);
    assert_eq!(w.call(pid, nr::IOCTL, &[fd as u64, 0x5401, 0]), -ENOTTY);
    assert_eq!(w.write_str(pid, 1, b"hi from linux\n"), 14);
    assert_eq!(w.h.console, b"hi from linux\n");
    assert_eq!(w.write_str(pid, fd, b"x"), -EBADF, "opened read-only");
    w.exit(pid, 0);
    assert_eq!(w.l.reap(pid), Some(ExitStatus::Code(0)));
    w.assert_no_leaks();
}

#[test]
fn memory_is_demand_paged_and_accounted() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let base = w.call(pid, nr::BRK, &[0]) as u64;
    assert_eq!(base, 0x40_5000);
    assert_eq!(w.call(pid, nr::BRK, &[base + 3 * 4096]) as u64, base + 3 * 4096);
    let before = w.h.spaces[0].live();
    let a = w.call(pid, nr::MMAP, &[0, 1 << 20, 3, 0x22, u64::MAX, 0]) as u64;
    assert_eq!(w.h.spaces[0].live(), before, "anonymous memory is lazy");
    // A user touch faults; the personality maps a zeroed page.
    let mut ctx = w.ctx[&pid].clone();
    assert_eq!(w.fault_on(pid, &mut ctx, 14, 0x6, a + 0x5000), Step::Resume);
    assert_eq!(w.h.spaces[0].live(), before + 1);
    assert_eq!(w.h.spaces[0].prot(a + 0x5000), Some(crate::Prot::RW));
    assert_eq!(w.l.stats().page_faults, 1);
    assert_eq!(w.call(pid, nr::MUNMAP, &[a, 1 << 20]), 0);
    assert_eq!(w.h.spaces[0].live(), before);
    // Touching it now kills the process with SIGSEGV.
    assert_eq!(w.fault_on(pid, &mut ctx, 14, 0x6, a + 0x5000), Step::Exit);
    w.pump(); // the dead address space is released after the call, as in the kernel
    w.ctx.remove(&pid);
    assert_eq!(w.l.reap(pid), Some(ExitStatus::Signal(11)));
    assert!(w.h.logs.iter().any(|l| l.contains("killed by signal 11")));
    w.assert_no_leaks();
}

#[test]
fn a_fault_with_no_memory_is_an_oom_kill() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let a = w.call(pid, nr::MMAP, &[0, 1 << 20, 3, 0x22, u64::MAX, 0]) as u64;
    let mut ctx = w.ctx[&pid].clone();
    assert_eq!(w.fault_on(pid, &mut ctx, 14, 0x6, a), Step::Resume);
    // The kernel refuses user pages (its frame reserve): SIGKILL, logged, no
    // handler, nothing leaked.
    w.h.spaces[0].0.borrow_mut().refuse_alloc = true;
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::READ, &[u64::MAX, buf, 1]), -EBADF, "a copy into a mapped page still works");
    // First it waits for memory (a dying process may be releasing some)...
    let now = w.h.now;
    let retry = Step::Wait { deadline: Some(now + crate::linux::OOM_RETRY_NS) };
    assert_eq!(w.fault_on(pid, &mut ctx, 14, 0x6, a + 0x5000), retry);
    assert_eq!(w.l.stats().oom_waits, 1);
    // ... memory came back: served, and the wait forgotten.
    w.h.spaces[0].0.borrow_mut().refuse_alloc = false;
    assert_eq!(w.fault_on(pid, &mut ctx, 14, 0x6, a + 0x5000), Step::Resume);
    assert!(w.l.oom_since.is_empty());
    // Still none after the grace period: the kill.
    w.h.spaces[0].0.borrow_mut().refuse_alloc = true;
    assert!(matches!(w.fault_on(pid, &mut ctx, 14, 0x6, a + 0x9000), Step::Wait { .. }));
    w.h.now += crate::linux::OOM_GRACE_NS;
    assert_eq!(w.fault_on(pid, &mut ctx, 14, 0x6, a + 0x9000), Step::Exit);
    w.h.spaces[0].0.borrow_mut().refuse_alloc = false;
    w.pump();
    w.ctx.remove(&pid);
    assert_eq!(w.l.reap(pid), Some(ExitStatus::Signal(9)));
    assert!(w.h.logs.iter().any(|l| l.contains("out of memory") && l.contains("killed by signal 9")));
    assert_eq!(w.l.stats().oom_kills, 1);
    w.assert_no_leaks();
}

#[test]
fn files_read_write_seek_and_list() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.slurp(pid, "/etc/motd"), b"hello aetherion\n");
    let fd = w.open(pid, "/tmp/note", O_CREAT | O_RDWR);
    assert!(fd >= 3);
    assert_eq!(w.write_str(pid, fd, b"aetherion linux"), 15);
    assert_eq!(w.call(pid, nr::LSEEK, &[fd as u64, 10, 0]), 10);
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::READ, &[fd as u64, buf, 100]), 5);
    assert_eq!(w.peek(pid, buf, 5), b"linux");
    assert_eq!(w.call(pid, nr::PREAD64, &[fd as u64, buf, 9, 0]), 9);
    assert_eq!(w.peek(pid, buf, 9), b"aetherion");
    assert_eq!(w.call(pid, nr::FSTAT, &[fd as u64, buf]), 0);
    let st = w.peek(pid, buf, 144);
    assert_eq!(u32::from_le_bytes(st[24..28].try_into().unwrap()) & 0o170000, 0o100000, "regular file");
    assert_eq!(u64::from_le_bytes(st[48..56].try_into().unwrap()), 15, "st_size");
    // dup shares the offset; dup2 onto stdout redirects it.
    let d = w.call(pid, nr::DUP, &[fd as u64]);
    assert_eq!(w.call(pid, nr::LSEEK, &[d as u64, 0, 1]), 15);
    assert_eq!(w.call(pid, nr::DUP2, &[fd as u64, 1]), 1);
    assert_eq!(w.write_str(pid, 1, b"!"), 1);
    assert!(w.h.console.is_empty());
    assert_eq!(w.call(pid, nr::CLOSE, &[d as u64]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[1]), 0);
    assert_eq!(w.slurp(pid, "/tmp/note"), b"aetherion linux!");
    // writev gathers.
    let iov = w.scratch(pid, 4096);
    let (s1, s2) = (w.cstr(pid, "ab"), w.cstr(pid, "cde"));
    let mut v = Vec::new();
    for (p, n) in [(s1, 2u64), (s2, 3)] {
        v.extend(p.to_le_bytes());
        v.extend(n.to_le_bytes());
    }
    w.poke(pid, iov, &v);
    let fd = w.open(pid, "/tmp/v", O_CREAT | O_WRONLY | 0o1000);
    assert_eq!(w.call(pid, nr::WRITEV, &[fd as u64, iov, 2]), 5);
    w.call(pid, nr::CLOSE, &[fd as u64]);
    assert_eq!(w.slurp(pid, "/tmp/v"), b"abcde");
    // Directories.
    let p = w.cstr(pid, "/tmp/sub");
    assert_eq!(w.call(pid, nr::MKDIR, &[p, 0o755]), 0);
    assert_eq!(w.call(pid, nr::MKDIR, &[p, 0o755]), -EEXIST);
    let dfd = w.open(pid, "/tmp", 0o200000);
    let mut names = Vec::new();
    loop {
        let n = w.call(pid, nr::GETDENTS64, &[dfd as u64, buf, 64]);
        assert!(n >= 0, "getdents64: {n}");
        if n == 0 {
            break;
        }
        let raw = w.peek(pid, buf, n as usize);
        names.extend(dirents(&raw));
    }
    names.sort();
    let want: Vec<(String, u8)> =
        [(".", 4), ("..", 4), ("note", 8), ("sub", 4), ("v", 8)].iter().map(|(n, t)| (n.to_string(), *t)).collect();
    assert_eq!(names, want);
    assert_eq!(w.call(pid, nr::GETDENTS64, &[dfd as u64, buf, 8]), 0, "end of directory");
    // cwd-relative paths.
    assert_eq!(w.call(pid, nr::CHDIR, &[p]), 0);
    assert_eq!(w.call(pid, nr::GETCWD, &[buf, 4]), -ERANGE);
    assert_eq!(w.call(pid, nr::GETCWD, &[buf, 64]), 9);
    assert_eq!(w.peek(pid, buf, 9), b"/tmp/sub\0");
    assert!(w.open(pid, "../note", 0) >= 0);
    let up = w.cstr(pid, "../note");
    assert_eq!(w.call(pid, nr::UNLINK, &[up]), 0);
    assert_eq!(w.call(pid, nr::ACCESS, &[up, 0]), -ENOENT);
    assert_eq!(w.call(pid, nr::RMDIR, &[p]), 0);
    // Devices.
    let z = w.open(pid, "/dev/zero", 0);
    w.poke(pid, buf, &[0xff; 16]);
    assert_eq!(w.call(pid, nr::READ, &[z as u64, buf, 16]), 16);
    assert_eq!(w.peek(pid, buf, 16), [0; 16]);
    let null = w.open(pid, "/dev/null", O_RDWR);
    assert_eq!(w.write_str(pid, null, b"gone"), 4);
    assert_eq!(w.call(pid, nr::READ, &[null as u64, buf, 16]), 0);
    let dev = dirents(&{
        let d = w.open(pid, "/dev", 0o200000);
        let n = w.call(pid, nr::GETDENTS64, &[d as u64, buf, 4096]);
        w.peek(pid, buf, n as usize)
    });
    for name in ["null", "zero", "console"] {
        assert!(dev.iter().any(|(n, t)| n == name && *t == 2), "/dev/{name} is a character device");
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
    // The data reached the volume.
    let me = w.me;
    let root = w.l.cfg.vol.unwrap();
    let st = w.h.fs(|v, r| v.stat(r, me, root, "/tmp/v")).unwrap().unwrap();
    assert_eq!(st.size, 5);
}

#[test]
fn capabilities_bound_file_system_authority() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], Rights::READ);
    assert_eq!(w.slurp(pid, "/etc/motd"), b"hello aetherion\n", "reading is allowed");
    assert_eq!(w.open(pid, "/tmp/x", O_CREAT | O_WRONLY), -EACCES);
    assert_eq!(w.open(pid, "/etc/motd", O_RDWR), -EACCES);
    let p = w.cstr(pid, "/tmp/d");
    assert_eq!(w.call(pid, nr::MKDIR, &[p, 0o755]), -EACCES);
    let m = w.cstr(pid, "/etc/motd");
    assert_eq!(w.call(pid, nr::UNLINK, &[m]), -EACCES);
    // The authority is a capability in the process agent's own table.
    let agent = w.l.procs[&pid].agent;
    let vol = w.l.procs[&pid].vol.unwrap();
    assert!(w.h.reg.lookup(agent, vol, Rights::READ).is_ok());
    assert!(w.h.reg.lookup(agent, vol, Rights::WRITE).is_err());
    w.exit(pid, 0);
    w.l.reap(pid);
    // No authority at all: not even exec.
    assert_eq!(w.l.spawn_now(&mut w.h, "/bin/prog", &["prog"], &[], Rights::NONE).unwrap_err(), EACCES);
    w.assert_no_leaks();
}

#[test]
fn pipes_block_wake_and_signal_eof() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fds = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::PIPE2, &[fds, O_CLOEXEC]), 0);
    let raw = w.peek(pid, fds, 8);
    let (r, wr) = (
        i32::from_le_bytes(raw[..4].try_into().unwrap()) as u64,
        i32::from_le_bytes(raw[4..].try_into().unwrap()) as u64,
    );
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert!(child > pid);
    assert_eq!(w.ctx[&child].regs.rax, 0, "fork returns 0 in the child");
    assert_eq!(w.call(child, nr::GETPPID, &[]), i64::from(pid));
    // The parent blocks on the empty pipe; the child's write wakes it.
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.sys(pid, nr::READ, &[r, buf, 100]), Out::Blocked(None));
    assert_eq!(w.write_str(child, wr as i64, b"through the pipe"), 16);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(16));
    assert_eq!(w.peek(pid, buf, 16), b"through the pipe");
    // Non-blocking read on an empty pipe.
    assert_eq!(w.call(pid, nr::FCNTL, &[r, 4, 0o4000]), 0);
    assert_eq!(w.call(pid, nr::READ, &[r, buf, 100]), -EAGAIN);
    assert_eq!(w.call(pid, nr::FCNTL, &[r, 4, 0]), 0);
    assert_eq!(w.call(pid, nr::FCNTL, &[r, 1]), 1, "FD_CLOEXEC from pipe2");
    // EOF once every write end is closed (both processes hold one).
    assert_eq!(w.call(pid, nr::CLOSE, &[wr]), 0);
    assert_eq!(w.sys(pid, nr::READ, &[r, buf, 100]), Out::Blocked(None));
    assert_eq!(w.sys(child, nr::EXIT_GROUP, &[3]), Out::Exit);
    assert!(w.take_woken(pid), "the child's exit closed the last write end");
    assert_eq!(w.resume(pid), Out::Val(0), "EOF");
    // Writing with no reader left: EPIPE.
    let fds2 = w.scratch(pid, 4096);
    w.call(pid, nr::PIPE, &[fds2]);
    let raw = w.peek(pid, fds2, 8);
    let (r2, w2) = (i32::from_le_bytes(raw[..4].try_into().unwrap()), i32::from_le_bytes(raw[4..].try_into().unwrap()));
    w.call(pid, nr::CLOSE, &[r2 as u64]);
    assert_eq!(w.write_str(pid, i64::from(w2), b"x"), -EPIPE);
    // wait4 collects the zombie child and its status.
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::WAIT4, &[u64::MAX, st, 0, 0]), i64::from(child));
    assert_eq!(w.peek(pid, st, 4), (3i32 << 8).to_le_bytes());
    assert_eq!(w.call(pid, nr::WAIT4, &[u64::MAX, st, 0, 0]), -ECHILD);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn wait4_sleeps_until_a_child_exits() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let child = w.call(pid, nr::FORK, &[]) as Id;
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::WAIT4, &[child as u64, st, 1, 0]), 0, "WNOHANG");
    assert_eq!(w.sys(pid, nr::WAIT4, &[child as u64, st, 0, 0]), Out::Blocked(None));
    assert_eq!(w.call(child, nr::KILL, &[child as u64, 0]), 0, "signal 0 checks existence");
    assert_eq!(w.sys(child, nr::KILL, &[child as u64, 15]), Out::Exit, "SIGTERM with no handler kills");
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(i64::from(child)));
    assert_eq!(w.peek(pid, st, 4), 15i32.to_le_bytes(), "WIFSIGNALED, WTERMSIG = 15");
    assert_eq!(w.call(pid, nr::KILL, &[child as u64, 0]), -ESRCH);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

const THREAD_FLAGS: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000 | 0x80000 | 0x100000 | 0x200000;

/// Linux's `FUTEX_OP(op, oparg, cmp, cmparg)`.
const fn futex_op(op: u32, oparg: i32, cmp: u32, cmparg: i32) -> u64 {
    (((op & 0xf) << 28) | ((cmp & 0xf) << 24) | (((oparg as u32) & 0xfff) << 12) | ((cmparg as u32) & 0xfff)) as u64
}

#[test]
fn futex_wake_op_encodings() {
    use crate::syscalls::WakeOp;
    let d = |op, oparg, cmp, cmparg| WakeOp::decode(futex_op(op, oparg, cmp, cmparg) as u32).unwrap();
    // glibc's FUTEX_OP_CLEAR_WAKE_IF_GT_ONE = (4 << 24) | 1.
    assert_eq!(futex_op(0, 0, 4, 1), (4 << 24) | 1);
    let clear = d(0, 0, 4, 1);
    assert_eq!((clear.apply(7), clear.holds(2), clear.holds(1)), (0, true, false));
    // SET, ADD (negative oparg: sign-extended 12 bits), OR, ANDN, XOR.
    assert_eq!(d(0, 0x7ff, 0, 0).apply(1), 0x7ff);
    assert_eq!(d(1, -1, 0, 0).apply(5), 4);
    assert_eq!(d(1, -2048, 0, 0).apply(0), (-2048i32) as u32);
    assert_eq!(d(1, 1, 0, 0).apply(u32::MAX), 0, "ADD wraps");
    assert_eq!(d(2, 0b1010, 0, 0).apply(0b0101), 0b1111);
    assert_eq!(d(3, 0b0110, 0, 0).apply(0b1111), 0b1001);
    assert_eq!(d(4, 0xff, 0, 0).apply(0x0f0), 0x00f);
    // FUTEX_OP_OPARG_SHIFT (op | 8): oparg is a bit number; out of range is
    // masked to 0..=31 as Linux does.
    const SHIFT: u32 = 8;
    const SET: u32 = 0;
    const OR: u32 = 2;
    assert_eq!(d(SHIFT | OR, 5, 0, 0).apply(0), 1 << 5);
    assert_eq!(d(SHIFT | SET, 31, 0, 0).apply(0), 1 << 31);
    assert_eq!(d(SHIFT | SET, 33, 0, 0).apply(0), 1 << 1);
    assert_eq!(d(SHIFT | SET, -1, 0, 0).apply(0), 1 << 31);
    // Comparisons are signed, against a sign-extended cmparg.
    let lt = d(0, 0, 2, -1);
    assert!(lt.holds((-2i32) as u32) && !lt.holds((-1i32) as u32) && !lt.holds(u32::MAX >> 1));
    assert!(d(0, 0, 0, 0).holds(0) && !d(0, 0, 0, 0).holds(1), "EQ");
    assert!(d(0, 0, 1, 0).holds(1) && !d(0, 0, 1, 0).holds(0), "NE");
    assert!(d(0, 0, 3, 5).holds(5) && !d(0, 0, 3, 5).holds(6), "LE");
    assert!(d(0, 0, 4, 5).holds(6) && !d(0, 0, 4, 5).holds(5), "GT");
    assert!(d(0, 0, 5, -2048).holds(0) && d(0, 0, 5, 2047).holds(2047) && !d(0, 0, 5, 2047).holds(2046), "GE");
    // Unknown operations and comparisons.
    assert_eq!(WakeOp::decode(futex_op(5, 0, 0, 0) as u32), Err(ENOSYS));
    assert_eq!(WakeOp::decode(futex_op(7, 0, 0, 0) as u32), Err(ENOSYS));
    assert_eq!(WakeOp::decode(futex_op(0, 0, 6, 0) as u32), Err(ENOSYS));
    assert_eq!(WakeOp::decode(futex_op(0, 0, 15, 0) as u32), Err(ENOSYS));
}

#[test]
fn futex_wake_op_updates_atomically_then_wakes() {
    const WAKE_OP: u64 = 128 | 5;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let mem = w.scratch(pid, 3 * 4096);
    let (word, stack) = (mem, mem + 3 * 4096);
    // The second word is in a fresh anonymous page nobody touched yet: the
    // update faults it in.
    let page = w.call(pid, nr::MMAP, &[0, 4096, 3, 0x22, u64::MAX, 0]) as u64;
    let word2 = page + 64;
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, stack, mem + 8, 0, 0]) as Id;
    let t2 = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, stack - 4096, mem + 8, 0, 0]) as Id;
    w.poke(pid, word, &1u32.to_le_bytes());
    assert_eq!(w.sys(t, nr::FUTEX, &[word, 128, 1, 0]), Out::Blocked(None));
    assert_eq!(w.sys(t2, nr::FUTEX, &[word2, 128, 0, 0]), Out::Blocked(None));
    // *word2 += 5 (old 0 == 0): both woken.
    assert_eq!(w.call(pid, nr::FUTEX, &[word, WAKE_OP, 1, 1, word2, futex_op(1, 5, 0, 0)]), 2);
    assert_eq!(w.peek(pid, word2, 4), 5u32.to_le_bytes());
    assert_eq!((w.resume(t), w.resume(t2)), (Out::Val(0), Out::Val(0)));
    // Old 5 fails "== 0": only the first word's waiter is woken; the
    // store happens regardless.
    assert_eq!(w.sys(t, nr::FUTEX, &[word, 128, 1, 0]), Out::Blocked(None));
    assert_eq!(w.call(t2, nr::FUTEX, &[word2, 128, 7, 0]), -EAGAIN);
    assert_eq!(w.sys(t2, nr::FUTEX, &[word2, 128, 5, 0]), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::FUTEX, &[word, WAKE_OP, 1, 1, word2, futex_op(0, 9, 0, 0)]), 1);
    assert_eq!(w.peek(pid, word2, 4), 9u32.to_le_bytes());
    assert_eq!(w.resume(t), Out::Val(0));
    assert_eq!(w.resume(t2), Out::Blocked(None), "still asleep");
    // nr_wake2 = 0 wakes nobody on the second word even if the test holds.
    assert_eq!(w.call(pid, nr::FUTEX, &[word, WAKE_OP, 1, 0, word2, futex_op(0, 9, 0, 9)]), 0);
    // OR with a passing comparison wakes the second word's waiter.
    assert_eq!(w.call(pid, nr::FUTEX, &[word, WAKE_OP, 1, 1, word2, futex_op(2, 0x100, 5, 9)]), 1, "9 >= 9");
    assert_eq!(w.peek(pid, word2, 4), 0x109u32.to_le_bytes());
    assert_eq!(w.resume(t2), Out::Val(0));
    // A word other CPUs never stop storing to: EAGAIN, nothing woken.
    for s in &w.h.spaces {
        s.0.borrow_mut().contended = true;
    }
    assert_eq!(w.call(pid, nr::FUTEX, &[word, WAKE_OP, 1, 1, word2, futex_op(4, 1, 0, 0)]), -EAGAIN);
    assert_eq!(w.peek(pid, word2, 4), 0x109u32.to_le_bytes());
    for s in &w.h.spaces {
        s.0.borrow_mut().contended = false;
    }
    // A word in a MAP_SHARED memfd is updated through the shared memory's
    // atomic words; the other half of its 64-bit word is kept.
    let name = w.cstr(pid, "futex");
    let m = w.call(pid, nr::MEMFD_CREATE, &[name, 0]) as u64;
    assert_eq!(w.call(pid, nr::FTRUNCATE, &[m, 4096]), 0);
    let sh = w.call(pid, nr::MMAP, &[0, 4096, 3, 1, m, 0]) as u64;
    let io = w.scratch(pid, 4096);
    w.poke(pid, io, &[0xaabb_ccddu32.to_le_bytes(), 0x10u32.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::PWRITE64, &[m, io, 8, 0]), 8);
    assert_eq!(w.call(pid, nr::FUTEX, &[sh + 4, WAKE_OP, 1, 1, sh + 4, futex_op(2, 1, 0, 0x10)]), 0, "no waiters");
    assert_eq!(w.call(pid, nr::PREAD64, &[m, io, 8, 0]), 8);
    assert_eq!(w.peek(pid, io, 8), [0xaabb_ccddu32.to_le_bytes(), 0x11u32.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::MUNMAP, &[sh, 4096]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[m]), 0);
    // Refusals change nothing and wake nobody.
    assert_eq!(w.sys(t, nr::FUTEX, &[word, 128, 1, 0]), Out::Blocked(None));
    let before = w.peek(pid, word2, 4);
    assert_eq!(w.call(pid, nr::FUTEX, &[word, WAKE_OP, 1, 1, word2 + 2, futex_op(0, 1, 0, 0)]), -EINVAL);
    assert_eq!(w.call(pid, nr::FUTEX, &[word, WAKE_OP, 1, 1, word2, futex_op(6, 1, 0, 0)]), -ENOSYS);
    assert_eq!(w.call(pid, nr::FUTEX, &[word, WAKE_OP, 1, 1, word2, futex_op(0, 1, 9, 0)]), -ENOSYS);
    assert_eq!(w.call(pid, nr::MPROTECT, &[page, 4096, 1]), 0);
    assert_eq!(w.call(pid, nr::FUTEX, &[word, WAKE_OP, 1, 1, word2, futex_op(0, 1, 0, 0)]), -EFAULT, "read-only");
    assert_eq!(w.call(pid, nr::FUTEX, &[word, WAKE_OP, 1, 1, 0x1000, futex_op(0, 1, 0, 0)]), -EFAULT, "unmapped");
    assert_eq!(w.peek(pid, word2, 4), before);
    assert_eq!(w.resume(t), Out::Blocked(None), "nobody was woken");
    assert_eq!(w.call(pid, nr::FUTEX, &[word, 128 | 1, 1]), 1);
    assert_eq!(w.resume(t), Out::Val(0));
    assert_eq!(w.sys(t, nr::EXIT, &[0]), Out::Exit);
    assert_eq!(w.sys(t2, nr::EXIT, &[0]), Out::Exit);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn threads_futexes_and_clear_child_tid() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let mem = w.scratch(pid, 3 * 4096);
    let (word, ptid, ctid, stack) = (mem, mem + 8, mem + 16, mem + 3 * 4096);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS, stack, ptid, ctid, 0x7000_1000]) as Id;
    assert!(t > pid);
    assert_eq!(w.peek(pid, ptid, 4), (t as u32).to_le_bytes(), "CLONE_PARENT_SETTID");
    let tc = w.ctx[&t].clone();
    assert_eq!((tc.regs.rax, tc.regs.rsp, tc.fs_base), (0, stack, 0x7000_1000));
    assert_eq!(w.call(t, nr::GETPID, &[]), i64::from(pid));
    assert_eq!(w.call(t, nr::GETTID, &[]), i64::from(t));
    w.poke(pid, ctid, &(t as u32).to_le_bytes());
    // FUTEX_WAIT: wrong value -> EAGAIN, right value -> sleep until woken.
    w.poke(pid, word, &5u32.to_le_bytes());
    assert_eq!(w.call(t, nr::FUTEX, &[word, 128, 4, 0]), -EAGAIN);
    assert_eq!(w.sys(t, nr::FUTEX, &[word, 128, 5, 0]), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::FUTEX, &[word, 128 | 1, 0]), 0, "wake zero waiters");
    assert!(!w.take_woken(t));
    assert_eq!(w.resume(t), Out::Blocked(None), "a spurious wakeup goes back to sleep");
    assert_eq!(w.call(pid, nr::FUTEX, &[word, 128 | 1, 1]), 1);
    assert!(w.take_woken(t));
    assert_eq!(w.resume(t), Out::Val(0));
    // Bitsets: a wake for other bits leaves the waiter asleep.
    assert_eq!(w.sys(t, nr::FUTEX, &[word, 128 | 9, 5, 0, 0, 0b01]), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::FUTEX, &[word, 128 | 10, 1, 0, 0, 0b10]), 0);
    assert_eq!(w.call(pid, nr::FUTEX, &[word, 128 | 10, 1, 0, 0, 0b11]), 1);
    assert_eq!(w.resume(t), Out::Val(0));
    // Timeouts.
    let ts = w.scratch(pid, 4096);
    w.poke(pid, ts, &[0u64.to_le_bytes(), 2_000_000u64.to_le_bytes()].concat());
    let Out::Blocked(Some(deadline)) = w.sys(t, nr::FUTEX, &[word, 128, 5, ts]) else { panic!("no deadline") };
    assert_eq!(deadline, w.h.now + 2_000_000);
    w.h.now = deadline;
    assert_eq!(w.resume(t), Out::Val(-ETIMEDOUT));
    assert!(w.l.futexes.is_empty(), "the timed-out waiter left the queue");
    // Requeue: one woken, the other moved to the second word.
    let word2 = mem + 32;
    let t2 = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, stack - 4096, ptid, 0, 0]) as Id;
    assert_eq!(w.sys(t, nr::FUTEX, &[word, 128, 5, 0]), Out::Blocked(None));
    assert_eq!(w.sys(t2, nr::FUTEX, &[word, 128, 5, 0]), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::FUTEX, &[word, 128 | 4, 1, 1, word2, 5]), 2);
    assert_eq!(w.resume(t), Out::Val(0));
    assert_eq!(w.resume(t2), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::FUTEX, &[word2, 128 | 1, 1]), 1);
    assert_eq!(w.resume(t2), Out::Val(0));
    assert_eq!(w.sys(t2, nr::EXIT, &[0]), Out::Exit);
    // Joining: wait on the child-tid word, which the exiting thread clears.
    assert_eq!(w.sys(pid, nr::FUTEX, &[ctid, 0, t as u64, 0]), Out::Blocked(None));
    assert_eq!(w.sys(t, nr::EXIT, &[0]), Out::Exit);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(0));
    assert_eq!(w.peek(pid, ctid, 4), [0; 4], "CLONE_CHILD_CLEARTID");
    assert_eq!(w.l.procs[&pid].threads.len(), 1);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn exit_group_takes_every_thread() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let mem = w.scratch(pid, 2 * 4096);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS, mem + 4096, mem, mem + 8, 0]) as Id;
    let fds = w.scratch(pid, 4096);
    w.call(pid, nr::PIPE, &[fds]);
    let r = u64::from(u32::from_le_bytes(w.peek(pid, fds, 4).try_into().unwrap()));
    assert_eq!(w.sys(t, nr::READ, &[r, mem, 1]), Out::Blocked(None));
    assert_eq!(w.sys(pid, nr::EXIT_GROUP, &[9]), Out::Exit);
    assert!(w.take_woken(t), "the blocked thread is woken to die");
    assert_eq!(w.resume(t), Out::Exit);
    assert_eq!(w.l.reap(pid), Some(ExitStatus::Code(9)));
    w.assert_no_leaks();
}

#[test]
fn vfork_execve_and_close_on_exec() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let keep = w.open(pid, "/etc/motd", 0);
    let shut = w.open(pid, "/etc/motd", O_CLOEXEC);
    assert_eq!((keep, shut), (3, 4));
    let Out::Blocked(None) = w.sys(pid, nr::VFORK, &[]) else { panic!("vfork must block the parent") };
    let child = *w.ctx.keys().max().unwrap();
    assert_ne!(child, pid);
    assert_eq!(w.resume(pid), Out::Blocked(None), "still waiting for exec");
    // Failed execs leave the child running in the shared image.
    let path = w.cstr(child, "/bin/rwx");
    assert_eq!(w.call(child, nr::EXECVE, &[path, 0, 0]), -EACCES, "RWX segment refused");
    let path = w.cstr(child, "/bin/junk");
    assert_eq!(w.call(child, nr::EXECVE, &[path, 0, 0]), -ENOEXEC);
    let path = w.cstr(child, "/bin/none");
    assert_eq!(w.call(child, nr::EXECVE, &[path, 0, 0]), -ENOENT);
    assert!(!w.take_woken(pid));
    // A script runs through its interpreter.
    let path = w.cstr(child, "/bin/script");
    let (a0, a1) = (w.cstr(child, "script"), w.cstr(child, "arg"));
    let argv = w.scratch(child, 4096);
    w.poke(child, argv, &[a0.to_le_bytes(), a1.to_le_bytes(), [0; 8]].concat());
    let env = w.scratch(child, 4096);
    w.poke(child, env, &[0; 8]);
    let mem_before = w.l.procs[&child].mm;
    assert_eq!(w.sys(child, nr::EXECVE, &[path, argv, env]), Out::Val(w.ctx[&child].regs.rax as i64));
    assert_ne!(w.l.procs[&child].mm, mem_before, "a fresh address space");
    assert_eq!(w.ctx[&child].regs.rip, ENTRY);
    assert!(w.take_woken(pid), "exec releases the vfork parent");
    assert_eq!(w.resume(pid), Out::Val(i64::from(child)));
    assert_eq!(w.slurp(child, "/proc/self/cmdline"), b"/bin/prog\0-a\0/bin/script\0arg\0");
    assert_eq!(w.slurp(child, "/proc/self/comm"), b"prog\n");
    assert_eq!(w.call(child, nr::FCNTL, &[shut as u64, 1]), -EBADF, "O_CLOEXEC closed it");
    assert_eq!(w.call(child, nr::FCNTL, &[keep as u64, 1]), 0, "inherited");
    assert_eq!(w.call(pid, nr::FCNTL, &[shut as u64, 1]), 1, "the parent keeps its own");
    assert_eq!(w.l.stats().execs, 1);
    assert_eq!(w.sys(child, nr::EXIT_GROUP, &[7]), Out::Exit);
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::WAIT4, &[child as u64, st, 0, 0]), i64::from(child));
    assert_eq!(w.peek(pid, st, 4), (7i32 << 8).to_le_bytes());
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn epoll_and_poll_report_readiness() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fds = w.scratch(pid, 4096);
    w.call(pid, nr::PIPE2, &[fds, 0]);
    let raw = w.peek(pid, fds, 8);
    let (r, wr) = (
        u32::from_le_bytes(raw[..4].try_into().unwrap()) as u64,
        u32::from_le_bytes(raw[4..].try_into().unwrap()) as u64,
    );
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[O_CLOEXEC]) as u64;
    assert_eq!(w.call(pid, nr::EPOLL_CREATE1, &[1]), -EINVAL);
    let ev = w.scratch(pid, 4096);
    w.poke(pid, ev, &[1u32.to_le_bytes().as_slice(), &42u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 1, r, ev]), 0);
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 1, r, ev]), -EEXIST);
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 1, ep, ev]), -EINVAL);
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 3, 99, ev]), -EBADF);
    let out = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::EPOLL_WAIT, &[ep, out, 8, 0]), 0, "nothing ready, no timeout");
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.sys(pid, nr::EPOLL_WAIT, &[ep, out, 8, u64::MAX]), Out::Blocked(None));
    assert_eq!(w.write_str(child, wr as i64, b"ping"), 4);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(1));
    let e = w.peek(pid, out, 12);
    assert_eq!(u32::from_le_bytes(e[..4].try_into().unwrap()), 1, "EPOLLIN");
    assert_eq!(u64::from_le_bytes(e[4..].try_into().unwrap()), 42, "user data, packed layout");
    // poll sees the same; POLLOUT on the write end.
    let pfd = w.scratch(pid, 4096);
    let mut b = Vec::new();
    for fd in [r as i32, wr as i32, 99] {
        b.extend(fd.to_le_bytes());
        b.extend(5u16.to_le_bytes()); // POLLIN | POLLOUT
        b.extend(0u16.to_le_bytes());
    }
    w.poke(pid, pfd, &b);
    assert_eq!(w.call(pid, nr::POLL, &[pfd, 3, 0]), 3);
    let res = w.peek(pid, pfd, 24);
    assert_eq!(u16::from_le_bytes([res[6], res[7]]), 1, "read end readable");
    assert_eq!(u16::from_le_bytes([res[14], res[15]]), 4, "write end writable");
    assert_eq!(u16::from_le_bytes([res[22], res[23]]), 0x20, "POLLNVAL");
    // A poll with a timeout sleeps until the deadline.
    let buf = w.scratch(pid, 4096);
    w.call(pid, nr::READ, &[r, buf, 4]);
    w.poke(pid, pfd, &b[..8]);
    let Out::Blocked(Some(d)) = w.sys(pid, nr::POLL, &[pfd, 1, 10]) else { panic!("poll must sleep") };
    assert_eq!(d, w.h.now + 10_000_000);
    w.h.now = d;
    assert_eq!(w.resume(pid), Out::Val(0));
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 2, r, 0]), 0);
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 2, r, 0]), -ENOENT);
    w.sys(child, nr::EXIT_GROUP, &[0]);
    w.call(pid, nr::WAIT4, &[u64::MAX, 0, 0, 0]);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn proc_sys_and_identity() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog", "x"], rw());
    let stat = String::from_utf8(w.slurp(pid, "/proc/self/stat")).unwrap();
    assert!(stat.starts_with(&format!("{pid} (prog) R 0 ")), "{stat}");
    let status = String::from_utf8(w.slurp(pid, &format!("/proc/{pid}/status"))).unwrap();
    assert!(status.contains("Name:\tprog") && status.contains("Threads:\t1"), "{status}");
    assert!(String::from_utf8(w.slurp(pid, "/proc/meminfo")).unwrap().starts_with("MemTotal:"));
    assert!(String::from_utf8(w.slurp(pid, "/proc/cpuinfo")).unwrap().contains("processor\t: 3"));
    assert_eq!(w.slurp(pid, "/sys/devices/system/cpu/online"), b"0-3\n");
    let buf = w.scratch(pid, 4096);
    let p = w.cstr(pid, "/proc/self/exe");
    assert_eq!(w.call(pid, nr::READLINK, &[p, buf, 100]), 9);
    assert_eq!(w.peek(pid, buf, 9), b"/bin/prog");
    let p = w.cstr(pid, "/proc/self/fd/1");
    let n = w.call(pid, nr::READLINK, &[p, buf, 100]);
    assert_eq!(w.peek(pid, buf, n as usize), b"/dev/console");
    let p = w.cstr(pid, "/proc/self/cmdline");
    assert_eq!(w.call(pid, nr::OPENAT, &[(-100i64) as u64, p, O_WRONLY, 0]), -EACCES, "procfs is read-only");
    let d = w.open(pid, "/proc", 0o200000);
    let n = w.call(pid, nr::GETDENTS64, &[d as u64, buf, 4096]);
    let names = dirents(&w.peek(pid, buf, n as usize));
    assert!(names.iter().any(|(n, _)| *n == pid.to_string()), "{names:?}");
    assert!(names.iter().any(|(n, _)| n == "self"));
    assert_eq!(w.call(pid, nr::UNAME, &[buf]), 0);
    let u = w.peek(pid, buf, 390);
    assert_eq!(&u[..6], b"Linux\0");
    assert_eq!(&u[130..137], b"6.6.0-a");
    assert_eq!(&u[260..267], b"x86_64\0");
    assert_eq!(w.call(pid, nr::SCHED_GETAFFINITY, &[0, 128, buf]), 8);
    assert_eq!(w.u64_at(pid, buf), 0b1111);
    assert_eq!(w.call(pid, nr::CLOCK_GETTIME, &[1, buf]), 0);
    assert_eq!(w.u64_at(pid, buf + 8), w.h.now % 1_000_000_000);
    assert_eq!(w.call(pid, nr::CLOCK_GETTIME, &[99, buf]), -EINVAL);
    assert_eq!(w.call(pid, nr::GETRANDOM, &[buf, 32, 0]), 32);
    assert_eq!(w.sys(pid, nr::SCHED_YIELD, &[]), Out::Yield);
    let ts = w.scratch(pid, 4096);
    w.poke(pid, ts, &[0u64.to_le_bytes(), 500u64.to_le_bytes()].concat());
    let Out::Blocked(Some(d)) = w.sys(pid, nr::NANOSLEEP, &[ts, 0]) else { panic!("nanosleep must sleep") };
    assert_eq!(w.resume(pid), Out::Blocked(Some(d)), "an early wakeup keeps the deadline");
    w.h.now = d;
    assert_eq!(w.resume(pid), Out::Val(0));
    let name = w.cstr(pid, "worker");
    assert_eq!(w.call(pid, nr::PRCTL, &[15, name]), 0);
    assert_eq!(w.slurp(pid, "/proc/self/comm"), b"worker\n");
    assert_eq!(w.call(pid, nr::SET_TID_ADDRESS, &[0]), i64::from(pid));
    w.exit(pid, 0);
    let info = w.l.processes();
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].exit, Some(ExitStatus::Code(0)));
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn mmap_of_a_file_is_a_private_copy() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/etc/motd", 0) as u64;
    let a = w.call(pid, nr::MMAP, &[0, 8192, 1, 2, fd, 0]) as u64;
    assert_eq!(w.peek(pid, a, 16), b"hello aetherion\n");
    assert_eq!(w.peek(pid, a + 16, 8), [0; 8], "zero past end of file");
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, 3, 1, fd, 0]), -EACCES, "shared writable needs a writable descriptor");
    // r-x private file mappings are allowed (code loaded by hand), rwx never.
    let x = w.call(pid, nr::MMAP, &[0, 4096, 5, 2, fd, 0]);
    assert!(x > 0, "{x}");
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, 7, 2, fd, 0]), -EACCES);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn many_processes_leave_nothing_behind() {
    let mut w = world();
    for round in 0..3 {
        let pid = w.start("/bin/prog", &["prog"], rw());
        let mem = w.scratch(pid, 4 * 4096);
        let fd = w.open(pid, &format!("/tmp/r{round}"), O_CREAT | O_RDWR);
        assert_eq!(w.write_str(pid, fd, b"data"), 4);
        let fds = w.scratch(pid, 4096);
        w.call(pid, nr::PIPE2, &[fds, 0]);
        let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]);
        assert!(ep > 0);
        let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS, mem + 4 * 4096, mem, mem + 8, 0]) as Id;
        let c = w.call(pid, nr::FORK, &[]) as Id;
        let gc = w.call(c, nr::FORK, &[]) as Id;
        // Parent dies first; children are orphaned and reaped as they exit.
        assert_eq!(w.sys(t, nr::FUTEX, &[mem + 16, 0, 0, 0]), Out::Blocked(None));
        assert_eq!(w.sys(pid, nr::EXIT_GROUP, &[round]), Out::Exit);
        assert_eq!(w.resume(t), Out::Exit);
        assert_eq!(w.l.reap(pid), Some(ExitStatus::Code(round as i32)));
        assert_eq!(w.sys(c, nr::EXIT_GROUP, &[0]), Out::Exit);
        assert_eq!(w.sys(gc, nr::EXIT_GROUP, &[0]), Out::Exit);
        assert!(w.l.processes().is_empty(), "{:?}", w.l.processes());
        w.assert_no_leaks();
    }
    assert_eq!(w.l.stats().processes, 9);
    assert_eq!(w.l.stats().threads, 12);
}

// ---- lock split: jobs, replay, address-space checkout, deferred teardown ----

#[test]
fn volume_io_runs_as_jobs_outside_the_lock() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let jobs0 = w.jobs;
    let fd = w.open(pid, "/etc/motd", 0);
    assert!(w.jobs > jobs0, "open is a job");
    // A read is a job; until it is run nothing about the file changed.
    let buf = w.scratch(pid, 4096);
    let job = w.begin(pid, nr::READ, &[fd as u64, buf, 5]);
    assert_eq!(job.kind(), "fs");
    let id = w.l.fd(pid, fd as i32).unwrap();
    assert_eq!(w.l.files[&id].off, 0, "no offset moved before the job ran");
    assert_eq!(w.finish(pid, job), Out::Val(5));
    assert_eq!(w.peek(pid, buf, 5), b"hello");
    assert_eq!(w.l.files[&id].off, 5);
    // readv: one job for all the buffers, scattered in order.
    let iov = w.scratch(pid, 4096);
    let (b1, b2) = (buf + 100, buf + 200);
    w.poke(pid, iov, &[b1.to_le_bytes(), 2u64.to_le_bytes(), b2.to_le_bytes(), 3u64.to_le_bytes()].concat());
    let before = w.jobs;
    assert_eq!(w.call(pid, nr::READV, &[fd as u64, iov, 2]), 5);
    assert_eq!(w.jobs, before + 1, "readv is a single volume job");
    assert_eq!((w.peek(pid, b1, 2), w.peek(pid, b2, 3)), (b" a".to_vec(), b"eth".to_vec()));
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn a_diverging_replay_releases_stale_results() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let stk = w.scratch(pid, 8192);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, stk + 8192, stk, 0, 0]) as Id;
    let fd = w.open(pid, "/etc/motd", 0);
    let buf = w.scratch(pid, 4096);
    let job = w.begin(pid, nr::READ, &[fd as u64, buf, 64]);
    // While the read runs unlocked, a sibling closes the descriptor: the
    // replay sees EBADF and nothing is left behind.
    assert_eq!(w.call(t, nr::CLOSE, &[fd as u64]), 0);
    assert_eq!(w.finish(pid, job), Out::Val(-EBADF));
    // An open whose result goes unused: the replay finds the cwd changed
    // to a directory the relative path does not exist in; the opened
    // capability is released, not leaked.
    let path = w.cstr(pid, "motd");
    let etc = w.cstr(pid, "/etc");
    assert_eq!(w.call(pid, nr::CHDIR, &[etc]), 0);
    let root = w.cstr(pid, "/");
    let job = w.begin(pid, nr::OPEN, &[path, 0]);
    assert_eq!(w.call(t, nr::CHDIR, &[root]), 0);
    let r = w.finish(pid, job);
    assert_eq!(r, Out::Val(-ENOENT), "replayed against the new cwd");
    w.exit(pid, 0);
    assert_eq!(w.resume(t), Out::Exit, "the sibling dies at its next entry");
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn fork_checks_the_parent_space_out_and_siblings_wait() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let mem = w.scratch(pid, 3 * 4096);
    w.poke(pid, mem, b"before fork");
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 3 * 4096, mem + 64, 0, 0]) as Id;
    let job = w.begin(pid, nr::FORK, &[]);
    assert_eq!(job.kind(), "fork");
    // The parent's space is out: a sibling's call and page fault wait
    // instead of touching it.
    assert_eq!(w.sys(t, nr::GETPID, &[]), Out::Blocked(None));
    let mut ctx = w.ctx[&t].clone();
    assert_eq!(w.fault_on(t, &mut ctx, 14, 0x6, mem + 0x10_0000), Step::Wait { deadline: None });
    let child = match w.finish(pid, job) {
        Out::Val(c) => c as Id,
        other => panic!("fork: {other:?}"),
    };
    assert!(w.take_woken(t), "checking the space in wakes the waiters");
    assert_eq!(w.resume(t), Out::Val(i64::from(pid)), "the sibling's call runs once the space is back");
    assert_eq!(w.peek(child, mem, 11), b"before fork", "the child got a copy");
    w.exit(child, 0);
    w.exit(pid, 0);
    assert_eq!(w.resume(t), Out::Exit);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn closing_a_written_file_commits_after_the_lock() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/tmp/later", O_CREAT | O_WRONLY);
    assert_eq!(w.write_str(pid, fd, b"durable"), 7);
    // Run the close by hand: the commit is queued, not done under the lock.
    let c = w.ctx.get_mut(&pid).unwrap();
    c.regs.rax = nr::CLOSE;
    c.regs.rdi = fd as u64;
    let mut c = w.ctx.remove(&pid).unwrap();
    assert!(matches!(w.l.syscall(&mut w.h, pid, &mut c), Dispatch::Step(Step::Resume)));
    w.ctx.insert(pid, c);
    let deferred = w.l.take_deferred();
    assert!(!deferred.is_empty(), "the commit and capability release are deferred");
    deferred.run(&mut w.h);
    assert_eq!(w.slurp(pid, "/tmp/later"), b"durable");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

// ---- DRM/KMS ----------------------------------------------------------------

/// `_IOWR('d', n, size)`.
fn iowr(n: u32, size: usize) -> u64 {
    u64::from(0xc000_0000 | (size as u32) << 16 | 0x64 << 8 | n)
}

fn p32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn p64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn g32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn g64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn g16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
// ioctl numbers ('d', low byte).
const DRM_VERSION: u32 = 0x00;
const DRM_GET_CAP: u32 = 0x0c;
const DRM_SET_MASTER: u32 = 0x1e;
const DRM_GETRESOURCES: u32 = 0xa0;
const DRM_GETCRTC: u32 = 0xa1;
const DRM_SETCRTC: u32 = 0xa2;
const DRM_GETCONNECTOR: u32 = 0xa7;
const DRM_ADDFB: u32 = 0xae;
const DRM_RMFB: u32 = 0xaf;
const DRM_DIRTYFB: u32 = 0xb1;
const DRM_CREATE_DUMB: u32 = 0xb2;
const DRM_MAP_DUMB: u32 = 0xb3;
const DRM_DESTROY_DUMB: u32 = 0xb4;

/// The test pattern: a function of the position only.
fn pattern(x: u32, y: u32) -> u32 {
    0x00ff_0000 & (x * 4) << 16 | 0xff00 & (y * 5) << 8 | ((x ^ y) & 0xff)
}

/// What one display's KMS objects are called.
struct Pipe {
    crtc: u32,
    connector: u32,
    encoder: u32,
    mode: Vec<u8>,
}

/// A dumb buffer.
struct Dumb {
    handle: u32,
    pitch: u32,
    size: u64,
}

impl World {
    /// An ioctl with `arg` copied in and out: (result, structure after).
    fn ioctl(&mut self, tid: Id, fd: i64, n: u32, arg: &[u8]) -> (i64, Vec<u8>) {
        let a = self.scratch(tid, 4096);
        self.poke(tid, a, arg);
        let r = self.call(tid, nr::IOCTL, &[fd as u64, iowr(n, arg.len()), a]);
        let out = self.peek(tid, a, arg.len());
        self.call(tid, nr::MUNMAP, &[a, 4096]);
        (r, out)
    }

    /// GETRESOURCES (both calls) + GETCONNECTOR (both calls).
    fn pipe(&mut self, tid: Id, fd: i64) -> Pipe {
        let (r, res) = self.ioctl(tid, fd, DRM_GETRESOURCES, &[0; 64]);
        assert_eq!(r, 0);
        assert_eq!((g32(&res, 36), g32(&res, 40), g32(&res, 44)), (1, 1, 1), "crtcs, connectors, encoders");
        assert_eq!((g32(&res, 52), g32(&res, 60)), (4096, 4096), "max width / height");
        let ids = self.scratch(tid, 4096);
        let mut q = [0u8; 64];
        for i in 1..4 {
            p64(&mut q, 8 * i, ids + 4 * (i as u64 - 1));
            p32(&mut q, 32 + 4 * i, 1);
        }
        assert_eq!(self.ioctl(tid, fd, DRM_GETRESOURCES, &q).0, 0);
        let idb = self.peek(tid, ids, 12);
        let (crtc, connector, encoder) = (g32(&idb, 0), g32(&idb, 4), g32(&idb, 8));
        let mut q = [0u8; 80];
        p32(&mut q, 48, connector);
        let (r, c) = self.ioctl(tid, fd, DRM_GETCONNECTOR, &q);
        assert_eq!(r, 0);
        assert_eq!(g32(&c, 60), 1, "connected");
        assert_eq!(g32(&c, 44), encoder, "current encoder");
        let modes = g32(&c, 32);
        assert!(modes >= 1);
        p64(&mut q, 8, ids);
        p32(&mut q, 32, modes);
        assert_eq!(self.ioctl(tid, fd, DRM_GETCONNECTOR, &q).0, 0);
        let mode = self.peek(tid, ids, 68);
        self.call(tid, nr::MUNMAP, &[ids, 4096]);
        Pipe { crtc, connector, encoder, mode }
    }

    fn create_dumb(&mut self, tid: Id, fd: i64, width: u32, height: u32) -> Result<Dumb, i64> {
        let mut q = [0u8; 32];
        p32(&mut q, 0, height);
        p32(&mut q, 4, width);
        p32(&mut q, 8, 32);
        let (r, d) = self.ioctl(tid, fd, DRM_CREATE_DUMB, &q);
        if r != 0 {
            return Err(r);
        }
        Ok(Dumb { handle: g32(&d, 16), pitch: g32(&d, 20), size: g64(&d, 24) })
    }

    fn map_dumb(&mut self, tid: Id, fd: i64, handle: u32) -> u64 {
        let mut q = [0u8; 16];
        p32(&mut q, 0, handle);
        let (r, d) = self.ioctl(tid, fd, DRM_MAP_DUMB, &q);
        assert_eq!(r, 0, "MAP_DUMB");
        g64(&d, 8)
    }

    fn add_fb(&mut self, tid: Id, fd: i64, d: &Dumb, width: u32, height: u32) -> u32 {
        let mut q = [0u8; 28];
        for (i, v) in [width, height, d.pitch, 32, 24, d.handle].into_iter().enumerate() {
            p32(&mut q, 4 + 4 * i, v);
        }
        let (r, out) = self.ioctl(tid, fd, DRM_ADDFB, &q);
        assert_eq!(r, 0, "ADDFB");
        g32(&out, 0)
    }

    /// SETCRTC: show `fb` on the pipe with its mode, or (`None`) turn it off.
    fn set_crtc(&mut self, tid: Id, fd: i64, p: &Pipe, fb: Option<u32>) -> i64 {
        let conns = self.scratch(tid, 4096);
        self.poke(tid, conns, &p.connector.to_le_bytes());
        let mut q = [0u8; 104];
        p32(&mut q, 12, p.crtc);
        if let Some(fb) = fb {
            p64(&mut q, 0, conns);
            p32(&mut q, 8, 1);
            p32(&mut q, 16, fb);
            p32(&mut q, 32, 1);
            q[36..].copy_from_slice(&p.mode);
        }
        let r = self.ioctl(tid, fd, DRM_SETCRTC, &q).0;
        self.call(tid, nr::MUNMAP, &[conns, 4096]);
        r
    }

    /// The memory behind the device mapping at `va` in some space.
    fn device_memory(&self, va: u64) -> Vec<(SoftMemory, bool)> {
        self.h.spaces.iter().filter_map(|s| s.shared_at(va)).collect()
    }

    fn kms(&self) -> &Kms<SoftGpu> {
        self.h.kms.as_ref().unwrap()
    }
}

#[test]
fn drm_dumb_buffer_reaches_the_scanout() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let (wd, ht) = SCREEN;
    let fd = w.open(pid, "/dev/dri/card0", O_RDWR | O_CLOEXEC);
    assert!(fd >= 0, "open card0: {fd}");
    let link = w.cstr(pid, &std::format!("/proc/self/fd/{fd}"));
    let buf = w.scratch(pid, 4096);
    let n = w.call(pid, nr::READLINK, &[link, buf, 64]);
    assert_eq!(w.peek(pid, buf, n as usize), b"/dev/dri/card0");

    // Identity and capabilities.
    let mut v = [0u8; 64];
    p64(&mut v, 16, 32);
    p64(&mut v, 24, buf);
    let (r, v) = w.ioctl(pid, fd, DRM_VERSION, &v);
    assert_eq!(r, 0);
    assert_eq!(g64(&v, 16), 8, "name length");
    assert_eq!(w.peek(pid, buf, 8), b"soft_gpu");
    let mut c = [0u8; 16];
    p64(&mut c, 0, 1);
    let (r, c) = w.ioctl(pid, fd, DRM_GET_CAP, &c);
    assert_eq!((r, g64(&c, 8)), (0, 1), "DRM_CAP_DUMB_BUFFER");

    // Modes.
    let pipe = w.pipe(pid, fd);
    assert_eq!((g16(&pipe.mode, 4), g16(&pipe.mode, 14)), (wd as u16, ht as u16), "preferred mode = display size");
    assert_ne!(pipe.encoder, 0);

    // A dumb buffer, mapped rw- shared, never executable.
    let d = w.create_dumb(pid, fd, wd, ht).unwrap();
    assert_eq!(d.pitch, wd * 4);
    assert_eq!(d.size, u64::from(wd * ht * 4).next_multiple_of(4096));
    let off = w.map_dumb(pid, fd, d.handle);
    assert_eq!(w.call(pid, nr::MMAP, &[0, d.size, 7, MAP_SHARED, fd as u64, off]), -EACCES, "W+X");
    assert_eq!(w.call(pid, nr::MMAP, &[0, d.size, 5, MAP_SHARED, fd as u64, off]), -EACCES, "R+X");
    assert_eq!(w.call(pid, nr::MMAP, &[0, d.size, 3, MAP_PRIVATE, fd as u64, off]), -EINVAL, "private");
    assert!(w.call(pid, nr::MMAP, &[0, d.size + 4096, 3, MAP_SHARED, fd as u64, off]) < 0, "beyond the buffer");
    assert!(w.call(pid, nr::MMAP, &[0, d.size, 3, MAP_SHARED, fd as u64, off + 4096 * 1024]) < 0, "no such offset");
    let spot = w.scratch(pid, d.size);
    assert_eq!(
        w.call(pid, nr::MMAP, &[spot, 4096, 3, MAP_SHARED | 0x10, fd as u64, off]),
        -EINVAL,
        "a fixed partial mapping would replace pages past its length"
    );
    w.call(pid, nr::MUNMAP, &[spot, d.size]);
    let addr = w.call(pid, nr::MMAP, &[0, d.size, 3, MAP_SHARED, fd as u64, off]);
    assert!(addr > 0, "mmap: {addr}");
    let addr = addr as u64;
    let maps = String::from_utf8(w.slurp(pid, "/proc/self/maps")).unwrap();
    let line = maps.lines().find(|l| l.contains("/dev/dri/card0")).unwrap_or_else(|| panic!("{maps}"));
    assert!(line.contains(" rw-s "), "{line}");
    assert_eq!(w.call(pid, nr::MPROTECT, &[addr, 4096, 5]), -EACCES, "never executable");
    let mapped = w.device_memory(addr);
    assert_eq!(mapped.len(), 1);
    let (mem, writable) = mapped.into_iter().next().unwrap();
    assert!(writable);

    // Ring 3 draws (stores straight into the shared pages).
    for y in 0..ht {
        for x in 0..wd {
            assert!(seraph_gpu::soft::write_pixel(
                core::slice::from_ref(&mem),
                u64::from(y * d.pitch + x * 4),
                pattern(x, y)
            ));
        }
    }

    // Framebuffer, mode set, flush.
    let fb = w.add_fb(pid, fd, &d, wd, ht);
    assert_eq!(w.set_crtc(pid, fd, &pipe, Some(fb)), 0);
    let mut q = [0u8; 104];
    p32(&mut q, 12, pipe.crtc);
    let (r, crtc) = w.ioctl(pid, fd, DRM_GETCRTC, &q);
    assert_eq!((r, g32(&crtc, 16), g32(&crtc, 32)), (0, fb, 1), "fb shown, mode valid");
    let clips = w.scratch(pid, 4096);
    let clip: Vec<u8> = [0u16, 0, wd as u16, ht as u16].iter().flat_map(|v| v.to_le_bytes()).collect();
    w.poke(pid, clips, &clip);
    let mut q = [0u8; 24];
    p32(&mut q, 0, fb);
    p32(&mut q, 12, 1);
    p64(&mut q, 16, clips);
    assert_eq!(w.ioctl(pid, fd, DRM_DIRTYFB, &q).0, 0);
    let shown = w.kms().device().scanned_out(0).expect("scanout set");
    assert_eq!((shown.1.width, shown.1.height), (wd, ht));
    for (x, y) in [(0, 0), (wd - 1, 0), (0, ht - 1), (wd - 1, ht - 1), (17, 33)] {
        assert_eq!(w.kms().device().screen_pixel(shown, x, y), Some(pattern(x, y)), "pixel ({x}, {y})");
    }
    assert!(w.kms().stats().flushes >= 1);

    // Tear down in the order a client would.
    assert_eq!(w.set_crtc(pid, fd, &pipe, None), 0);
    assert!(w.kms().device().scanned_out(0).is_none());
    assert_eq!(w.ioctl(pid, fd, DRM_RMFB, &fb.to_le_bytes()).0, 0);
    assert_eq!(w.call(pid, nr::MUNMAP, &[addr, d.size]), 0);
    assert!(w.device_memory(addr).is_empty());
    assert_eq!(w.ioctl(pid, fd, DRM_DESTROY_DUMB, &d.handle.to_le_bytes()).0, 0);
    assert_eq!(mem.handles(), 1, "only the test holds the memory now");
    drop(mem);
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    assert_eq!(w.kms().stats().clients, 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn drm_access_is_bounded_by_the_gpu_capability() {
    // No GPU capability: no device.
    let mut w = world_with(false);
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.open(pid, "/dev/dri/card0", O_RDWR), -EACCES);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();

    let mut w = world();
    // Read-only authority: may look, not allocate or write.
    let ro = w.start("/bin/prog", &["prog"], Rights::READ);
    let fd = w.open(ro, "/dev/dri/card0", 0);
    assert!(fd >= 0, "{fd}");
    w.pipe(ro, fd);
    assert_eq!(w.create_dumb(ro, fd, 16, 16).err(), Some(-EACCES));
    assert_eq!(
        w.call(ro, nr::MMAP, &[0, 4096, 3, MAP_SHARED, fd as u64, 1 << 28]),
        -EACCES,
        "write map of a read-only fd"
    );
    // Malformed requests.
    let a = w.scratch(ro, 4096);
    assert_eq!(w.call(ro, nr::IOCTL, &[fd as u64, iowr(DRM_GETRESOURCES, 60), a]), -EINVAL, "wrong size");
    assert_eq!(w.call(ro, nr::IOCTL, &[fd as u64, iowr(0x77, 8), a]), -EINVAL, "unknown request");
    assert_eq!(w.call(ro, nr::IOCTL, &[fd as u64, 0x5401, a]), -ENOTTY, "not a DRM request");
    assert_eq!(w.call(ro, nr::IOCTL, &[fd as u64, iowr(DRM_GETRESOURCES, 64), 0x10]), -EFAULT);
    // The render node has no KMS.
    let rfd = w.open(ro, "/dev/dri/renderD128", 0);
    assert!(rfd >= 0, "{rfd}");
    assert_eq!(w.ioctl(ro, rfd, DRM_GETRESOURCES, &[0; 64]).0, -EACCES);
    let mut c = [0u8; 16];
    p64(&mut c, 0, 1);
    let (r, c) = w.ioctl(ro, rfd, DRM_GET_CAP, &c);
    assert_eq!((r, g64(&c, 8)), (0, 0), "no dumb buffers on a render node");

    // Mode setting belongs to the master: the first writer of card0.
    let a = w.start("/bin/prog", &["prog"], rw());
    let b = w.start("/bin/prog", &["prog"], rw());
    let fa = w.open(a, "/dev/dri/card0", O_RDWR);
    let fb_ = w.open(b, "/dev/dri/card0", O_RDWR);
    assert!(fa >= 0 && fb_ >= 0);
    let pipe = w.pipe(b, fb_);
    let da = w.create_dumb(a, fa, 64, 48).unwrap();
    let off_a = w.map_dumb(a, fa, da.handle);
    assert!(w.call(b, nr::MMAP, &[0, da.size, 3, MAP_SHARED, fb_ as u64, off_a]) < 0, "another client's buffer");
    let db = w.create_dumb(b, fb_, 64, 48).unwrap();
    let fbb = w.add_fb(b, fb_, &db, 64, 48);
    assert_eq!(w.set_crtc(b, fb_, &pipe, Some(fbb)), -EACCES, "not master");
    assert_eq!(w.ioctl(b, fb_, DRM_SET_MASTER, &[]).0, -EBUSY);
    assert_eq!(w.ioctl(a, fa, DRM_RMFB, &fbb.to_le_bytes()).0, -ENOENT, "fbs are per client");
    assert_eq!(w.call(a, nr::CLOSE, &[fa as u64]), 0);
    assert_eq!(w.ioctl(b, fb_, DRM_SET_MASTER, &[]).0, 0, "master is free again");
    assert_eq!(w.set_crtc(b, fb_, &pipe, Some(fbb)), 0);
    assert_eq!(w.kms().stats().active_crtcs, 1);
    // Exiting with everything live releases it all.
    for p in [ro, a, b] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    assert!(w.kms().device().scanned_out(0).is_none());
    w.assert_no_leaks();
}

#[test]
fn drm_mappings_are_shared_across_fork_and_released_at_exit() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/dev/dri/card0", O_RDWR);
    let d = w.create_dumb(pid, fd, 64, 48).unwrap();
    let off = w.map_dumb(pid, fd, d.handle);
    let addr = w.call(pid, nr::MMAP, &[0, d.size, 3, MAP_SHARED, fd as u64, off]) as u64;
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert!(child > 0);
    let maps = w.device_memory(addr);
    assert_eq!(maps.len(), 2, "parent and child map the buffer");
    let (m1, m2) = (maps[0].0.clone(), maps[1].0.clone());
    drop(maps);
    assert_eq!(seraph_gpu::Memory::id(&m1), seraph_gpu::Memory::id(&m2), "the same pages, not a copy");
    assert!(seraph_gpu::soft::write_pixel(core::slice::from_ref(&m1), 4, 0xc0ffee));
    assert_eq!(seraph_gpu::soft::read_pixel(core::slice::from_ref(&m2), 4), Some(0xc0ffee));
    drop(m2);
    w.exit(child, 0);
    assert_eq!(w.device_memory(addr).len(), 1);
    assert_eq!(w.kms().stats().buffers, 1, "the parent still has the file");
    w.exit(pid, 0);
    w.l.reap(pid);
    assert_eq!(m1.handles(), 1, "everything else let go");
    w.assert_no_leaks();
}

// ---- /dev/ntsync ----------------------------------------------------------------

mod nt {
    pub use crate::ntsync::ioc::*;
    pub const FOREVER: u64 = u64::MAX;
}

impl World {
    /// An ioctl with a raw request code and `arg` copied in and out.
    fn ioctl_raw(&mut self, tid: Id, fd: i64, req: u32, arg: &[u8]) -> (i64, Vec<u8>) {
        let a = self.scratch(tid, 4096);
        self.poke(tid, a, arg);
        let r = self.call(tid, nr::IOCTL, &[fd as u64, u64::from(req), a]);
        let out = self.peek(tid, a, arg.len());
        self.call(tid, nr::MUNMAP, &[a, 4096]);
        (r, out)
    }

    fn nt_create(&mut self, tid: Id, dev: i64, req: u32, a: u32, b: u32) -> i64 {
        self.ioctl_raw(tid, dev, req, &[a.to_le_bytes(), b.to_le_bytes()].concat()).0
    }

    /// `struct ntsync_wait_args` for `fds` in fresh memory: (args, fds array).
    fn nt_wait_args(&mut self, tid: Id, fds: &[i64], timeout: u64, owner: u32, alert: i64) -> u64 {
        let mem = self.scratch(tid, 4096);
        let arr: Vec<u8> = fds.iter().flat_map(|&f| (f as u32).to_le_bytes()).collect();
        self.poke(tid, mem + 256, &arr);
        let mut b = [0u8; 40];
        p64(&mut b, 0, timeout);
        p64(&mut b, 8, mem + 256);
        p32(&mut b, 16, fds.len() as u32);
        p32(&mut b, 28, owner);
        p32(&mut b, 32, alert as u32);
        self.poke(tid, mem, &b);
        mem
    }

    /// Start a wait on `tid` (it may block): the outcome and the args address.
    fn nt_wait(&mut self, tid: Id, dev: i64, all: bool, fds: &[i64], timeout: u64, owner: u32) -> (Out, u64) {
        let args = self.nt_wait_args(tid, fds, timeout, owner, 0);
        let req = if all { nt::WAIT_ALL } else { nt::WAIT_ANY };
        (self.sys(tid, nr::IOCTL, &[dev as u64, u64::from(req), args]), args)
    }

    fn nt_read(&mut self, tid: Id, fd: i64, req: u32) -> (i64, u32, u32) {
        let (r, b) = self.ioctl_raw(tid, fd, req, &[0; 8]);
        (r, g32(&b, 0), g32(&b, 4))
    }

    fn nt_index(&mut self, tid: Id, args: u64) -> u32 {
        u32::from_le_bytes(self.peek(tid, args + 20, 4).try_into().unwrap())
    }
}

#[test]
fn ntsync_semaphores_mutexes_events_and_waits() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let dev = w.open(pid, "/dev/ntsync", O_RDWR | O_CLOEXEC);
    assert!(dev >= 0, "open /dev/ntsync: {dev}");
    let path = w.cstr(pid, &format!("/proc/self/fd/{dev}"));
    let buf = w.scratch(pid, 4096);
    let n = w.call(pid, nr::READLINK, &[path, buf, 64]);
    assert_eq!(w.peek(pid, buf, n as usize), b"/dev/ntsync");
    assert_eq!(w.nt_create(pid, dev, nt::CREATE_SEM, 3, 2), -EINVAL, "count > max");
    assert_eq!(w.nt_create(pid, dev, nt::CREATE_MUTEX, 4, 0), -EINVAL, "owner without count");
    let s = w.nt_create(pid, dev, nt::CREATE_SEM, 0, 2);
    let m = w.nt_create(pid, dev, nt::CREATE_MUTEX, 0, 0);
    let e = w.nt_create(pid, dev, nt::CREATE_EVENT, 1, 0);
    let auto = w.nt_create(pid, dev, nt::CREATE_EVENT, 0, 0);
    assert!(s > dev && m > s && e > m && auto > e);
    assert_eq!(w.call(pid, nr::FCNTL, &[s as u64, 1]), 1, "object fds are close-on-exec");
    let mem = w.scratch(pid, 3 * 4096);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 3 * 4096, mem, 0, 0]) as Id;
    let t2 = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 2 * 4096, mem, 0, 0]) as Id;

    // Wait-any on an empty semaphore sleeps; a release hands the count over.
    let (out, args) = w.nt_wait(t, dev, false, &[s], nt::FOREVER, 0);
    assert_eq!(out, Out::Blocked(None));
    assert!(!w.take_woken(t));
    assert_eq!(w.resume(t), Out::Blocked(None), "spurious wake-up: back to sleep");
    let (r, prev) = w.ioctl_raw(pid, s, nt::SEM_RELEASE, &1u32.to_le_bytes());
    assert_eq!((r, g32(&prev, 0)), (0, 0), "previous count");
    assert!(w.take_woken(t));
    assert_eq!(w.resume(t), Out::Val(0));
    assert_eq!(w.nt_index(t, args), 0);
    assert_eq!(w.nt_read(pid, s, nt::SEM_READ), (0, 0, 2), "the waiter took it");
    assert_eq!(w.ioctl_raw(pid, s, nt::SEM_RELEASE, &3u32.to_le_bytes()).0, -EOVERFLOW);

    // Wait-all: nothing is taken until everything can be.
    let deadline = w.h.now + 5_000_000;
    let (out, args) = w.nt_wait(t, dev, true, &[s, m, e], deadline, 7);
    assert_eq!(out, Out::Blocked(Some(deadline)));
    w.ioctl_raw(pid, s, nt::SEM_RELEASE, &1u32.to_le_bytes());
    assert!(!w.take_woken(t));
    assert_eq!(w.nt_read(pid, s, nt::SEM_READ), (0, 1, 2), "partial: semaphore untouched");
    assert_eq!(w.ioctl_raw(pid, e, nt::EVENT_SET, &[0; 4]).0, 0);
    assert!(w.take_woken(t));
    assert_eq!(w.resume(t), Out::Val(0));
    assert_eq!(w.nt_index(t, args), 0);
    assert_eq!(w.nt_read(pid, s, nt::SEM_READ), (0, 0, 2));
    assert_eq!(w.nt_read(pid, m, nt::MUTEX_READ), (0, 7, 1));
    assert_eq!(w.nt_read(pid, e, nt::EVENT_READ), (0, 1, 1), "manual-reset stays signaled");

    // An abandoned mutex: the next owner gets it with EOWNERDEAD.
    let (out, args) = w.nt_wait(t2, dev, false, &[auto, m], nt::FOREVER, 8);
    assert_eq!(out, Out::Blocked(None));
    let mut unlock = [0u8; 8];
    p32(&mut unlock, 0, 8);
    assert_eq!(w.ioctl_raw(pid, m, nt::MUTEX_UNLOCK, &unlock).0, -EPERM, "not the owner");
    assert_eq!(w.ioctl_raw(pid, m, nt::MUTEX_KILL, &7u32.to_le_bytes()).0, 0);
    assert!(w.take_woken(t2));
    assert_eq!(w.resume(t2), Out::Val(-EOWNERDEAD));
    assert_eq!(w.nt_index(t2, args), 1);
    assert_eq!(w.nt_read(pid, m, nt::MUTEX_READ), (0, 8, 1), "acquired, no longer abandoned");
    let (r, b) = w.ioctl_raw(pid, m, nt::MUTEX_UNLOCK, &unlock);
    assert_eq!((r, g32(&b, 4)), (0, 1), "previous recursion count");
    // Recursive acquisition by the same owner; abandonment without waiters.
    for _ in 0..2 {
        assert_eq!(w.nt_wait(t, dev, false, &[m], nt::FOREVER, 9).0, Out::Val(0));
    }
    assert_eq!(w.nt_read(pid, m, nt::MUTEX_READ), (0, 9, 2));
    assert_eq!(w.ioctl_raw(pid, m, nt::MUTEX_KILL, &9u32.to_le_bytes()).0, 0);
    assert_eq!(w.nt_read(pid, m, nt::MUTEX_READ), (-EOWNERDEAD, 0, 0));
    assert_eq!(w.nt_wait(t, dev, false, &[m], nt::FOREVER, 9).0, Out::Val(-EOWNERDEAD));
    unlock[..4].copy_from_slice(&9u32.to_le_bytes());
    assert_eq!(w.ioctl_raw(pid, m, nt::MUTEX_UNLOCK, &unlock).0, 0);

    // Auto-reset events wake one waiter; a pulse wakes current waiters only.
    assert_eq!(w.nt_wait(t, dev, false, &[auto], nt::FOREVER, 0).0, Out::Blocked(None));
    assert_eq!(w.nt_wait(t2, dev, false, &[auto], nt::FOREVER, 0).0, Out::Blocked(None));
    let (r, b) = w.ioctl_raw(pid, auto, nt::EVENT_SET, &[0; 4]);
    assert_eq!((r, g32(&b, 0)), (0, 0));
    assert!(w.take_woken(t) && !w.take_woken(t2));
    assert_eq!(w.resume(t), Out::Val(0));
    assert_eq!(w.ioctl_raw(pid, auto, nt::EVENT_PULSE, &[0; 4]).0, 0);
    assert!(w.take_woken(t2));
    assert_eq!(w.resume(t2), Out::Val(0));
    assert_eq!(w.nt_read(pid, auto, nt::EVENT_READ), (0, 0, 0));

    // Timeouts: absolute CLOCK_MONOTONIC; already expired = poll.
    let d = w.h.now + 1_000_000;
    assert_eq!(w.nt_wait(t, dev, false, &[auto], d, 0).0, Out::Blocked(Some(d)));
    w.h.now = d;
    assert_eq!(w.resume(t), Out::Val(-ETIMEDOUT));
    assert_eq!(w.nt_wait(t, dev, false, &[auto], 0, 0).0, Out::Val(-ETIMEDOUT));

    // Refusals.
    assert_eq!(w.nt_wait(t, dev, true, &[s, s], nt::FOREVER, 1).0, Out::Val(-EINVAL), "duplicates in wait-all");
    assert_eq!(w.nt_wait(t, dev, false, &[1], nt::FOREVER, 1).0, Out::Val(-EINVAL), "not an ntsync object");
    assert_eq!(w.nt_wait(t, dev, false, &[m], nt::FOREVER, 0).0, Out::Val(-EINVAL), "a mutex needs an owner");
    assert_eq!(w.nt_wait(t, dev, false, &vec![s; 65], nt::FOREVER, 1).0, Out::Val(-EINVAL));
    let dev2 = w.open(pid, "/dev/ntsync", O_RDWR);
    let foreign = w.nt_create(pid, dev2, nt::CREATE_EVENT, 1, 1);
    assert_eq!(w.nt_wait(t, dev, false, &[foreign], nt::FOREVER, 1).0, Out::Val(-EINVAL), "another device's object");
    let args = w.nt_wait_args(t, &[e], nt::FOREVER, 0, 0);
    w.poke(t, args + 36, &1u32.to_le_bytes());
    assert_eq!(w.sys(t, nr::IOCTL, &[dev as u64, u64::from(nt::WAIT_ANY), args]), Out::Val(-EINVAL), "pad");
    assert_eq!(w.nt_read(pid, e, nt::SEM_READ).0, -EINVAL, "wrong object type");
    assert_eq!(w.ioctl_raw(pid, e, 0x4e99, &[0; 8]).0, -ENOTTY);
    assert_eq!(w.ioctl_raw(pid, dev, nt::SEM_READ, &[0; 8]).0, -ENOTTY, "object request on the device");
    assert_eq!(w.call(pid, nr::READ, &[s as u64, buf, 8]), -EINVAL);

    // A thread killed while waiting leaves nothing queued; closing every
    // descriptor frees the objects (the waiter's references included).
    assert_eq!(w.nt_wait(t2, dev, true, &[s, auto], nt::FOREVER, 3).0, Out::Blocked(None));
    assert_eq!(w.l.ntsync_residue(), (5, 1));
    for fd in [s, m, e, auto, foreign] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    }
    assert_eq!(w.l.ntsync_residue(), (2, 1), "the queued wait keeps its objects");
    assert_eq!(w.sys(t, nr::EXIT, &[0]), Out::Exit);
    w.exit(pid, 0);
    assert!(w.take_woken(t2));
    assert_eq!(w.resume(t2), Out::Exit);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn ntsync_is_bounded_by_its_capability() {
    let mut w = world_cfg(false, false);
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.open(pid, "/dev/ntsync", O_RDWR), -EACCES, "no NT-sync capability");
    w.exit(pid, 0);
    w.l.reap(pid);
    let mut w = world();
    let ro = w.start("/bin/prog", &["prog"], Rights::READ);
    let dev = w.open(ro, "/dev/ntsync", O_RDWR);
    assert!(dev >= 0);
    assert_eq!(w.nt_create(ro, dev, nt::CREATE_EVENT, 1, 1), -EACCES, "READ cannot create");
    w.exit(ro, 0);
    w.l.reap(ro);
    // Revoking the personality's capability stops every process at once.
    let pid = w.start("/bin/prog", &["prog"], rw());
    let dev = w.open(pid, "/dev/ntsync", O_RDWR);
    let ev = w.nt_create(pid, dev, nt::CREATE_EVENT, 1, 0);
    assert_eq!(w.ioctl_raw(pid, ev, nt::EVENT_SET, &[0; 4]).0, 0);
    let cap = w.l.config().ntsync.unwrap();
    let me = w.me;
    w.h.reg.revoke(me, cap).unwrap();
    assert_eq!(w.ioctl_raw(pid, ev, nt::EVENT_SET, &[0; 4]).0, -EACCES);
    assert_eq!(w.nt_wait(pid, dev, false, &[ev], nt::FOREVER, 0).0, Out::Val(-EACCES));
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

// ---- signals / Syscall User Dispatch -------------------------------------------

const SIGSYS: u64 = 31;
const SA_SIGINFO_RESTORER: u64 = 0x4 | 0x0400_0000;
const HANDLER: u64 = 0x40_3000;
const RESTORER: u64 = 0x40_3800;
/// The "Windows" code: outside the exclusion range.
const PE_RIP: u64 = 0x40_8005;
/// The exclusion range (the "unix side").
const UNIX: (u64, u64) = (0x40_1000, 0x1000);

impl World {
    fn sigaction(&mut self, tid: Id, signo: u64, handler: u64, flags: u64, mask: u64) -> i64 {
        let a = self.scratch(tid, 4096);
        let b = [handler, flags, RESTORER, mask].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        self.poke(tid, a, &b);
        self.call(tid, nr::RT_SIGACTION, &[signo, a, 0, 8])
    }

    fn set_rip(&mut self, tid: Id, rip: u64) {
        self.ctx.get_mut(&tid).unwrap().regs.rip = rip;
    }

    fn sigmask(&mut self, tid: Id) -> u64 {
        let a = self.scratch(tid, 4096);
        assert_eq!(self.call(tid, nr::RT_SIGPROCMASK, &[0, 0, a, 8]), 0);
        self.u64_at(tid, a)
    }

    /// A process with a SIGSYS handler and dispatch on: (pid, selector).
    fn dispatching(&mut self) -> (Id, u64) {
        let pid = self.start("/bin/prog", &["prog"], rw());
        assert_eq!(self.sigaction(pid, SIGSYS, HANDLER, SA_SIGINFO_RESTORER, 0), 0);
        let sel = self.scratch(pid, 4096);
        assert_eq!(self.call(pid, nr::PRCTL, &[59, 1, UNIX.0, UNIX.1, sel]), 0);
        self.poke(pid, sel, &[1]);
        (pid, sel)
    }
}

#[test]
fn syscall_user_dispatch_redirects_to_sigsys_and_back() {
    let mut w = world();
    let (pid, sel) = w.dispatching();
    // A "Windows" system call (NtXxx number 0x55) from outside the range.
    w.set_rip(pid, PE_RIP);
    let before = w.ctx[&pid].clone();
    let calls = w.l.stats().syscalls;
    assert_eq!(w.sys(pid, 0x55, &[11, 22, 33]), Out::Val(0), "the handler starts with RAX = 0");
    assert_eq!(w.l.stats().dispatched, 1);
    assert!(!w.l.stats().unknown.contains_key(&0x55), "the call itself never ran");
    let c = w.ctx[&pid].clone();
    assert_eq!((c.regs.rip, c.regs.rdi), (HANDLER, SIGSYS));
    assert_eq!(c.regs.rsp % 16, 8);
    assert_eq!(w.u64_at(pid, c.regs.rsp), RESTORER);
    let info = w.peek(pid, c.regs.rsi, 32);
    assert_eq!((g32(&info, 0), g32(&info, 8)), (31, 2), "SIGSYS / SYS_USER_DISPATCH");
    assert_eq!(g64(&info, 16), PE_RIP, "si_call_addr");
    assert_eq!((g32(&info, 24), g32(&info, 28)), (0x55, 0xC000_003E), "si_syscall, si_arch");
    let uc = c.regs.rdx;
    assert_eq!(w.u64_at(pid, uc + 40 + 13 * 8), 0x55, "RAX rolled back to the call number");
    // In the handler: SIGSYS is blocked; dispatch is still on, so the
    // handler flips the selector to ALLOW before making system calls.
    w.poke(pid, sel, &[0]);
    assert_eq!(w.sigmask(pid), 1 << 30);
    assert_eq!(w.call(pid, nr::GETPID, &[]), i64::from(pid));
    // Emulate: result in RAX, then return through the restorer.
    w.poke(pid, uc + 40 + 13 * 8, &0x1234u64.to_le_bytes());
    let frame = w.ctx[&pid].regs.rsp;
    w.ctx.get_mut(&pid).unwrap().regs.rsp = frame + 8;
    w.set_rip(pid, RESTORER + 7);
    assert_eq!(w.sys(pid, nr::RT_SIGRETURN, &[]), Out::Val(0x1234));
    let c = w.ctx[&pid].clone();
    let mut want = before.regs;
    (want.rax, want.rdi, want.rsi, want.rdx, want.r10, want.r8, want.r9) = (0x1234, 11, 22, 33, 0, 0, 0);
    assert_eq!(c.regs, want, "back where the call was made, every register restored");
    assert_eq!(w.sigmask(pid), 0, "mask restored");
    assert_eq!(w.l.stats().sigreturns, 1);
    // Selector ALLOW: calls from anywhere run.
    assert_eq!(w.call(pid, nr::GETPID, &[]), i64::from(pid));
    // Selector BLOCK, but inside the exclusion range: runs.
    w.poke(pid, sel, &[1]);
    w.set_rip(pid, UNIX.0 + 0x80);
    assert_eq!(w.call(pid, nr::GETPID, &[]), i64::from(pid));
    w.set_rip(pid, UNIX.0 + UNIX.1);
    assert_eq!(w.sys(pid, nr::GETPID, &[]), Out::Val(0), "first byte past the range: dispatched");
    assert!(w.l.stats().syscalls > calls);
    // New threads start without dispatch.
    w.poke(pid, sel, &[0]);
    let mem = w.scratch(pid, 4096);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 4096, mem, 0, 0]) as Id;
    assert_eq!(w.ctx[&t].syscall_dispatch(), None);
    assert!(w.ctx[&pid].syscall_dispatch().is_some());
    assert_eq!(w.sys(t, nr::EXIT, &[0]), Out::Exit);
    // Turning it off.
    assert_eq!(w.call(pid, nr::PRCTL, &[59, 0, 1, 0, 0]), -EINVAL);
    assert_eq!(w.call(pid, nr::PRCTL, &[59, 0, 0, 0, 0]), 0);
    assert_eq!(w.ctx[&pid].syscall_dispatch(), None);
    assert_eq!(w.call(pid, nr::PRCTL, &[59, 1, u64::MAX, 2, 0]), -EINVAL, "wrapping range");
    assert_eq!(w.call(pid, nr::PRCTL, &[59, 1, 0, 0, 1 << 47]), -EFAULT, "kernel-half selector");
    assert_eq!(w.call(pid, nr::PRCTL, &[59, 9, 0, 0, 0]), -EINVAL);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn syscall_user_dispatch_kills_where_linux_does() {
    use crate::ExitStatus::Signal;
    let mut w = world();
    // A selector that is neither ALLOW nor BLOCK: SIGSYS.
    let (pid, sel) = w.dispatching();
    w.poke(pid, sel, &[2]);
    w.set_rip(pid, PE_RIP);
    assert_eq!(w.sys(pid, nr::GETPID, &[]), Out::Exit);
    assert_eq!(w.l.reap(pid), Some(Signal(31)));
    // An unreadable selector: SIGSEGV.
    let (pid, sel) = w.dispatching();
    assert_eq!(w.call(pid, nr::MUNMAP, &[sel, 4096]), 0);
    w.set_rip(pid, PE_RIP);
    assert_eq!(w.sys(pid, nr::GETPID, &[]), Out::Exit);
    assert_eq!(w.l.reap(pid), Some(Signal(11)));
    // No handler, or SIGSYS blocked: SIGSYS.
    let (pid, _) = w.dispatching();
    assert_eq!(w.sigaction(pid, SIGSYS, 0, 0, 0), 0);
    w.set_rip(pid, PE_RIP);
    assert_eq!(w.sys(pid, nr::GETPID, &[]), Out::Exit);
    assert_eq!(w.l.reap(pid), Some(Signal(31)));
    let (pid, _) = w.dispatching();
    let set = w.scratch(pid, 4096);
    w.poke(pid, set, &(1u64 << 30).to_le_bytes());
    assert_eq!(w.call(pid, nr::RT_SIGPROCMASK, &[0, set, 0, 8]), 0);
    w.set_rip(pid, PE_RIP);
    assert_eq!(w.sys(pid, nr::GETPID, &[]), Out::Exit);
    assert_eq!(w.l.reap(pid), Some(Signal(31)));
    // A handler without SA_RESTORER cannot be entered: SIGSEGV.
    let (pid, _) = w.dispatching();
    assert_eq!(w.sigaction(pid, SIGSYS, HANDLER, 0x4, 0), 0);
    w.set_rip(pid, PE_RIP);
    assert_eq!(w.sys(pid, nr::GETPID, &[]), Out::Exit);
    assert_eq!(w.l.reap(pid), Some(Signal(11)));
    // A forged frame (MXCSR with reserved bits) is refused: SIGSEGV.
    let (pid, sel) = w.dispatching();
    w.set_rip(pid, PE_RIP);
    assert_eq!(w.sys(pid, nr::GETPID, &[]), Out::Val(0));
    w.poke(pid, sel, &[0]);
    let uc = w.ctx[&pid].regs.rdx;
    let fp = w.u64_at(pid, uc + 40 + 23 * 8);
    w.poke(pid, fp + 24, &u32::MAX.to_le_bytes());
    let frame = w.ctx[&pid].regs.rsp;
    w.ctx.get_mut(&pid).unwrap().regs.rsp = frame + 8;
    assert_eq!(w.sys(pid, nr::RT_SIGRETURN, &[]), Out::Exit);
    assert_eq!(w.l.reap(pid), Some(Signal(11)));
    assert!(w.h.logs.iter().any(|l| l.contains("rt_sigreturn refused")));
    w.assert_no_leaks();
}

#[test]
fn sigaction_sigprocmask_sigaltstack_round_trip() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.sigaction(pid, 10, HANDLER, SA_SIGINFO_RESTORER | 0x0800_0000, 0b1010 | (1 << 8)), 0);
    let old = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::RT_SIGACTION, &[10, 0, old, 8]), 0);
    let b = w.peek(pid, old, 32);
    assert_eq!(
        (g64(&b, 0), g64(&b, 8), g64(&b, 16), g64(&b, 24)),
        (HANDLER, SA_SIGINFO_RESTORER | 0x0800_0000, RESTORER, 0b1010)
    );
    assert_eq!(w.sigaction(pid, 9, HANDLER, 0, 0), -EINVAL, "SIGKILL cannot be caught");
    assert_eq!(w.call(pid, nr::RT_SIGACTION, &[10, 0, old, 16]), -EINVAL, "sigsetsize");
    // Masks: SIGKILL / SIGSTOP never stick.
    let set = w.scratch(pid, 4096);
    w.poke(pid, set, &u64::MAX.to_le_bytes());
    assert_eq!(w.call(pid, nr::RT_SIGPROCMASK, &[2, set, 0, 8]), 0);
    assert_eq!(w.sigmask(pid), !((1 << 8) | (1 << 18)));
    w.poke(pid, set, &(1u64 << 1).to_le_bytes());
    assert_eq!(w.call(pid, nr::RT_SIGPROCMASK, &[1, set, 0, 8]), 0);
    assert_eq!(w.sigmask(pid) & 2, 0);
    w.poke(pid, set, &0u64.to_le_bytes());
    assert_eq!(w.call(pid, nr::RT_SIGPROCMASK, &[2, set, 0, 8]), 0);
    // Alternate stacks.
    let ss = w.scratch(pid, 4096);
    let stack = w.scratch(pid, 16384);
    let mut b = [0u8; 24];
    p64(&mut b, 0, stack);
    p64(&mut b, 16, 1024);
    w.poke(pid, ss, &b);
    assert_eq!(w.call(pid, nr::SIGALTSTACK, &[ss, 0]), -ENOMEM, "smaller than MINSIGSTKSZ");
    p64(&mut b, 16, 16384);
    w.poke(pid, ss, &b);
    assert_eq!(w.call(pid, nr::SIGALTSTACK, &[ss, 0]), 0);
    assert_eq!(w.call(pid, nr::SIGALTSTACK, &[0, old]), 0);
    let o = w.peek(pid, old, 24);
    assert_eq!((g64(&o, 0), g32(&o, 8), g64(&o, 16)), (stack, 0, 16384));
    // Frames go there for SA_ONSTACK handlers.
    assert_eq!(w.sigaction(pid, SIGSYS, HANDLER, SA_SIGINFO_RESTORER | 0x0800_0000, 0), 0);
    let sel = w.scratch(pid, 4096);
    w.poke(pid, sel, &[1]);
    assert_eq!(w.call(pid, nr::PRCTL, &[59, 1, 0, 0, sel]), 0);
    assert_eq!(w.sys(pid, 0x18, &[]), Out::Val(0));
    let rsp = w.ctx[&pid].regs.rsp;
    assert!(rsp > stack && rsp < stack + 16384, "frame on the alternate stack");
    w.poke(pid, sel, &[0]);
    assert_eq!(w.call(pid, nr::SIGALTSTACK, &[0, old]), 0);
    assert_eq!(g32(&w.peek(pid, old, 24), 8), 1, "SS_ONSTACK while on it");
    assert_eq!(w.call(pid, nr::SIGALTSTACK, &[ss, 0]), -EPERM, "cannot change it while on it");
    // Thread pointers: ARCH_SET_FS / ARCH_GET_GS.
    assert_eq!(w.call(pid, nr::ARCH_PRCTL, &[0x1002, 0x7000_2000]), 0);
    assert_eq!(w.call(pid, nr::ARCH_PRCTL, &[0x1001, 0x7000_3000]), 0);
    assert_eq!(w.call(pid, nr::ARCH_PRCTL, &[0x1004, old]), 0);
    assert_eq!(w.u64_at(pid, old), 0x7000_3000);
    assert_eq!((w.ctx[&pid].fs_base, w.ctx[&pid].gs_base), (0x7000_2000, 0x7000_3000));
    assert_eq!(w.call(pid, nr::ARCH_PRCTL, &[0x1001, 1 << 47]), -EPERM);
    // execve resets handlers and the alternate stack, and turns dispatch off.
    let prog = w.cstr(pid, "/bin/prog");
    assert_eq!(w.sys(pid, nr::EXECVE, &[prog, 0, 0]), Out::Val(0));
    let old = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::RT_SIGACTION, &[10, 0, old, 8]), 0);
    assert_eq!(g64(&w.peek(pid, old, 8), 0), 0, "SIG_DFL after exec");
    assert_eq!(w.ctx[&pid].syscall_dispatch(), None);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

// ---- bypass lanes -------------------------------------------------------------

mod lane {
    pub use crate::lanes::ioc::*;
    pub use crate::lanes::op::*;
}

const PROT_RW: u64 = 3;
use crate::lanes::{DATA_OFFSET, MAX_DATA_PAGES};

/// Ring 3's side of a lane ring (the dominion-ring SPSC layout), driven
/// straight on the shared memory as user code would through its mapping.
struct UserRing {
    mem: SoftMemory,
    sq: u64,
    cq: u64,
    cq_word: usize,
    sq_tail: u64,
    cq_head: u64,
}

impl UserRing {
    fn push(&mut self, s: dominion_ring::Sqe) -> bool {
        use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
        use dominion_ring::Entry;
        let w = self.mem.words();
        if self.sq_tail - w[8].load(Acquire) == self.sq {
            return false;
        }
        let mut e = [0u64; 4];
        s.encode(&mut e);
        let slot = 16 + (self.sq_tail % self.sq) as usize * 4;
        for (i, v) in e.into_iter().enumerate() {
            w[slot + i].store(v, Relaxed);
        }
        self.sq_tail += 1;
        w[0].store(self.sq_tail, Release);
        true
    }

    fn pop(&mut self) -> Option<dominion_ring::Cqe> {
        use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
        use dominion_ring::Entry;
        let w = self.mem.words();
        if w[self.cq_word].load(Acquire) == self.cq_head {
            return None;
        }
        let slot = self.cq_word + 16 + (self.cq_head % self.cq) as usize * 2;
        let c = dominion_ring::Cqe::decode(&[w[slot].load(Relaxed), w[slot + 1].load(Relaxed)]);
        self.cq_head += 1;
        w[self.cq_word + 8].store(self.cq_head, Release);
        Some(c)
    }

    /// Every completion now: user_data -> result.
    fn drain(&mut self) -> BTreeMap<u64, i64> {
        core::iter::from_fn(|| self.pop()).map(|c| (c.user_data, c.result)).collect()
    }
}

fn sqe(opcode: u16, user_data: u64, addr: u64, len: u32, arg: u64) -> dominion_ring::Sqe {
    dominion_ring::Sqe { opcode, flags: 0, len, user_data, addr, arg }
}

impl World {
    /// `struct aetherion_lane_create` round trip: (result, structure after).
    fn lane_create(&mut self, tid: Id, fd: i64, req: u32, sq: u32, data_pages: u32) -> (i64, Vec<u8>) {
        let mut q = [0u8; 56];
        p32(&mut q, 0, sq);
        p32(&mut q, 4, data_pages);
        self.ioctl_raw(tid, fd, req, &q)
    }

    fn lane_mmap(&mut self, tid: Id, fd: i64, off: u64, len: u64, prot: u64, flags: u64) -> i64 {
        self.call(tid, nr::MMAP, &[0, len, prot, flags, fd as u64, off])
    }

    /// Map lane `fd`'s ring and attach Ring 3's side to it.
    fn user_ring(&mut self, tid: Id, fd: i64, info: &[u8]) -> (u64, UserRing) {
        let va = self.lane_mmap(tid, fd, 0, g64(info, 16), PROT_RW, MAP_SHARED);
        assert!(va > 0, "ring mmap: {va}");
        let mem = self.device_memory(va as u64)[0].0.clone();
        let ring = UserRing {
            mem,
            sq: u64::from(g32(info, 0)),
            cq: u64::from(g32(info, 8)),
            cq_word: (g64(info, 24) / 8) as usize,
            sq_tail: 0,
            cq_head: 0,
        };
        (va as u64, ring)
    }

    fn enter(&mut self, tid: Id, fd: i64, max: u64) -> i64 {
        self.call(tid, nr::IOCTL, &[fd as u64, u64::from(lane::ENTER), max])
    }
}

fn bytes_pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(13).wrapping_add(seed)).collect()
}

#[test]
fn block_lanes_are_zero_copy_batched_and_bounded_by_the_capability() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let dev = w.open(pid, "/dev/nvme-lane", O_RDWR | O_CLOEXEC);
    assert!(dev >= 0, "open: {dev}");
    let link = w.cstr(pid, &std::format!("/proc/self/fd/{dev}"));
    let buf = w.scratch(pid, 4096);
    let n = w.call(pid, nr::READLINK, &[link, buf, 64]);
    assert_eq!(w.peek(pid, buf, n as usize), b"/dev/nvme-lane");

    // Requests are checked exactly.
    assert_eq!(w.lane_create(pid, dev, lane::BLK_CREATE, 3, 4).0, -EINVAL, "SQ not a power of two");
    assert_eq!(w.lane_create(pid, dev, lane::BLK_CREATE, 2048, 4).0, -EINVAL, "SQ too large");
    assert_eq!(w.lane_create(pid, dev, lane::BLK_CREATE, 8, 0).0, -EINVAL, "no data area");
    assert_eq!(w.lane_create(pid, dev, lane::BLK_CREATE, 8, MAX_DATA_PAGES + 1).0, -EINVAL);
    let mut q = [0u8; 56];
    p32(&mut q, 0, 8);
    p32(&mut q, 4, 4);
    q[50] = 1;
    assert_eq!(w.ioctl_raw(pid, dev, lane::BLK_CREATE, &q).0, -EINVAL, "reserved bytes");
    assert_eq!(w.ioctl_raw(pid, dev, lane::ENTER, &[0; 8]).0, -ENOTTY, "ENTER on the device");

    let (fd, info) = w.lane_create(pid, dev, lane::BLK_CREATE, 8, 4);
    assert!(fd >= 0, "create: {fd}");
    assert_eq!(i64::from(g32(&info, 12)), fd);
    assert_eq!(g32(&info, 8), 16, "CQ twice the SQ");
    assert_eq!((g64(&info, 16), g64(&info, 24)), (4096, 48 * 8), "ring bytes, CQ offset (own cache line)");
    assert_eq!(g64(&info, 32), DATA_OFFSET);
    assert_eq!((g32(&info, 40), g32(&info, 44), g64(&info, 48)), (512, 65536, 1 << 20), "geometry");
    assert_eq!(w.l.lane_residue(), (1, 1));

    // Mappings: shared, never executable; only the two offsets exist.
    assert_eq!(w.lane_mmap(pid, fd, 0, 4096, 7, MAP_SHARED), -EACCES, "W+X");
    assert_eq!(w.lane_mmap(pid, fd, 0, 4096, 5, MAP_SHARED), -EACCES, "R+X");
    assert_eq!(w.lane_mmap(pid, fd, 0, 4096, PROT_RW, 2), -EINVAL, "private");
    assert_eq!(w.lane_mmap(pid, fd, 4096, 4096, PROT_RW, MAP_SHARED), -EINVAL, "no such area");
    let (ring_va, mut ring) = w.user_ring(pid, fd, &info);
    let data_va = w.lane_mmap(pid, fd, DATA_OFFSET, 4 * 4096, PROT_RW, MAP_SHARED) as u64;
    assert!(data_va > 0);
    assert!(w.call(pid, nr::MPROTECT, &[data_va, 4096, 5]) < 0, "device mappings never become executable");
    let data = w.device_memory(data_va)[0].0.clone();
    assert!(w.h.blk.as_ref().unwrap().attached.is_empty(), "attached on first entry, not before");

    // One batch: two writes straight out of the data area, plus refusals
    // that complete on their own.
    let pat = bytes_pattern(3 * 4096, 7);
    assert!(data.write_bytes(0, &pat));
    for s in [
        sqe(lane::WRITE, 1, 0, 8192, 0),
        sqe(lane::WRITE, 2, 8192, 4096, 65536),
        sqe(lane::NOP, 3, 0, 0, 0),
        sqe(lane::WRITE, 4, 100, 512, 0),     // data offset not page-aligned
        sqe(lane::WRITE, 5, 0, 100, 0),       // not whole blocks
        sqe(lane::READ, 6, 0, 4096, 1 << 20), // past the device
        sqe(lane::READ, 7, 12288, 8192, 0),   // past the data area
        sqe(9, 8, 0, 0, 0),                   // unknown
    ] {
        assert!(ring.push(s));
    }
    assert!(!ring.push(sqe(lane::NOP, 99, 0, 0, 0)), "SQ of 8 is full");
    let jobs = w.jobs;
    assert_eq!(w.enter(pid, fd, 0), 8);
    assert_eq!(w.jobs - jobs, 1, "the batch is one job");
    let done = ring.drain();
    let want: BTreeMap<u64, i64> =
        [(1, 8192), (2, 4096), (3, 0), (4, -EFAULT), (5, -EINVAL), (6, -EFAULT), (7, -EFAULT), (8, -EOPNOTSUPP)].into();
    assert_eq!(done, want);
    {
        let b = w.h.blk.as_ref().unwrap();
        assert_eq!(b.batches, [2], "both writes in one device batch");
        assert_eq!(&b.disk[..8192], &pat[..8192]);
        assert_eq!(&b.disk[65536..65536 + 4096], &pat[8192..]);
        assert_eq!(b.attached.len(), 1, "the data area is device-visible now");
    }

    // Read back into a cleared area; `max` bounds a batch.
    assert!(data.write_bytes(0, &[0; 4 * 4096]));
    assert!(ring.push(sqe(lane::READ, 10, 0, 8192, 0)));
    assert!(ring.push(sqe(lane::READ, 11, 8192, 4096, 65536)));
    assert!(ring.push(sqe(lane::FLUSH, 12, 0, 0, 0)));
    assert_eq!(w.enter(pid, fd, 2), 2);
    assert_eq!(w.enter(pid, fd, 0), 1);
    assert_eq!(ring.drain(), [(10, 8192), (11, 4096), (12, 0)].into());
    let mut back = std::vec![0u8; 3 * 4096];
    assert!(data.read_bytes(0, &mut back));
    assert_eq!(back, pat, "read in place, no copy through the kernel");

    // Completion backpressure: nothing is taken that cannot complete.
    for round in 0..2u64 {
        for i in 0..8 {
            assert!(ring.push(sqe(lane::NOP, 100 + round * 8 + i, 0, 0, 0)));
        }
        assert_eq!(w.enter(pid, fd, 0), 8);
    }
    for i in 0..8 {
        assert!(ring.push(sqe(lane::NOP, 200 + i, 0, 0, 0)));
    }
    assert_eq!(w.enter(pid, fd, 0), 0, "CQ of 16 is full");
    assert_eq!(ring.drain().len(), 16);
    assert_eq!(w.enter(pid, fd, 0), 8);
    assert_eq!(ring.drain().len(), 8);
    assert_eq!(w.enter(pid, fd, u64::MAX), -EINVAL);

    // A read-only process can read but not write.
    let ro = w.start("/bin/prog", &["prog"], Rights::READ);
    let rdev = w.open(ro, "/dev/nvme-lane", O_RDWR);
    let (rfd, rinfo) = w.lane_create(ro, rdev, lane::BLK_CREATE, 4, 1);
    assert!(rfd >= 0);
    let (_, mut rring) = w.user_ring(ro, rfd, &rinfo);
    assert!(rring.push(sqe(lane::WRITE, 1, 0, 4096, 0)));
    assert!(rring.push(sqe(lane::READ, 2, 0, 4096, 0)));
    assert_eq!(w.enter(ro, rfd, 0), 2);
    assert_eq!(rring.drain(), [(1, -EACCES), (2, 4096)].into());
    w.exit(ro, 0);
    assert_eq!(w.l.lane_residue(), (1, 1), "the exited process's lane is gone");
    assert_eq!(w.h.blk.as_ref().unwrap().attached.len(), 1);

    // Revoking the capability tears the lane down at its next entry: the
    // data area leaves the device first, the ring is destroyed.
    let blk = w.l.config().blk.unwrap();
    assert!(w.h.reg.revoke(w.me, blk).unwrap() > 0);
    assert!(ring.push(sqe(lane::READ, 300, 0, 4096, 0)));
    assert_eq!(w.enter(pid, fd, 0), -EACCES);
    assert_eq!(w.l.lane_residue(), (0, 0));
    assert!(w.h.blk.as_ref().unwrap().attached.is_empty(), "detached from the device");
    assert_eq!(w.l.stats().lanes_revoked, 1);
    assert_eq!(w.enter(pid, fd, 0), -EACCES, "and stays dead");
    assert_eq!(w.open(pid, "/dev/nvme-lane", O_RDWR), -EACCES);
    assert_eq!(ring.drain().len(), 0, "the refused entry was never taken");

    // The user mappings still hold the memory until they go.
    assert!(data.handles() > 1);
    assert_eq!(w.call(pid, nr::MUNMAP, &[ring_va, 4096]), 0);
    assert_eq!(w.call(pid, nr::MUNMAP, &[data_va, 4 * 4096]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[dev as u64]), 0);
    assert_eq!(data.handles(), 1, "only the test's handle is left");
    w.exit(pid, 0);
    w.assert_no_leaks();
}

#[test]
fn block_lanes_need_the_capability_and_close_cleanly() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let dev = w.open(pid, "/dev/nvme-lane", O_RDWR);
    let (fd, info) = w.lane_create(pid, dev, lane::BLK_CREATE, 2, 2);
    assert!(fd >= 0);
    let (_, mut ring) = w.user_ring(pid, fd, &info);
    assert!(ring.push(sqe(lane::WRITE, 1, 4096, 4096, 512)));
    assert_eq!(w.enter(pid, fd, 0), 1);
    assert_eq!(ring.drain(), [(1, 4096)].into());
    // Closing the descriptor destroys the ring and detaches the area even
    // while it is still mapped; the mapping keeps the memory alive.
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    assert_eq!(w.l.lane_residue(), (0, 0));
    assert!(w.h.blk.as_ref().unwrap().attached.is_empty());
    w.exit(pid, 0);
    w.assert_no_leaks();

    // A personality without the capability: no lanes for anyone.
    let mut w = world();
    let blk = w.l.config().blk.unwrap();
    w.h.reg.revoke(w.me, blk).unwrap();
    w.h.reg.delete(w.me, blk).unwrap();
    w.caps0 -= 1;
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.open(pid, "/dev/nvme-lane", O_RDWR), -EACCES);
    // No device behind the capability: creating fails cleanly.
    let mut w2 = world();
    w2.h.blk = None;
    let p2 = w2.start("/bin/prog", &["prog"], rw());
    let d2 = w2.open(p2, "/dev/nvme-lane", O_RDWR);
    assert_eq!(w2.lane_create(p2, d2, lane::BLK_CREATE, 8, 1).0, -ENODEV);
    assert_eq!(w2.l.lane_residue(), (0, 0));
    w2.exit(p2, 0);
    w2.assert_no_leaks();
    w.exit(pid, 0);
    w.assert_no_leaks();
}

#[test]
fn gpu_lanes_batch_flushes_into_one_job() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/dev/dri/card0", O_RDWR | O_CLOEXEC);
    let p = w.pipe(pid, fd);
    let (wd, ht) = SCREEN;
    let d = w.create_dumb(pid, fd, wd, ht).unwrap();
    let fb = w.add_fb(pid, fd, &d, wd, ht);
    assert_eq!(w.set_crtc(pid, fd, &p, Some(fb)), 0);
    let off = w.map_dumb(pid, fd, d.handle);
    let px = w.call(pid, nr::MMAP, &[0, d.size, PROT_RW, MAP_SHARED, fd as u64, off]) as u64;
    let pixels = w.device_memory(px)[0].0.clone();

    assert_eq!(w.lane_create(pid, fd, lane::DRM_LANE_CREATE, 16, 1).0, -EINVAL, "GPU lanes have no data area");
    let (lfd, info) = w.lane_create(pid, fd, lane::DRM_LANE_CREATE, 16, 0);
    assert!(lfd >= 0, "{lfd}");
    assert_eq!((g64(&info, 32), g32(&info, 40)), (0, 0));
    assert_eq!(w.lane_mmap(pid, lfd, DATA_OFFSET, 4096, PROT_RW, MAP_SHARED), -EINVAL);
    let (_, mut ring) = w.user_ring(pid, lfd, &info);

    // Draw 10 tiles straight into the mapped buffer, then flush them all.
    let rect = |x: u64, y: u64, w: u64, h: u64| x | y << 16 | w << 32 | h << 48;
    for i in 0..10u64 {
        for y in 0..4u32 {
            for x in 0..4u32 {
                let (px_x, px_y) = (i as u32 * 4 + x, y);
                assert!(pixels.write_u32(u64::from(px_y * d.pitch + px_x * 4), pattern(px_x, px_y)));
            }
        }
        assert!(ring.push(sqe(lane::GPU_FLUSH, i, rect(i * 4, 0, 4, 4), 0, u64::from(fb))));
    }
    assert!(ring.push(sqe(lane::NOP, 10, 0, 0, 0)));
    assert!(ring.push(sqe(lane::GPU_FLUSH, 11, rect(0, 0, 4, 4), 0, 999)));
    assert!(ring.push(sqe(lane::GPU_FLUSH, 12, rect(0, 0, 4, 4), 8, u64::from(fb))));
    assert!(ring.push(sqe(7, 13, 0, 0, 0)));
    let (flushes, jobs) = (w.kms().stats().flushes, w.jobs);
    assert_eq!(w.enter(pid, lfd, 0), 14);
    assert_eq!(w.jobs - jobs, 1, "one GPU job for the whole batch");
    assert_eq!(w.kms().stats().flushes - flushes, 10);
    let done = ring.drain();
    assert!((0..=10).all(|i| done[&i] == 0), "{done:?}");
    assert_eq!((done[&11], done[&12], done[&13]), (-ENOENT, -EINVAL, -EOPNOTSUPP));
    let shown = w.kms().device().scanned_out(0).expect("scanout set");
    for i in 0..10u32 {
        let (x, y) = (i * 4 + 3, 3);
        assert_eq!(w.kms().device().screen_pixel(shown, x, y), Some(pattern(x, y)), "tile {i} reached the display");
    }
    assert_eq!(w.kms().device().screen_pixel(shown, 0, 10), Some(0), "nothing outside the flushed tiles");

    // Another client is not master: its flushes are refused entry by entry.
    let fd2 = w.open(pid, "/dev/dri/card0", O_RDWR);
    let (lfd2, info2) = w.lane_create(pid, fd2, lane::DRM_LANE_CREATE, 4, 0);
    let (_, mut ring2) = w.user_ring(pid, lfd2, &info2);
    assert!(ring2.push(sqe(lane::GPU_FLUSH, 1, rect(0, 0, 4, 4), 0, u64::from(fb))));
    assert_eq!(w.enter(pid, lfd2, 0), 1);
    assert_eq!(ring2.drain(), [(1, -EACCES)].into());

    // A process whose GPU capability lacks WRITE cannot create one.
    let ro = w.start("/bin/prog", &["prog"], Rights::READ);
    let rfd = w.open(ro, "/dev/dri/card0", O_RDWR);
    assert!(rfd >= 0);
    assert_eq!(w.lane_create(ro, rfd, lane::DRM_LANE_CREATE, 4, 0).0, -EACCES);
    w.exit(ro, 0);

    // Exit closes everything: lanes, clients, mappings.
    w.exit(pid, 0);
    w.assert_no_leaks();
}

// ---- /dev/aetherion-attest and sealed enclaves -------------------------------

mod att {
    pub use crate::attest::cmd::*;
}

/// A `QUOTE` reply split into (quote, signature, KEM secret).
type QuoteParts = (Vec<u8>, Vec<u8>, Vec<u8>);

impl World {
    /// Start the attestor (deterministic keys).
    fn start_attest(&mut self) {
        self.h.attest = Some(ophanim_attest::Attestor::new(ophanim_attest::AttestConfig {
            seed: [3; 32].into(),
            ak_seed: [4; 32].into(),
            boot_id: [5; 16],
            tsc_hz: 1_000_000_000,
            tpm: None,
        }));
    }

    fn attestor(&mut self) -> &mut ophanim_attest::Attestor {
        self.h.attest.as_mut().expect("attestation runs")
    }

    /// Write command `op` with `arg`; then read the whole reply.
    fn att(&mut self, tid: Id, fd: i64, op: u32, arg: &[u8]) -> Result<Vec<u8>, i64> {
        let mut b = op.to_le_bytes().to_vec();
        b.extend_from_slice(arg);
        let buf = self.scratch(tid, 16384);
        self.poke(tid, buf, &b);
        let r = self.call(tid, nr::WRITE, &[fd as u64, buf, b.len() as u64]);
        if r < 0 {
            self.call(tid, nr::MUNMAP, &[buf, 16384]);
            return Err(r);
        }
        assert_eq!(r, b.len() as i64);
        let mut out = Vec::new();
        loop {
            // Small reads: the reply is consumed piece by piece.
            let n = self.call(tid, nr::READ, &[fd as u64, buf, 1000]);
            assert!(n >= 0, "read: {n}");
            if n == 0 {
                break;
            }
            out.extend(self.peek(tid, buf, n as usize));
        }
        self.call(tid, nr::MUNMAP, &[buf, 16384]);
        Ok(out)
    }

    /// `INFO`: (AK, session key, flags, session id).
    fn att_info(&mut self, tid: Id, fd: i64) -> (Vec<u8>, Vec<u8>, u64, u64) {
        use cherub_crypto::mldsa::PK_BYTES;
        let r = self.att(tid, fd, att::INFO, &[]).expect("INFO");
        let ak = r[16..16 + PK_BYTES].to_vec();
        (ak, r[16 + PK_BYTES..].to_vec(), g64(&r, 0), g64(&r, 8))
    }

    fn att_seal(&mut self, tid: Id, fd: i64) -> Result<u64, i64> {
        self.att(tid, fd, att::SEAL, &[]).map(|r| g64(&r, 0))
    }

    /// `QUOTE` for `nonce` (with a verifier KEM key if `ek`): (quote, sig, secret).
    fn att_quote(&mut self, tid: Id, fd: i64, nonce: &[u8; 32], ek: Option<&[u8]>) -> Result<QuoteParts, i64> {
        let mut a = nonce.to_vec();
        a.extend_from_slice(ek.unwrap_or(&[]));
        let r = self.att(tid, fd, att::QUOTE, &a)?;
        let (q, s, k) = (g32(&r, 0) as usize, g32(&r, 4) as usize, g32(&r, 8) as usize);
        assert_eq!(r.len(), 12 + q + s + k);
        Ok((r[12..12 + q].to_vec(), r[12 + q..12 + q + s].to_vec(), r[12 + q + s..].to_vec()))
    }

    fn att_verify(&mut self, tid: Id, fd: i64, nonce: &[u8; 32], quote: &[u8], sig: &[u8]) -> i64 {
        let mut a = nonce.to_vec();
        a.extend_from_slice(&(quote.len() as u32).to_le_bytes());
        a.extend_from_slice(quote);
        a.extend_from_slice(sig);
        match self.att(tid, fd, att::VERIFY, &a) {
            Ok(r) => {
                assert!(r.is_empty());
                0
            }
            Err(e) => e,
        }
    }

    fn att_hid(&mut self, tid: Id, fd: i64, max: u32) -> Result<(Vec<u8>, Vec<u8>, u32), i64> {
        let r = self.att(tid, fd, att::HID_BATCH, &max.to_le_bytes())?;
        let (count, b) = (g32(&r, 0), g32(&r, 4) as usize);
        Ok((r[12..12 + b].to_vec(), r[12 + b..].to_vec(), count))
    }

    /// `process_vm_readv` of `len` bytes at `addr` in `target`.
    fn vm_rw(&mut self, tid: Id, target: Id, addr: u64, len: u64, write: bool) -> (i64, u64) {
        let buf = self.scratch(tid, 4096);
        let iov = self.scratch(tid, 4096);
        self.poke(tid, iov, &[buf.to_le_bytes(), len.to_le_bytes(), addr.to_le_bytes(), len.to_le_bytes()].concat());
        let n = if write { nr::PROCESS_VM_WRITEV } else { nr::PROCESS_VM_READV };
        (self.call(tid, n, &[target as u64, iov, 1, iov + 16, 1, 0]), buf)
    }

    fn audits(&self, agent: AgentId, kind: AuditKind) -> usize {
        self.h.reg.agent(agent).map_or(0, |a| a.audit().count(kind))
    }
}

#[test]
fn a_sealed_game_gets_nonce_bound_quotes_and_signed_input() {
    use cherub_crypto::mldsa::PublicKey;
    use ophanim_attest::hid::{Device, HidEvent, HidVerifier, Kind};
    use ophanim_attest::quote;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/dev/aetherion-attest", O_RDWR);
    assert!(fd >= 0, "open: {fd}");
    assert_eq!(w.att_seal(pid, fd), Err(-ENODEV), "attestation is not running");
    w.start_attest();
    let (ak, _, _, session0) = w.att_info(pid, fd);
    assert_eq!(ak, w.attestor().ak_public().as_bytes().to_vec());
    assert_eq!(session0, 0, "not sealed yet");
    let ak = PublicKey::from_bytes(&ak).unwrap();
    // An unsealed process can quote, but gets no KEM secret.
    let nonce = [0x5a; 32];
    let (dk_seed, z) = ([9u8; 32], [10u8; 32]);
    let dk = cherub_crypto::mlkem::keygen(&dk_seed, &z);
    let ek = dk.encaps_key();
    assert_eq!(w.att_quote(pid, fd, &nonce, Some(ek.as_bytes())).unwrap_err(), -EPERM);
    let (q, s, _) = w.att_quote(pid, fd, &nonce, None).unwrap();
    assert!(quote::verify(&q, &s, &ak, &nonce).unwrap().session.is_none());

    // Seal: a session with its own key; the address space is sealed.
    let session = w.att_seal(pid, fd).unwrap();
    assert!(session > 0);
    assert_eq!(w.att_seal(pid, fd), Err(-EEXIST), "sealed once");
    assert_eq!(w.l.stats().enclaves_sealed, 1);
    assert_eq!(w.audits(w.me, AuditKind::EnclaveSealed), 1);
    let (_, skey, flags, s2) = w.att_info(pid, fd);
    assert_eq!(s2, session);
    let _ = flags;
    let skey = PublicKey::from_bytes(&skey).unwrap();

    // A nonce-bound quote naming the session, with a KEM secret only the
    // enclave and the verifier share.
    let (q, s, secret) = w.att_quote(pid, fd, &nonce, Some(ek.as_bytes())).unwrap();
    let got = quote::verify(&q, &s, &ak, &nonce).unwrap();
    let claim = got.session.unwrap();
    assert_eq!((claim.id, claim.pid), (session, pid as u64));
    assert_eq!(claim.key, skey.fingerprint());
    assert_eq!(claim.exe_digest, cherub_crypto::sha2::sha256(&[&prog()]), "bound to the program");
    let (_, ct) = got.kem.clone().unwrap();
    assert_eq!(dk.decapsulate(&ct).to_vec(), secret, "the verifier derives the same secret");
    // The program's measurement is in the log the quote commits to.
    assert!(got.check_log(w.attestor().log()).is_ok());
    // VERIFY: the real one passes; a tampered quote, a wrong nonce or a
    // forged signature do not.
    assert_eq!(w.att_verify(pid, fd, &nonce, &q, &s), 0);
    let mut bad = q.clone();
    bad[100] ^= 1; // a PCR value
    assert_eq!(w.att_verify(pid, fd, &nonce, &bad, &s), -EBADMSG);
    let mut bad_sig = s.clone();
    bad_sig[100] ^= 0x80;
    assert_eq!(w.att_verify(pid, fd, &nonce, &q, &bad_sig), -EBADMSG);
    assert_eq!(w.att_verify(pid, fd, &[0x5b; 32], &q, &s), -ESTALE, "another nonce");

    // Hardware input goes to the focused session, signed in batches.
    assert_eq!(w.att_hid(pid, fd, 64), Err(-EAGAIN), "no input yet");
    for i in 0..5u16 {
        let e =
            HidEvent { tsc: 2_000 + u64::from(i), device: Device::Keyboard, kind: Kind::Key, code: 30 + i, value: 1 };
        w.attestor().hid_input(e);
    }
    let (bytes, sig, count) = w.att_hid(pid, fd, 64).unwrap();
    assert_eq!(count, 5);
    let mut v = HidVerifier::new(session, skey.clone());
    let batch = v.check(&bytes, &sig).unwrap();
    assert_eq!(batch.events.len(), 5);
    assert_eq!(batch.events[4].code, 34);
    let mut forged = bytes.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(HidVerifier::new(session, skey).check(&forged, &sig).is_err(), "edited input is rejected");
    // There is no way to inject input as hardware.
    assert_eq!(w.att(pid, fd, att::HID_INJECT, &[0; 16]), Err(-EPERM));
    assert_eq!(w.att(pid, fd, att::HID_INJECT, &[]), Err(-EPERM));
    assert_eq!(w.l.stats().hid_spoof_denied, 2);
    assert_eq!(w.audits(w.me, AuditKind::HidSpoofDenied), 2);
    // The log for verifiers to replay.
    let log = ophanim_attest::pcr::MeasurementLog::decode(&w.att(pid, fd, att::LOG, &[]).unwrap()).unwrap();
    assert!(!log.events().iter().any(|e| e.data.ends_with(b"/bin/prog")), "loaded before attestation started");
    let other = w.start("/bin/prog", &["other"], rw());
    let measured =
        |w: &mut World| w.attestor().log().events().iter().filter(|e| e.data.ends_with(b"/bin/prog")).count();
    assert_eq!(measured(&mut w), 1, "programs are measured as they load");
    let again = w.start("/bin/prog", &["again"], rw());
    assert_eq!(measured(&mut w), 1, "once per distinct program");
    for p in [other, again] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    // Malformed commands and other system calls.
    assert_eq!(w.att(pid, fd, 99, &[]), Err(-EINVAL));
    assert_eq!(w.att(pid, fd, att::QUOTE, &[0; 31]), Err(-EINVAL));
    assert_eq!(w.write_str(pid, fd, b"ab"), -EINVAL);
    assert_eq!(w.call(pid, nr::IOCTL, &[fd as u64, 0xB701, 0]), -ENOTTY);
    // A new command replaces an unread reply.
    let buf = w.scratch(pid, 4096);
    w.poke(pid, buf + 8, &att::INFO.to_le_bytes());
    assert_eq!(w.call(pid, nr::WRITE, &[fd as u64, buf + 8, 4]), 4);
    assert_eq!(w.call(pid, nr::WRITE, &[fd as u64, buf + 8, 4]), 4);
    let total = w.call(pid, nr::READ, &[fd as u64, buf, 4096]);
    assert_eq!(total as usize, 16 + 2 * cherub_crypto::mldsa::PK_BYTES, "one reply");
    assert_eq!(w.call(pid, nr::READ, &[fd as u64, buf, 4096]), 0);
    // Exit ends the session.
    assert_eq!(w.attestor().sessions(), 1);
    w.exit(pid, 0);
    w.l.reap(pid);
    assert_eq!(w.attestor().sessions(), 0, "exit unseals");
    w.assert_no_leaks();
}

#[test]
fn intruders_cannot_read_write_debug_or_inspect_a_sealed_enclave() {
    let mut w = world();
    w.start_attest();
    let game = w.start("/bin/prog", &["game"], rw());
    let spy = w.start("/bin/prog", &["spy"], rw());
    let secret = w.scratch(game, 4096);
    w.poke(game, secret, b"wallhack target");
    // Before sealing, another process may read it (as on Linux).
    let (n, buf) = w.vm_rw(spy, game, secret, 15, false);
    assert_eq!(n, 15);
    assert_eq!(w.peek(spy, buf, 15), b"wallhack target");
    let fd = w.open(game, "/dev/aetherion-attest", O_RDWR);
    let session = w.att_seal(game, fd).unwrap();

    let path = |p: Id, f: &str| std::format!("/proc/{p}/{f}");
    assert_eq!(w.vm_rw(spy, game, secret, 15, false).0, -EPERM, "read");
    let (n, _) = w.vm_rw(spy, game, secret, 15, true);
    assert_eq!(n, -EPERM, "write");
    assert_eq!(w.peek(game, secret, 15), b"wallhack target", "untouched");
    assert_eq!(w.call(spy, nr::PTRACE, &[16, game as u64, 0, 0]), -EPERM, "PTRACE_ATTACH");
    for f in ["mem", "maps", "environ"] {
        let p = path(game, f);
        assert_eq!(w.open(spy, &p, 0), -EACCES, "{p}");
    }
    assert_eq!(w.open(spy, &path(game, "mem"), O_RDWR), -EACCES, "tampering through /proc");
    assert_eq!(w.l.stats().enclave_denied, 7);
    assert_eq!(w.audits(w.me, AuditKind::EnclaveDenied), 7, "in the personality's chain");
    let spy_agent = w.l.procs[&spy].agent;
    assert_eq!(w.audits(spy_agent, AuditKind::EnclaveDenied), 7, "and the intruder's own");
    assert!(w.h.logs.iter().any(|l| l.contains("ReadMemory of sealed enclave")));
    // Nor can the spy forge input into the game's session.
    let sfd = w.open(spy, "/dev/aetherion-attest", O_RDWR);
    assert_eq!(w.att(spy, sfd, att::HID_INJECT, &[0; 16]), Err(-EPERM));
    assert_eq!(w.att_hid(spy, sfd, 8), Err(-ESRCH), "not its session");
    assert_eq!(w.call(spy, nr::CLOSE, &[sfd as u64]), 0);
    // The game itself still sees its own memory and /proc.
    assert_eq!(w.vm_rw(game, game, secret, 15, false).0, 15);
    assert!(!w.slurp(game, "/proc/self/maps").is_empty());

    // A fork copy stays sealed; exec leaves the seal with the old image.
    let child = w.call(game, nr::FORK, &[]) as Id;
    assert_eq!(w.vm_rw(spy, child, secret, 15, false).0, -EPERM, "the copy is sealed too");
    let p = w.cstr(game, "/bin/prog");
    let argv = w.scratch(game, 4096);
    w.poke(game, argv, &[0; 8]);
    w.sys(game, nr::EXECVE, &[p, argv, argv]);
    assert_eq!(w.attestor().sessions(), 0, "exec ended session {session}");
    let fresh = w.scratch(game, 4096);
    w.poke(game, fresh, b"public");
    assert_eq!(w.vm_rw(spy, game, fresh, 6, false).0, 6, "the new image is not sealed");
    assert_eq!(w.vm_rw(spy, child, secret, 15, false).0, -EPERM, "the fork copy still is");
    for p in [child, game, spy] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}

#[test]
fn attestation_is_bounded_by_its_capability() {
    let mut w = world();
    w.start_attest();
    // Revoked: no new descriptor, and every ioctl on an open one is refused.
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/dev/aetherion-attest", O_RDWR);
    assert!(fd >= 0);
    let (agent, cap) = (w.l.procs[&pid].agent, w.l.procs[&pid].attest.unwrap());
    w.h.reg.delete(agent, cap).unwrap();
    assert_eq!(w.open(pid, "/dev/aetherion-attest", O_RDWR), -EACCES);
    assert_eq!(w.att_seal(pid, fd), Err(-EACCES));
    assert_eq!(w.att_quote(pid, fd, &[1; 32], None).unwrap_err(), -EACCES);
    assert_eq!(w.attestor().sessions(), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

// ---- checkpoints (ophanim-snap) -------------------------------------------

mod checkpoints {
    use super::*;
    use ophanim_snap::{Checkpoint, Meta, PAGE, PageStore, VecStore};

    const KEY: [u8; 32] = [3; 32];
    type Ck = Checkpoint<Box<[u8; PAGE]>>;

    /// Park every thread of `pid`: blocked ones re-enter their call, the
    /// others are "preempted".
    pub(super) fn park_all(w: &mut World, pid: Id, blocked: &[Id]) {
        w.l.freeze(pid).unwrap();
        w.pump();
        assert_eq!(w.l.all_parked(pid), Some(false));
        let tids: Vec<Id> = w.l.procs[&pid].threads.iter().copied().collect();
        for t in tids {
            if blocked.contains(&t) {
                assert_eq!(w.resume(t), Out::Blocked(None), "parks in its call");
            } else {
                let mut c = w.ctx[&t].clone();
                assert_eq!(w.l.preempted(&mut w.h, t, &mut c), Step::Wait { deadline: None });
                assert_eq!(w.l.resume_parked(&mut w.h, t), None, "stays parked while frozen");
            }
        }
        assert_eq!(w.l.all_parked(pid), Some(true));
    }

    /// What the kernel does: capture, copy every page into a sealed image.
    pub(super) fn checkpoint(w: &mut World, pid: Id, id: u64, store: &mut VecStore) -> Ck {
        let c = w.l.capture(pid, id).unwrap();
        let mut cp = Ck::new(Meta { id, pid: c.pid, comm: c.comm.clone(), created_ns: 0, generation: 0 });
        cp.threads = c.threads.clone();
        cp.regions = c.regions.clone();
        cp.handles = c.handles.clone();
        cp.process = c.process.clone();
        let h = &mut w.h;
        c.mm.for_each_page(
            |req| crate::jobs::run_fill(h, req).map_err(|_| 0),
            |va, prot, data| cp.add_page(store, &KEY, va, prot.bits(), data).map_err(|_| va),
            |va| va,
        )
        .unwrap();
        w.l.finish_capture(c);
        cp.seal(&KEY).unwrap();
        cp
    }

    /// What the kernel does before a restore / fork: verify, rebuild.
    pub(super) fn rebuild(w: &mut World, cp: &Ck, store: &VecStore) -> crate::mm::Mm<MockSpace> {
        cp.verify(store, &KEY).unwrap();
        let space = w.h.new_space().unwrap();
        let mut mm = crate::build_mm(space, &cp.regions, &cp.process).unwrap();
        let mut buf = [0u8; PAGE];
        for p in &cp.pages {
            store.load(&p.page, &mut buf);
            mm.restore_page(p.va, Prot::from_bits(p.prot), &buf).unwrap();
        }
        mm
    }

    use crate::Prot;

    #[test]
    fn a_frozen_process_is_captured_rewound_and_forked() {
        let mut w = world();
        // Small programs are prefilled at exec: this is about demand paging.
        w.l.prefill = false;
        let pid = w.start("/bin/prog", &["prog"], rw());
        let mem = w.scratch(pid, 8 * 4096);
        let (word, stack) = (mem, mem + 8 * 4096);
        w.poke(pid, mem + 4096, b"state A: the world before");
        w.poke(pid, word, &5u32.to_le_bytes());
        // A second thread blocked in a futex wait, a file open at an offset,
        // a handler and a mask.
        let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, stack, mem + 8, 0, 0x7000_2000]) as Id;
        assert_eq!(w.sys(t, nr::FUTEX, &[word, 128, 5, 0]), Out::Blocked(None));
        let fd = w.open(pid, "/tmp/save", O_RDWR | O_CREAT);
        assert_eq!(w.write_str(pid, fd, b"slot-A"), 6);
        let act = w.scratch(pid, 4096);
        w.poke(
            pid,
            act,
            &[0x40_1100u64.to_le_bytes(), 0x0400_0000u64.to_le_bytes(), 0x40_1200u64.to_le_bytes(), 0u64.to_le_bytes()]
                .concat(),
        );
        assert_eq!(w.call(pid, nr::RT_SIGACTION, &[31, act, 0, 8]), 0);
        assert_eq!(w.call(pid, nr::UMASK, &[0o077]), 0o022);
        // MDWE and a membarrier registration are process state too.
        assert_eq!(w.call(pid, nr::PRCTL, &[65, 1, 0, 0, 0]), 0);
        assert_eq!(w.call(pid, nr::MEMBARRIER, &[16, 0, 0]), 0);
        let pages_before = w.l.mm(pid).unwrap().pages();
        // A checkpoint reads in the program's pages not filled yet.
        let unfilled = w.l.mm(pid).unwrap().unfilled_pages();
        assert!(unfilled > 0, "read-only program pages are filled on demand");

        // Not frozen / not parked yet: refused.
        assert_eq!(w.l.capture(pid, 1).unwrap_err(), EBUSY);
        park_all(&mut w, pid, &[t]);
        let parks = w.l.stats().parks;
        assert_eq!(w.resume(t), Out::Blocked(None), "a spurious wake-up parks again");
        assert_eq!(w.l.stats().parks, parks, "same image");
        let mut store = VecStore::default();
        let cp = checkpoint(&mut w, pid, 1, &mut store);
        assert_eq!(cp.threads.len(), 2);
        let tt = cp.threads.iter().find(|x| x.tid == t).unwrap();
        assert_eq!(tt.restart, Some(nr::FUTEX), "the blocked call restarts");
        assert_eq!(store.live, pages_before + unfilled);
        w.l.thaw(pid);
        w.pump();
        // Thawed: the futex waiter is still waiting, the main thread runs.
        assert_eq!(w.resume(t), Out::Blocked(None));
        let mut c = w.ctx[&pid].clone();
        assert_eq!(w.l.resume_parked(&mut w.h, pid), Some(Step::Resume));
        assert_eq!(w.l.preempted(&mut w.h, pid, &mut c), Step::Resume);

        // Mutate: memory, the file offset, umask, a new descriptor, a thread.
        w.poke(pid, mem + 4096, b"state B: everything changed");
        assert_eq!(w.write_str(pid, fd, b"-and-B"), 6);
        let extra = w.open(pid, "/etc/motd", 0);
        assert_eq!(w.call(pid, nr::UMASK, &[0o002]), 0o077);
        assert_eq!(w.call(pid, nr::MEMBARRIER, &[4, 0, 0]), 0);
        assert_eq!(w.call(pid, nr::PRCTL, &[38, 1, 0, 0, 0]), 0, "PR_SET_NO_NEW_PRIVS after the capture");
        let more = w.scratch(pid, 4096 * 4);
        w.poke(pid, more, b"new memory");
        let t3 = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, stack - 4096, mem + 8, 0, 0]) as Id;
        let zero = w.scratch(pid, 4096);
        assert_eq!(w.sys(t3, nr::NANOSLEEP, &[zero, 0]), Out::Val(0));

        // Rewind.
        park_all(&mut w, pid, &[t]);
        let mm = rebuild(&mut w, &cp, &store);
        w.l.restore(&mut w.h, pid, 1, &cp.threads, &cp.handles, &cp.process, mm).unwrap();
        w.pump();
        assert_eq!(w.l.stats().restores, 1);
        assert_eq!(w.peek(pid, mem + 4096, 25), b"state A: the world before");
        assert_eq!(w.l.mm(pid).unwrap().pages(), pages_before + unfilled, "the new mapping is gone");
        let tids: Vec<Id> = w.l.procs[&pid].threads.iter().copied().collect();
        assert_eq!(tids, [pid, t], "the same threads, the extra one gone");
        assert!(!w.l.threads.contains_key(&t3));
        assert_eq!(w.l.procs[&pid].fds.get(&(extra as i32)).map(|f| f.file), None, "opened later: closed");
        assert_eq!(w.call(pid, nr::UMASK, &[0o022]), 0o077, "umask rewound");
        assert_eq!(w.call(pid, nr::PRCTL, &[66, 0, 0, 0, 0]), 1, "MDWE kept");
        assert_eq!(w.call(pid, nr::PRCTL, &[39, 0, 0, 0, 0]), 1, "no_new_privs is never cleared, not by a rewind");
        assert_eq!(w.call(pid, nr::MEMBARRIER, &[512, 0, 0]), 16, "registrations rewound");
        assert_eq!(w.call(pid, nr::LSEEK, &[fd as u64, 0, 1]), 6, "offset rewound");
        // The waiter's context was rewound to its SYSCALL: issue it again.
        assert_eq!(w.ctx[&t].regs.rax, nr::FUTEX);
        assert_eq!(w.ctx[&t].fs_base, 0x7000_2000);
        assert_eq!(w.resume(t), Out::Blocked(None), "waiting on the futex again");
        assert_eq!(w.call(pid, nr::FUTEX, &[word, 128 | 1, 1]), 1);
        assert_eq!(w.resume(t), Out::Val(0));
        // Kernel threads of the replaced threads: host ids no longer match.
        assert!(w.l.owns(pid, pid as u64), "re-attached by the test pump");

        // Branch: a new process from the same checkpoint.
        let mm = rebuild(&mut w, &cp, &store);
        let child = w.l.fork_checkpoint(&mut w.h, 1, pid, &cp.threads, &cp.handles, &cp.process, mm).unwrap();
        w.pump();
        assert_ne!(child, pid);
        assert_eq!(w.l.procs[&child].threads.len(), 2);
        assert_eq!(w.peek(child, mem + 4096, 25), b"state A: the world before");
        assert_eq!(w.call(child, nr::GETPID, &[]), i64::from(child));
        assert_eq!(w.call(child, nr::LSEEK, &[fd as u64, 0, 1]), 6, "same description");
        assert_eq!(w.call(child, nr::UMASK, &[0o022]), 0o077);
        assert_eq!(w.call(child, nr::PRCTL, &[39, 0, 0, 0, 0]), 0, "the image's no_new_privs");
        let kids: Vec<Id> = w.l.procs[&child].threads.iter().copied().filter(|&x| x != child).collect();
        assert_eq!(w.ctx[&kids[0]].regs.rax, nr::FUTEX);

        // Tampered images are refused with nothing changed.
        let mut bad = cp.threads.clone();
        bad[0].context[8 + 15 * 8 + 7] = 0xff; // RIP in the kernel half
        let mm = rebuild(&mut w, &cp, &store);
        park_all(&mut w, pid, &[]);
        assert_eq!(w.l.restore(&mut w.h, pid, 1, &bad, &cp.handles, &cp.process, mm).unwrap_err(), EINVAL);
        let mm = rebuild(&mut w, &cp, &store);
        let mut forged = cp.handles.clone();
        forged[0].file = 999_999;
        assert_eq!(w.l.restore(&mut w.h, pid, 1, &cp.threads, &forged, &cp.process, mm).unwrap_err(), EBADF);
        let mm = rebuild(&mut w, &cp, &store);
        assert_eq!(w.l.restore(&mut w.h, pid, 2, &cp.threads, &cp.handles, &cp.process, mm).unwrap_err(), ENOENT);
        w.pump();
        assert_eq!(w.peek(pid, mem + 4096, 25), b"state A: the world before");
        w.l.thaw(pid);
        w.pump();

        // Teardown: every process, then the checkpoint.
        for p in [child, pid] {
            let others: Vec<Id> = w.l.procs[&p].threads.iter().copied().filter(|&x| x != p).collect();
            w.exit(p, 0);
            for o in others {
                assert_eq!(w.resume(o), Out::Exit);
            }
            w.l.reap(p);
        }
        assert_eq!(w.l.checkpoint_holds(), 1);
        w.l.release_checkpoint(&mut w.h, 1);
        w.pump();
        cp.release(&mut store);
        assert_eq!(store.live, 0);
        w.assert_no_leaks();
    }

    #[test]
    fn capture_refuses_what_it_cannot_own() {
        let mut w = world();
        let pid = w.start("/bin/prog", &["prog"], rw());
        // A vfork child shares its parent's space.
        let Out::Blocked(None) = w.sys(pid, nr::VFORK, &[]) else { panic!("vfork") };
        let child = *w.l.procs[&pid].children.iter().next().unwrap();
        park_all(&mut w, child, &[]);
        assert_eq!(w.l.capture(child, 1).unwrap_err(), EOPNOTSUPP);
        w.l.thaw(child);
        w.exit(child, 0);
        w.pump();
        assert_eq!(w.resume(pid), Out::Val(i64::from(child)));
        // A GPU session is not the process's to copy.
        let gpu = w.open(pid, "/dev/dri/card0", O_RDWR);
        assert!(gpu >= 0);
        park_all(&mut w, pid, &[]);
        assert_eq!(w.l.capture(pid, 1).unwrap_err(), EOPNOTSUPP);
        assert_eq!(w.l.checkpoint_holds(), 0, "a refused capture holds nothing");
        w.l.thaw(pid);
        assert_eq!(w.call(pid, nr::CLOSE, &[gpu as u64]), 0);
        // Neither is an eventfd or a timerfd.
        for (n, a) in [(nr::EVENTFD2, [0u64, 0]), (nr::TIMERFD_CREATE, [1, 0])] {
            let fd = w.call(pid, n, &a);
            park_all(&mut w, pid, &[]);
            assert_eq!(w.l.capture(pid, 1).unwrap_err(), EOPNOTSUPP);
            w.l.thaw(pid);
            assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
        }
        // A kill while parked ends the thread.
        park_all(&mut w, pid, &[]);
        w.l.kill(&mut w.h, pid, 9);
        assert_eq!(w.l.resume_parked(&mut w.h, pid), Some(Step::Exit));
        w.pump();
        assert!(w.l.exit_status(pid).is_some());
        w.l.reap(pid);
        let _ = w.l.reap(child);
        w.assert_no_leaks();
    }
}

// ---- native Win32 fast paths and soft-start hooks (virtue-win32) -------

mod win32 {
    use super::*;
    use crate::Prot;
    use crate::win32::{AdaptEvent, VALUES_ONLY, WIN32_CALL, WIN32_IMPORT};
    use virtue_win32::nt::{access, disposition, mem, page, status};
    use virtue_win32::{MissingSymbol, ShimRef};

    /// A Win32 program's view: one scratch area per thread for arguments
    /// and out-parameters.
    struct Nt {
        area: BTreeMap<Id, u64>,
    }

    const OUT: u64 = 0x100;
    const OUT2: u64 = 0x140;
    const TMO: u64 = 0x180;
    const IOSB: u64 = 0x1c0;
    const BUF: u64 = 0x800;
    const ARGS: u64 = 0xf00;

    impl Nt {
        fn new() -> Self {
            Self { area: BTreeMap::new() }
        }
        fn area(&mut self, w: &mut World, tid: Id) -> u64 {
            if let Some(&a) = self.area.get(&tid) {
                return a;
            }
            let a = w.scratch(tid, 4096);
            self.area.insert(tid, a);
            a
        }
        fn import(&mut self, w: &mut World, tid: Id, dll: &str, sym: &str, hint: &str) -> i64 {
            let a = self.area(w, tid);
            w.poke(tid, a + 0x400, dll.as_bytes());
            w.poke(tid, a + 0x500, sym.as_bytes());
            w.poke(tid, a + 0x600, hint.as_bytes());
            let l = |s: &str| s.len() as u64;
            w.call(tid, WIN32_IMPORT, &[a + 0x400, l(dll), a + 0x500, l(sym), a + 0x600, l(hint)])
        }
        fn nt(&mut self, w: &mut World, tid: Id, sym: &str) -> u64 {
            let dll = if sym.starts_with("Nt") { "ntdll" } else { "kernel32" };
            let s = self.import(w, tid, dll, sym, "");
            assert!(s >= 0, "{sym}: {s}");
            s as u64
        }
        /// Call `sym`; arguments that are scratch offsets are relocated.
        fn sys(&mut self, w: &mut World, tid: Id, sym: &str, args: &[u64]) -> Out {
            let slot = self.nt(w, tid, sym);
            let a = self.area(w, tid);
            let bytes: Vec<u8> = args.iter().flat_map(|v| v.to_le_bytes()).collect();
            w.poke(tid, a + ARGS, &bytes);
            w.sys(tid, WIN32_CALL, &[slot, a + ARGS, args.len() as u64])
        }
        fn call(&mut self, w: &mut World, tid: Id, sym: &str, args: &[u64]) -> u32 {
            match self.sys(w, tid, sym, args) {
                Out::Val(v) => v as u32,
                o => panic!("{sym}: {o:?}"),
            }
        }
        fn at(&mut self, w: &mut World, tid: Id, off: u64) -> u64 {
            self.area(w, tid) + off
        }
        fn u64(&mut self, w: &mut World, tid: Id, off: u64) -> u64 {
            let a = self.at(w, tid, off);
            w.u64_at(tid, a)
        }
        fn event(&mut self, w: &mut World, tid: Id, manual: bool, signaled: bool) -> u64 {
            let out = self.at(w, tid, OUT);
            let ty = if manual { 0 } else { 1 };
            assert_eq!(self.call(w, tid, "NtCreateEvent", &[out, 0x1F_0003, 0, ty, u64::from(signaled)]), 0);
            self.u64(w, tid, OUT)
        }
        fn wait0(&mut self, w: &mut World, tid: Id, h: u64) -> u32 {
            let t = self.at(w, tid, TMO);
            w.poke(tid, t, &0i64.to_le_bytes());
            self.call(w, tid, "NtWaitForSingleObject", &[h, 0, t])
        }
        /// NtCreateFile of `path` (an NT path).
        fn create(&mut self, w: &mut World, tid: Id, path: &str, mask: u32, disp: u32) -> u32 {
            let a = self.area(w, tid);
            let units: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
            w.poke(tid, a + 0x300, &units);
            let mut us = [0u8; 16];
            us[0..2].copy_from_slice(&(units.len() as u16).to_le_bytes());
            us[2..4].copy_from_slice(&(units.len() as u16).to_le_bytes());
            us[8..16].copy_from_slice(&(a + 0x300).to_le_bytes());
            w.poke(tid, a + 0x2c0, &us);
            let mut oa = [0u8; 48];
            oa[0..4].copy_from_slice(&48u32.to_le_bytes());
            oa[16..24].copy_from_slice(&(a + 0x2c0).to_le_bytes());
            w.poke(tid, a + 0x280, &oa);
            let args = [a + OUT, u64::from(mask), a + 0x280, a + IOSB, 0, 0x80, 0, u64::from(disp), 0x20, 0, 0];
            self.call(w, tid, "NtCreateFile", &args)
        }
        fn io(&mut self, w: &mut World, tid: Id, write: bool, h: u64, data_len: u64, at: Option<u64>) -> u32 {
            let a = self.area(w, tid);
            let off = match at {
                Some(o) => {
                    w.poke(tid, a + TMO, &o.to_le_bytes());
                    a + TMO
                }
                None => 0,
            };
            let f = if write { "NtWriteFile" } else { "NtReadFile" };
            self.call(w, tid, f, &[h, 0, 0, 0, a + IOSB, a + BUF, data_len, off, 0])
        }
    }

    fn finish(w: &mut World, pid: Id) {
        w.exit(pid, 0);
        w.l.reap(pid);
        assert_eq!(w.l.win32_residue(), (0, 0));
        w.assert_no_leaks();
    }

    #[test]
    fn ring3_reaches_the_native_fast_paths() {
        let mut w = world();
        let pid = w.start("/bin/prog", &["prog"], rw());
        let mut nt = Nt::new();
        // GetProcAddress: names checked, one slot per symbol.
        assert_eq!(nt.import(&mut w, pid, "C:\\evil.dll", "x", ""), -EINVAL);
        let s1 = nt.nt(&mut w, pid, "NtClose");
        assert_eq!(nt.nt(&mut w, pid, "NtClose"), s1);
        assert_eq!(w.call(pid, WIN32_CALL, &[s1, 0, 17]), -EINVAL);
        // Sync objects over the kernel NT-sync engine.
        let e = nt.event(&mut w, pid, true, false);
        assert_eq!(nt.wait0(&mut w, pid, e), status::TIMEOUT);
        let out2 = nt.at(&mut w, pid, OUT2);
        assert_eq!(nt.call(&mut w, pid, "NtSetEvent", &[e, out2]), 0);
        assert_eq!(nt.wait0(&mut w, pid, e), status::WAIT_0);
        assert_eq!(w.l.ntsync_residue().0, 1);
        // QPC: 10 MHz, monotonic, a BOOL API.
        let out = nt.at(&mut w, pid, OUT);
        assert_eq!(nt.call(&mut w, pid, "QueryPerformanceFrequency", &[out]), 1);
        assert_eq!(nt.u64(&mut w, pid, OUT), 10_000_000);
        assert_eq!(nt.call(&mut w, pid, "QueryPerformanceCounter", &[out]), 1);
        let t0 = nt.u64(&mut w, pid, OUT);
        w.h.now += 1_000_000;
        assert_eq!(nt.call(&mut w, pid, "QueryPerformanceCounter", &[out]), 1);
        assert_eq!(nt.u64(&mut w, pid, OUT) - t0, 10_000);
        // Values only: a pointer-writing native is refused outright.
        let slot = nt.nt(&mut w, pid, "QueryPerformanceCounter");
        let args = nt.at(&mut w, pid, ARGS);
        w.poke(pid, args, &out.to_le_bytes());
        assert_eq!(w.call(pid, WIN32_CALL, &[slot, args, 1 | VALUES_ONLY]), i64::from(status::INVALID_PARAMETER));
        // Virtual memory: W^X absolute.
        let (base, size) = (nt.at(&mut w, pid, OUT), nt.at(&mut w, pid, OUT2));
        let commit = u64::from(mem::COMMIT | mem::RESERVE);
        w.poke(pid, base, &0u64.to_le_bytes());
        w.poke(pid, size, &8192u64.to_le_bytes());
        let rwx = [u64::MAX, base, 0, size, commit, u64::from(page::EXECUTE_READWRITE)];
        assert_eq!(nt.call(&mut w, pid, "NtAllocateVirtualMemory", &rwx), status::DYNAMIC_CODE_BLOCKED);
        let rw_ = [u64::MAX, base, 0, size, commit, u64::from(page::READWRITE)];
        assert_eq!(nt.call(&mut w, pid, "NtAllocateVirtualMemory", &rw_), 0);
        let va = nt.u64(&mut w, pid, OUT);
        w.poke(pid, va + 10, b"jit code");
        let old = nt.at(&mut w, pid, TMO);
        let rx = [u64::MAX, base, size, u64::from(page::EXECUTE_READ), old];
        assert_eq!(nt.call(&mut w, pid, "NtProtectVirtualMemory", &rx), 0);
        assert_eq!(w.l.mm(pid).unwrap().vma(va).unwrap().1.prot, Prot::from_bits(5));
        let back = [u64::MAX, base, size, u64::from(page::EXECUTE_READWRITE), old];
        assert_eq!(nt.call(&mut w, pid, "NtProtectVirtualMemory", &back), status::DYNAMIC_CODE_BLOCKED);
        assert_eq!(w.peek(pid, va + 10, 8), b"jit code");
        w.poke(pid, size, &0u64.to_le_bytes());
        let free = [u64::MAX, base, size, u64::from(mem::RELEASE)];
        assert_eq!(nt.call(&mut w, pid, "NtFreeVirtualMemory", &free), 0);
        assert!(w.l.mm(pid).unwrap().vma(va).is_none());
        // Files over AetherionFS: a volume job each.
        let rwm = access::GENERIC_READ | access::GENERIC_WRITE;
        assert_eq!(nt.create(&mut w, pid, "\\??\\Z:\\tmp\\save.dat", rwm, disposition::OVERWRITE_IF), 0);
        let f = nt.u64(&mut w, pid, OUT);
        let buf = nt.at(&mut w, pid, BUF);
        w.poke(pid, buf, b"level 3, 1200 gold");
        let jobs = w.jobs;
        assert_eq!(nt.io(&mut w, pid, true, f, 18, None), 0);
        assert!(w.jobs > jobs, "the write ran as a job");
        assert_eq!(nt.io(&mut w, pid, false, f, 4, Some(9)), 0);
        assert_eq!(w.peek(pid, buf, 4), b"1200");
        assert_eq!(nt.io(&mut w, pid, false, f, 4, None), status::END_OF_FILE);
        assert_eq!(nt.call(&mut w, pid, "NtClose", &[f]), 0);
        assert_eq!(w.slurp(pid, "/tmp/save.dat"), b"level 3, 1200 gold");
        assert_eq!(nt.create(&mut w, pid, "\\??\\C:\\x", rwm, disposition::OPEN), status::OBJECT_PATH_NOT_FOUND);
        // A read-only process cannot create files; its denial is audited.
        let ro = w.start("/bin/prog", &["ro"], Rights::READ);
        let mut nt2 = Nt::new();
        assert_eq!(nt2.create(&mut w, ro, "\\??\\Z:\\tmp\\x", rwm, disposition::OVERWRITE_IF), status::ACCESS_DENIED);
        let agent = w.l.procs[&ro].agent;
        assert!(w.h.reg.agent(agent).unwrap().audit().count(AuditKind::Win32Denied) >= 1);
        assert_eq!(w.l.win32_stats(ro).unwrap().denied, 1);
        w.exit(ro, 0);
        w.l.reap(ro);
        // Handles stay until exit; teardown releases objects and caps.
        assert_eq!(w.l.win32_residue(), (1, 1));
        finish(&mut w, pid);
    }

    #[test]
    fn a_blocked_nt_wait_sleeps_and_a_revoked_capability_stops_handles() {
        let mut w = world();
        let pid = w.start("/bin/prog", &["prog"], rw());
        let mut nt = Nt::new();
        let e = nt.event(&mut w, pid, false, false);
        let mem = w.scratch(pid, 4 * 4096);
        let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 4 * 4096, mem, 0, 0]) as Id;
        // Thread t waits forever: it sleeps in the kernel, never spinning.
        assert_eq!(nt.sys(&mut w, t, "NtWaitForSingleObject", &[e, 0, 0]), Out::Blocked(None));
        assert_eq!(w.l.ntsync_residue().1, 1, "one queued wait");
        assert_eq!(nt.call(&mut w, pid, "NtSetEvent", &[e, 0]), 0);
        assert!(w.take_woken(t));
        assert_eq!(w.resume(t), Out::Val(i64::from(status::WAIT_0)));
        // A relative timeout comes back at its deadline.
        let tmo = nt.at(&mut w, t, TMO);
        w.poke(t, tmo, &(-20_000i64).to_le_bytes());
        let args = [e, 0, tmo];
        assert_eq!(nt.sys(&mut w, t, "NtWaitForSingleObject", &args), Out::Blocked(Some(w.h.now + 2_000_000)));
        w.h.now += 3_000_000;
        assert_eq!(w.resume(t), Out::Val(i64::from(status::TIMEOUT)));
        assert_eq!(w.l.ntsync_residue().1, 0);
        // Revoking the personality's NT-sync capability: every handle stops.
        let nt_cap = w.l.config().ntsync.unwrap();
        w.h.reg.revoke(w.me, nt_cap).unwrap();
        assert_eq!(nt.wait0(&mut w, pid, e), status::ACCESS_DENIED);
        assert_eq!(nt.call(&mut w, pid, "NtClose", &[e]), 0, "closing still works");
        assert_eq!(w.sys(t, nr::EXIT, &[0]), Out::Exit);
        finish(&mut w, pid);
    }

    fn xinput() -> MissingSymbol {
        MissingSymbol::new("xinput1_4", "XInputGetStateEx", "u32(u32,ptr)").unwrap()
    }

    #[test]
    fn missing_symbols_block_for_soft_start_and_sandboxes_contain() {
        let mut w = world();
        let pid = w.start("/bin/prog", &["game"], rw());
        let mut nt = Nt::new();
        let slot = nt.import(&mut w, pid, "XINPUT1_4.dll", "XInputGetStateEx", "u32(u32,ptr)") as u64;
        let args = nt.at(&mut w, pid, ARGS);
        w.poke(pid, args, &[2u64.to_le_bytes(), 0u64.to_le_bytes()].concat());
        let call = |w: &mut World| w.sys(pid, WIN32_CALL, &[slot, args, 2]);
        // Without the soft-start service: a clean error, audited.
        assert_eq!(call(&mut w), Out::Val(i64::from(status::ENTRYPOINT_NOT_FOUND)));
        let agent = w.l.procs[&pid].agent;
        assert_eq!(w.h.reg.agent(agent).unwrap().audit().count(AuditKind::Win32Missing), 1);
        assert!(w.l.take_adapt_events().is_empty());
        // With it: the thread blocks and the service hears of it, once.
        w.l.set_adapt(true);
        assert_eq!(call(&mut w), Out::Blocked(None));
        assert_eq!(w.l.take_adapt_events(), vec![AdaptEvent::Missing { pid, symbol: xinput() }]);
        assert_eq!(w.resume(pid), Out::Blocked(None), "a spurious wake-up waits on");
        assert!(w.l.take_adapt_events().is_empty());
        // Frozen while waiting: parked in the call, which restarts.
        w.l.freeze(pid).unwrap();
        assert_eq!(w.resume(pid), Out::Blocked(None));
        assert_eq!(w.l.all_parked(pid), Some(true));
        w.l.thaw(pid);
        assert_eq!(w.resume(pid), Out::Blocked(None));
        // A shim is bound: the process resumes on trial, in the sandbox.
        w.l.win32_bind(pid, &xinput(), ShimRef { id: 3, args: 2 }).unwrap();
        w.pump();
        assert!(w.take_woken(pid) && w.l.sandboxed(pid));
        assert_eq!(w.resume(pid), Out::Val(3002));
        // A fault on trial is contained: frozen and parked, not killed.
        let mut c = w.ctx[&pid].clone();
        assert_eq!(w.fault_on(pid, &mut c, 14, 4, 0xdead_0000), Step::Wait { deadline: None });
        assert_eq!(w.l.take_adapt_events(), vec![AdaptEvent::Fault { pid }]);
        assert!(w.l.exit_status(pid).is_none());
        assert_eq!(w.l.resume_parked(&mut w.h, pid), None, "stays parked");
        w.l.win32_leave(pid);
        assert_eq!(w.l.resume_parked(&mut w.h, pid), Some(Step::Resume));
        // A fault the program handles itself goes to its handler, on trial
        // too: nothing is contained (JavaScript engines, Wine fault on
        // purpose).
        w.l.win32_bind(pid, &xinput(), ShimRef { id: 3, args: 2 }).unwrap();
        assert!(w.l.sandboxed(pid));
        assert_eq!(w.sigaction(pid, 11, HANDLER, SA_SIGINFO_RESTORER, 0), 0);
        let mut c = w.ctx[&pid].clone();
        assert_eq!(w.fault_on(pid, &mut c, 14, 4, 0xdead_0000), Step::Resume);
        assert_eq!(c.regs.rip, HANDLER);
        assert!(w.l.take_adapt_events().is_empty(), "not contained");
        assert_eq!(w.sigaction(pid, 11, 0, 0, 0), 0);
        w.l.win32_leave(pid);
        // A trapping shim on trial blocks the caller for the rewind; outside
        // the sandbox it is only an error status.
        w.l.win32_bind(pid, &xinput(), ShimRef { id: 99, args: 2 }).unwrap();
        assert_eq!(call(&mut w), Out::Blocked(None));
        w.l.win32_leave(pid);
        w.l.win32_unbind(pid, 99);
        w.l.win32_bind(pid, &xinput(), ShimRef { id: 99, args: 2 }).unwrap();
        w.l.win32_leave(pid);
        assert_eq!(call(&mut w), Out::Val(i64::from(status::INTERNAL_ERROR)));
        // An exit request on trial is held; leaving the sandbox lets it go.
        w.l.win32_bind(pid, &xinput(), ShimRef { id: 4, args: 2 }).unwrap();
        assert_eq!(w.sys(pid, nr::EXIT_GROUP, &[0]), Out::Blocked(None));
        assert_eq!(w.l.take_adapt_events(), vec![AdaptEvent::Exit { pid, code: 0 }]);
        assert_eq!(w.ctx[&pid].regs.rax, nr::EXIT_GROUP, "rewound to re-issue");
        w.l.win32_leave(pid);
        // Promotion serves everyone; retirement stops it everywhere.
        let other = w.start("/bin/prog", &["other"], rw());
        let mut nt2 = Nt::new();
        let s2 = nt2.import(&mut w, other, "xinput1_4", "XInputGetStateEx", "") as u64;
        let a2 = nt2.at(&mut w, other, ARGS);
        assert_eq!(w.sys(other, WIN32_CALL, &[s2, a2, 0]), Out::Blocked(None));
        assert!(w.l.win32_promote(&xinput(), ShimRef { id: 5, args: 1 }));
        w.pump();
        assert!(w.take_woken(other));
        assert_eq!(w.resume(other), Out::Val(5000));
        w.l.win32_retire(5);
        assert_eq!(w.sys(other, WIN32_CALL, &[s2, a2, 0]), Out::Blocked(None));
        w.l.win32_give_up(other, &xinput());
        assert_eq!(w.resume(other), Out::Val(i64::from(status::ENTRYPOINT_NOT_FOUND)));
        w.l.take_adapt_events();
        assert_eq!(w.resume(pid), Out::Exit, "the held exit completes");
        assert_eq!(w.l.take_adapt_events(), vec![AdaptEvent::Gone { pid }]);
        w.l.reap(pid);
        finish(&mut w, other);
    }

    #[test]
    fn win32_state_is_checkpointed_and_rewound() {
        use super::checkpoints::{checkpoint, park_all, rebuild};
        let mut w = world();
        let pid = w.start("/bin/prog", &["game"], rw());
        let mut nt = Nt::new();
        let e = nt.event(&mut w, pid, true, true);
        let out = nt.at(&mut w, pid, OUT);
        assert_eq!(nt.call(&mut w, pid, "NtCreateSemaphore", &[out, 0x1F_0003, 0, 2, 5]), 0);
        let s = nt.u64(&mut w, pid, OUT);
        let dup = nt.at(&mut w, pid, OUT2);
        assert_eq!(nt.call(&mut w, pid, "NtDuplicateObject", &[u64::MAX, e, u64::MAX, dup, 0, 0, 2]), 0);
        let e2 = nt.u64(&mut w, pid, OUT2);
        let rwm = access::GENERIC_READ | access::GENERIC_WRITE;
        assert_eq!(nt.create(&mut w, pid, "\\??\\Z:\\tmp\\slot.dat", rwm, disposition::OVERWRITE_IF), 0);
        let f = nt.u64(&mut w, pid, OUT);
        let buf = nt.at(&mut w, pid, BUF);
        w.poke(pid, buf, b"AAAA");
        assert_eq!(nt.io(&mut w, pid, true, f, 4, None), 0);
        // The game then misses a symbol: checkpoint it, parked in the call.
        w.l.set_adapt(true);
        let slot = nt.import(&mut w, pid, "xinput1_4", "XInputGetStateEx", "") as u64;
        let args = nt.at(&mut w, pid, ARGS);
        assert_eq!(w.sys(pid, WIN32_CALL, &[slot, args, 0]), Out::Blocked(None));
        park_all(&mut w, pid, &[pid]);
        let mut store = ophanim_snap::VecStore::default();
        let cp = checkpoint(&mut w, pid, 1, &mut store);
        assert_eq!(cp.threads[0].restart, Some(WIN32_CALL));
        w.l.thaw(pid);
        // On trial: the state changes.
        w.l.win32_bind(pid, &xinput(), ShimRef { id: 3, args: 0 }).unwrap();
        assert_eq!(w.resume(pid), Out::Val(3000));
        assert_eq!(nt.call(&mut w, pid, "NtResetEvent", &[e, 0]), 0);
        assert_eq!(nt.call(&mut w, pid, "NtClose", &[s]), 0);
        w.poke(pid, buf, b"BBBB");
        assert_eq!(nt.io(&mut w, pid, true, f, 4, None), 0);
        assert_eq!(nt.wait0(&mut w, pid, e2), status::TIMEOUT);
        // Rewind: handles, object states, file offset and bindings as they
        // were; the call is issued again and misses the symbol again.
        park_all(&mut w, pid, &[]);
        let mm = rebuild(&mut w, &cp, &store);
        w.l.restore(&mut w.h, pid, 1, &cp.threads, &cp.handles, &cp.process, mm).unwrap();
        w.pump();
        assert!(!w.l.sandboxed(pid));
        assert_eq!(w.l.win32_residue(), (1, 4));
        assert_eq!(w.resume(pid), Out::Blocked(None), "missing again: the trial shim is gone");
        w.l.take_adapt_events();
        w.l.win32_give_up(pid, &xinput());
        assert_eq!(w.resume(pid), Out::Val(i64::from(status::ENTRYPOINT_NOT_FOUND)));
        assert_eq!(nt.wait0(&mut w, pid, e2), status::WAIT_0, "event signaled again, shared by both handles");
        assert_eq!(nt.call(&mut w, pid, "NtResetEvent", &[e, 0]), 0);
        assert_eq!(nt.wait0(&mut w, pid, e2), status::TIMEOUT);
        let prev = nt.at(&mut w, pid, OUT2);
        assert_eq!(nt.call(&mut w, pid, "NtReleaseSemaphore", &[s, 1, prev]), 0);
        assert_eq!(nt.u64(&mut w, pid, OUT2) as u32, 2, "count as checkpointed");
        w.poke(pid, buf, b"CC");
        assert_eq!(nt.io(&mut w, pid, true, f, 2, None), 0, "offset 4, as checkpointed");
        for h in [e, e2, s, f] {
            assert_eq!(nt.call(&mut w, pid, "NtClose", &[h]), 0);
        }
        assert_eq!(w.slurp(pid, "/tmp/slot.dat"), b"AAAACCBB", "the volume is the kernel's to rewind");
        w.l.release_checkpoint(&mut w.h, 1);
        cp.release(&mut store);
        finish(&mut w, pid);
    }
}

#[path = "tests_desktop.rs"]
mod desktop;

#[test]
fn cpu_time_reaches_getrusage_times_clocks_and_procfs() {
    use crate::CpuTime;
    const MS: u64 = 1_000_000;
    let t = |user_ms: u64, system_ms: u64| CpuTime { user_ns: user_ms * MS, system_ns: system_ms * MS, idle_ns: 0 };
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let child = w.call(pid, nr::FORK, &[]) as Id;
    // Host ids are the Linux tids in the test host.
    w.h.thread_time.insert(pid as u64, t(1230, 450));
    w.h.thread_time.insert(child as u64, t(700, 300));
    let ru = w.scratch(pid, 4096);
    let tv = |w: &mut World, at: u64| (w.u64_at(pid, at), w.u64_at(pid, at + 8));
    // RUSAGE_SELF and RUSAGE_THREAD: the one thread's time, as timevals.
    assert_eq!(w.call(pid, nr::GETRUSAGE, &[0, ru]), 0);
    assert_eq!((tv(&mut w, ru), tv(&mut w, ru + 16)), ((1, 230_000), (0, 450_000)));
    assert_eq!(w.call(pid, nr::GETRUSAGE, &[1, ru]), 0);
    assert_eq!(tv(&mut w, ru), (1, 230_000));
    assert_eq!(w.call(pid, nr::GETRUSAGE, &[(-1i64) as u64, ru]), 0);
    assert_eq!((tv(&mut w, ru), tv(&mut w, ru + 16)), ((0, 0), (0, 0)), "no child collected yet");
    assert_eq!(w.call(pid, nr::GETRUSAGE, &[7, ru]), -EINVAL);
    // CPU clocks: user + system.
    assert_eq!(w.call(pid, nr::CLOCK_GETTIME, &[2, ru]), 0);
    assert_eq!(tv(&mut w, ru), (1, 680_000_000), "CLOCK_PROCESS_CPUTIME_ID");
    assert_eq!(w.call(pid, nr::CLOCK_GETTIME, &[3, ru]), 0);
    assert_eq!(tv(&mut w, ru), (1, 680_000_000), "CLOCK_THREAD_CPUTIME_ID");
    // The child exits; its time stays with it until the parent collects it.
    assert_eq!(w.sys(child, nr::EXIT_GROUP, &[0]), Out::Exit);
    w.h.thread_time.remove(&(child as u64));
    let ticks = |w: &mut World, p: Id| -> Vec<u64> {
        let s = String::from_utf8(w.slurp(p, &format!("/proc/{child}/stat"))).unwrap();
        let after = s.rsplit_once(") ").unwrap().1;
        after.split(' ').skip(11).take(4).map(|f| f.parse().unwrap()).collect()
    };
    assert_eq!(ticks(&mut w, pid), [70, 30, 0, 0], "a zombie keeps its time in fields 14-17");
    // wait4 hands over the child's rusage and adds it to the parent's
    // children total.
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::WAIT4, &[child as u64, st, 0, ru]), i64::from(child));
    assert_eq!((tv(&mut w, ru), tv(&mut w, ru + 16)), ((0, 700_000), (0, 300_000)));
    assert_eq!(w.call(pid, nr::GETRUSAGE, &[(-1i64) as u64, ru]), 0);
    assert_eq!((tv(&mut w, ru), tv(&mut w, ru + 16)), ((0, 700_000), (0, 300_000)));
    let s = String::from_utf8(w.slurp(pid, "/proc/self/stat")).unwrap();
    let f: Vec<&str> = s.rsplit_once(") ").unwrap().1.split(' ').skip(11).take(4).collect();
    assert_eq!(f, ["123", "45", "70", "30"], "utime stime cutime cstime: {s}");
    // times(2): the same four, in ticks; the result is ticks since boot.
    w.h.now += 2_500 * MS;
    assert_eq!(w.call(pid, nr::TIMES, &[ru]), (w.h.now / (10 * MS)) as i64);
    assert_eq!((0..4).map(|i| w.u64_at(pid, ru + 8 * i)).collect::<Vec<_>>(), [123, 45, 70, 30]);
    // /proc/stat: the cpu line is the sum of the cpuN lines.
    w.h.cpu_times = vec![
        CpuTime { user_ns: 100 * MS, system_ns: 20 * MS, idle_ns: 880 * MS },
        CpuTime { user_ns: 0, system_ns: 10 * MS, idle_ns: 990 * MS },
    ];
    w.h.load = ([12, 205, 1000], 4321);
    let s = String::from_utf8(w.slurp(pid, "/proc/stat")).unwrap();
    let mut lines = s.lines();
    assert_eq!(lines.next(), Some("cpu  10 0 3 187 0 0 0 0 0 0"), "{s}");
    assert_eq!(lines.next(), Some("cpu0 10 0 2 88 0 0 0 0 0 0"));
    assert_eq!(lines.next(), Some("cpu1 0 0 1 99 0 0 0 0 0 0"));
    assert!(s.contains("\nctxt 4321\n") && s.contains("\nbtime "), "{s}");
    assert!(String::from_utf8(w.slurp(pid, "/proc/loadavg")).unwrap().starts_with("0.12 2.05 10.00 "));
    // With no accounting the host reports nothing: one zero line per CPU.
    w.h.cpu_times.clear();
    let s = String::from_utf8(w.slurp(pid, "/proc/stat")).unwrap();
    assert_eq!(s.lines().filter(|l| l.starts_with("cpu")).count(), 5, "{s}");
    assert!(s.starts_with("cpu  0 0 0 0 0 0 0 0 0 0\n"), "{s}");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[path = "tests_pty.rs"]
mod pty;

#[path = "tests_pgrp.rs"]
mod pgrp;

#[path = "tests_modes.rs"]
mod modes;

#[path = "tests_links.rs"]
mod links;

#[path = "tests_locks.rs"]
mod locks;

#[path = "tests_logs.rs"]
mod logs;

#[path = "tests_scope.rs"]
mod scope;

#[path = "tests_eventfd.rs"]
mod eventfd;

#[path = "tests_epoll.rs"]
mod epoll;

#[path = "tests_faults.rs"]
mod faults;

#[path = "tests_sysfs.rs"]
mod sysfs;

#[path = "tests_exec.rs"]
mod exec;

#[path = "tests_inet.rs"]
mod inet;
#[path = "tests_inetp.rs"]
mod inetp;
#[path = "tests_kmsg.rs"]
mod kmsg;

#[path = "tests_calls.rs"]
mod calls;

#[path = "tests_asig.rs"]
mod asig;

#[path = "tests_landlock.rs"]
mod landlock;

#[path = "tests_keymap.rs"]
mod keymap;

#[path = "tests_data.rs"]
mod data;

#[path = "tests_shfutex.rs"]
mod shfutex;

#[path = "tests_wait.rs"]
mod wait;

#[path = "tests_hardlinks.rs"]
mod hardlinks;

#[path = "tests_i386.rs"]
mod i386;

#[path = "tests_wx.rs"]
mod wx;

#[path = "tests_unlinked.rs"]
mod unlinked;

#[path = "tests_statfs.rs"]
mod statfs;

#[path = "tests_procself.rs"]
mod procself;
