//! Host tests: the dispatcher against a simulated process (page-granular
//! memory with protections, the real NT-sync engine, the real capability
//! registry, an in-memory volume, lanes and shims).

use std::collections::{BTreeMap, BTreeSet};
use std::string::{String, ToString};
use std::vec::Vec;
use std::{format, vec};

use cherub_cap::{CapId, Rights};
use ophanim_agent::ntsync::{NtSync, WaitId};
use ophanim_agent::{AgentId, Budget, Object, Registry};

use crate::env::{Env, EnvResult, Fail, OpenRequest, Opened, Prot, Service};
use crate::names;
use crate::nt::{access, disposition, info, mem, page, status};
use crate::process::{Outcome, Win32Process};
use crate::registry::{Binding, Func, MissingSymbol, ShimRef, Win32Registry};

const PAGE: u64 = 4096;
const SCRATCH: u64 = 0x10_000;
const SHIM_TRAP: u64 = 99;

struct World {
    reg: Registry,
    agent: AgentId,
    sync: Option<CapId>,
    files: Option<CapId>,
    gpu: Option<CapId>,
    tid: u32,
    now: u64,
    pages: BTreeMap<u64, (Vec<u8>, Prot)>,
    next_map: u64,
    ns: NtSync<u32>,
    pending: BTreeMap<u32, (WaitId, Option<u64>)>,
    blocked: BTreeSet<u32>,
    woken: Vec<u32>,
    volume: BTreeMap<String, Vec<u8>>,
    open: BTreeMap<u64, (String, u64, usize)>,
    next_file: u64,
    lanes: BTreeMap<u64, usize>,
    fds: BTreeSet<i32>,
    presents: Vec<(u64, u32, [u32; 4])>,
    queued: u64,
    denials: Vec<(u64, u32)>,
    shim_calls: Vec<(u64, Vec<u64>)>,
}

impl World {
    fn new() -> Self {
        let mut reg = Registry::new();
        let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
        let auth = reg.agent(init).unwrap().self_cap();
        let (agent, _) = reg.spawn(init, auth, "game", Budget::ZERO, Rights::READ).unwrap();
        let rw = Rights::READ | Rights::WRITE;
        let sync = reg.grant_original(agent, Object::NtSync(1), rw).unwrap();
        let files = reg.grant_original(agent, Object::Volume(1), rw).unwrap();
        let gpu = reg.grant_original(agent, Object::Gpu(1), Rights::READ | Rights::WRITE | Rights::EXECUTE).unwrap();
        let mut w = World {
            reg,
            agent,
            sync: Some(sync),
            files: Some(files),
            gpu: Some(gpu),
            tid: 100,
            now: 1_000_000,
            pages: BTreeMap::new(),
            next_map: 0x4000_0000,
            ns: NtSync::new(),
            pending: BTreeMap::new(),
            blocked: BTreeSet::new(),
            woken: Vec::new(),
            volume: BTreeMap::new(),
            open: BTreeMap::new(),
            next_file: 1,
            lanes: BTreeMap::new(),
            fds: [5].into_iter().collect(),
            presents: Vec::new(),
            queued: 3,
            denials: Vec::new(),
            shim_calls: Vec::new(),
        };
        // Scratch memory for arguments (rw-).
        for i in 0..16 {
            w.pages.insert(SCRATCH + i * PAGE, (vec![0; PAGE as usize], Prot(Prot::READ | Prot::WRITE)));
        }
        w
    }

    fn page_ok(&self, addr: u64, len: usize, need: u32) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = addr.checked_add(len as u64) else { return false };
        let mut p = addr & !(PAGE - 1);
        while p < end {
            match self.pages.get(&p) {
                Some((_, prot)) if prot.0 & need == need => {}
                _ => return false,
            }
            p += PAGE;
        }
        true
    }

    fn poke(&mut self, addr: u64, data: &[u8]) {
        for (i, b) in data.iter().enumerate() {
            let a = addr + i as u64;
            self.pages.get_mut(&(a & !(PAGE - 1))).expect("mapped").0[(a % PAGE) as usize] = *b;
        }
    }

    fn peek(&self, addr: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| {
                let a = addr + i as u64;
                self.pages[&(a & !(PAGE - 1))].0[(a % PAGE) as usize]
            })
            .collect()
    }

    fn peek64(&self, addr: u64) -> u64 {
        u64::from_le_bytes(self.peek(addr, 8).try_into().unwrap())
    }

    fn peek32(&self, addr: u64) -> u32 {
        u32::from_le_bytes(self.peek(addr, 4).try_into().unwrap())
    }
}

impl Env for World {
    type Waiter = u32;

    fn agent(&self) -> AgentId {
        self.agent
    }
    fn service_cap(&self, s: Service) -> Option<CapId> {
        match s {
            Service::Sync => self.sync,
            Service::Files => self.files,
            Service::Gpu => self.gpu,
        }
    }
    fn registry<R>(&mut self, f: impl FnOnce(&mut Registry) -> R) -> R {
        f(&mut self.reg)
    }
    fn tid(&self) -> u32 {
        self.tid
    }
    fn now_ns(&self) -> u64 {
        self.now
    }
    fn realtime_ns(&self) -> u64 {
        1_767_225_600_000_000_000 + self.now
    }
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> EnvResult<()> {
        if !self.page_ok(addr, buf.len(), Prot::READ) {
            return Err(Fail::Status(status::ACCESS_VIOLATION));
        }
        buf.copy_from_slice(&self.peek(addr, buf.len()));
        Ok(())
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> EnvResult<()> {
        if !self.page_ok(addr, data.len(), Prot::WRITE) {
            return Err(Fail::Status(status::ACCESS_VIOLATION));
        }
        self.poke(addr, data);
        Ok(())
    }
    fn ntsync(&mut self) -> (&mut NtSync<u32>, u32, u64) {
        (&mut self.ns, self.tid, 7)
    }
    fn sync_wake(&mut self) {
        let w = self.ns.take_woken();
        self.woken.extend(w);
    }
    fn sync_pending(&mut self) -> Option<(WaitId, Option<u64>)> {
        self.pending.remove(&self.tid)
    }
    fn sync_block(&mut self, id: WaitId, deadline: Option<u64>) -> Fail {
        self.pending.insert(self.tid, (id, deadline));
        self.blocked.insert(self.tid);
        Fail::Block
    }
    fn vm_map(&mut self, addr: u64, len: u64, prot: Prot) -> EnvResult<u64> {
        assert!(!prot.wx(), "the dispatcher asked for W+X");
        let at = if addr == 0 {
            let a = self.next_map;
            self.next_map += len + PAGE;
            a
        } else {
            addr
        };
        if (0..len / PAGE).any(|i| self.pages.contains_key(&(at + i * PAGE))) {
            return Err(Fail::Status(status::CONFLICTING_ADDRESSES));
        }
        for i in 0..len / PAGE {
            self.pages.insert(at + i * PAGE, (vec![0; PAGE as usize], prot));
        }
        Ok(at)
    }
    fn vm_protect(&mut self, addr: u64, len: u64, prot: Prot) -> EnvResult<Prot> {
        assert!(!prot.wx(), "the dispatcher asked for W+X");
        if (0..len / PAGE).any(|i| !self.pages.contains_key(&(addr + i * PAGE))) {
            return Err(Fail::Status(status::CONFLICTING_ADDRESSES));
        }
        let old = self.pages[&addr].1;
        for i in 0..len / PAGE {
            self.pages.get_mut(&(addr + i * PAGE)).unwrap().1 = prot;
        }
        Ok(old)
    }
    fn vm_unmap(&mut self, addr: u64, len: u64) -> EnvResult<()> {
        for i in 0..len / PAGE {
            self.pages.remove(&(addr + i * PAGE));
        }
        Ok(())
    }
    fn file_open(&mut self, path: &str, req: OpenRequest) -> EnvResult<Opened> {
        let path = if path.starts_with('/') { path.to_string() } else { format!("/game/{path}") };
        let exists = self.volume.contains_key(&path);
        if !exists && !req.create {
            return Err(Fail::Status(status::OBJECT_NAME_NOT_FOUND));
        }
        if exists && req.exclusive {
            return Err(Fail::Status(status::OBJECT_NAME_COLLISION));
        }
        if !exists || req.truncate {
            self.volume.insert(path.clone(), Vec::new());
        }
        let id = self.next_file;
        self.next_file += 1;
        self.open.insert(id, (path, 0, 1));
        Ok(Opened { file: id, created: !exists })
    }
    fn file_read(&mut self, file: u64, at: Option<u64>, buf: u64, len: usize) -> EnvResult<usize> {
        let (path, pos, _) = self.open[&file].clone();
        let off = at.unwrap_or(pos) as usize;
        let data = self.volume[&path].clone();
        let chunk = &data[off.min(data.len())..(off + len).min(data.len())];
        self.write(buf, chunk)?;
        if at.is_none() {
            self.open.get_mut(&file).unwrap().1 = (off + chunk.len()) as u64;
        }
        Ok(chunk.len())
    }
    fn file_write(&mut self, file: u64, at: Option<u64>, buf: u64, len: usize) -> EnvResult<usize> {
        let mut data = vec![0u8; len];
        self.read(buf, &mut data)?;
        let (path, pos, _) = self.open[&file].clone();
        let off = at.unwrap_or(pos) as usize;
        let f = self.volume.get_mut(&path).unwrap();
        if f.len() < off + len {
            f.resize(off + len, 0);
        }
        f[off..off + len].copy_from_slice(&data);
        if at.is_none() {
            self.open.get_mut(&file).unwrap().1 = (off + len) as u64;
        }
        Ok(len)
    }
    fn file_close(&mut self, file: u64) {
        let e = self.open.get_mut(&file).unwrap();
        e.2 -= 1;
        if e.2 == 0 {
            self.open.remove(&file);
        }
    }
    fn file_dup(&mut self, file: u64) {
        self.open.get_mut(&file).unwrap().2 += 1;
    }
    fn lane_attach(&mut self, fd: i32) -> EnvResult<u64> {
        if !self.fds.contains(&fd) {
            return Err(Fail::Status(status::INVALID_HANDLE));
        }
        let lane = 40 + fd as u64;
        *self.lanes.entry(lane).or_default() += 1;
        Ok(lane)
    }
    fn lane_detach(&mut self, lane: u64) {
        let n = self.lanes.get_mut(&lane).unwrap();
        *n -= 1;
        if *n == 0 {
            self.lanes.remove(&lane);
        }
    }
    fn lane_dup(&mut self, lane: u64) {
        *self.lanes.get_mut(&lane).unwrap() += 1;
    }
    fn present(&mut self, lane: u64, fb: u32, rect: [u32; 4]) -> EnvResult<()> {
        self.presents.push((lane, fb, rect));
        Ok(())
    }
    fn submit(&mut self, _lane: u64, max: u32) -> EnvResult<u64> {
        let n = if max == 0 { self.queued } else { self.queued.min(u64::from(max)) };
        self.queued -= n;
        Ok(n)
    }
    fn shim(&mut self, shim: u64, args: &[u64]) -> EnvResult<u64> {
        self.shim_calls.push((shim, args.to_vec()));
        if shim == SHIM_TRAP {
            return Err(Fail::Trap(-14));
        }
        Ok(args.iter().sum::<u64>() + 1000 * shim)
    }
    fn denied(&mut self, handle: u64, status: u32) {
        self.denials.push((handle, status));
    }
}

/// A process with every native imported, slots by function.
struct Proc {
    p: Win32Process,
    reg: Win32Registry,
    slots: BTreeMap<Func, u32>,
}

impl Proc {
    fn new() -> Self {
        let mut p = Win32Process::new();
        let mut slots = BTreeMap::new();
        for (dll, sym, f, _) in crate::NATIVES {
            slots.insert(*f, p.import(dll, sym, "").unwrap());
        }
        Proc { p, reg: Win32Registry::new(), slots }
    }

    fn call(&mut self, w: &mut World, f: Func, args: &[u64]) -> Result<u64, Fail> {
        match self.p.call(w, &self.reg, self.slots[&f], args, false)? {
            Outcome::Return(v) => Ok(v),
            Outcome::Missing { .. } => panic!("a native went missing"),
        }
    }

    fn st(&mut self, w: &mut World, f: Func, args: &[u64]) -> u32 {
        self.call(w, f, args).expect("completes") as u32
    }
}

const OUT: u64 = SCRATCH;
const OUT2: u64 = SCRATCH + 64;
const TMO: u64 = SCRATCH + 128;
const ARR: u64 = SCRATCH + 256;

fn event(pr: &mut Proc, w: &mut World, manual: bool, signaled: bool) -> u64 {
    let ty = if manual { 0 } else { 1 };
    assert_eq!(pr.st(w, Func::NtCreateEvent, &[OUT, 0x1F_0003, 0, ty, u64::from(signaled)]), status::SUCCESS);
    w.peek64(OUT)
}

fn zero_timeout(w: &mut World) -> u64 {
    w.poke(TMO, &0i64.to_le_bytes());
    TMO
}

#[test]
fn names_are_strict() {
    assert_eq!(names::dll("KERNEL32").as_deref(), Some("kernel32.dll"));
    assert_eq!(names::dll("XInput1_4.DLL").as_deref(), Some("xinput1_4.dll"));
    for bad in ["", ".dll", "c:\\windows\\x.dll", "../x.dll", "a/b.dll", "x..dll", &"a".repeat(80)] {
        assert_eq!(names::dll(bad), None, "{bad:?}");
    }
    assert_eq!(names::symbol("XInputGetStateEx").as_deref(), Some("XInputGetStateEx"));
    assert_eq!(names::symbol("?Create@Device@@QEAAXXZ").as_deref(), Some("?Create@Device@@QEAAXXZ"));
    assert_eq!(names::symbol("#100").as_deref(), Some("#100"));
    for bad in ["", "#0", "#70000", "#012", "1abc", "a b", "a/b", "a.b"] {
        assert_eq!(names::symbol(bad), None, "{bad:?}");
    }
    assert_eq!(names::hint("u32(u32,ptr)").as_deref(), Some("u32(u32,ptr)"));
    for bad in ["C:\\Users\\bob", "/home/bob", "x:y", "\"q\"", "a.b"] {
        assert_eq!(names::hint(bad), None, "{bad:?}");
    }
    assert_eq!(names::hint_arity("u32(u32,ptr)"), 2);
    assert_eq!(names::hint_arity("u32()"), 0);
    assert_eq!(names::hint_arity(""), 0);
    let u = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    assert_eq!(names::nt_path(&u("\\??\\Z:\\var\\save.dat")).as_deref(), Ok("/var/save.dat"));
    assert_eq!(names::nt_path(&u("saves\\slot1.dat")).as_deref(), Ok("saves/slot1.dat"));
    assert_eq!(names::nt_path(&u("\\??\\C:\\x")), Err(status::OBJECT_PATH_NOT_FOUND));
    assert_eq!(names::nt_path(&u("\\Device\\HarddiskVolume1\\x")), Err(status::OBJECT_PATH_NOT_FOUND));
    for bad in ["\\??\\Z:\\a\\..\\b", "a\\\\b", "a/b", "a\\.\\b", "", "a:b"] {
        assert!(names::nt_path(&u(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn sync_objects_wait_and_release() {
    let (mut w, mut pr) = (World::new(), Proc::new());
    // Manual event: stays signaled.
    let e = event(&mut pr, &mut w, true, false);
    assert_eq!(e % 4, 0);
    let t = zero_timeout(&mut w);
    assert_eq!(pr.st(&mut w, Func::NtWaitForSingleObject, &[e, 0, t]), status::TIMEOUT);
    assert_eq!(pr.st(&mut w, Func::NtSetEvent, &[e, OUT2]), status::SUCCESS);
    assert_eq!(w.peek32(OUT2), 0, "previous state");
    for _ in 0..2 {
        assert_eq!(pr.st(&mut w, Func::NtWaitForSingleObject, &[e, 0, 0]), status::WAIT_0);
    }
    assert_eq!(pr.st(&mut w, Func::NtResetEvent, &[e, OUT2]), status::SUCCESS);
    assert_eq!(w.peek32(OUT2), 1);
    // Auto-reset event: one wait per set.
    let a = event(&mut pr, &mut w, false, true);
    assert_eq!(pr.st(&mut w, Func::NtWaitForSingleObject, &[a, 0, t]), status::WAIT_0);
    assert_eq!(pr.st(&mut w, Func::NtWaitForSingleObject, &[a, 0, t]), status::TIMEOUT);
    // Semaphore: count, limit.
    assert_eq!(pr.st(&mut w, Func::NtCreateSemaphore, &[OUT, 0x1F_0003, 0, 1, 2]), status::SUCCESS);
    let s = w.peek64(OUT);
    assert_eq!(pr.st(&mut w, Func::NtReleaseSemaphore, &[s, 1, OUT2]), status::SUCCESS);
    assert_eq!(w.peek32(OUT2), 1);
    assert_eq!(pr.st(&mut w, Func::NtReleaseSemaphore, &[s, 1, 0]), status::SEMAPHORE_LIMIT_EXCEEDED);
    assert_eq!(pr.st(&mut w, Func::NtReleaseSemaphore, &[s, 0, 0]), status::INVALID_PARAMETER);
    assert_eq!(pr.st(&mut w, Func::NtCreateSemaphore, &[OUT, 0x1F_0003, 0, 3, 2]), status::INVALID_PARAMETER);
    // Mutant: recursive for its owner, refused for another thread.
    assert_eq!(pr.st(&mut w, Func::NtCreateMutant, &[OUT, 0x1F_0001, 0, 1]), status::SUCCESS);
    let m = w.peek64(OUT);
    assert_eq!(pr.st(&mut w, Func::NtWaitForSingleObject, &[m, 0, t]), status::WAIT_0);
    w.tid = 101;
    assert_eq!(pr.st(&mut w, Func::NtWaitForSingleObject, &[m, 0, t]), status::TIMEOUT);
    assert_eq!(pr.st(&mut w, Func::NtReleaseMutant, &[m, 0]), status::MUTANT_NOT_OWNED);
    w.tid = 100;
    assert_eq!(pr.st(&mut w, Func::NtReleaseMutant, &[m, OUT2]), status::SUCCESS);
    assert_eq!(w.peek32(OUT2), 2, "previous recursion count");
    assert_eq!(pr.st(&mut w, Func::NtReleaseMutant, &[m, 0]), status::SUCCESS);
    // Wait-any reports the index; wait-all takes everything at once.
    for (i, h) in [e, s, m].iter().enumerate() {
        w.poke(ARR + 8 * i as u64, &h.to_le_bytes());
    }
    assert_eq!(pr.st(&mut w, Func::NtWaitForMultipleObjects, &[3, ARR, 1, 0, t]), status::WAIT_0 + 1);
    assert_eq!(pr.st(&mut w, Func::NtWaitForMultipleObjects, &[3, ARR, 0, 0, t]), status::TIMEOUT, "e is reset");
    assert_eq!(pr.st(&mut w, Func::NtSetEvent, &[e, 0]), status::SUCCESS);
    assert_eq!(pr.st(&mut w, Func::NtReleaseSemaphore, &[s, 1, 0]), status::SUCCESS);
    assert_eq!(pr.st(&mut w, Func::NtWaitForMultipleObjects, &[3, ARR, 0, 0, t]), status::WAIT_0);
    assert_eq!(pr.st(&mut w, Func::NtWaitForMultipleObjects, &[0, ARR, 0, 0, t]), status::INVALID_PARAMETER);
    assert_eq!(pr.st(&mut w, Func::NtWaitForMultipleObjects, &[65, ARR, 0, 0, t]), status::INVALID_PARAMETER);
    // Not waitable / not a handle.
    assert_eq!(pr.st(&mut w, Func::NtWaitForSingleObject, &[0x9990, 0, t]), status::INVALID_HANDLE);
    // Everything closes; objects go with their last handle.
    for h in [e, a, s, m] {
        assert_eq!(pr.st(&mut w, Func::NtClose, &[h]), status::SUCCESS);
    }
    assert_eq!(pr.st(&mut w, Func::NtClose, &[e]), status::INVALID_HANDLE);
    assert_eq!(w.ns.objects(), 0);
    assert!(pr.p.handles.is_empty());
}

#[test]
fn a_blocked_wait_sleeps_and_is_woken_by_another_thread() {
    let (mut w, mut pr) = (World::new(), Proc::new());
    let e = event(&mut pr, &mut w, false, false);
    // Infinite wait: queued, the thread sleeps.
    assert_eq!(pr.call(&mut w, Func::NtWaitForSingleObject, &[e, 0, 0]), Err(Fail::Block));
    assert!(w.blocked.contains(&100));
    // Thread 101 sets the event: the engine hands it to 100 and wakes it.
    w.tid = 101;
    assert_eq!(pr.st(&mut w, Func::NtSetEvent, &[e, 0]), status::SUCCESS);
    assert_eq!(w.woken, vec![100]);
    // 100's call restarts and collects the result.
    w.tid = 100;
    assert_eq!(pr.st(&mut w, Func::NtWaitForSingleObject, &[e, 0, 0]), status::WAIT_0);
    // A relative timeout expires on restart.
    w.poke(TMO, &(-10_000i64).to_le_bytes()); // 1 ms
    assert_eq!(pr.call(&mut w, Func::NtWaitForSingleObject, &[e, 0, TMO]), Err(Fail::Block));
    let (_, deadline) = w.pending[&100];
    assert_eq!(deadline, Some(w.now + 1_000_000));
    w.now += 2_000_000;
    assert_eq!(pr.st(&mut w, Func::NtWaitForSingleObject, &[e, 0, TMO]), status::TIMEOUT);
    assert_eq!(w.ns.waits(), 0, "the timed-out wait left its queue");
    assert_eq!(pr.st(&mut w, Func::NtClose, &[e]), status::SUCCESS);
    assert_eq!(w.ns.objects(), 0);
}

#[test]
fn handles_are_capabilities() {
    let (mut w, mut pr) = (World::new(), Proc::new());
    let e = event(&mut pr, &mut w, true, true);
    let entry = pr.p.handles.peek(e).unwrap();
    assert_eq!(w.reg.lookup(w.agent, entry.cap, Rights::READ | Rights::WRITE).map(|_| ()), Ok(()));
    assert!(matches!(w.reg.lookup(w.agent, entry.cap, Rights::NONE), Ok(Object::Win32(v)) if v >> 56 == 1));
    // A SYNCHRONIZE-only handle can wait but not set.
    assert_eq!(pr.st(&mut w, Func::NtCreateEvent, &[OUT, u64::from(access::SYNCHRONIZE), 0, 0, 1]), status::SUCCESS);
    let ro = w.peek64(OUT);
    assert_eq!(pr.st(&mut w, Func::NtWaitForSingleObject, &[ro, 0, 0]), status::WAIT_0);
    assert_eq!(pr.st(&mut w, Func::NtSetEvent, &[ro, 0]), status::ACCESS_DENIED);
    assert_eq!(w.denials, vec![(ro, status::ACCESS_DENIED)]);
    // Duplicates: attenuated siblings; closing the source keeps the copy.
    let dup = |pr: &mut Proc, w: &mut World, h: u64, mask: u32, opts: u32| {
        pr.st(w, Func::NtDuplicateObject, &[u64::MAX, h, u64::MAX, OUT2, u64::from(mask), 0, u64::from(opts)])
    };
    assert_eq!(dup(&mut pr, &mut w, ro, 0x1F_0003, 0), status::ACCESS_DENIED, "no amplification");
    assert_eq!(dup(&mut pr, &mut w, e, access::SYNCHRONIZE, 0), status::SUCCESS);
    let copy = w.peek64(OUT2);
    assert_eq!(pr.p.handles.peek(copy).unwrap().rights, Rights::READ);
    assert_eq!(dup(&mut pr, &mut w, e, 0, crate::nt::dup::SAME_ACCESS | crate::nt::dup::CLOSE_SOURCE), status::SUCCESS);
    let moved = w.peek64(OUT2);
    assert!(pr.p.handles.peek(e).is_none());
    assert_eq!(pr.st(&mut w, Func::NtWaitForSingleObject, &[copy, 0, 0]), status::WAIT_0);
    assert_eq!(pr.st(&mut w, Func::NtSetEvent, &[moved, 0]), status::SUCCESS);
    // Revoking the service capability disables every handle at once.
    w.reg.delete(w.agent, w.sync.unwrap()).unwrap();
    for h in [copy, moved, ro] {
        assert_eq!(pr.st(&mut w, Func::NtWaitForSingleObject, &[h, 0, 0]), status::ACCESS_DENIED);
    }
    assert_eq!(pr.st(&mut w, Func::NtCreateEvent, &[OUT, 0x1F_0003, 0, 0, 0]), status::ACCESS_DENIED);
    assert_eq!(pr.p.stats().denied, 5);
    assert_eq!(w.denials.len(), 5);
    // Without a service capability at all.
    w.sync = None;
    assert_eq!(pr.st(&mut w, Func::NtCreateEvent, &[OUT, 0x1F_0003, 0, 0, 0]), status::ACCESS_DENIED);
    // Closing still releases the objects.
    for h in [copy, moved, ro] {
        assert_eq!(pr.st(&mut w, Func::NtClose, &[h]), status::SUCCESS);
    }
    assert_eq!(w.ns.objects(), 0);
    // An out-parameter that cannot be written: the new handle is undone.
    w.sync = Some(w.reg.grant_original(w.agent, Object::NtSync(1), Rights::READ | Rights::WRITE).unwrap());
    assert_eq!(pr.st(&mut w, Func::NtCreateEvent, &[0x7777_0000, 0x1F_0003, 0, 0, 0]), status::ACCESS_VIOLATION);
    assert!(pr.p.handles.is_empty());
    assert_eq!(w.ns.objects(), 0);
    // Named objects are not supported.
    w.poke(ARR + 16, &(SCRATCH + 512).to_le_bytes());
    assert_eq!(pr.st(&mut w, Func::NtCreateEvent, &[OUT, 0x1F_0003, ARR, 0, 0]), status::NOT_SUPPORTED);
}

#[test]
fn performance_counter_is_monotonic() {
    let (mut w, mut pr) = (World::new(), Proc::new());
    assert_eq!(pr.call(&mut w, Func::QueryPerformanceFrequency, &[OUT]), Ok(1));
    assert_eq!(w.peek64(OUT), 10_000_000);
    let mut last = 0;
    for step in [0, 1, 99, 100, 5_000_000] {
        w.now += step;
        assert_eq!(pr.call(&mut w, Func::QueryPerformanceCounter, &[OUT]), Ok(1));
        let t = w.peek64(OUT);
        assert!(t >= last);
        assert_eq!(t, w.now / 100);
        last = t;
    }
    assert_eq!(pr.st(&mut w, Func::NtQueryPerformanceCounter, &[OUT, OUT2]), status::SUCCESS);
    assert_eq!((w.peek64(OUT), w.peek64(OUT2)), (w.now / 100, 10_000_000));
    // A BOOL API reports failure as FALSE (bad pointer).
    assert_eq!(pr.call(&mut w, Func::QueryPerformanceCounter, &[0x10]), Ok(0));
    // Value-only calls never let the kernel write memory.
    let slot = pr.slots[&Func::QueryPerformanceCounter];
    let r = pr.p.call(&mut w, &pr.reg, slot, &[OUT], true);
    assert_eq!(r, Ok(Outcome::Return(u64::from(status::INVALID_PARAMETER))));
}

fn vm(pr: &mut Proc, w: &mut World, f: Func, base: u64, size: u64, a: u64, b: u64) -> u32 {
    w.poke(OUT, &base.to_le_bytes());
    w.poke(OUT2, &size.to_le_bytes());
    match f {
        Func::NtAllocateVirtualMemory => pr.st(w, f, &[u64::MAX, OUT, 0, OUT2, a, b]),
        Func::NtProtectVirtualMemory => pr.st(w, f, &[u64::MAX, OUT, OUT2, a, TMO]),
        _ => pr.st(w, f, &[u64::MAX, OUT, OUT2, a]),
    }
}

#[test]
fn virtual_memory_enforces_w_xor_x() {
    let (mut w, mut pr) = (World::new(), Proc::new());
    let commit = u64::from(mem::COMMIT | mem::RESERVE);
    // RW commit: zeroed, writable.
    assert_eq!(vm(&mut pr, &mut w, Func::NtAllocateVirtualMemory, 0, 10_000, commit, u64::from(page::READWRITE)), 0);
    let (base, size) = (w.peek64(OUT), w.peek64(OUT2));
    assert_eq!(size, 12_288);
    assert!(w.page_ok(base, size as usize, Prot::READ | Prot::WRITE));
    w.poke(base + 100, b"code");
    // RWX: refused, at allocation and at protection changes.
    for p in [page::EXECUTE_READWRITE, page::EXECUTE_WRITECOPY] {
        assert_eq!(
            vm(&mut pr, &mut w, Func::NtAllocateVirtualMemory, 0, 4096, commit, u64::from(p)),
            status::DYNAMIC_CODE_BLOCKED
        );
        assert_eq!(
            vm(&mut pr, &mut w, Func::NtProtectVirtualMemory, base, 4096, u64::from(p), 0),
            status::DYNAMIC_CODE_BLOCKED
        );
    }
    assert_eq!(pr.p.stats().wx_refused, 4);
    assert_eq!(w.pages[&base].1, Prot(Prot::READ | Prot::WRITE), "unchanged");
    // RW -> RX (the JIT flip) is fine, one at a time; the old protection
    // is reported.
    assert_eq!(vm(&mut pr, &mut w, Func::NtProtectVirtualMemory, base, 4096, u64::from(page::EXECUTE_READ), 0), 0);
    assert_eq!(w.peek32(TMO), page::READWRITE);
    assert_eq!(w.pages[&base].1, Prot(Prot::READ | Prot::EXEC));
    assert_eq!(w.peek(base + 100, 4), b"code");
    assert_eq!(vm(&mut pr, &mut w, Func::NtProtectVirtualMemory, base, 4096, u64::from(page::READWRITE), 0), 0);
    assert_eq!(w.peek32(TMO), page::EXECUTE_READ);
    // Bad protections and modifiers.
    assert_eq!(vm(&mut pr, &mut w, Func::NtProtectVirtualMemory, base, 4096, 0x3, 0), status::INVALID_PAGE_PROTECTION);
    assert_eq!(
        vm(&mut pr, &mut w, Func::NtProtectVirtualMemory, base, 4096, u64::from(page::READONLY | 0x100), 0),
        status::NOT_SUPPORTED
    );
    // Only this personality's allocations can be re-protected.
    assert_eq!(
        vm(&mut pr, &mut w, Func::NtProtectVirtualMemory, SCRATCH, 4096, u64::from(page::READONLY), 0),
        status::CONFLICTING_ADDRESSES
    );
    // Reserve, then commit part of it.
    assert_eq!(
        vm(
            &mut pr,
            &mut w,
            Func::NtAllocateVirtualMemory,
            0,
            65_536,
            u64::from(mem::RESERVE),
            u64::from(page::READWRITE)
        ),
        0
    );
    let res = w.peek64(OUT);
    assert_eq!(w.pages[&res].1, Prot::NONE);
    assert_eq!(
        vm(
            &mut pr,
            &mut w,
            Func::NtAllocateVirtualMemory,
            res + 8192,
            4096,
            u64::from(mem::COMMIT),
            u64::from(page::READWRITE)
        ),
        0
    );
    assert_eq!(w.pages[&(res + 8192)].1, Prot(Prot::READ | Prot::WRITE));
    assert_eq!(w.pages[&res].1, Prot::NONE);
    // Overlapping a fixed allocation is refused.
    assert_eq!(
        vm(&mut pr, &mut w, Func::NtAllocateVirtualMemory, SCRATCH, 4096, commit, u64::from(page::READWRITE)),
        status::CONFLICTING_ADDRESSES
    );
    // Decommit drops contents; release frees everything.
    w.poke(res + 8192, b"x");
    assert_eq!(vm(&mut pr, &mut w, Func::NtFreeVirtualMemory, res + 8192, 4096, u64::from(mem::DECOMMIT), 0), 0);
    assert_eq!(w.pages[&(res + 8192)], (vec![0; 4096], Prot::NONE));
    assert_eq!(
        vm(&mut pr, &mut w, Func::NtFreeVirtualMemory, res, 4096, u64::from(mem::RELEASE), 0),
        status::INVALID_PARAMETER
    );
    assert_eq!(vm(&mut pr, &mut w, Func::NtFreeVirtualMemory, res, 0, u64::from(mem::RELEASE), 0), 0);
    assert_eq!(w.peek64(OUT2), 65_536);
    assert_eq!(
        vm(&mut pr, &mut w, Func::NtFreeVirtualMemory, res, 0, u64::from(mem::RELEASE), 0),
        status::MEMORY_NOT_ALLOCATED
    );
    assert_eq!(vm(&mut pr, &mut w, Func::NtFreeVirtualMemory, base, 0, u64::from(mem::RELEASE), 0), 0);
    assert_eq!(pr.p.allocations().count(), 0);
    // Other processes, bad types and sizes.
    w.poke(OUT2, &4096u64.to_le_bytes());
    assert_eq!(pr.st(&mut w, Func::NtAllocateVirtualMemory, &[8, OUT, 0, OUT2, commit, 4]), status::INVALID_HANDLE);
    assert_eq!(vm(&mut pr, &mut w, Func::NtAllocateVirtualMemory, 0, 4096, 0x8000, 4), status::INVALID_PARAMETER);
    assert_eq!(vm(&mut pr, &mut w, Func::NtAllocateVirtualMemory, 0, 0, commit, 4), status::INVALID_PARAMETER);
}

/// Build OBJECT_ATTRIBUTES + UNICODE_STRING for `path` in scratch memory.
fn oa(w: &mut World, path: &str) -> u64 {
    let (oa, us, buf) = (SCRATCH + 1024, SCRATCH + 1100, SCRATCH + 1200);
    let units: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
    w.poke(buf, &units);
    let mut u = [0u8; 16];
    u[0..2].copy_from_slice(&(units.len() as u16).to_le_bytes());
    u[2..4].copy_from_slice(&(units.len() as u16).to_le_bytes());
    u[8..16].copy_from_slice(&buf.to_le_bytes());
    w.poke(us, &u);
    let mut o = [0u8; 48];
    o[0..4].copy_from_slice(&48u32.to_le_bytes());
    o[16..24].copy_from_slice(&us.to_le_bytes());
    w.poke(oa, &o);
    oa
}

fn create(pr: &mut Proc, w: &mut World, path: &str, mask: u32, disp: u32) -> u32 {
    let o = oa(w, path);
    pr.st(w, Func::NtCreateFile, &[OUT, u64::from(mask), o, OUT2, 0, 0x80, 0, u64::from(disp), 0x20, 0, 0])
}

#[test]
fn files_go_through_aetherionfs_capabilities() {
    let (mut w, mut pr) = (World::new(), Proc::new());
    let rw = access::GENERIC_READ | access::GENERIC_WRITE;
    assert_eq!(create(&mut pr, &mut w, "\\??\\Z:\\saves\\slot1.dat", rw, disposition::OVERWRITE_IF), 0);
    let h = w.peek64(OUT);
    assert_eq!(w.peek64(OUT2 + 8), info::CREATED);
    let io = SCRATCH + 2048;
    let buf = SCRATCH + 4096;
    w.poke(buf, b"level 3, 1200 gold");
    assert_eq!(pr.st(&mut w, Func::NtWriteFile, &[h, 0, 0, 0, io, buf, 18, 0, 0]), 0);
    assert_eq!(w.peek64(io + 8), 18);
    assert_eq!(w.volume["/saves/slot1.dat"], b"level 3, 1200 gold");
    // Positioned read; then the file pointer; then end of file.
    w.poke(TMO, &9i64.to_le_bytes());
    assert_eq!(pr.st(&mut w, Func::NtReadFile, &[h, 0, 0, 0, io, buf + 100, 64, TMO, 0]), 0);
    assert_eq!(w.peek(buf + 100, 9), b"1200 gold");
    assert_eq!(pr.st(&mut w, Func::NtReadFile, &[h, 0, 0, 0, io, buf + 200, 64, 0, 0]), status::END_OF_FILE);
    assert_eq!((w.peek64(io), w.peek64(io + 8)), (u64::from(status::END_OF_FILE), 0));
    // Asynchronous I/O is not supported; nor reads into unwritable memory.
    assert_eq!(pr.st(&mut w, Func::NtReadFile, &[h, 4, 0, 0, io, buf, 4, 0, 0]), status::NOT_SUPPORTED);
    assert_eq!(pr.st(&mut w, Func::NtReadFile, &[h, 0, 0, 0, io, 0x10, 4, TMO, 0]), status::ACCESS_VIOLATION);
    assert_eq!(pr.st(&mut w, Func::NtClose, &[h]), 0);
    assert!(w.open.is_empty());
    // Open existing read-only: writes are refused by the capability.
    assert_eq!(create(&mut pr, &mut w, "\\??\\Z:\\saves\\slot1.dat", access::GENERIC_READ, disposition::OPEN), 0);
    let ro = w.peek64(OUT);
    assert_eq!(w.peek64(OUT2 + 8), info::OPENED);
    assert_eq!(pr.st(&mut w, Func::NtWriteFile, &[ro, 0, 0, 0, io, buf, 4, 0, 0]), status::ACCESS_DENIED);
    assert_eq!(pr.st(&mut w, Func::NtClose, &[ro]), 0);
    // Dispositions and names.
    assert_eq!(
        create(&mut pr, &mut w, "\\??\\Z:\\saves\\slot1.dat", rw, disposition::CREATE),
        status::OBJECT_NAME_COLLISION
    );
    assert_eq!(
        create(&mut pr, &mut w, "missing.dat", access::GENERIC_READ, disposition::OPEN),
        status::OBJECT_NAME_NOT_FOUND
    );
    assert_eq!(create(&mut pr, &mut w, "cfg.ini", rw, disposition::OPEN_IF), 0);
    assert!(w.volume.contains_key("/game/cfg.ini"), "relative to the working directory");
    let cfg = w.peek64(OUT);
    assert_eq!(pr.st(&mut w, Func::NtClose, &[cfg]), 0);
    assert_eq!(
        create(&mut pr, &mut w, "\\??\\C:\\Windows\\win.ini", rw, disposition::OPEN),
        status::OBJECT_PATH_NOT_FOUND
    );
    assert_eq!(create(&mut pr, &mut w, "\\??\\Z:\\a\\..\\b", rw, disposition::OPEN), status::OBJECT_NAME_INVALID);
    assert_eq!(create(&mut pr, &mut w, "x", rw, 9), status::INVALID_PARAMETER);
    assert_eq!(create(&mut pr, &mut w, "x", access::GENERIC_READ, disposition::OVERWRITE_IF), status::ACCESS_DENIED);
    // Without the volume capability nothing opens.
    w.files = None;
    assert_eq!(create(&mut pr, &mut w, "cfg.ini", rw, disposition::OPEN), status::ACCESS_DENIED);
    assert!(w.open.is_empty() && pr.p.handles.is_empty());
}

#[test]
fn dxgi_presents_through_a_gpu_lane_handle() {
    let (mut w, mut pr) = (World::new(), Proc::new());
    assert_eq!(pr.st(&mut w, Func::DxgiOpenLane, &[5, OUT]), 0);
    let lane = w.peek64(OUT);
    assert_eq!(pr.st(&mut w, Func::DxgiPresent, &[lane, 31, 0, 0, 640, 360]), 0);
    assert_eq!(w.presents, vec![(45, 31, [0, 0, 640, 360])]);
    assert_eq!(pr.st(&mut w, Func::DxgiPresent, &[lane, 31, 0, 0, 0, 360]), status::INVALID_PARAMETER);
    assert_eq!(pr.st(&mut w, Func::DxgiPresent, &[lane, 31, 65_000, 0, 1000, 1]), status::INVALID_PARAMETER);
    assert_eq!(pr.st(&mut w, Func::DxgiSubmit, &[lane, 2, OUT2]), 0);
    assert_eq!(w.peek64(OUT2), 2);
    assert_eq!(pr.st(&mut w, Func::DxgiSubmit, &[lane, 0, OUT2]), 0);
    assert_eq!(w.peek64(OUT2), 1);
    assert_eq!(pr.st(&mut w, Func::DxgiOpenLane, &[9, OUT]), status::INVALID_HANDLE);
    // An event handle is not a lane.
    let e = event(&mut pr, &mut w, true, false);
    assert_eq!(pr.st(&mut w, Func::DxgiPresent, &[e, 31, 0, 0, 1, 1]), status::OBJECT_TYPE_MISMATCH);
    // Revoking the GPU capability stops presents at once.
    w.reg.delete(w.agent, w.gpu.unwrap()).unwrap();
    assert_eq!(pr.st(&mut w, Func::DxgiPresent, &[lane, 31, 0, 0, 1, 1]), status::ACCESS_DENIED);
    assert_eq!(pr.st(&mut w, Func::DxgiOpenLane, &[5, OUT]), status::ACCESS_DENIED);
    for h in [lane, e] {
        assert_eq!(pr.st(&mut w, Func::NtClose, &[h]), 0);
    }
    assert!(w.lanes.is_empty());
    assert_eq!(w.presents.len(), 1);
}

#[test]
fn unknown_symbols_raise_structured_missing_symbol_traps() {
    let (mut w, mut pr) = (World::new(), Proc::new());
    let slot = pr.p.import("XINPUT1_4", "XInputGetStateEx", "u32(u32,u32)").unwrap();
    assert_eq!(pr.p.import("xinput1_4.dll", "XInputGetStateEx", "u32(u32,u32)"), Ok(slot), "one slot per symbol");
    assert_eq!(pr.p.import("a/b", "x", ""), Err(status::INVALID_PARAMETER));
    assert_eq!(pr.p.import("x", "y", "C:\\Users"), Err(status::INVALID_PARAMETER));
    let r = pr.p.call(&mut w, &pr.reg, slot, &[2, 7], true).unwrap();
    let want = MissingSymbol {
        dll: "xinput1_4.dll".to_string(),
        symbol: "XInputGetStateEx".to_string(),
        signature_hint: "u32(u32,u32)".to_string(),
    };
    assert_eq!(r, Outcome::Missing { slot, symbol: want.clone() });
    assert_eq!(pr.p.stats().missing, 1);
    assert_ne!(want.tag(), 0);
    // A shim bound for this process runs, with the declared arity.
    pr.p.bind(&want, ShimRef { id: 3, args: 2 });
    assert_eq!(pr.p.resolve(&pr.reg, slot), Some(Binding::Shim(ShimRef { id: 3, args: 2 })));
    let r = pr.p.call(&mut w, &pr.reg, slot, &[2, 7, 9, 9], true).unwrap();
    assert_eq!(r, Outcome::Return(3009));
    assert_eq!(w.shim_calls, vec![(3, vec![2, 7])]);
    // A trapping shim: the host decides (sandbox rollback, or an error).
    pr.p.bind(&want, ShimRef { id: SHIM_TRAP, args: 2 });
    assert_eq!(pr.p.call(&mut w, &pr.reg, slot, &[1, 1], true), Err(Fail::Trap(-14)));
    assert!(pr.p.unbind(SHIM_TRAP));
    assert!(!pr.p.unbind(SHIM_TRAP));
    assert!(matches!(pr.p.call(&mut w, &pr.reg, slot, &[], true), Ok(Outcome::Missing { .. })));
    // Soft-start gave up: a clean error, never a crash.
    pr.p.give_up(&want);
    let r = pr.p.call(&mut w, &pr.reg, slot, &[], true);
    assert_eq!(r, Ok(Outcome::Return(u64::from(status::ENTRYPOINT_NOT_FOUND))));
    // A promoted shim serves every process; binding again revives it.
    let mut other = Win32Process::new();
    let s2 = other.import("xinput1_4", "XInputGetStateEx", "").unwrap();
    assert!(matches!(other.call(&mut w, &pr.reg, s2, &[], true), Ok(Outcome::Missing { .. })));
    assert!(pr.reg.promote(&want, ShimRef { id: 4, args: 1 }));
    assert!(!pr.reg.promote(&want, ShimRef { id: 5, args: 1 }), "already promoted");
    assert_eq!(other.call(&mut w, &pr.reg, s2, &[10, 20], true), Ok(Outcome::Return(4010)));
    assert!(pr.reg.retire(4));
    assert!(matches!(other.call(&mut w, &pr.reg, s2, &[], true), Ok(Outcome::Missing { .. })));
    // Natives can never be replaced by a shim.
    let nt = MissingSymbol::new("ntdll", "NtClose", "").unwrap();
    assert!(!pr.reg.promote(&nt, ShimRef { id: 6, args: 1 }));
    pr.p.bind(&nt, ShimRef { id: 6, args: 1 });
    assert_eq!(pr.p.resolve(&pr.reg, pr.slots[&Func::NtClose]), Some(Binding::Native(Func::NtClose)));
    // Out-of-range slots and argument counts.
    assert_eq!(pr.p.call(&mut w, &pr.reg, 9999, &[], true), Ok(Outcome::Return(u64::from(status::INVALID_PARAMETER))));
    assert_eq!(
        pr.p.call(&mut w, &pr.reg, slot, &[0; 17], true),
        Ok(Outcome::Return(u64::from(status::INVALID_PARAMETER)))
    );
}

#[test]
fn teardown_closes_everything() {
    let (mut w, mut pr) = (World::new(), Proc::new());
    let _e = event(&mut pr, &mut w, true, false);
    assert_eq!(pr.st(&mut w, Func::NtCreateSemaphore, &[OUT, 0x1F_0003, 0, 0, 5]), 0);
    assert_eq!(create(&mut pr, &mut w, "a.dat", access::GENERIC_WRITE, disposition::OVERWRITE_IF), 0);
    assert_eq!(pr.st(&mut w, Func::DxgiOpenLane, &[5, OUT]), 0);
    let caps_before = w.reg.caps().len(w.reg.agent(w.agent).unwrap().caps());
    assert_eq!(pr.p.handles.len(), 4);
    pr.p.close_all(&mut w);
    assert!(pr.p.handles.is_empty());
    assert_eq!((w.ns.objects(), w.open.len(), w.lanes.len()), (0, 0, 0));
    assert_eq!(w.reg.caps().len(w.reg.agent(w.agent).unwrap().caps()), caps_before - 4);
}
