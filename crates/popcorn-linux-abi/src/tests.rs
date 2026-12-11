//! Personality tests: real system calls against PopcornFS on a `MemDisk`, a
//! capability registry and a hash-map user space.

use std::collections::{BTreeMap, BTreeSet};
use std::string::{String, ToString};
use std::vec::Vec;

use popcorn_agent::{AgentId, Budget, Object, Registry, Step};
use popcorn_cap::{CapId, Rights};
use popcorn_frame::user::UserContext;
use popcorn_fs::service::{Volume, open};
use popcorn_fs::{MemDisk, PopcornFs};
use popcorn_gpu::kms::Kms;
use popcorn_gpu::soft::{SoftGpu, SoftMemory};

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
}

impl Host for TestHost {
    type Space = MockSpace;
    type Disk = MemDisk;
    type Gpu = SoftGpu;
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
    fn registry<R>(&mut self, f: impl FnOnce(&mut Registry) -> R) -> R {
        f(&mut self.reg)
    }
    fn gpu<R>(&mut self, f: impl FnOnce(&mut Kms<SoftGpu>) -> R) -> Option<R> {
        self.kms.as_mut().map(f)
    }
    fn system(&self) -> SystemInfo {
        SystemInfo { cpus: 4, mem_total: 1 << 30, mem_free: 1 << 29, uptime_ns: self.now }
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
    let mut disk = MemDisk::new(2048);
    PopcornFs::format(&mut disk, [1; 16]).unwrap();
    let fs = PopcornFs::mount(disk, [7; 32]).unwrap();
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
    put_file(&mut vol, &mut reg, me, root, "/etc/motd", b"hello popcorn\n");
    vol.sync(&mut reg, me, root).unwrap();
    let gpu_cap = gpu.then(|| {
        let all = Rights::READ | Rights::WRITE | Rights::EXECUTE | Rights::GRANT;
        reg.grant_original(me, Object::Gpu(1), all).unwrap()
    });
    let kms = gpu.then(|| Kms::new(SoftGpu::new(&[SCREEN])).unwrap());
    let l = Linux::new(Config { agent: me, auth, vol: Some(root), gpu: gpu_cap });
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
        self.l.take_deferred().run(&mut self.h);
    }

    fn start(&mut self, path: &str, argv: &[&str], rights: Rights) -> Id {
        let pid = self.l.spawn_now(&mut self.h, path, argv, &["HOME=/", "TERM=popcorn"], rights).unwrap();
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

    fn peek(&mut self, tid: Id, addr: u64, len: usize) -> Vec<u8> {
        let mut b = vec![0u8; len];
        self.l.mm(tid).unwrap().copy_in(addr, &mut b).unwrap();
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
        assert_eq!(self.l.thread_count(), 0);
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
    assert_eq!(w.call(pid, nr::RENAME, &[p, p]), -EXDEV);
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
    assert_eq!(w.l.fault(&mut w.h, pid, &mut ctx, 14, 0x6, a + 0x5000), Step::Resume);
    assert_eq!(w.h.spaces[0].live(), before + 1);
    assert_eq!(w.h.spaces[0].prot(a + 0x5000), Some(crate::Prot::RW));
    assert_eq!(w.l.stats().page_faults, 1);
    assert_eq!(w.call(pid, nr::MUNMAP, &[a, 1 << 20]), 0);
    assert_eq!(w.h.spaces[0].live(), before);
    // Touching it now kills the process with SIGSEGV.
    assert_eq!(w.l.fault(&mut w.h, pid, &mut ctx, 14, 0x6, a + 0x5000), Step::Exit);
    w.pump(); // the dead address space is released after the call, as in the kernel
    w.ctx.remove(&pid);
    assert_eq!(w.l.reap(pid), Some(ExitStatus::Signal(11)));
    assert!(w.h.logs.iter().any(|l| l.contains("killed by signal 11")));
    w.assert_no_leaks();
}

#[test]
fn files_read_write_seek_and_list() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.slurp(pid, "/etc/motd"), b"hello popcorn\n");
    let fd = w.open(pid, "/tmp/note", O_CREAT | O_RDWR);
    assert!(fd >= 3);
    assert_eq!(w.write_str(pid, fd, b"popcorn linux"), 13);
    assert_eq!(w.call(pid, nr::LSEEK, &[fd as u64, 8, 0]), 8);
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::READ, &[fd as u64, buf, 100]), 5);
    assert_eq!(w.peek(pid, buf, 5), b"linux");
    assert_eq!(w.call(pid, nr::PREAD64, &[fd as u64, buf, 7, 0]), 7);
    assert_eq!(w.peek(pid, buf, 7), b"popcorn");
    assert_eq!(w.call(pid, nr::FSTAT, &[fd as u64, buf]), 0);
    let st = w.peek(pid, buf, 144);
    assert_eq!(u32::from_le_bytes(st[24..28].try_into().unwrap()) & 0o170000, 0o100000, "regular file");
    assert_eq!(u64::from_le_bytes(st[48..56].try_into().unwrap()), 13, "st_size");
    // dup shares the offset; dup2 onto stdout redirects it.
    let d = w.call(pid, nr::DUP, &[fd as u64]);
    assert_eq!(w.call(pid, nr::LSEEK, &[d as u64, 0, 1]), 13);
    assert_eq!(w.call(pid, nr::DUP2, &[fd as u64, 1]), 1);
    assert_eq!(w.write_str(pid, 1, b"!"), 1);
    assert!(w.h.console.is_empty());
    assert_eq!(w.call(pid, nr::CLOSE, &[d as u64]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[1]), 0);
    assert_eq!(w.slurp(pid, "/tmp/note"), b"popcorn linux!");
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
    assert_eq!(w.slurp(pid, "/etc/motd"), b"hello popcorn\n", "reading is allowed");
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
    assert_eq!(&u[130..137], b"6.6.0-p");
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
    assert_eq!(w.peek(pid, a, 14), b"hello popcorn\n");
    assert_eq!(w.peek(pid, a + 14, 8), [0; 8], "zero past end of file");
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, 3, 1, fd, 0]), -ENODEV, "no shared writable file mappings");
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
    assert_eq!((w.peek(pid, b1, 2), w.peek(pid, b2, 3)), (b" p".to_vec(), b"opc".to_vec()));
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
    assert_eq!(w.l.fault(&mut w.h, t, &mut ctx, 14, 0x6, mem + 0x10_0000), Step::Wait { deadline: None });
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
            assert!(popcorn_gpu::soft::write_pixel(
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
    assert_eq!(popcorn_gpu::Memory::id(&m1), popcorn_gpu::Memory::id(&m2), "the same pages, not a copy");
    assert!(popcorn_gpu::soft::write_pixel(core::slice::from_ref(&m1), 4, 0xc0ffee));
    assert_eq!(popcorn_gpu::soft::read_pixel(core::slice::from_ref(&m2), 4), Some(0xc0ffee));
    drop(m2);
    w.exit(child, 0);
    assert_eq!(w.device_memory(addr).len(), 1);
    assert_eq!(w.kms().stats().buffers, 1, "the parent still has the file");
    w.exit(pid, 0);
    w.l.reap(pid);
    assert_eq!(m1.handles(), 1, "everything else let go");
    w.assert_no_leaks();
}
