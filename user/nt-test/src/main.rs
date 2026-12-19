//! Aetherion's Windows-primitives test program (`/bin/nt-test`), run
//! unmodified by the Linux personality:
//!
//! * `nt-test ntsync THREADS ITERS`: `/dev/ntsync` under load: threads take
//!   a mutex (WAIT_ANY) and a mutex + semaphore (WAIT_ALL) and check mutual
//!   exclusion on a shared counter; a manual event gates the start, an
//!   auto-reset event hands out exactly one wake per set, an abandoned
//!   mutex reports EOWNERDEAD, a timed wait times out on time and an alert
//!   event interrupts a wait.
//! * `nt-test sud ROUNDS`: Syscall User Dispatch: with the selector at BLOCK,
//!   "Windows" system calls from outside the exclusion range arrive at the
//!   SIGSYS handler (si_code, si_syscall, si_call_addr, arch, rax checked),
//!   which emulates them and returns through `rt_sigreturn`; calls inside
//!   the range or with the selector at ALLOW pass through; threads keep
//!   their own GS bases ("TEBs") and FS (TLS) across preemption and the
//!   signal round trips.
//! * `nt-test lanes [ro]`: zero-copy bypass lanes: batched NVMe reads and
//!   writes straight into a mapped, IOMMU-mapped data area through
//!   `/dev/nvme-lane`, and batched GPU flushes over a ring on
//!   `/dev/dri/card0`. `ro`: run with READ-only rights, writes must be
//!   refused entry by entry. `denied`: after the capability was revoked,
//!   opening the device must fail with EACCES.
//! * `nt-test adapt DIR`: the native Win32 fast paths (no Linux ABI in
//!   between): QueryPerformanceCounter/Frequency, NT events (a wait that
//!   sleeps in the kernel and is woken by another thread), W^X virtual
//!   memory and NtCreateFile/NtWriteFile/NtReadFile on AetherionFS; then, in
//!   DIR, a "game loop" that calls `XINPUT1_4.dll!XInputGetStateEx`, which
//!   nothing implements: the call blocks until the kernel's soft-start
//!   service binds a shim. A faulting shim must be rewound (memory and DIR)
//!   without the program noticing; at the end the loop's answers and the
//!   save file must hold exactly one clean pass. A canary (`DIR/canary`)
//!   lives in memory and on disk: it must never leave in a bundle.
//!
//! * `nt-test grab`: `EVIOCGRAB` on `/dev/input/event0` with this process
//!   the console terminal's foreground group: the keys the harness types
//!   (`hi!` + Enter, then Ctrl+C and Ctrl+D) arrive as evdev events only;
//!   the terminal has nothing to read (no line, no end of file) and `^C`
//!   ends no one.
//!
//! * `nt-test net [ro]`: a user-space TCP/IP stack on a raw lane of
//!   `/dev/aetherion-net` (`net.rs`): DHCP, ARP, DNS and TCP against QEMU's
//!   user-mode network, then the Ring-0 blackhole and the policy ioctls.
//!   `ro`: a read-only process is refused the lane and policy edits.
//! * `nt-test provider`: the same stack as the `/dev/aetherion-inet`
//!   network provider, carrying a child's std `TcpStream` / `UdpSocket`
//!   (`nt-test inet-remote DNS`) to slirp, and a reader child refused
//!   (`nt-test inet-remote ro`) (`net/provider.rs`, safe).
//! * `nt-test scope`: directory snapshots (`/tmp/scope` rolled back, the
//!   outside untouched), `PR_AETHERION_CAPS` child scopes and restriction,
//!   and `/dev/aetherion-bus` (kernel intents, a PUBLIC intent served to a
//!   child) (`scope.rs`, safe).
//! * `nt-test faults [nested|top]`: synchronous fault signals caught by
//!   handlers that read si_code, si_addr and REG_TRAPNO/ERR/CR2; the
//!   reserved top user page and a return to `2^47`.
//! * `nt-test abi [MEMTOTAL_KIB]`: the system calls v4.2.0 added
//!   (`madvise`/`msync`/`mincore` over holes, `mmap_min_addr`,
//!   `preadv2`/`pwritev2`, `utimensat`, `membarrier`, `close_range`,
//!   `epoll_pwait2`, `sendmmsg`/`recvmmsg`, MDWE) with Linux's results
//!   (`abi.rs`, safe).
//! * `nt-test inet`: `AF_INET` loopback (a TCP echo with a child on an
//!   ephemeral port via epoll, non-blocking connect, UDP with
//!   `sendmmsg`/`recvmmsg`, `localhost`) and, without a network provider,
//!   `ENETUNREACH` (`inet.rs`, safe).
//! * `nt-test links`: AetherionFS symbolic links (`ln -s`, `readlink`, an
//!   install run and updated through its link, physical `..`, `ELOOP`,
//!   musl's `libc.musl-x86_64.so.1` alias) and hard links (`link`,
//!   `linkat`, `st_nlink`, a program run through a second name)
//!   (`links.rs`, safe).
//! * `nt-test wait`: `waitid` reaping spawned and forked children as a
//!   shell does (`P_PID`, `P_PGID`, `P_ALL`, `WNOWAIT`, `WNOHANG`, the
//!   `SIGCHLD` `siginfo_t`) (`wait.rs`, safe).
//! * `nt-test locks`: POSIX and OFD record locks as SQLite's WAL index
//!   uses them, across processes (`locks.rs`, safe).
//! * `nt-test mremap`: `mremap` in place, with `MREMAP_MAYMOVE` and
//!   `MREMAP_FIXED`, its refusals, and musl's `realloc` over it
//!   (`remap.rs`, safe; [`sys::AnonMap`] owns the mappings).
//! * `nt-test shfutex`: futexes shared between processes in
//!   `MAP_SHARED | MAP_ANONYMOUS` memory and a memfd mapped at two
//!   addresses, woken both ways across `fork`; private futexes never cross
//!   (`shfutex.rs`, safe; [`sys::Mapping`] owns the mappings and waits).
//! * `nt-test unlinked` (PUI-48): wineserver's section files: open, unlink,
//!   `mmap(MAP_SHARED)` (also `MAP_FIXED` at `0x7ffe0000` over nothing,
//!   anonymous rw- and `PROT_NONE`), a new file at the old path kept apart,
//!   and the descriptor passed over `SCM_RIGHTS` to a forked client mapping
//!   the same pages (`unlinked.rs`, safe; [`sys::Mapping::fixed`] owns the
//!   range it maps over, [`sys::send_fd`] / [`sys::recv_fd`]).
//! * `nt-test statfs` (PUI-47): `statfs` / `fstatfs` with the volume's
//!   real block and free counts, `/proc`'s magic (`statfs.rs`, safe).
//! * `nt-test procself` (PUI-49): `/proc/self`, `exe` and `cwd` are links
//!   to `lstat`, `realpath(/proc/self/exe)` is the program, also for a
//!   bare-name `PATH` launch (`procself.rs`, safe).
//! * `nt-test kmsg [ro]`: the kernel's record log through `/dev/kmsg` and
//!   `syslog`, and their refusal without the kernel-log capability
//!   (`kmsg.rs`, safe).
//! * `ntbig big` (built with the `big` feature, `/bin/ntbig`): a 128 MiB
//!   program paged in on demand (`big.rs`, safe).
//!
//! Exit code 0 when every check passed; failures print `nt-test: FAIL ...`.

#![deny(unsafe_code)]

mod net;
mod scope;
mod sys;

use std::fs::OpenOptions;
use std::os::fd::OwnedFd;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use sys::{Errno, Mapping};

macro_rules! check {
    ($cond:expr, $($fmt:tt)*) => {
        if !$cond {
            println!("nt-test: FAIL {}:{}: {}", file!(), line!(), format!($($fmt)*));
            return Err(());
        }
    };
}

type R = Result<(), ()>;

// After `check!`, which they use.
mod abi;
#[cfg(feature = "big")]
mod big;
mod bigmem;
mod inet;
mod kmsg;
mod landlock;
mod links;
mod locks;
mod remap;
mod procself;
mod shfutex;
mod statfs;
mod unlinked;
mod signals;
mod wait;
mod wow64;
mod wx;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: u64| args.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    let r = match args.get(1).map(String::as_str) {
        Some("ntsync") => ntsync(arg(2, 8) as usize, arg(3, 2000)),
        Some("sud") => sud(arg(2, 2000)),
        Some("lanes") if args.get(2).is_some_and(|a| a == "denied") => lanes_denied(),
        Some("lanes") => lanes(args.get(2).is_some_and(|a| a == "ro")),
        Some("adapt") => adapt(args.get(2).map_or("/var/adapt", String::as_str)),
        Some("shared") => shared(),
        Some("grab") => grab(),
        Some("shared-child") => shared_child(args.get(2).map_or("-", String::as_str)),
        Some("net") if args.get(2).is_some_and(|a| a == "ro") => net::read_only(),
        Some("net") => net::run(),
        Some("provider") => net::provider(),
        Some("inet-remote") => net::remote(args.get(2).map_or("-", String::as_str)),
        Some("scope") => scope::run(),
        Some("abi") => abi::run(args.get(2).and_then(|a| a.parse().ok())),
        Some("inet") => inet::run(),
        Some("kmsg") => kmsg::run(args.get(2).is_some_and(|a| a == "ro")),
        Some("links") => links::run(),
        Some("landlock") => landlock::run(),
        Some("landlock-child") => landlock::child(),
        Some("locks") => locks::run(),
        Some("locks-child") => locks::child(args.get(2).map_or("-", String::as_str)),
        Some("locks-ofd") => locks::ofd_child(),
        Some("signals") => signals::run(),
        Some("mremap") => remap::run(),
        Some("shfutex") => shfutex::run(),
        Some("unlinked") => unlinked::run(),
        Some("statfs") => statfs::run(),
        Some("procself") => procself::run(&args[2..]),
        Some("wait") => wait::run(),
        Some("wow64") => wow64::run(),
        Some("wx") => wx::run(),
        Some("bigmem") => bigmem::run(args.get(2).map(String::as_str) == Some("oom")),
        Some("wx-exec") => wx::exec_child(),
        Some("wait-child") => wait::child(&args[2..]),
        Some("signals-child") => signals::child(),
        Some("links-child") => links::child(args.get(2).map_or("-", String::as_str)),
        Some("inet-peer") => inet::peer(args.get(2).map_or("-", String::as_str)),
        Some("faults") if args.get(2).is_some_and(|a| a == "nested") => faults_nested(),
        Some("faults") if args.get(2).is_some_and(|a| a == "top") => faults_top(),
        Some("faults") => faults(),
        Some("scope-child") => scope::child_main(args.get(2).map_or("-", String::as_str)),
        #[cfg(feature = "big")]
        Some("big") => big::run(),
        #[cfg(feature = "big")]
        Some("big-stage2") => big::stage2(),
        _ => {
            println!(
                "usage: nt-test ntsync THREADS ITERS | sud ROUNDS | lanes [ro|denied] | adapt DIR | shared | grab | net [ro] | provider | scope | faults | abi | inet | kmsg [ro] | links | locks | signals | landlock | mremap | shfutex | unlinked | statfs | procself | wow64 | wx | bigmem [oom] | big (the `big` build: /bin/ntbig)"
            );
            Err(())
        }
    };
    if r.is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

// ---- ntsync -----------------------------------------------------------------------

mod nt {
    const fn io(dir: u32, n: u32, size: u32) -> u32 {
        (dir << 30) | (size << 16) | ((b'N' as u32) << 8) | n
    }
    pub const CREATE_SEM: u32 = io(1, 0x80, 8);
    pub const SEM_RELEASE: u32 = io(3, 0x81, 4);
    pub const WAIT_ANY: u32 = io(3, 0x82, 40);
    pub const WAIT_ALL: u32 = io(3, 0x83, 40);
    pub const CREATE_MUTEX: u32 = io(1, 0x84, 8);
    pub const MUTEX_UNLOCK: u32 = io(3, 0x85, 8);
    pub const MUTEX_KILL: u32 = io(1, 0x86, 4);
    pub const CREATE_EVENT: u32 = io(1, 0x87, 8);
    pub const EVENT_SET: u32 = io(2, 0x88, 4);
    pub const EVENT_RESET: u32 = io(2, 0x89, 4);
    pub const SEM_READ: u32 = io(2, 0x8b, 8);
    pub const MUTEX_READ: u32 = io(2, 0x8c, 8);
    pub const EVENT_READ: u32 = io(2, 0x8d, 8);
    pub const FOREVER: u64 = u64::MAX;
    pub const ETIMEDOUT: i32 = 110;
    pub const EOWNERDEAD: i32 = 130;
    pub const EPERM: i32 = 1;
}

fn pair(a: u32, b: u32) -> [u8; 8] {
    let mut q = [0u8; 8];
    q[..4].copy_from_slice(&a.to_le_bytes());
    q[4..].copy_from_slice(&b.to_le_bytes());
    q
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn create(dev: &OwnedFd, req: u32, a: u32, b: u32) -> Result<OwnedFd, Errno> {
    let mut q = pair(a, b);
    sys::ioctl(dev, req, &mut q).map(sys::adopt)
}

/// WAIT_ANY / WAIT_ALL: the signalled index (or the errno, with the index
/// for EOWNERDEAD).
fn wait(
    dev: &OwnedFd,
    objs: &[&OwnedFd],
    all: bool,
    deadline: u64,
    owner: u32,
    alert: Option<&OwnedFd>,
) -> Result<u32, (Errno, u32)> {
    use std::os::fd::AsRawFd;
    let fds: Vec<u32> = objs.iter().map(|f| f.as_raw_fd() as u32).collect();
    let mut q = [0u8; 40];
    q[0..8].copy_from_slice(&deadline.to_le_bytes());
    q[8..16].copy_from_slice(&(fds.as_ptr() as u64).to_le_bytes());
    q[16..20].copy_from_slice(&(fds.len() as u32).to_le_bytes());
    q[28..32].copy_from_slice(&owner.to_le_bytes());
    q[32..36].copy_from_slice(&alert.map_or(0, |a| a.as_raw_fd() as u32).to_le_bytes());
    let req = if all { nt::WAIT_ALL } else { nt::WAIT_ANY };
    match sys::ioctl(dev, req, &mut q) {
        Ok(_) => Ok(u32_at(&q, 20)),
        Err(e) => Err((e, u32_at(&q, 20))),
    }
}

fn read2(obj: &OwnedFd, req: u32) -> (u32, u32) {
    let mut q = [0u8; 8];
    let _ = sys::ioctl(obj, req, &mut q);
    (u32_at(&q, 0), u32_at(&q, 4))
}

fn unlock(m: &OwnedFd, owner: u32) -> Result<u32, Errno> {
    let mut q = pair(owner, 0);
    sys::ioctl(m, nt::MUTEX_UNLOCK, &mut q).map(|_| u32_at(&q, 4))
}

fn release(s: &OwnedFd, n: u32) -> Result<u32, Errno> {
    let mut q = n.to_le_bytes();
    sys::ioctl(s, nt::SEM_RELEASE, &mut q).map(|_| u32::from_le_bytes(q))
}

fn event(e: &OwnedFd, req: u32) -> u32 {
    let mut q = [0u8; 4];
    let _ = sys::ioctl(e, req, &mut q);
    u32::from_le_bytes(q)
}

/// Not-atomic increment: lost updates if two threads were inside at once.
fn bump(c: &AtomicU64) {
    let v = c.load(Ordering::Relaxed);
    for _ in 0..16 {
        std::hint::spin_loop();
    }
    c.store(v + 1, Ordering::Relaxed);
}

fn ntsync(threads: usize, iters: u64) -> R {
    let start = sys::monotonic_ns();
    let dev: OwnedFd = match OpenOptions::new().read(true).write(true).open("/dev/ntsync") {
        Ok(f) => f.into(),
        Err(e) => {
            println!("nt-test: FAIL open /dev/ntsync: {e}");
            return Err(());
        }
    };
    let dev = Arc::new(dev);
    let mutex = Arc::new(create(&dev, nt::CREATE_MUTEX, 0, 0).map_err(|e| println!("nt-test: FAIL mutex {e}"))?);
    let sem = Arc::new(create(&dev, nt::CREATE_SEM, 0, 1000).map_err(|e| println!("nt-test: FAIL sem {e}"))?);
    let gate = Arc::new(create(&dev, nt::CREATE_EVENT, 1, 0).map_err(|e| println!("nt-test: FAIL event {e}"))?);
    let counter = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicBool::new(false));
    let every = 16u64;
    let mut hs = Vec::new();
    for t in 0..threads {
        let (dev, mutex, sem, gate, counter, failed) =
            (dev.clone(), mutex.clone(), sem.clone(), gate.clone(), counter.clone(), failed.clone());
        hs.push(thread::spawn(move || {
            let owner = 1000 + t as u32;
            // The start gate: a manual-reset event wakes every waiter.
            if wait(&dev, &[&gate], false, nt::FOREVER, 0, None) != Ok(0) {
                failed.store(true, Ordering::Relaxed);
                return;
            }
            for i in 0..iters {
                let all = i % every == every - 1;
                let got = if all {
                    wait(&dev, &[&mutex, &sem], true, nt::FOREVER, owner, None)
                } else {
                    wait(&dev, &[&mutex], false, nt::FOREVER, owner, None)
                };
                if got != Ok(0) {
                    println!("nt-test: FAIL thread {t} wait {i}: {got:?}");
                    failed.store(true, Ordering::Relaxed);
                    return;
                }
                bump(&counter);
                if unlock(&mutex, owner) != Ok(1) {
                    println!("nt-test: FAIL thread {t} unlock {i}");
                    failed.store(true, Ordering::Relaxed);
                    return;
                }
                if i % 64 == 0 {
                    thread::yield_now();
                }
            }
        }));
    }
    check!(event(&gate, nt::EVENT_SET) == 0, "gate was signalled before set");
    // Feed the semaphore while the threads run: WAIT_ALL needs one count each.
    let need = threads as u64 * (iters / every);
    let mut fed = 0u64;
    while fed < need {
        let (count, _) = read2(&sem, nt::SEM_READ);
        if count < 64 {
            let n = (need - fed).min(64) as u32;
            check!(release(&sem, n).is_ok(), "SEM_RELEASE");
            fed += u64::from(n);
        }
        thread::sleep(Duration::from_millis(1));
    }
    for h in hs {
        let _ = h.join();
    }
    check!(!failed.load(Ordering::Relaxed), "a worker failed");
    let total = counter.load(Ordering::Relaxed);
    check!(total == threads as u64 * iters, "counter {total} != {} (mutual exclusion broken)", threads as u64 * iters);
    check!(read2(&sem, nt::SEM_READ) == (0, 1000), "semaphore not drained: {:?}", read2(&sem, nt::SEM_READ));
    check!(read2(&mutex, nt::MUTEX_READ) == (0, 0), "mutex still owned");
    let ms = (sys::monotonic_ns() - start) / 1_000_000;
    println!(
        "nt-test: ntsync stress: {threads} threads x {iters} iterations ({need} WAIT_ALL mutex+semaphore) in {ms} ms: counter {total} exact, mutex free, semaphore drained"
    );

    // Auto-reset: each set releases exactly one waiter.
    let auto = Arc::new(create(&dev, nt::CREATE_EVENT, 0, 0).map_err(|_| ())?);
    let woke = Arc::new(AtomicU64::new(0));
    let barrier = Arc::new(Barrier::new(5));
    let mut hs = Vec::new();
    for _ in 0..4 {
        let (dev, auto, woke, barrier) = (dev.clone(), auto.clone(), woke.clone(), barrier.clone());
        hs.push(thread::spawn(move || {
            barrier.wait();
            if wait(&dev, &[&auto], false, nt::FOREVER, 0, None) == Ok(0) {
                woke.fetch_add(1, Ordering::AcqRel);
            }
        }));
    }
    barrier.wait();
    thread::sleep(Duration::from_millis(20));
    for n in 1..=4u64 {
        event(&auto, nt::EVENT_SET);
        let until = sys::monotonic_ns() + 2_000_000_000;
        while woke.load(Ordering::Acquire) < n && sys::monotonic_ns() < until {
            thread::sleep(Duration::from_millis(1));
        }
        thread::sleep(Duration::from_millis(5));
        check!(woke.load(Ordering::Acquire) == n, "auto-reset set #{n} woke {}", woke.load(Ordering::Acquire));
    }
    for h in hs {
        let _ = h.join();
    }
    check!(read2(&auto, nt::EVENT_READ) == (0, 0), "auto event left signalled");

    // Abandonment: an owner that went away without unlocking.
    {
        let (dev, mutex) = (dev.clone(), mutex.clone());
        thread::spawn(move || {
            let _ = wait(&dev, &[&mutex], false, nt::FOREVER, 77, None);
        })
        .join()
        .map_err(|_| ())?;
    }
    check!(read2(&mutex, nt::MUTEX_READ) == (77, 1), "mutex not held by 77: {:?}", read2(&mutex, nt::MUTEX_READ));
    check!(unlock(&mutex, 5) == Err(nt::EPERM), "unlock by a non-owner must be EPERM");
    let mut q = 77u32.to_le_bytes();
    check!(sys::ioctl(&*mutex, nt::MUTEX_KILL, &mut q).is_ok(), "MUTEX_KILL");
    let got = wait(&dev, &[&sem, &mutex], false, nt::FOREVER, 5, None);
    check!(got == Err((nt::EOWNERDEAD, 1)), "abandoned mutex: {got:?}");
    check!(unlock(&mutex, 5) == Ok(1), "new owner unlocks");

    // Timeout: an absolute CLOCK_MONOTONIC deadline 30 ms out.
    let t0 = sys::monotonic_ns();
    let got = wait(&dev, &[&auto], false, t0 + 30_000_000, 0, None);
    let waited = sys::monotonic_ns() - t0;
    check!(got.map_err(|e| e.0) == Err(nt::ETIMEDOUT), "timeout: {got:?}");
    check!(waited >= 30_000_000, "timed out early after {waited} ns");

    // Alert: the alert event interrupts a wait, index = count.
    let alert = Arc::new(create(&dev, nt::CREATE_EVENT, 1, 0).map_err(|_| ())?);
    let h = {
        let (dev, auto, alert) = (dev.clone(), auto.clone(), alert.clone());
        thread::spawn(move || wait(&dev, &[&auto], false, nt::FOREVER, 0, Some(&alert)))
    };
    thread::sleep(Duration::from_millis(10));
    event(&alert, nt::EVENT_SET);
    let got = h.join().map_err(|_| ())?;
    check!(got == Ok(1), "alert: {got:?}");
    event(&alert, nt::EVENT_RESET);
    println!(
        "nt-test: ntsync events: manual gate, auto-reset 4 sets -> 4 single wakes, abandoned mutex -> EOWNERDEAD, 30 ms timeout -> ETIMEDOUT after {} ms, alert -> index 1",
        waited / 1_000_000
    );
    println!("nt-test: ntsync OK");
    Ok(())
}

// ---- Syscall User Dispatch + SIGSYS + GS bases ------------------------------

static SELECTOR: AtomicU8 = AtomicU8::new(0);
const ALLOW: u8 = 0;
const BLOCK: u8 = 1;

thread_local! {
    static TLS_MARK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn new_teb(tag: u64) -> &'static sys::Teb {
    let teb: &'static sys::Teb = Box::leak(Box::new(sys::Teb { words: Default::default() }));
    teb.words[0].store(teb as *const sys::Teb as u64, Ordering::Relaxed);
    teb.words[1].store(tag, Ordering::Relaxed);
    teb
}

fn sud(rounds: u64) -> R {
    let pid = std::process::id() as u64;
    // Refusals first (nothing armed).
    check!(sys::sud_raw(1, 0, 0, 1 << 47) == Err(14), "selector in the kernel half must be EFAULT");
    check!(sys::sud_raw(0, 1, 0, 0) == Err(sys::EINVAL), "OFF with arguments must be EINVAL");
    check!(sys::sud_raw(2, 0, 0, 0) == Err(sys::EINVAL), "unknown mode must be EINVAL");
    check!(sys::install_sigsys().is_ok(), "rt_sigaction(SIGSYS)");

    // GS ("TEB") for this thread; FS stays musl's TLS.
    let teb = new_teb(0x7eb0);
    let gs = sys::set_gs(teb).map_err(|e| println!("nt-test: FAIL ARCH_SET_GS {e}"))?;
    TLS_MARK.with(|m| m.set(0xf5));
    let (gs_base, fs_base) = sys::bases();
    check!(gs_base == teb as *const sys::Teb as u64, "ARCH_GET_GS {gs_base:#x}");

    SELECTOR.store(ALLOW, Ordering::SeqCst);
    check!(sys::sud_on(&SELECTOR).is_ok(), "PR_SET_SYSCALL_USER_DISPATCH ON");
    // ALLOW: everything runs, from anywhere.
    check!(sys::win_syscall(39, 0) == pid, "ALLOW: getpid from outside the range");
    check!(sys::win_syscall(0x1234, 0) as i64 == -38, "ALLOW: unknown number -> ENOSYS");

    // BLOCK: "Windows" calls go to the handler; nothing else may make a
    // system call until the selector is back at ALLOW.
    let before = sys::sigsys();
    SELECTOR.store(BLOCK, Ordering::SeqCst);
    let mut bad = 0u64;
    let mut gs_bad = 0u64;
    for i in 0..rounds {
        let n = 0x1000 + (i % 0x100);
        if sys::win_syscall(n, i) != sys::emulated(n, i) {
            bad += 1;
        }
        if gs.read(1) != 0x7eb0 {
            gs_bad += 1;
        }
    }
    let inside = sys::allowed_getpid();
    let last = sys::sigsys();
    SELECTOR.store(ALLOW, Ordering::SeqCst);
    check!(bad == 0, "{bad} emulated results wrong");
    check!(gs_bad == 0, "GS base lost {gs_bad} times across SIGSYS round trips");
    check!(inside == pid, "BLOCK: getpid inside the exclusion range must run ({inside})");
    check!(last.count - before.count == rounds, "handler ran {} times for {rounds} calls", last.count - before.count);
    check!(last.signo == 31 && last.code == 2, "signo {} code {}", last.signo, last.code);
    check!(last.arch == 0xc000_003e, "arch {:#x}", last.arch);
    let n = 0x1000 + ((rounds - 1) % 0x100);
    check!(last.syscall == n && last.rax == n, "si_syscall {:#x} / rax {:#x}, want {n:#x}", last.syscall, last.rax);
    check!(
        last.call_addr == sys::win_call_site() && last.rip == last.call_addr,
        "si_call_addr {:#x} rip {:#x}",
        last.call_addr,
        last.rip
    );
    check!(TLS_MARK.with(|m| m.get()) == 0xf5 && sys::bases().1 == fs_base, "FS (TLS) changed");
    let (s, e) = sys::allowed_range();
    println!(
        "nt-test: sud {rounds} Windows-style syscalls -> SIGSYS (si_code 2, arch 0xc000003e, call site {:#x}) -> emulated -> rt_sigreturn; exclusion range {:#x}..{:#x} and selector ALLOW pass through",
        last.call_addr, s, e
    );
    check!(sys::sud_off().is_ok(), "PR_SET_SYSCALL_USER_DISPATCH OFF");
    SELECTOR.store(BLOCK, Ordering::SeqCst);
    check!(sys::win_syscall(39, 0) == pid, "OFF: the selector no longer matters");
    SELECTOR.store(ALLOW, Ordering::SeqCst);

    // GS bases are per thread and survive preemption.
    let stop = Arc::new(AtomicBool::new(false));
    let mut hs = Vec::new();
    for t in 0..4u64 {
        let stop = stop.clone();
        hs.push(thread::spawn(move || -> (u64, u64, bool) {
            let teb = new_teb(0x1000 + t);
            let Ok(gs) = sys::set_gs(teb) else { return (0, 1, false) };
            TLS_MARK.with(|m| m.set(t));
            let (mut loops, mut wrong) = (0u64, 0u64);
            while !stop.load(Ordering::Relaxed) {
                for _ in 0..1000 {
                    if gs.read(1) != 0x1000 + t || gs.read(0) != teb as *const sys::Teb as u64 {
                        wrong += 1;
                    }
                }
                loops += 1;
                if loops % 64 == 0 {
                    thread::yield_now();
                }
            }
            let ok = sys::bases().0 == teb as *const sys::Teb as u64 && TLS_MARK.with(|m| m.get()) == t;
            (loops, wrong, ok)
        }));
    }
    thread::sleep(Duration::from_millis(400));
    stop.store(true, Ordering::Relaxed);
    let mut loops = 0;
    for h in hs {
        let (l, wrong, ok) = h.join().map_err(|_| ())?;
        check!(wrong == 0 && ok, "a thread saw a foreign GS/FS base ({wrong} wrong loads)");
        loops += l;
    }
    check!(gs.read(1) == 0x7eb0, "main thread's GS changed");
    println!(
        "nt-test: gs/fs: 4 threads x own TEB, {}k GS-relative loads over 400 ms of preemption, all correct; TLS intact",
        loops
    );
    println!("nt-test: sud OK");
    Ok(())
}

// ---- bypass lanes -----------------------------------------------------------------

mod lane {
    const fn io(dir: u32, ty: u8, n: u32, size: u32) -> u32 {
        (dir << 30) | (size << 16) | ((ty as u32) << 8) | n
    }
    pub const BLK_CREATE: u32 = io(3, b'P', 1, 56);
    pub const DRM_LANE_CREATE: u32 = io(3, b'd', 0x40, 56);
    pub const DATA_OFFSET: u64 = 1 << 32;
    pub const NOP: u16 = 0;
    pub const READ: u16 = 1;
    pub const WRITE: u16 = 2;
    pub const FLUSH: u16 = 3;
    pub const GPU_FLUSH: u16 = 1;
}

/// A lane: its descriptor, the create reply and the ring mapping.
struct Lane {
    fd: OwnedFd,
    info: [u8; 56],
    ring: Mapping,
    sq_tail: u64,
    cq_head: u64,
}

impl Lane {
    fn create(dev: &OwnedFd, req: u32, sq: u32, pages: u32) -> Result<Self, Errno> {
        let mut info = [0u8; 56];
        info[..8].copy_from_slice(&pair(sq, pages));
        let fd = sys::adopt(sys::ioctl(dev, req, &mut info)?);
        let ring = Mapping::new(&fd, 0, u64_at(&info, 16) as usize)?;
        Ok(Self { fd, info, ring, sq_tail: 0, cq_head: 0 })
    }

    fn sq(&self) -> u64 {
        u64::from(u32_at(&self.info, 0))
    }

    fn push(&mut self, opcode: u16, user_data: u64, addr: u64, len: u32, arg: u64) -> bool {
        let w = self.ring.words();
        if self.sq_tail - w[8].load(Ordering::Acquire) == self.sq() {
            return false;
        }
        let slot = 16 + (self.sq_tail % self.sq()) as usize * 4;
        w[slot].store(u64::from(opcode) | (u64::from(len) << 32), Ordering::Relaxed);
        w[slot + 1].store(user_data, Ordering::Relaxed);
        w[slot + 2].store(addr, Ordering::Relaxed);
        w[slot + 3].store(arg, Ordering::Relaxed);
        self.sq_tail += 1;
        w[0].store(self.sq_tail, Ordering::Release);
        true
    }

    fn pop(&mut self) -> Option<(u64, i64)> {
        let w = self.ring.words();
        let base = (u64_at(&self.info, 24) / 8) as usize;
        let cq = u64::from(u32_at(&self.info, 8));
        if w[base].load(Ordering::Acquire) == self.cq_head {
            return None;
        }
        let slot = base + 16 + (self.cq_head % cq) as usize * 2;
        let c = (w[slot].load(Ordering::Relaxed), w[slot + 1].load(Ordering::Relaxed) as i64);
        self.cq_head += 1;
        w[base + 8].store(self.cq_head, Ordering::Release);
        Some(c)
    }

    fn enter(&self) -> Result<u64, Errno> {
        sys::lane_enter(&self.fd, 0)
    }

    /// Submit `n` already-pushed entries in one ENTER and collect them.
    fn run(&mut self, n: usize) -> Result<Vec<(u64, i64)>, Errno> {
        let served = self.enter()?;
        let mut out: Vec<(u64, i64)> = std::iter::from_fn(|| self.pop()).collect();
        out.sort();
        if served as usize != n || out.len() != n {
            println!("nt-test: lane served {served}, reaped {}, want {n}", out.len());
            return Err(-1);
        }
        Ok(out)
    }
}

fn word_pattern(i: usize, seed: u64) -> u64 {
    (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ seed
}

fn lanes(ro: bool) -> R {
    let dev: OwnedFd = match OpenOptions::new().read(true).write(true).open("/dev/nvme-lane") {
        Ok(f) => f.into(),
        Err(e) => {
            println!("nt-test: FAIL open /dev/nvme-lane: {e}");
            return Err(());
        }
    };
    let pages = 256u32;
    let mut l =
        Lane::create(&dev, lane::BLK_CREATE, 64, pages).map_err(|e| println!("nt-test: FAIL BLK_CREATE {e}"))?;
    let (block, max, cap) = (u32_at(&l.info, 40), u32_at(&l.info, 44), u64_at(&l.info, 48));
    let data = Mapping::new(&l.fd, lane::DATA_OFFSET, pages as usize * 4096)
        .map_err(|e| println!("nt-test: FAIL data mmap {e}"))?;
    // W^X: never executable, not even later.
    check!(sys::mmap_probe(&l.fd, lane::DATA_OFFSET, 4096, 7, 1) == Err(13), "W+X lane mapping allowed");
    check!(sys::mmap_probe(&l.fd, 0, 4096, 5, 1) == Err(13), "R+X lane mapping allowed");
    check!(data.mprotect_probe(5).is_err(), "lane data became executable");
    let chunk = (max as usize).min(64 * 1024);
    let n = data.len() / chunk;
    let total = data.len() as u64;
    check!(cap >= total, "lane device too small: {cap} bytes");

    if ro {
        check!(l.push(lane::WRITE, 1, 0, chunk as u32, 0), "push");
        check!(l.push(lane::READ, 2, 0, chunk as u32, 0), "push");
        let done = l.run(2).map_err(|_| ())?;
        check!(done == [(1, -13), (2, chunk as i64)], "read-only lane: {done:?}");
        println!("nt-test: lanes ro: WRITE refused (-EACCES) per entry, READ served");
        return Ok(());
    }

    let start = sys::monotonic_ns();
    let rounds = 4u64;
    let (mut batches, mut entries) = (0u64, 0u64);
    for round in 0..rounds {
        let seed = 0x5eed_0000 + round;
        for (i, w) in data.words().iter().enumerate() {
            w.store(word_pattern(i, seed), Ordering::Relaxed);
        }
        // Writes: the whole area in one batch, then a flush.
        for i in 0..n {
            check!(l.push(lane::WRITE, i as u64, (i * chunk) as u64, chunk as u32, (i * chunk) as u64), "SQ full");
        }
        let done = l.run(n).map_err(|_| ())?;
        check!(done.iter().all(|&(_, r)| r == chunk as i64), "write batch: {done:?}");
        check!(l.push(lane::FLUSH, 999, 0, 0, 0), "push");
        check!(l.run(1).map_err(|_| ())? == [(999, 0)], "flush");
        // Clear, then read everything back in one batch.
        for w in data.words() {
            w.store(0, Ordering::Relaxed);
        }
        for i in 0..n {
            check!(l.push(lane::READ, 100 + i as u64, (i * chunk) as u64, chunk as u32, (i * chunk) as u64), "SQ full");
        }
        let done = l.run(n).map_err(|_| ())?;
        check!(done.iter().all(|&(_, r)| r == chunk as i64), "read batch: {done:?}");
        let wrong = data
            .words()
            .iter()
            .enumerate()
            .filter(|(i, w)| w.load(Ordering::Relaxed) != word_pattern(*i, seed))
            .count();
        check!(wrong == 0, "round {round}: {wrong} words differ after the read-back");
        batches += 3;
        entries += 2 * n as u64 + 1;
    }
    let ms = ((sys::monotonic_ns() - start) / 1_000_000).max(1);
    // Refusals complete on their own; the ring keeps working.
    check!(l.push(lane::WRITE, 1, 100, block, 0), "push");
    check!(l.push(lane::READ, 2, 0, block, cap), "push");
    check!(l.push(lane::READ, 3, total, block, 0), "push");
    check!(l.push(lane::NOP, 4, 0, 0, 0), "push");
    let done = l.run(4).map_err(|_| ())?;
    check!(done == [(1, -14), (2, -14), (3, -14), (4, 0)], "refusals: {done:?}");
    println!(
        "nt-test: nvme lane: {rounds} rounds x {} KiB written + read back zero-copy in {} batches ({entries} entries, {}-entry batches, one ENTER each) in {ms} ms ({} MiB/s); bad entries refused alone",
        total / 1024,
        batches,
        n,
        (rounds * 2 * total) / 1024 / ms * 1000 / 1024,
    );
    drop(data);
    drop(l);

    gpu_lane()?;
    println!("nt-test: lanes OK");
    Ok(())
}

/// After the capability was revoked: the device must refuse to open.
fn lanes_denied() -> R {
    match OpenOptions::new().read(true).write(true).open("/dev/nvme-lane") {
        Err(e) if e.raw_os_error() == Some(13) => {
            println!("nt-test: lanes denied: /dev/nvme-lane -> EACCES");
            Ok(())
        }
        other => {
            println!("nt-test: FAIL /dev/nvme-lane after revocation: {:?}", other.map(|_| ()));
            Err(())
        }
    }
}

fn drm_req(n: u32, size: u32) -> u32 {
    (3 << 30) | (size << 16) | (0x64 << 8) | n
}

fn gpu_lane() -> R {
    let card: OwnedFd = match OpenOptions::new().read(true).write(true).open("/dev/dri/card0") {
        Ok(f) => f.into(),
        Err(e) => {
            println!("nt-test: gpu lane skipped: /dev/dri/card0: {e}");
            return Ok(());
        }
    };
    let (crtcs, conns) = sys::drm_resources(&card).map_err(|e| println!("nt-test: FAIL GETRESOURCES {e}"))?;
    check!(!crtcs.is_empty() && !conns.is_empty(), "no CRTC/connector");
    let (connected, modes) =
        sys::drm_connector(&card, conns[0]).map_err(|e| println!("nt-test: FAIL GETCONNECTOR {e}"))?;
    check!(connected && !modes.is_empty(), "connector not connected");
    let mode = modes[0];
    let (w, h) =
        (u32::from(u16::from_le_bytes([mode[4], mode[5]])), u32::from(u16::from_le_bytes([mode[14], mode[15]])));
    let mut q = [0u8; 32];
    q[0..4].copy_from_slice(&h.to_le_bytes());
    q[4..8].copy_from_slice(&w.to_le_bytes());
    q[8..12].copy_from_slice(&32u32.to_le_bytes());
    check!(sys::ioctl(&card, drm_req(0xb2, 32), &mut q).is_ok(), "CREATE_DUMB");
    let (handle, pitch, size) = (u32_at(&q, 16), u32_at(&q, 20), u64_at(&q, 24));
    let mut f = [0u8; 28];
    for (i, v) in [w, h, pitch, 32, 24, handle].into_iter().enumerate() {
        f[4 + 4 * i..8 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    check!(sys::ioctl(&card, drm_req(0xae, 28), &mut f).is_ok(), "ADDFB");
    let fb = u32_at(&f, 0);
    let mut m = [0u8; 16];
    m[0..4].copy_from_slice(&handle.to_le_bytes());
    check!(sys::ioctl(&card, drm_req(0xb3, 16), &mut m).is_ok(), "MAP_DUMB");
    let pixels =
        Mapping::new(&card, u64_at(&m, 8), size as usize).map_err(|e| println!("nt-test: FAIL dumb mmap {e}"))?;
    let conn = [conns[0]];
    let mut c = [0u8; 104];
    c[0..8].copy_from_slice(&(conn.as_ptr() as u64).to_le_bytes());
    c[8..12].copy_from_slice(&1u32.to_le_bytes());
    c[12..16].copy_from_slice(&crtcs[0].to_le_bytes());
    c[16..20].copy_from_slice(&fb.to_le_bytes());
    c[32..36].copy_from_slice(&1u32.to_le_bytes());
    c[36..].copy_from_slice(&mode);
    check!(sys::ioctl(&card, drm_req(0xa2, 104), &mut c).is_ok(), "SETCRTC");

    let mut l =
        Lane::create(&card, lane::DRM_LANE_CREATE, 64, 0).map_err(|e| println!("nt-test: FAIL DRM lane {e}"))?;
    // Draw 64 tiles straight into the mapped buffer, flush them in one ENTER.
    let (tw, th) = (w / 8, h / 8);
    let words = pixels.words();
    for y in 0..h {
        for x in (0..w).step_by(2) {
            let px = |x: u32| {
                ((x * 255 / w.max(1)) << 16)
                    | ((y * 255 / h.max(1)) << 8)
                    | ((((x / tw.max(1)) + (y / th.max(1))) * 16) & 0xff)
            };
            let i = ((y * pitch + x * 4) / 8) as usize;
            words[i].store(u64::from(px(x)) | (u64::from(px(x + 1)) << 32), Ordering::Relaxed);
        }
    }
    let rect = |x: u32, y: u32| u64::from(x) | (u64::from(y) << 16) | (u64::from(tw) << 32) | (u64::from(th) << 48);
    for t in 0..64u32 {
        check!(l.push(lane::GPU_FLUSH, u64::from(t), rect((t % 8) * tw, (t / 8) * th), 0, u64::from(fb)), "SQ full");
    }
    let start = sys::monotonic_ns();
    let done = l.run(64).map_err(|_| ())?;
    let us = (sys::monotonic_ns() - start) / 1000;
    check!(done.iter().all(|&(_, r)| r == 0), "flushes: {done:?}");
    check!(l.push(lane::GPU_FLUSH, 1, rect(0, 0), 0, 0xdead), "push");
    check!(l.push(lane::NOP, 2, 0, 0, 0), "push");
    check!(l.run(2).map_err(|_| ())? == [(1, -2), (2, 0)], "bad framebuffer must be ENOENT");
    println!(
        "nt-test: gpu lane: {w}x{h} buffer drawn in place, 64 tile flushes in 1 ENTER ({us} us), bad framebuffer refused alone"
    );
    drop(l);
    drop(pixels);
    let mut r = fb.to_le_bytes();
    check!(sys::ioctl(&card, drm_req(0xaf, 4), &mut r).is_ok(), "RMFB");
    let mut d = handle.to_le_bytes();
    check!(sys::ioctl(&card, drm_req(0xb4, 4), &mut d).is_ok(), "DESTROY_DUMB");
    Ok(())
}

// ---- native Win32 fast paths + soft-start ------------------------------------------

/// Calls of the "game loop" to the missing symbol.
const PAD_POLLS: u64 = 8;

/// What `XInputGetStateEx(pad, state)` should answer with no pads:
/// `ERROR_DEVICE_NOT_CONNECTED` for pads 0-3, `ERROR_BAD_ARGUMENTS` beyond.
fn pad_answer(pad: u64) -> u64 {
    if pad < 4 { 1167 } else { 160 }
}

fn fast_paths() -> R {
    use sys::{page, status};
    // QueryPerformanceCounter: 10 MHz, monotonic, TSC-backed.
    let f = sys::qpf();
    check!(f == Ok(10_000_000), "QueryPerformanceFrequency: {f:?}");
    let t0 = sys::qpc().map_err(|_| ())?;
    thread::sleep(Duration::from_millis(3));
    let t1 = sys::qpc().map_err(|_| ())?;
    check!(t1 > t0 && t1 - t0 >= 20_000, "QueryPerformanceCounter: {t0} -> {t1} over 3 ms");
    // NT sync on the kernel's engine: a zero timeout polls, a signal is seen.
    let (s, e) = sys::nt_create_event(true, false).map_err(|_| ())?;
    check!(s == status::SUCCESS && e != 0, "NtCreateEvent: {s:#x}");
    check!(sys::nt_wait(e, Some(0)) == Ok(status::TIMEOUT), "unsignaled event");
    check!(sys::nt_set_event(e) == Ok(status::SUCCESS), "NtSetEvent");
    check!(sys::nt_wait(e, Some(0)) == Ok(status::SUCCESS), "signaled event");
    check!(sys::nt_close(e) == Ok(status::SUCCESS), "NtClose");
    // A wait without timeout sleeps until another thread signals.
    let (_, gate) = sys::nt_create_event(false, false).map_err(|_| ())?;
    let woke = Arc::new(AtomicBool::new(false));
    let w2 = woke.clone();
    let waiter = thread::spawn(move || {
        let r = sys::nt_wait(gate, None);
        w2.store(true, Ordering::Release);
        r
    });
    thread::sleep(Duration::from_millis(20));
    check!(!woke.load(Ordering::Acquire), "an unsignaled wait returned");
    check!(sys::nt_set_event(gate) == Ok(status::SUCCESS), "NtSetEvent (gate)");
    let r = waiter.join().map_err(|_| ())?;
    check!(r == Ok(status::SUCCESS), "woken waiter: {r:?}");
    check!(sys::nt_wait(gate, Some(0)) == Ok(status::TIMEOUT), "auto-reset event left signaled");
    sys::nt_close(gate).map_err(|_| ())?;
    // Virtual memory: W^X absolute.
    let rwx = sys::nt_allocate(8192, page::EXECUTE_READWRITE).map_err(|_| ())?;
    check!(matches!(rwx, Err(status::DYNAMIC_CODE_BLOCKED)), "RWX allocation not refused");
    let mut m =
        sys::nt_allocate(8192, page::READWRITE).map_err(|_| ())?.map_err(|s| println!("nt-test: FAIL alloc {s:#x}"))?;
    const CODE: &[u8] = b"\xc3 pretend jit";
    m.write(100, CODE).map_err(|_| ())?;
    check!(m.protect(page::EXECUTE_READ) == Ok(status::SUCCESS), "rw- -> r-x");
    check!(m.protect(page::EXECUTE_READWRITE) == Ok(status::DYNAMIC_CODE_BLOCKED), "r-x -> rwx not refused");
    check!(m.read(100, CODE.len()).as_deref() == Ok(CODE), "contents across protections");
    drop(m);
    Ok(())
}

fn adapt(dir: &str) -> R {
    use sys::status;
    std::fs::create_dir_all(dir).map_err(|e| println!("nt-test: FAIL mkdir {dir}: {e}"))?;
    std::env::set_current_dir(dir).map_err(|e| println!("nt-test: FAIL chdir {dir}: {e}"))?;
    fast_paths()?;
    // The canary: in memory and on disk, never in a bundle.
    let canary = format!("PII-CANARY-{}-{:x}", std::process::id(), sys::qpc().unwrap_or(0));
    std::fs::write("canary", &canary).map_err(|_| ())?;
    // The save file, through NtCreateFile on AetherionFS (relative to DIR).
    let rw = 0x8000_0000 | 0x4000_0000;
    let (s, save) = sys::nt_create_file("save.dat", rw, 5).map_err(|_| ())?;
    check!(s == status::SUCCESS, "NtCreateFile: {s:#x}");
    check!(sys::nt_write_file(save, b"level 1") == Ok((status::SUCCESS, 7)), "NtWriteFile");
    // The game loop. The first call blocks until a shim is bound; a shim
    // that faults is rewound (this memory and DIR included) and the call is
    // issued again, so what follows sees exactly one clean pass.
    let slot = sys::win32_import("XINPUT1_4.dll", "XInputGetStateEx", "u32(u32,ptr)").map_err(|_| ())?;
    let mut answers = Vec::new();
    for i in 0..PAD_POLLS {
        let v = sys::win32_values(slot, &[i % 6, 0]);
        check!(v != u64::from(status::ENTRYPOINT_NOT_FOUND), "no shim was provided");
        answers.push(v);
        sys::nt_write_file(save, format!(" {v}").as_bytes()).map_err(|_| ())?;
    }
    let want: Vec<u64> = (0..PAD_POLLS).map(|i| pad_answer(i % 6)).collect();
    check!(answers == want, "answers {answers:?}");
    let mut expect = b"level 1".to_vec();
    for v in &want {
        expect.extend_from_slice(format!(" {v}").as_bytes());
    }
    check!(sys::nt_close(save) == Ok(status::SUCCESS), "NtClose (save)");
    let (s, again) = sys::nt_create_file("save.dat", 0x8000_0000, 1).map_err(|_| ())?;
    check!(s == status::SUCCESS, "reopen: {s:#x}");
    let mut buf = vec![0u8; 256];
    let (s, n) = sys::nt_read_file(again, &mut buf).map_err(|_| ())?;
    check!(
        s == status::SUCCESS && buf[..n as usize] == expect[..],
        "save file: '{}'",
        String::from_utf8_lossy(&buf[..n as usize])
    );
    sys::nt_close(again).map_err(|_| ())?;
    check!(std::fs::read_to_string("canary").ok().as_deref() == Some(canary.as_str()), "canary");
    println!("nt-test: adapt ok ({} polls)", answers.len());
    Ok(())
}

// ---- MAP_SHARED files and memfds ------------------------------------------------------

/// What `shared-child` writes into word 3 of the mapping it makes.
const CHILD_MARK: u64 = 0xc41d_0000_0000_0003;

/// `MAP_SHARED` coherence: two mappings of one AetherionFS file, `read` /
/// `write` against the mapping, another process mapping the same file, the
/// pages written back by `fsync` and found again after every mapping and
/// descriptor is gone; then the same for a memfd handed to a child as its
/// stdin.
fn shared() -> R {
    use std::os::unix::fs::FileExt;
    use std::process::{Command, Stdio};
    let path = "/tmp/nt-shared.bin";
    let ok = std::fs::write(path, vec![0u8; 8192]).is_ok();
    check!(ok, "cannot create {path}");
    let f = OpenOptions::new().read(true).write(true).open(path);
    check!(f.is_ok(), "open {path}: {:?}", f.err());
    let f = f.unwrap();
    let (a, b) = (Mapping::new(&f, 0, 8192), Mapping::new(&f, 0, 8192));
    check!(a.is_ok() && b.is_ok(), "mmap(MAP_SHARED) of a file: {:?} {:?}", a.as_ref().err(), b.as_ref().err());
    let (a, b) = (a.unwrap(), b.unwrap());
    a.words()[1].store(0x1122_3344_5566_7788, Ordering::SeqCst);
    check!(b.words()[1].load(Ordering::SeqCst) == 0x1122_3344_5566_7788, "second mapping does not see the first");
    let mut w = [0u8; 8];
    check!(f.read_exact_at(&mut w, 8).is_ok(), "pread");
    check!(u64::from_le_bytes(w) == 0x1122_3344_5566_7788, "read() does not see the mapping: {w:x?}");
    check!(f.write_all_at(&0xdead_beef_u64.to_le_bytes(), 16).is_ok(), "pwrite");
    check!(a.words()[2].load(Ordering::SeqCst) == 0xdead_beef, "the mapping does not see write()");
    let st = Command::new("/bin/nt-test").args(["shared-child", path]).status();
    check!(st.as_ref().is_ok_and(|s| s.success()), "shared-child on the file: {st:?}");
    check!(a.words()[3].load(Ordering::SeqCst) == CHILD_MARK, "another process's store is not visible");
    check!(f.sync_all().is_ok(), "fsync");
    drop((a, b, f));
    let back = std::fs::read(path).unwrap_or_default();
    let word = |i: usize| back.get(i * 8..i * 8 + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()));
    check!(
        (word(1), word(2), word(3)) == (Some(0x1122_3344_5566_7788), Some(0xdead_beef), Some(CHILD_MARK)),
        "written back: {:x?} {:x?} {:x?}",
        word(1),
        word(2),
        word(3)
    );
    let _ = std::fs::remove_file(path);
    println!(
        "nt-test: shared file: two MAP_SHARED views, read/write coherent, a child's store seen, written back by fsync"
    );

    let m = sys::memfd_create(c"nt-shared");
    check!(m.is_ok(), "memfd_create: {:?}", m.err());
    let m = std::fs::File::from(m.unwrap());
    check!(m.set_len(4096).is_ok(), "ftruncate memfd");
    let map = Mapping::new(&m, 0, 4096);
    check!(map.is_ok(), "mmap memfd: {:?}", map.err());
    let map = map.unwrap();
    map.words()[0].store(0x0123_4567_89ab_cdef, Ordering::SeqCst);
    check!(m.read_exact_at(&mut w, 0).is_ok() && u64::from_le_bytes(w) == 0x0123_4567_89ab_cdef, "memfd read vs map");
    let dup = m.try_clone().map(OwnedFd::from);
    check!(dup.is_ok(), "dup memfd");
    let st = Command::new("/bin/nt-test").args(["shared-child", "-"]).stdin(Stdio::from(dup.unwrap())).status();
    check!(st.as_ref().is_ok_and(|s| s.success()), "shared-child on the memfd: {st:?}");
    check!(map.words()[3].load(Ordering::SeqCst) == CHILD_MARK, "the child's memfd store is not visible");
    println!("nt-test: shared memfd: MAP_SHARED view coherent with read(), shared with a child through its stdin");
    println!("nt-test: shared OK");
    Ok(())
}

/// Map `path` (or stdin for `-`) shared and store [`CHILD_MARK`] in word 3.
fn shared_child(path: &str) -> R {
    let map = if path == "-" {
        Mapping::new(&std::io::stdin(), 0, 4096)
    } else {
        let f = OpenOptions::new().read(true).write(true).open(path);
        check!(f.is_ok(), "open {path}");
        Mapping::new(&f.unwrap(), 0, 4096)
    };
    check!(map.is_ok(), "child mmap: {:?}", map.err());
    map.unwrap().words()[3].store(CHILD_MARK, Ordering::SeqCst);
    Ok(())
}

// ---- keyboard grab ------------------------------------------------------------------

/// Keys pressed on the grabbed keyboard (`EV_KEY` value 1) until `last` was
/// pressed or `ms` passed.
fn presses(kbd: &mut std::fs::File, last: u16, ms: u64) -> Vec<u16> {
    use std::io::Read;
    let mut keys = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_millis(ms);
    let mut e = [0u8; 24];
    while std::time::Instant::now() < deadline {
        match kbd.read(&mut e) {
            Ok(24) => {
                let (ty, code, value) = (
                    u16::from_le_bytes([e[16], e[17]]),
                    u16::from_le_bytes([e[18], e[19]]),
                    i32::from_le_bytes([e[20], e[21], e[22], e[23]]),
                );
                if ty == 1 && value == 1 {
                    keys.push(code);
                    if code == last {
                        break;
                    }
                }
            }
            _ => thread::sleep(Duration::from_millis(10)),
        }
    }
    keys
}

fn grab() -> R {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let stdin = std::io::stdin();
    let kbd = OpenOptions::new().read(true).custom_flags(0o4000).open("/dev/input/event0");
    check!(kbd.is_ok(), "open /dev/input/event0: {:?}", kbd.err());
    let mut kbd = kbd.unwrap();
    let r = sys::evdev_grab(&kbd, true);
    check!(r.is_ok(), "EVIOCGRAB: {r:?}");
    let r = sys::set_foreground(&stdin, std::process::id() as i32);
    check!(r.is_ok(), "TIOCSPGRP: {r:?}");
    println!("nt-test-grab: ready for input, run (keyboard grabbed)");
    let _ = std::io::stdout().flush();
    let keys = presses(&mut kbd, 28, 10_000);
    check!(keys == [35, 23, 42, 2, 28], "evdev keys {keys:?}, expected h i shift 1 enter");
    thread::sleep(Duration::from_millis(300));
    let r = sys::readable_now(&stdin);
    check!(r == Ok(false), "the console terminal got the grabbed keys: readable {r:?}");
    println!("nt-test-grab: ready for control keys (keyboard grabbed)");
    let _ = std::io::stdout().flush();
    let keys = presses(&mut kbd, 32, 10_000);
    check!(keys == [29, 46, 29, 32], "evdev keys {keys:?}, expected ctrl c ctrl d");
    thread::sleep(Duration::from_millis(300));
    let r = sys::readable_now(&stdin);
    check!(r == Ok(false), "^D reached the console terminal: readable {r:?}");
    let r = sys::evdev_grab(&kbd, false);
    check!(r.is_ok(), "EVIOCGRAB(0): {r:?}");
    println!(
        "nt-test: grab: keys [35, 23, 42, 2, 28] and Ctrl+C, Ctrl+D read from the grabbed evdev node only; the terminal read nothing and ^C ended no one"
    );
    Ok(())
}

// ---- fault signals ----------------------------------------------------------------

const SIGILL: u64 = 4;
const SIGTRAP: u64 = 5;
const SIGSEGV: u64 = 11;
const SEGV_MAPERR: i64 = 1;
const SEGV_ACCERR: i64 = 2;
const ILL_ILLOPN: i64 = 2;
const SI_KERNEL: i64 = 0x80;

/// One caught fault: `probe` must make the handler run exactly once.
fn caught(what: &str, probe: impl FnOnce()) -> Result<sys::Fault, ()> {
    let (before, _) = sys::last_fault();
    probe();
    let (after, f) = sys::last_fault();
    check!(after == before + 1, "{what}: the handler ran {} times", after - before);
    Ok(f)
}

/// Synchronous fault signals delivered to a handler (issue #19): a read of a
/// PROT_NONE page (SEGV_ACCERR, si_addr = the address, REG_TRAPNO 14, CR2),
/// an unmapped address (SEGV_MAPERR), a store to a read-only page
/// (SEGV_ACCERR, write in REG_ERR), `ud2` (SIGILL ILL_ILLOPN at the
/// instruction) and `int3` (SIGTRAP SI_KERNEL); the handler moves RIP past
/// each and the program carries on. Then a child whose handler faults again
/// is killed by SIGSEGV.
fn faults() -> R {
    check!(sys::install_fault_handlers().is_ok(), "rt_sigaction");
    let [read, write, ud2, int3] = sys::probe_sites();
    let none = sys::AnonPage::new(0).map_err(|e| println!("nt-test: FAIL mmap PROT_NONE: {e}"))?;
    let f = caught("PROT_NONE read", || {
        sys::probe_read(none.addr() + 8);
    })?;
    check!(
        (f.signo, f.code, f.addr, f.trapno, f.cr2, f.rip)
            == (SIGSEGV, SEGV_ACCERR, none.addr() + 8, 14, none.addr() + 8, read.0),
        "PROT_NONE read: {f:?}"
    );
    check!(f.err & 0x6 == 0x4, "PROT_NONE read: a user read in REG_ERR, got {:#x}", f.err);
    let gone = sys::AnonPage::new(3).map_err(|e| println!("nt-test: FAIL mmap: {e}"))?.unmap();
    let f = caught("unmapped read", || {
        sys::probe_read(gone + 16);
    })?;
    check!((f.signo, f.code, f.addr) == (SIGSEGV, SEGV_MAPERR, gone + 16), "unmapped read: {f:?}");
    let ro = sys::AnonPage::new(1).map_err(|e| println!("nt-test: FAIL mmap: {e}"))?;
    check!(sys::probe_read(ro.addr()) == 0, "a read-only page reads zero");
    let f = caught("read-only store", || ro.probe_write(24, 0xfeed))?;
    check!((f.signo, f.code, f.addr, f.rip) == (SIGSEGV, SEGV_ACCERR, ro.addr() + 24, write.0), "store: {f:?}");
    check!(f.err & 0x2 != 0, "store: the write bit in REG_ERR, got {:#x}", f.err);
    check!(sys::probe_read(ro.addr() + 24) == 0, "the refused store changed the page");
    let f = caught("ud2", sys::probe_ud2)?;
    check!((f.signo, f.code, f.addr, f.trapno, f.rip) == (SIGILL, ILL_ILLOPN, ud2.0, 6, ud2.0), "ud2: {f:?}");
    let f = caught("int3", sys::probe_int3)?;
    check!((f.signo, f.code, f.addr, f.trapno, f.rip) == (SIGTRAP, SI_KERNEL, 0, 3, int3.1), "int3: {f:?}");
    // Each again: the handlers stay installed and the masks were restored.
    for _ in 0..3 {
        caught("PROT_NONE read again", || {
            sys::probe_read(none.addr());
        })?;
    }
    drop((none, ro));
    // A second fault inside the handler: the kernel kills the child.
    let me = std::env::current_exe().map_err(|e| println!("nt-test: FAIL current_exe: {e}"))?;
    let st = std::process::Command::new(me)
        .args(["faults", "nested"])
        .status()
        .map_err(|e| println!("nt-test: FAIL spawn: {e}"))?;
    use std::os::unix::process::ExitStatusExt;
    check!(st.signal() == Some(SIGSEGV as i32), "the nested fault ended the child with {st}");
    // The top user page is reserved (Linux's TASK_SIZE_MAX): nothing maps
    // there, so no instruction can end at 2^47 and no SYSCALL can return
    // to it; a handler that sends rt_sigreturn there gets SIGSEGV.
    const ENOMEM: i32 = 12;
    let top = sys::USER_END - 4096;
    for (what, flags) in [("MAP_FIXED", 0x10u64), ("MAP_FIXED_NOREPLACE", 0x10_0000)] {
        match sys::mmap_anon_at(top, flags) {
            Err(ENOMEM) => {}
            r => check!(false, "{what} at the top user page {top:#x}: {r:?} (want ENOMEM)"),
        }
    }
    let hinted =
        sys::mmap_anon_at(top, 0).map_err(|e| println!("nt-test: FAIL mmap with a hint at the top page: {e}"))?;
    check!(hinted < top, "a hint at the top page was honoured: {hinted:#x}");
    let st =
        std::process::Command::new(std::env::current_exe().map_err(|e| println!("nt-test: FAIL current_exe: {e}"))?)
            .args(["faults", "top"])
            .status()
            .map_err(|e| println!("nt-test: FAIL spawn: {e}"))?;
    check!(st.signal() == Some(SIGSEGV as i32), "rt_sigreturn to 2^47 ended the child with {st}");
    println!(
        "nt-test: faults: PROT_NONE read -> SIGSEGV SEGV_ACCERR at the address (REG_TRAPNO 14, CR2), resumed past it; unmapped -> SEGV_MAPERR; read-only store -> SEGV_ACCERR (write in REG_ERR); ud2 -> SIGILL ILL_ILLOPN; int3 -> SIGTRAP SI_KERNEL; a fault inside the handler -> killed by SIGSEGV; the top user page {top:#x} refused (MAP_FIXED, NOREPLACE: ENOMEM, a hint lands below); rt_sigreturn to 2^47 -> killed by SIGSEGV"
    );
    Ok(())
}

/// The child of [`faults`] whose handler returns to `2^47`: the SYSCALL
/// (`rt_sigreturn`) that would resume there must end it with SIGSEGV.
fn faults_top() -> R {
    check!(sys::install_fault_handlers().is_ok(), "rt_sigaction");
    sys::resume_at_user_end();
    sys::probe_ud2();
    println!("nt-test: FAIL resumed after rt_sigreturn to 2^47");
    Err(())
}

/// The child of [`faults`]: its handler faults again; it must never return.
fn faults_nested() -> R {
    check!(sys::install_fault_handlers().is_ok(), "rt_sigaction");
    sys::fault_inside_handler();
    let page = sys::AnonPage::new(0).map_err(|e| println!("nt-test: FAIL mmap: {e}"))?;
    sys::probe_read(page.addr());
    println!("nt-test: FAIL the nested fault did not end the process");
    Err(())
}
