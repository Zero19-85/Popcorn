//! `nt-test abi [MEMTOTAL_KIB]`: the system calls Aetherion v4.2.0 added for
//! unmodified Linux programs (Bun's and the `claude` CLI's start-up among
//! them), called from Ring 3 and checked against Linux's results:
//!
//! * `madvise` / `msync` / `mincore` answer `ENOMEM` over an unmapped page
//!   (Bun probes the null page this way), `mincore` reports residency, and
//!   `/proc/sys/vm/mmap_min_addr` is 65536: `MAP_FIXED` below it `EPERM`;
//! * `pwritev2` / `preadv2` (musl's `pwrite` / `pread`), offset -1, flags;
//! * `utimensat` / `futimens` set the mtime that `stat` then reports;
//! * `membarrier` (query, registration, private expedited and global
//!   barriers with a second thread running);
//! * `close_range` (`CLOEXEC`, a closing range, refusals);
//! * `epoll_pwait2` with a `timespec`;
//! * `sendmmsg` / `recvmmsg` over an `AF_UNIX` datagram pair;
//! * `PR_SET_MDWE`: no mapping gains `PROT_EXEC` (last: it cannot be undone);
//! * `MemTotal` equals the kernel's usable RAM when the self-test passes it.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::R;
use crate::sys::{self, Anon};

const EPERM: i32 = 1;
const EBADF: i32 = 9;
const EAGAIN: i32 = 11;
const ENOMEM: i32 = 12;
const EACCES: i32 = 13;
const EFAULT: i32 = 14;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;
const PAGE: u64 = 4096;
const AT_FDCWD: i32 = -100;

pub fn run(memtotal_kib: Option<u64>) -> R {
    descriptors()?;
    memory()?;
    files()?;
    barriers()?;
    events()?;
    datagrams()?;
    let kib = meminfo(memtotal_kib)?;
    mdwe()?;
    println!(
        "nt-test: abi: madvise/msync/mincore ENOMEM over holes and the null page, mmap_min_addr 65536 (MAP_FIXED below: EPERM), preadv2/pwritev2, utimensat/futimens mtimes, membarrier, close_range, epoll_pwait2, sendmmsg/recvmmsg, MDWE; MemTotal {kib} kB"
    );
    Ok(())
}

fn descriptors() -> R {
    // Four descriptors with consecutive numbers (the lowest free ones).
    let fds: Vec<OwnedFd> =
        (0..4).map(|_| File::open("/etc/motd").map(OwnedFd::from)).collect::<Result<_, _>>().map_err(|e| {
            println!("nt-test: FAIL open /etc/motd: {e}");
        })?;
    let nums: Vec<i32> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    check!(nums.windows(2).all(|w| w[1] == w[0] + 1), "descriptors not consecutive: {nums:?}");
    let (first, last) = (nums[0] as u32, nums[3] as u32);
    check!(sys::close_range_cloexec(first + 1, first + 2, 0) == Ok(0), "close_range CLOEXEC");
    check!(sys::close_range_cloexec(last, first, 0) == Err(EINVAL), "close_range first > last");
    check!(sys::close_range_cloexec(first, first, 8) == Err(EINVAL), "close_range unknown flag");
    check!(sys::close_range_cloexec(0x8000_0000, u32::MAX, 0) == Ok(0), "close_range past every descriptor");
    check!(sys::close_range_owned(fds) == Ok(0), "close_range of four descriptors");
    let open: Vec<i32> = fs::read_dir("/proc/self/fd")
        .map_err(|e| println!("nt-test: FAIL /proc/self/fd: {e}"))?
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    check!(nums.iter().all(|n| !open.contains(n)), "still open after close_range: {open:?} vs {nums:?}");
    Ok(())
}

fn memory() -> R {
    let a = Anon::new(3).map_err(|e| println!("nt-test: FAIL mmap: {e}"))?;
    check!(a.punch(1).is_ok(), "munmap the middle page");
    // Bun's probe sequence, over a hole and at the null page.
    check!(a.madvise(0, 3 * PAGE, 0) == Err(ENOMEM), "madvise over a hole");
    check!(a.madvise(0, PAGE, 0) == Ok(0), "madvise of a mapped page");
    check!(a.msync(0, 3 * PAGE, 1) == Err(ENOMEM), "msync over a hole");
    check!(a.msync(0, PAGE, 1) == Ok(0), "msync of a mapped page");
    let mut v = [0xeeu8; 3];
    check!(a.mincore(0, 3 * PAGE, &mut v) == Err(ENOMEM), "mincore over a hole");
    for which in 0..3 {
        check!(sys::null_page(which) == Err(ENOMEM), "null page probe {which}: {:?}", sys::null_page(which));
    }
    check!(a.madvise(0, PAGE, 18) == Err(EINVAL), "MADV_WIPEONFORK must not be pretended");
    check!(a.madvise(0, PAGE, 99) == Err(EINVAL), "unknown advice");
    // Residency: untouched, filled by the kernel, dropped by MADV_DONTNEED.
    check!(a.mincore(2 * PAGE, PAGE, &mut v) == Ok(0) && v[0] == 0, "untouched page resident: {v:?}");
    let motd = File::open("/etc/motd").map_err(|e| println!("nt-test: FAIL open /etc/motd: {e}"))?;
    check!(a.fill_from(&motd, 2 * PAGE) == Ok(1), "read(2) into the page");
    check!(a.mincore(2 * PAGE, PAGE, &mut v) == Ok(0) && v[0] & 1 == 1, "filled page not resident: {v:?}");
    check!(a.madvise(2 * PAGE, PAGE, 4) == Ok(0), "MADV_DONTNEED");
    check!(a.mincore(2 * PAGE, PAGE, &mut v) == Ok(0) && v[0] == 0, "DONTNEED page still resident: {v:?}");
    // mmap_min_addr.
    for (addr, noreplace) in [(0x1000, false), (0x1000, true), (0, false), (0xf000, true)] {
        check!(sys::mmap_low(addr, noreplace) == Err(EPERM), "MAP_FIXED at {addr:#x} ({noreplace})");
    }
    let hinted = sys::mmap_hint(0x1000).unwrap_or(0);
    check!(hinted >= 65536, "a hint below mmap_min_addr landed at {hinted:#x}");
    let min = fs::read_to_string("/proc/sys/vm/mmap_min_addr").unwrap_or_default();
    check!(min == "65536\n", "/proc/sys/vm/mmap_min_addr: {min:?}");
    Ok(())
}

fn mtime(path: &str) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn files() -> R {
    const RWF_NOAPPEND: u64 = 0x20;
    let path = "/tmp/abi-file";
    let f = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(path).map_err(|e| {
        println!("nt-test: FAIL create {path}: {e}");
    })?;
    check!(sys::pwritev2(&f, &[b"hello ", b"world"], 3, RWF_NOAPPEND) == Ok(11), "pwritev2");
    let mut buf = [0u8; 5];
    check!(sys::preadv2(&f, &mut buf, 9, 0) == Ok(5) && &buf == b"world", "preadv2: {buf:?}");
    check!(sys::preadv2(&f, &mut buf, -1, 0) == Ok(5) && &buf == b"\0\0\0he", "preadv2 at the position: {buf:?}");
    check!(sys::preadv2(&f, &mut buf, 0, 1) == Err(EOPNOTSUPP), "RWF_HIPRI");
    check!(sys::pwritev2(&f, &[b"x"], -2, 0) == Err(EINVAL), "offset -2");
    // std's positioned I/O (musl: pwritev2 / preadv2 first).
    check!(f.write_all_at(b"HELLO", 3).is_ok(), "write_all_at");
    let mut back = [0u8; 5];
    check!(f.read_exact_at(&mut back, 3).is_ok() && &back == b"HELLO", "read_exact_at: {back:?}");
    // utimensat: what proper-lockfile does (set, then stat must agree).
    let c = CString::new(path).expect("path");
    let set = [(5, 0), (1_700_000_000, 42)];
    check!(sys::utimensat(AT_FDCWD, Some(&c), Some(set), 0) == Ok(0), "utimensat");
    let want = UNIX_EPOCH + Duration::new(1_700_000_000, 42);
    check!(mtime(path) == Some(want), "mtime after utimensat: {:?}", mtime(path));
    // futimens through std.
    let t = UNIX_EPOCH + Duration::new(1_750_000_000, 7);
    check!(f.set_modified(t).is_ok(), "File::set_modified");
    check!(mtime(path) == Some(t), "mtime after futimens: {:?}", mtime(path));
    // UTIME_NOW and a write: the wall clock.
    check!(sys::utimensat(AT_FDCWD, Some(&c), None, 0) == Ok(0), "utimensat(NULL)");
    let near = |m: Option<SystemTime>| {
        let now = SystemTime::now();
        m.is_some_and(|m| now.duration_since(m).unwrap_or_else(|e| e.duration()) < Duration::from_secs(5))
    };
    check!(near(mtime(path)), "UTIME_NOW gave {:?}, now {:?}", mtime(path), SystemTime::now());
    check!(f.set_modified(UNIX_EPOCH + Duration::from_secs(1)).is_ok(), "set_modified");
    check!((&f).write_all(b"!").is_ok() && f.sync_all().is_ok(), "write");
    check!(near(mtime(path)), "a write did not stamp the mtime: {:?}", mtime(path));
    check!(sys::utimensat(AT_FDCWD, None, None, 0) == Err(EFAULT), "a null path at AT_FDCWD");
    let status = CString::new("/proc/self/status").expect("path");
    check!(sys::utimensat(AT_FDCWD, Some(&status), None, 0) == Err(EPERM), "/proc");
    check!(sys::utimensat(AT_FDCWD, Some(&c), Some([(0, 1_000_000_000), (0, 0)]), 0) == Err(EINVAL), "nsec");
    drop(f);
    check!(fs::remove_file(path).is_ok(), "unlink");
    Ok(())
}

fn barriers() -> R {
    const QUERY: u64 = 0;
    const GLOBAL: u64 = 1;
    const PRIVATE_EXPEDITED: u64 = 8;
    const REGISTER_PRIVATE_EXPEDITED: u64 = 16;
    const GET_REGISTRATIONS: u64 = 512;
    check!(sys::membarrier(QUERY, 0) == Ok(639), "membarrier QUERY: {:?}", sys::membarrier(QUERY, 0));
    check!(sys::membarrier(PRIVATE_EXPEDITED, 0) == Err(EPERM), "unregistered");
    check!(sys::membarrier(REGISTER_PRIVATE_EXPEDITED, 0) == Ok(0), "register");
    check!(sys::membarrier(GET_REGISTRATIONS, 0) == Ok(16), "registrations");
    check!(sys::membarrier(128, 0) == Err(EINVAL), "RSEQ (no rseq)");
    // With a second thread running on another CPU: the barrier is real.
    let stop = Arc::new(AtomicBool::new(false));
    let spinner = {
        let stop = stop.clone();
        thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                std::hint::spin_loop();
            }
        })
    };
    for _ in 0..64 {
        check!(sys::membarrier(PRIVATE_EXPEDITED, 0) == Ok(0), "private expedited barrier");
    }
    check!(sys::membarrier(GLOBAL, 0) == Ok(0), "global barrier");
    stop.store(true, Ordering::Release);
    check!(spinner.join().is_ok(), "spinner");
    Ok(())
}

fn events() -> R {
    let ep = sys::epoll_create().map_err(|e| println!("nt-test: FAIL epoll_create1: {e}"))?;
    let efd = sys::eventfd().map_err(|e| println!("nt-test: FAIL eventfd2: {e}"))?;
    check!(sys::epoll_add(&ep, &efd, 1, 7) == Ok(0), "EPOLL_CTL_ADD");
    check!(sys::epoll_pwait2(&ep, 8, Some((0, 0))) == Ok(Vec::new()), "a zero timeout");
    let t0 = Instant::now();
    check!(sys::epoll_pwait2(&ep, 8, Some((0, 50_000_000))) == Ok(Vec::new()), "a 50 ms timeout");
    check!(t0.elapsed() >= Duration::from_millis(40), "returned after {:?}", t0.elapsed());
    check!(sys::epoll_pwait2(&ep, 8, Some((0, 1_000_000_000))) == Err(EINVAL), "a bad timespec");
    // No timeout: another thread's write wakes it.
    let mut w = File::from(efd.try_clone().map_err(|e| println!("nt-test: FAIL dup: {e}"))?);
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        w.write_all(&1u64.to_le_bytes()).is_ok()
    });
    check!(sys::epoll_pwait2(&ep, 8, None) == Ok(vec![(1, 7)]), "woken by the eventfd");
    check!(writer.join().unwrap_or(false), "eventfd write");
    Ok(())
}

fn datagrams() -> R {
    let (a, b) = UnixDatagram::pair().map_err(|e| println!("nt-test: FAIL socketpair: {e}"))?;
    check!(sys::sendmmsg(&a, &[b"a", b"bb", b"ccc"], 0) == Ok(vec![1, 2, 3]), "sendmmsg");
    let mut bufs = vec![vec![0u8; 8]; 4];
    check!(sys::recvmmsg(&b, &mut bufs, 0, None) == Ok(vec![1, 2, 3]), "recvmmsg");
    check!(&bufs[0][..1] == b"a" && &bufs[1][..2] == b"bb" && &bufs[2][..3] == b"ccc", "payloads");
    check!(sys::recvmmsg(&b, &mut bufs, 0x40, None) == Err(EAGAIN), "MSG_DONTWAIT on an empty queue");
    check!(sys::recvmmsg(&b, &mut bufs, 0, Some((0, 2_000_000_000))) == Err(EINVAL), "a bad timeout");
    check!(sys::sendmmsg(&a, &[], 0) == Ok(Vec::new()), "vlen 0");
    let bad = sys::sendmmsg(&File::open("/etc/motd").map_err(|_| ())?, &[b"x"], 0);
    check!(bad.is_err() && bad != Err(EBADF), "sendmmsg on a file: {bad:?}");
    Ok(())
}

fn meminfo(expect_kib: Option<u64>) -> Result<u64, ()> {
    let text = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let field = |name: &str| -> Option<u64> {
        text.lines().find_map(|l| l.strip_prefix(name)?.trim().strip_suffix("kB")?.trim().parse().ok())
    };
    let (Some(total), Some(free)) = (field("MemTotal:"), field("MemFree:")) else {
        println!("nt-test: FAIL /proc/meminfo: {text:?}");
        return Err(());
    };
    check!(free <= total, "MemFree {free} kB > MemTotal {total} kB");
    if let Some(want) = expect_kib {
        check!(total == want, "MemTotal {total} kB, the kernel's usable RAM is {want} kB");
    }
    Ok(total)
}

fn mdwe() -> R {
    check!(sys::mdwe_get() == Ok(0), "MDWE off at start");
    let a = Anon::new(1).map_err(|e| println!("nt-test: FAIL mmap: {e}"))?;
    check!(a.mprotect(5) == Ok(0), "rw- -> r-x before MDWE");
    check!(sys::mdwe_set(2) == Err(EINVAL), "NO_INHERIT alone");
    check!(sys::mdwe_set(1) == Ok(0), "PR_SET_MDWE REFUSE_EXEC_GAIN");
    check!(sys::mdwe_get() == Ok(1), "PR_GET_MDWE");
    check!(sys::mdwe_set(3) == Err(EPERM), "flags never change");
    let b = Anon::new(1).map_err(|e| println!("nt-test: FAIL mmap: {e}"))?;
    check!(b.mprotect(5) == Err(EACCES), "a rw- mapping gained PROT_EXEC");
    check!(a.mprotect(5) == Ok(0), "an executable mapping stays executable");
    check!(a.mprotect(1) == Ok(0) && a.mprotect(5) == Err(EACCES), "executable no more");
    Ok(())
}
