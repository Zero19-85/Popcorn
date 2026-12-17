//! The v4.2.0 M1 calls: `madvise` / `msync` / `mincore` over unmapped
//! ranges and `mmap_min_addr` (#28), `preadv2` / `pwritev2` (#36), MDWE
//! (#35), and `membarrier`, `utimensat`, `close_range`, `epoll_pwait2`,
//! `sendmmsg` / `recvmmsg` (#33).

use super::*;

const PAGE: u64 = 4096;
const AT_FDCWD: u64 = (-100i64) as u64;
const AT_EMPTY_PATH: u64 = 0x1000;
const O_RDONLY: u64 = 0;

fn g64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

impl World {
    /// Fresh private anonymous memory, untouched.
    fn anon(&mut self, tid: Id, len: u64) -> u64 {
        let a = self.call(tid, nr::MMAP, &[0, len, 3, 0x22, u64::MAX, 0]);
        assert!(a > 0, "mmap: {a}");
        a as u64
    }

    /// `(st_mtim.tv_sec, st_mtim.tv_nsec)` of `path`, also checking that
    /// the access and change times say the same.
    fn mtime_of(&mut self, pid: Id, path: &str) -> (u64, u64) {
        let p = self.cstr(pid, path);
        let buf = self.scratch(pid, 4096);
        assert_eq!(self.call(pid, nr::STAT, &[p, buf]), 0, "stat {path}");
        let st = self.peek(pid, buf, 144);
        let m = (g64(&st, 88), g64(&st, 96));
        assert_eq!((g64(&st, 72), g64(&st, 80)), m, "atime");
        assert_eq!((g64(&st, 104), g64(&st, 112)), m, "ctime");
        m
    }

    /// `utimensat(AT_FDCWD, path, times, flags)` with `times` = `[atime,
    /// mtime]` as `(sec, nsec)` (`None`: a null pointer).
    fn utimens(&mut self, pid: Id, dirfd: u64, path: Option<&str>, times: Option<[(i64, i64); 2]>, flags: u64) -> i64 {
        let p = path.map_or(0, |p| self.cstr(pid, p));
        let t = match times {
            None => 0,
            Some(ts) => {
                let b = self.scratch(pid, 4096);
                let mut raw = Vec::new();
                for (sec, nsec) in ts {
                    raw.extend_from_slice(&sec.to_le_bytes());
                    raw.extend_from_slice(&nsec.to_le_bytes());
                }
                self.poke(pid, b, &raw);
                b
            }
        };
        self.call(pid, nr::UTIMENSAT, &[dirfd, p, t, flags])
    }
}

/// Bun's start-up probe of the null page, then the rest of #28.
#[test]
fn unmapped_ranges_answer_enomem_and_the_null_page_stays_out_of_reach() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // Three pages with a hole in the middle.
    let base = w.anon(pid, 3 * PAGE);
    let vec = w.scratch(pid, PAGE);
    assert_eq!(w.call(pid, nr::MUNMAP, &[base + PAGE, PAGE]), 0);
    // madvise: ENOMEM over the hole, 0 where everything is mapped.
    assert_eq!(w.call(pid, nr::MADVISE, &[base, 3 * PAGE, 0]), -ENOMEM);
    assert_eq!(w.call(pid, nr::MADVISE, &[base, PAGE, 0]), 0);
    assert_eq!(w.call(pid, nr::MADVISE, &[0, PAGE, 0]), -ENOMEM, "the null page is not mapped");
    assert_eq!(w.call(pid, nr::MADVISE, &[base, 0, 0]), 0, "an empty range");
    assert_eq!(w.call(pid, nr::MADVISE, &[base + 1, PAGE, 0]), -EINVAL, "unaligned");
    assert_eq!(w.call(pid, nr::MADVISE, &[base, PAGE, 99]), -EINVAL, "unknown advice");
    assert_eq!(w.call(pid, nr::MADVISE, &[base, PAGE, 18]), -EINVAL, "WIPEONFORK is not pretended");
    assert_eq!(w.call(pid, nr::MADVISE, &[base, PAGE, 19]), -EINVAL, "KEEPONFORK");
    // msync: MS_ASYNC over the hole ENOMEM, a mapped page 0.
    assert_eq!(w.call(pid, nr::MSYNC, &[base, 3 * PAGE, 1]), -ENOMEM);
    assert_eq!(w.call(pid, nr::MSYNC, &[0, PAGE, 1]), -ENOMEM);
    assert_eq!(w.call(pid, nr::MSYNC, &[base, PAGE, 1]), 0);
    assert_eq!(w.call(pid, nr::MSYNC, &[base, 3 * PAGE, 4]), -ENOMEM, "MS_SYNC too");
    // mincore: residency of mapped pages, ENOMEM over a hole.
    w.poke(pid, vec, &[0xee; 4]);
    assert_eq!(w.call(pid, nr::MINCORE, &[base, 3 * PAGE, vec]), -ENOMEM);
    assert_eq!(w.call(pid, nr::MINCORE, &[0, PAGE, vec]), -ENOMEM);
    assert_eq!(w.call(pid, nr::MINCORE, &[base + 2 * PAGE, PAGE, vec]), 0);
    assert_eq!(w.peek(pid, vec, 2), [0, 0xee], "untouched: not resident, one byte written");
    w.poke(pid, base + 2 * PAGE, b"x");
    assert_eq!(w.call(pid, nr::MINCORE, &[base + 2 * PAGE, PAGE, vec]), 0);
    assert_eq!(w.peek(pid, vec, 1), [1]);
    assert_eq!(w.call(pid, nr::MINCORE, &[base + 1, PAGE, vec]), -EINVAL);
    assert_eq!(w.call(pid, nr::MINCORE, &[base, 0, vec]), 0);
    assert_eq!(w.call(pid, nr::MINCORE, &[base, PAGE, 8]), -EFAULT, "unwritable vector");
    assert_eq!(w.call(pid, nr::MINCORE, &[crate::elf::USER_TOP, PAGE, vec]), -ENOMEM);
    // MADV_DONTNEED: anonymous pages read back as zero.
    w.poke(pid, base, b"secret");
    assert_eq!(w.call(pid, nr::MADVISE, &[base, PAGE, 4]), 0);
    assert_eq!(w.peek(pid, base, 6), [0; 6]);
    // MAP_FIXED / MAP_FIXED_NOREPLACE below mmap_min_addr: EPERM; a hint
    // there lands above it.
    for flags in [0x22 | 0x10, 0x22 | 0x10_0000] {
        assert_eq!(w.call(pid, nr::MMAP, &[0x1000, PAGE, 3, flags, u64::MAX, 0]), -EPERM);
        assert_eq!(w.call(pid, nr::MMAP, &[0, PAGE, 3, flags, u64::MAX, 0]), -EPERM);
    }
    let hinted = w.call(pid, nr::MMAP, &[0x1000, PAGE, 3, 0x22, u64::MAX, 0]);
    assert!(hinted >= 65536, "hint below mmap_min_addr: {hinted:#x}");
    assert_eq!(w.slurp(pid, "/proc/sys/vm/mmap_min_addr"), b"65536\n");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn preadv2_and_pwritev2_as_musl_issues_them() {
    const RWF_NOAPPEND: u64 = 0x20;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/tmp/v", 0o100 | 0o2) as u64;
    let buf = w.scratch(pid, PAGE);
    w.poke(pid, buf, b"hello world");
    let iov = w.scratch(pid, PAGE);
    let mut raw = Vec::new();
    for (at, len) in [(buf, 6u64), (buf + 6, 5)] {
        raw.extend_from_slice(&at.to_le_bytes());
        raw.extend_from_slice(&len.to_le_bytes());
    }
    w.poke(pid, iov, &raw);
    // musl's pwrite: pwritev2(fd, iov, 1, off, RWF_NOAPPEND).
    assert_eq!(w.call(pid, nr::PWRITEV2, &[fd, iov, 2, 3, 0, RWF_NOAPPEND]), 11);
    assert_eq!(w.call(pid, nr::LSEEK, &[fd, 0, 1]), 0, "the position did not move");
    assert_eq!(w.slurp(pid, "/tmp/v"), b"\0\0\0hello world");
    let out = w.scratch(pid, PAGE);
    let iov2 = w.scratch(pid, PAGE);
    w.poke(pid, iov2, &[out.to_le_bytes(), 5u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::PREADV2, &[fd, iov2, 1, 9, 0, 0]), 5);
    assert_eq!(w.peek(pid, out, 5), b"world");
    assert_eq!(w.call(pid, nr::PREADV, &[fd, iov2, 1, 3, 0]), 5);
    assert_eq!(w.peek(pid, out, 5), b"hello");
    // Offset -1: the file position, which moves.
    assert_eq!(w.call(pid, nr::PREADV2, &[fd, iov2, 1, u64::MAX, 0, 0]), 5);
    assert_eq!(w.peek(pid, out, 5), b"\0\0\0he");
    assert_eq!(w.call(pid, nr::LSEEK, &[fd, 0, 1]), 5);
    assert_eq!(w.call(pid, nr::PWRITEV2, &[fd, iov2, 1, u64::MAX, 0, 0]), 5);
    assert_eq!(w.call(pid, nr::LSEEK, &[fd, 0, 1]), 10);
    // Refusals: other flags (musl falls back), other negative offsets,
    // too many vectors.
    for flags in [1, 2, 4, 8, 0x10, 0x40] {
        assert_eq!(w.call(pid, nr::PREADV2, &[fd, iov2, 1, 0, 0, flags]), -EOPNOTSUPP, "flags {flags:#x}");
        assert_eq!(w.call(pid, nr::PWRITEV2, &[fd, iov2, 1, 0, 0, flags]), -EOPNOTSUPP);
    }
    assert_eq!(w.call(pid, nr::PREADV2, &[fd, iov2, 1, (-2i64) as u64, 0, 0]), -EINVAL);
    assert_eq!(w.call(pid, nr::PREADV, &[fd, iov2, 1, u64::MAX, 0]), -EINVAL, "preadv has no -1");
    assert_eq!(w.call(pid, nr::PREADV, &[fd, iov2, 1025, 0, 0]), -EINVAL);
    assert_eq!(w.call(pid, nr::PREADV2, &[99, iov2, 1, 0, 0, 0]), -EBADF);
    w.call(pid, nr::CLOSE, &[fd]);
    // No "not implemented" line for any of them.
    assert!(!w.h.logs.iter().any(|l| l.contains("not implemented")), "{:?}", w.h.logs);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn mdwe_refuses_exec_gains_and_follows_linux_inheritance() {
    const SET: u64 = 65;
    const GET: u64 = 66;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.call(pid, nr::PRCTL, &[GET, 0, 0, 0, 0]), 0);
    assert_eq!(w.call(pid, nr::PRCTL, &[GET, 1, 0, 0, 0]), -EINVAL, "trailing arguments");
    assert_eq!(w.call(pid, nr::PRCTL, &[SET, 2, 0, 0, 0]), -EINVAL, "NO_INHERIT alone");
    assert_eq!(w.call(pid, nr::PRCTL, &[SET, 4, 0, 0, 0]), -EINVAL, "unknown bit");
    assert_eq!(w.call(pid, nr::PRCTL, &[SET, 1, 1, 0, 0]), -EINVAL, "trailing arguments");
    // Before MDWE: a read-write mapping may become read-execute.
    let a = w.anon(pid, PAGE);
    assert_eq!(w.call(pid, nr::MPROTECT, &[a, PAGE, 5]), 0);
    assert_eq!(w.call(pid, nr::PRCTL, &[SET, 1, 0, 0, 0]), 0);
    assert_eq!(w.call(pid, nr::PRCTL, &[GET, 0, 0, 0, 0]), 1);
    assert_eq!(w.call(pid, nr::PRCTL, &[SET, 1, 0, 0, 0]), 0, "the same flags again");
    assert_eq!(w.call(pid, nr::PRCTL, &[SET, 3, 0, 0, 0]), -EPERM, "set flags never change");
    assert_eq!(w.call(pid, nr::PRCTL, &[SET, 0, 0, 0, 0]), -EPERM);
    // Now: no mapping gains PROT_EXEC; one that has it keeps it.
    let b = w.anon(pid, PAGE);
    assert_eq!(w.call(pid, nr::MPROTECT, &[b, PAGE, 5]), -EACCES);
    assert_eq!(w.call(pid, nr::MPROTECT, &[a, PAGE, 5]), 0, "already executable");
    assert_eq!(w.call(pid, nr::MPROTECT, &[a, PAGE, 1]), 0);
    assert_eq!(w.call(pid, nr::MPROTECT, &[a, PAGE, 5]), -EACCES, "executable no more");
    let x = w.call(pid, nr::MMAP, &[0, PAGE, 5, 0x22, u64::MAX, 0]);
    assert!(x > 0, "a new PROT_EXEC mapping is still allowed: {x}");
    // fork keeps the flags, execve too.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(child, nr::PRCTL, &[GET, 0, 0, 0, 0]), 1);
    let path = w.cstr(child, "/bin/prog");
    assert_eq!(w.sys(child, nr::EXECVE, &[path, 0, 0]), Out::Val(0));
    assert_eq!(w.call(child, nr::PRCTL, &[GET, 0, 0, 0, 0]), 1);
    assert_eq!(w.sys(child, nr::EXIT_GROUP, &[0]), Out::Exit);
    let st = w.scratch(pid, PAGE);
    assert_eq!(w.call(pid, nr::WAIT4, &[child as u64, st, 0, 0]), i64::from(child));
    w.exit(pid, 0);
    w.l.reap(pid);
    // NO_INHERIT: neither a child nor a new image keeps them.
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.call(pid, nr::PRCTL, &[SET, 3, 0, 0, 0]), 0);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(child, nr::PRCTL, &[GET, 0, 0, 0, 0]), 0);
    assert_eq!(w.sys(child, nr::EXIT_GROUP, &[0]), Out::Exit);
    let st = w.scratch(pid, PAGE);
    assert_eq!(w.call(pid, nr::WAIT4, &[child as u64, st, 0, 0]), i64::from(child));
    let path = w.cstr(pid, "/bin/prog");
    assert_eq!(w.sys(pid, nr::EXECVE, &[path, 0, 0]), Out::Val(0));
    assert_eq!(w.call(pid, nr::PRCTL, &[GET, 0, 0, 0, 0]), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn membarrier_registers_per_process_and_runs_barriers_as_jobs() {
    use crate::syscalls::membarrier as mb;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.call(pid, nr::MEMBARRIER, &[mb::QUERY, 0, 0]) as u64, mb::SUPPORTED);
    assert_eq!(mb::SUPPORTED, 1 | 2 | 4 | 8 | 16 | 32 | 64 | 512, "no RSEQ commands");
    assert_eq!(w.call(pid, nr::MEMBARRIER, &[mb::PRIVATE_EXPEDITED, 0, 0]), -EPERM, "not registered");
    assert_eq!(w.call(pid, nr::MEMBARRIER, &[mb::PRIVATE_EXPEDITED_SYNC_CORE, 0, 0]), -EPERM);
    for bad in [3, 128, 256, 1024, 1 << 40] {
        assert_eq!(w.call(pid, nr::MEMBARRIER, &[bad, 0, 0]), -EINVAL, "command {bad}");
    }
    assert_eq!(w.call(pid, nr::MEMBARRIER, &[mb::QUERY, 1, 0]), -EINVAL, "flags");
    // ld-musl's start-up registration.
    assert_eq!(w.call(pid, nr::MEMBARRIER, &[mb::REGISTER_PRIVATE_EXPEDITED, 0, 0]), 0);
    assert_eq!(w.call(pid, nr::MEMBARRIER, &[mb::REGISTER_PRIVATE_EXPEDITED, 0, 0]), 0, "twice is fine");
    assert_eq!(w.call(pid, nr::MEMBARRIER, &[mb::GET_REGISTRATIONS, 0, 0]), 16);
    // One thread: nothing to order against, no job.
    let jobs = w.jobs;
    assert_eq!(w.call(pid, nr::MEMBARRIER, &[mb::PRIVATE_EXPEDITED, 0, 0]), 0);
    assert_eq!((w.jobs, w.h.barriers), (jobs, 0));
    // With a second thread: one barrier job on every CPU.
    let mem = w.scratch(pid, 2 * PAGE);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 2 * PAGE, mem, 0, 0]) as Id;
    assert_eq!(w.call(t, nr::MEMBARRIER, &[mb::PRIVATE_EXPEDITED, 0, 0]), 0);
    assert_eq!((w.jobs, w.h.barriers), (jobs + 1, 1));
    // The global commands always run one.
    assert_eq!(w.call(pid, nr::MEMBARRIER, &[mb::GLOBAL, 0, 0]), 0);
    assert_eq!(w.call(pid, nr::MEMBARRIER, &[mb::GLOBAL_EXPEDITED, 0, 0]), 0);
    assert_eq!(w.h.barriers, 3);
    assert_eq!(w.sys(t, nr::EXIT, &[0]), Out::Exit);
    // A child inherits the registrations, a new image drops them.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(child, nr::MEMBARRIER, &[mb::GET_REGISTRATIONS, 0, 0]), 16);
    let path = w.cstr(child, "/bin/prog");
    assert_eq!(w.sys(child, nr::EXECVE, &[path, 0, 0]), Out::Val(0));
    assert_eq!(w.call(child, nr::MEMBARRIER, &[mb::GET_REGISTRATIONS, 0, 0]), 0);
    assert_eq!(w.sys(child, nr::EXIT_GROUP, &[0]), Out::Exit);
    let st = w.scratch(pid, PAGE);
    assert_eq!(w.call(pid, nr::WAIT4, &[child as u64, st, 0, 0]), i64::from(child));
    assert!(!w.h.logs.iter().any(|l| l.contains("not implemented")), "{:?}", w.h.logs);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

/// A fixed wall clock for the test volume (2027-01-15, with nanoseconds).
fn clock() -> u64 {
    1_800_000_000_123_456_789
}

#[test]
fn utimensat_sets_the_volume_mtime_as_lock_files_need() {
    const NOW: i64 = (1 << 30) - 1;
    const OMIT: i64 = (1 << 30) - 2;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // Written before the volume had a clock: never known.
    assert_eq!(w.mtime_of(pid, "/etc/motd"), (0, 0));
    w.h.vol.as_mut().unwrap().fs().set_clock(clock);
    // A create stamps the file and its directory.
    let fd = w.open(pid, "/tmp/lock", 0o100 | 0o1);
    assert!(fd >= 0);
    assert_eq!(w.mtime_of(pid, "/tmp/lock"), (1_800_000_000, 123_456_789));
    assert_eq!(w.mtime_of(pid, "/tmp"), (1_800_000_000, 123_456_789));
    // proper-lockfile's probe: set a time, stat must give it back.
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/tmp/lock"), Some([(5, 0), (1_700_000_000, 42)]), 0), 0);
    assert_eq!(w.mtime_of(pid, "/tmp/lock"), (1_700_000_000, 42));
    // UTIME_OMIT keeps it (the access time is not stored).
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/tmp/lock"), Some([(9, NOW), (0, OMIT)]), 0), 0);
    assert_eq!(w.mtime_of(pid, "/tmp/lock"), (1_700_000_000, 42));
    // A null `times` and UTIME_NOW: the clock.
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/tmp/lock"), None, 0), 0);
    assert_eq!(w.mtime_of(pid, "/tmp/lock"), (1_800_000_000, 123_456_789));
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/tmp/lock"), Some([(0, OMIT), (1, 2)]), 0), 0);
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/tmp/lock"), Some([(0, OMIT), (0, NOW)]), 0), 0);
    assert_eq!(w.mtime_of(pid, "/tmp/lock"), (1_800_000_000, 123_456_789));
    // futimens: a null path names the descriptor (no flags allowed).
    assert_eq!(w.utimens(pid, fd as u64, None, Some([(0, 0), (7, 8)]), 0), 0);
    assert_eq!(w.mtime_of(pid, "/tmp/lock"), (7, 8));
    assert_eq!(w.utimens(pid, fd as u64, None, None, 0x100), -EINVAL);
    assert_eq!(w.utimens(pid, AT_FDCWD, None, None, 0), -EFAULT);
    // AT_EMPTY_PATH on a directory descriptor, and relative to one.
    let tmp = w.open(pid, "/tmp", O_RDONLY | 0o200000) as u64;
    assert_eq!(w.utimens(pid, tmp, Some(""), Some([(0, 0), (11, 0)]), AT_EMPTY_PATH), 0);
    assert_eq!(w.mtime_of(pid, "/tmp"), (11, 0));
    assert_eq!(w.utimens(pid, tmp, Some("lock"), Some([(0, 0), (12, 0)]), 0), 0);
    assert_eq!(w.mtime_of(pid, "/tmp/lock"), (12, 0));
    // A write stamps the file again (as Linux's write updates mtime).
    assert_eq!(w.write_str(pid, fd, b"pid 7"), 5);
    assert_eq!(w.call(pid, nr::FSYNC, &[fd as u64]), 0);
    assert_eq!(w.mtime_of(pid, "/tmp/lock"), (1_800_000_000, 123_456_789));
    // Refusals.
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/tmp/lock"), Some([(0, 1_000_000_000), (0, 0)]), 0), -EINVAL);
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/tmp/lock"), Some([(0, 0), (-1, 0)]), 0), -EINVAL);
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/tmp/lock"), None, 0x8), -EINVAL);
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/tmp/nope"), None, 0), -ENOENT);
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/proc/self/status"), None, 0), -EPERM);
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/dev/null"), None, 0), 0, "a device: no effect");
    // The volume now records the feature (a v4.1 kernel refuses it).
    assert_eq!(w.h.vol.as_mut().unwrap().fs().features(), cherub_fs::format::FEATURE_MTIME);
    w.call(pid, nr::CLOSE, &[tmp]);
    w.call(pid, nr::CLOSE, &[fd as u64]);
    w.exit(pid, 0);
    w.l.reap(pid);
    // Without WRITE on the volume, only a change of nothing succeeds.
    let pid = w.start("/bin/prog", &["prog"], Rights::READ);
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/tmp/lock"), None, 0), -EACCES);
    assert_eq!(w.utimens(pid, AT_FDCWD, Some("/tmp/lock"), Some([(0, OMIT), (0, OMIT)]), 0), 0);
    let fd = w.open(pid, "/tmp/lock", O_RDONLY) as u64;
    assert_eq!(w.utimens(pid, fd, None, None, 0), -EACCES);
    w.call(pid, nr::CLOSE, &[fd]);
    assert_eq!(w.mtime_of(pid, "/tmp/lock"), (1_800_000_000, 123_456_789));
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn close_range_closes_or_marks_cloexec() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fds: Vec<u64> = (0..4).map(|_| w.open(pid, "/etc/motd", O_RDONLY) as u64).collect();
    assert_eq!(w.call(pid, nr::CLOSE_RANGE, &[fds[1], fds[2], 4]), 0);
    let cloexec: Vec<i64> = fds.iter().map(|&fd| w.call(pid, nr::FCNTL, &[fd, 1])).collect();
    assert_eq!(cloexec, [0, 1, 1, 0]);
    assert_eq!(w.call(pid, nr::CLOSE_RANGE, &[fds[2], fds[1], 0]), -EINVAL, "first > last");
    assert_eq!(w.call(pid, nr::CLOSE_RANGE, &[fds[0], fds[0], 8]), -EINVAL, "unknown flag");
    assert_eq!(w.call(pid, nr::CLOSE_RANGE, &[0x8000_0000, u64::from(u32::MAX), 0]), 0, "names nothing");
    // The usual "close everything from 3 up" (UNSHARE: one thread here).
    assert_eq!(w.call(pid, nr::CLOSE_RANGE, &[fds[1], u64::from(u32::MAX), 2]), 0);
    for &fd in &fds[1..] {
        assert_eq!(w.call(pid, nr::FCNTL, &[fd, 1]), -EBADF);
    }
    assert_eq!(w.call(pid, nr::FCNTL, &[fds[0], 1]), 0, "below the range");
    // UNSHARE with another thread sharing the table: refused, nothing closed.
    let mem = w.scratch(pid, 2 * PAGE);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 2 * PAGE, mem, 0, 0]) as Id;
    assert_eq!(w.call(pid, nr::CLOSE_RANGE, &[fds[0], fds[0], 2]), -EINVAL);
    assert_eq!(w.call(pid, nr::CLOSE_RANGE, &[fds[0], fds[0], 0]), 0);
    assert_eq!(w.call(t, nr::FCNTL, &[fds[0], 1]), -EBADF, "the table is the process's");
    assert_eq!(w.sys(t, nr::EXIT, &[0]), Out::Exit);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn epoll_pwait2_takes_a_timespec() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    let efd = w.call(pid, nr::EVENTFD2, &[0, 0]) as u64;
    let ev = w.scratch(pid, PAGE);
    w.poke(pid, ev, &[1u32.to_le_bytes().as_slice(), &7u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 1, efd, ev]), 0);
    let out = w.scratch(pid, PAGE);
    let ts = w.scratch(pid, PAGE);
    // { 0, 0 }: poll once.
    assert_eq!(w.call(pid, nr::EPOLL_PWAIT2, &[ep, out, 8, ts, 0, 8]), 0);
    // { 1, 500 }: a deadline 1 s + 500 ns away.
    w.poke(pid, ts, &[1u64.to_le_bytes(), 500u64.to_le_bytes()].concat());
    let now = w.h.now;
    assert_eq!(w.sys(pid, nr::EPOLL_PWAIT2, &[ep, out, 8, ts, 0, 8]), Out::Blocked(Some(now + 1_000_000_500)));
    w.h.now = now + 1_000_000_500;
    assert_eq!(w.resume(pid), Out::Val(0), "timed out");
    // NULL: no deadline; the eventfd (written by another thread) wakes it.
    let one = w.scratch(pid, PAGE);
    w.poke(pid, one, &1u64.to_le_bytes());
    let mem = w.scratch(pid, 2 * PAGE);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 2 * PAGE, mem, 0, 0]) as Id;
    assert_eq!(w.sys(pid, nr::EPOLL_PWAIT2, &[ep, out, 8, 0, 0, 8]), Out::Blocked(None));
    assert_eq!(w.call(t, nr::WRITE, &[efd, one, 8]), 8);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(1));
    assert_eq!(w.u64_at(pid, out + 4), 7, "the event's data");
    // A bad timespec.
    w.poke(pid, ts, &[0u64.to_le_bytes(), 1_000_000_000u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::EPOLL_PWAIT2, &[ep, out, 8, ts, 0, 8]), -EINVAL);
    assert_eq!(w.sys(t, nr::EXIT, &[0]), Out::Exit);
    for fd in [efd, ep] {
        w.call(pid, nr::CLOSE, &[fd]);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn sendmmsg_and_recvmmsg_loop_over_messages() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let sv = w.scratch(pid, PAGE);
    assert_eq!(w.call(pid, nr::SOCKETPAIR, &[1, 2, 0, sv]), 0, "AF_UNIX, SOCK_DGRAM");
    let raw = w.peek(pid, sv, 8);
    let (a, b) = (u64::from(g32(&raw, 0)), u64::from(g32(&raw, 4)));
    // Three datagrams of 1, 2 and 3 bytes, one iovec each.
    let data = w.scratch(pid, PAGE);
    w.poke(pid, data, b"abbccc");
    let iovs = w.scratch(pid, PAGE);
    let hdrs = w.scratch(pid, PAGE);
    let mut iov = Vec::new();
    let mut hdr = Vec::new();
    for (i, (off, len)) in [(0u64, 1u64), (1, 2), (3, 3)].into_iter().enumerate() {
        iov.extend_from_slice(&(data + off).to_le_bytes());
        iov.extend_from_slice(&len.to_le_bytes());
        let mut h = [0u8; 64];
        h[16..24].copy_from_slice(&(iovs + 16 * i as u64).to_le_bytes());
        h[24..32].copy_from_slice(&1u64.to_le_bytes());
        h[56..60].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        hdr.extend_from_slice(&h);
    }
    w.poke(pid, iovs, &iov);
    w.poke(pid, hdrs, &hdr);
    assert_eq!(w.call(pid, nr::SENDMMSG, &[a, hdrs, 3, 0]), 3);
    let lens: Vec<u32> = (0..3).map(|i| g32(&w.peek(pid, hdrs + 64 * i + 56, 4), 0)).collect();
    assert_eq!(lens, [1, 2, 3]);
    // Receive into 4 slots of 8 bytes: 3 arrive, the 4th would block, so
    // the call returns what it has.
    let rbuf = w.scratch(pid, PAGE);
    let riov = w.scratch(pid, PAGE);
    let rhdr = w.scratch(pid, PAGE);
    let (mut iov, mut hdr) = (Vec::new(), Vec::new());
    for i in 0..4u64 {
        iov.extend_from_slice(&(rbuf + 8 * i).to_le_bytes());
        iov.extend_from_slice(&8u64.to_le_bytes());
        let mut h = [0u8; 64];
        h[16..24].copy_from_slice(&(riov + 16 * i).to_le_bytes());
        h[24..32].copy_from_slice(&1u64.to_le_bytes());
        hdr.extend_from_slice(&h);
    }
    w.poke(pid, riov, &iov);
    w.poke(pid, rhdr, &hdr);
    assert_eq!(w.call(pid, nr::RECVMMSG, &[b, rhdr, 4, 0, 0]), 3);
    let lens: Vec<u32> = (0..3).map(|i| g32(&w.peek(pid, rhdr + 64 * i + 56, 4), 0)).collect();
    assert_eq!(lens, [1, 2, 3]);
    assert_eq!(&w.peek(pid, rbuf, 19)[..], b"a\0\0\0\0\0\0\0bb\0\0\0\0\0\0ccc");
    // Nothing queued: the first message blocks, or EAGAIN with MSG_DONTWAIT.
    assert_eq!(w.call(pid, nr::RECVMMSG, &[b, rhdr, 4, 0x40, 0]), -EAGAIN);
    let mem = w.scratch(pid, 2 * PAGE);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, mem + 2 * PAGE, mem, 0, 0]) as Id;
    assert_eq!(w.sys(pid, nr::RECVMMSG, &[b, rhdr, 4, 0x1_0000, 0]), Out::Blocked(None));
    assert_eq!(w.call(t, nr::SENDMMSG, &[a, hdrs, 1, 0]), 1);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(1));
    // vlen 0, a bad timeout, a bad descriptor.
    assert_eq!(w.call(pid, nr::SENDMMSG, &[a, hdrs, 0, 0]), 0);
    let ts = w.scratch(pid, PAGE);
    w.poke(pid, ts, &[0u64.to_le_bytes(), 2_000_000_000u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::RECVMMSG, &[b, rhdr, 4, 0, ts]), -EINVAL);
    assert_eq!(w.call(pid, nr::SENDMMSG, &[99, hdrs, 1, 0]), -EBADF);
    assert_eq!(w.sys(t, nr::EXIT, &[0]), Out::Exit);
    for fd in [a, b] {
        w.call(pid, nr::CLOSE, &[fd]);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

/// `mremap` from the dispatcher: musl's realloc of a large block
/// (`MREMAP_MAYMOVE`), `MREMAP_FIXED`, the refusals, and a fork child
/// owning what its parent moved.
#[test]
fn mremap_moves_mappings_with_their_pages() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let a = w.anon(pid, 2 * PAGE);
    w.poke(pid, a, b"head");
    w.poke(pid, a + PAGE + 12, b"tail");
    // Pin the page after it so it cannot grow in place.
    let pin = w.call(pid, nr::MMAP, &[a + 2 * PAGE, PAGE, 1, 0x22 | 0x10_0000, u64::MAX, 0]);
    assert_eq!(pin, (a + 2 * PAGE) as i64, "MAP_FIXED_NOREPLACE right after it");
    assert_eq!(w.call(pid, nr::MREMAP, &[a, 2 * PAGE, 8 * PAGE, 0, 0]), -ENOMEM);
    assert_eq!(w.l.stats.mremap_moves, 0);
    let to = w.call(pid, nr::MREMAP, &[a, 2 * PAGE, 8 * PAGE, 1, 0]);
    assert!(to > 0 && to as u64 != a, "moved: {to:#x}");
    let to = to as u64;
    assert_eq!(w.l.stats.mremap_moves, 1);
    assert_eq!(w.peek(pid, to, 4), b"head");
    assert_eq!(w.peek(pid, to + PAGE + 12, 4), b"tail");
    assert_eq!(w.peek(pid, to + 7 * PAGE, 4), [0; 4], "the grown tail reads zeros");
    let vec = w.scratch(pid, PAGE);
    assert_eq!(w.call(pid, nr::MINCORE, &[a, PAGE, vec]), -ENOMEM, "the old range is unmapped");
    // Refusals.
    assert_eq!(w.call(pid, nr::MREMAP, &[to, PAGE, 2 * PAGE, 2, a]), -EINVAL, "FIXED needs MAYMOVE");
    assert_eq!(w.call(pid, nr::MREMAP, &[to, PAGE, 2 * PAGE, 1 | 4, 0]), -EINVAL, "no DONTUNMAP");
    assert_eq!(w.call(pid, nr::MREMAP, &[to, 2 * PAGE, PAGE, 3, to + PAGE]), -EINVAL, "overlap");
    assert_eq!(w.call(pid, nr::MREMAP, &[to, 0, PAGE, 1, 0]), -EINVAL, "old length 0");
    assert_eq!(w.call(pid, nr::MREMAP, &[to, PAGE, PAGE, 3, 0x1000]), -EPERM, "below mmap_min_addr");
    assert_eq!(w.call(pid, nr::MREMAP, &[a, PAGE, 2 * PAGE, 1, 0]), -EFAULT, "nothing mapped there");
    // MREMAP_FIXED onto a fresh mapping, shrinking to two pages.
    let dest = w.anon(pid, 2 * PAGE);
    w.poke(pid, dest, b"gone");
    assert_eq!(w.call(pid, nr::MREMAP, &[to, 8 * PAGE, 2 * PAGE, 3, dest]), dest as i64);
    assert_eq!(w.peek(pid, dest, 4), b"head", "the target's page was replaced");
    assert_eq!(w.peek(pid, dest + PAGE + 12, 4), b"tail");
    assert_eq!(w.l.stats.mremap_moves, 2);
    // A forked child has its own copy at the new address.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.peek(child, dest + PAGE + 12, 4), b"tail");
    w.exit(child, 0);
    let st = w.scratch(pid, PAGE);
    assert_eq!(w.call(pid, nr::WAIT4, &[u64::MAX, st, 0, 0]), i64::from(child));
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
