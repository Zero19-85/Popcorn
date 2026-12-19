//! The Linux x86-64 system-call table.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use seraph_frame::user::UserContext;

use crate::errno::*;
use crate::files::{AT_FDCWD, DirOp, ev, o};
use crate::jobs::{FsJob, FsVal, LoadJob};
use crate::linux::{ExitStatus, Fd, Host, Id, Linux, Obj, Pending, Proc, Ret, SysResult, Thread, Wait, comm_of};
use crate::mm::{Backing, PAGE, Prot, UserSpace, VmaKind};
use crate::procfs;
use crate::stack::{MAX_ARG_BYTES, MAX_ARGS};
use crate::vfs::{self, Route};

/// System-call numbers.
#[allow(missing_docs)]
pub mod nr {
    pub const READ: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const OPEN: u64 = 2;
    pub const CLOSE: u64 = 3;
    pub const STAT: u64 = 4;
    pub const FSTAT: u64 = 5;
    pub const LSTAT: u64 = 6;
    pub const POLL: u64 = 7;
    pub const LSEEK: u64 = 8;
    pub const MMAP: u64 = 9;
    pub const MPROTECT: u64 = 10;
    pub const MUNMAP: u64 = 11;
    pub const BRK: u64 = 12;
    pub const RT_SIGACTION: u64 = 13;
    pub const RT_SIGPROCMASK: u64 = 14;
    pub const RT_SIGRETURN: u64 = 15;
    pub const IOCTL: u64 = 16;
    pub const PREAD64: u64 = 17;
    pub const PWRITE64: u64 = 18;
    pub const READV: u64 = 19;
    pub const WRITEV: u64 = 20;
    pub const ACCESS: u64 = 21;
    pub const PIPE: u64 = 22;
    pub const SCHED_YIELD: u64 = 24;
    pub const MREMAP: u64 = 25;
    pub const MSYNC: u64 = 26;
    pub const MINCORE: u64 = 27;
    pub const MADVISE: u64 = 28;
    pub const MEMBARRIER: u64 = 324;
    pub const DUP: u64 = 32;
    pub const DUP2: u64 = 33;
    pub const PAUSE: u64 = 34;
    pub const NANOSLEEP: u64 = 35;
    pub const GETPID: u64 = 39;
    pub const CLONE: u64 = 56;
    pub const FORK: u64 = 57;
    pub const VFORK: u64 = 58;
    pub const EXECVE: u64 = 59;
    pub const EXIT: u64 = 60;
    pub const WAIT4: u64 = 61;
    pub const WAITID: u64 = 247;
    pub const KILL: u64 = 62;
    pub const UNAME: u64 = 63;
    pub const FCNTL: u64 = 72;
    pub const FSYNC: u64 = 74;
    pub const FDATASYNC: u64 = 75;
    pub const TRUNCATE: u64 = 76;
    pub const FTRUNCATE: u64 = 77;
    pub const GETCWD: u64 = 79;
    pub const CHDIR: u64 = 80;
    pub const FCHDIR: u64 = 81;
    pub const RENAME: u64 = 82;
    pub const MKDIR: u64 = 83;
    pub const RMDIR: u64 = 84;
    pub const CREAT: u64 = 85;
    pub const LINK: u64 = 86;
    pub const UNLINK: u64 = 87;
    pub const SYMLINK: u64 = 88;
    pub const READLINK: u64 = 89;
    pub const UMASK: u64 = 95;
    pub const GETTIMEOFDAY: u64 = 96;
    pub const GETRLIMIT: u64 = 97;
    pub const GETRUSAGE: u64 = 98;
    pub const SYSINFO: u64 = 99;
    pub const TIMES: u64 = 100;
    pub const GETUID: u64 = 102;
    pub const GETGID: u64 = 104;
    pub const SETUID: u64 = 105;
    pub const SETGID: u64 = 106;
    pub const GETEUID: u64 = 107;
    pub const GETEGID: u64 = 108;
    pub const SETPGID: u64 = 109;
    pub const GETPPID: u64 = 110;
    pub const GETPGRP: u64 = 111;
    pub const SETSID: u64 = 112;
    pub const GETGROUPS: u64 = 115;
    pub const GETRESUID: u64 = 118;
    pub const GETRESGID: u64 = 120;
    pub const GETPGID: u64 = 121;
    pub const GETSID: u64 = 124;
    pub const SIGALTSTACK: u64 = 131;
    pub const STATFS: u64 = 137;
    pub const FSTATFS: u64 = 138;
    pub const PRCTL: u64 = 157;
    pub const ARCH_PRCTL: u64 = 158;
    pub const SETRLIMIT: u64 = 160;
    pub const SYNC: u64 = 162;
    pub const GETTID: u64 = 186;
    pub const TKILL: u64 = 200;
    pub const TIME: u64 = 201;
    pub const FUTEX: u64 = 202;
    pub const PTRACE: u64 = 101;
    pub const PROCESS_VM_READV: u64 = 310;
    pub const PROCESS_VM_WRITEV: u64 = 311;
    pub const SCHED_SETAFFINITY: u64 = 203;
    pub const SCHED_GETAFFINITY: u64 = 204;
    pub const EPOLL_CREATE: u64 = 213;
    pub const GETDENTS64: u64 = 217;
    pub const SET_TID_ADDRESS: u64 = 218;
    pub const CLOCK_GETTIME: u64 = 228;
    pub const CLOCK_GETRES: u64 = 229;
    pub const CLOCK_NANOSLEEP: u64 = 230;
    pub const EXIT_GROUP: u64 = 231;
    pub const EPOLL_WAIT: u64 = 232;
    pub const EPOLL_CTL: u64 = 233;
    pub const TGKILL: u64 = 234;
    pub const OPENAT: u64 = 257;
    pub const MKDIRAT: u64 = 258;
    pub const NEWFSTATAT: u64 = 262;
    pub const UNLINKAT: u64 = 263;
    pub const RENAMEAT: u64 = 264;
    pub const LINKAT: u64 = 265;
    pub const SYMLINKAT: u64 = 266;
    pub const READLINKAT: u64 = 267;
    pub const FACCESSAT: u64 = 269;
    pub const PPOLL: u64 = 271;
    pub const SET_ROBUST_LIST: u64 = 273;
    pub const EPOLL_PWAIT: u64 = 281;
    pub const EPOLL_CREATE1: u64 = 291;
    pub const DUP3: u64 = 292;
    pub const PIPE2: u64 = 293;
    pub const PREADV: u64 = 295;
    pub const PWRITEV: u64 = 296;
    pub const PRLIMIT64: u64 = 302;
    pub const PREADV2: u64 = 327;
    pub const PWRITEV2: u64 = 328;
    pub const SYNCFS: u64 = 306;
    pub const RENAMEAT2: u64 = 316;
    pub const GETRANDOM: u64 = 318;
    pub const CLONE3: u64 = 435;
    pub const FACCESSAT2: u64 = 439;
    pub const SENDFILE: u64 = 40;
    pub const CHMOD: u64 = 90;
    pub const FCHMOD: u64 = 91;
    pub const CHOWN: u64 = 92;
    pub const FCHOWN: u64 = 93;
    pub const LCHOWN: u64 = 94;
    pub const FCHOWNAT: u64 = 260;
    pub const FCHMODAT: u64 = 268;
    pub const COPY_FILE_RANGE: u64 = 326;
    pub const STATX: u64 = 332;
    pub const FCHMODAT2: u64 = 452;
    pub const SOCKET: u64 = 41;
    pub const CONNECT: u64 = 42;
    pub const ACCEPT: u64 = 43;
    pub const SENDTO: u64 = 44;
    pub const RECVFROM: u64 = 45;
    pub const SENDMSG: u64 = 46;
    pub const RECVMSG: u64 = 47;
    pub const RECVMMSG: u64 = 299;
    pub const SENDMMSG: u64 = 307;
    pub const UTIMENSAT: u64 = 280;
    pub const CLOSE_RANGE: u64 = 436;
    pub const EPOLL_PWAIT2: u64 = 441;
    pub const SHUTDOWN: u64 = 48;
    pub const BIND: u64 = 49;
    pub const LISTEN: u64 = 50;
    pub const GETSOCKNAME: u64 = 51;
    pub const GETPEERNAME: u64 = 52;
    pub const SOCKETPAIR: u64 = 53;
    pub const SETSOCKOPT: u64 = 54;
    pub const GETSOCKOPT: u64 = 55;
    pub const REBOOT: u64 = 169;
    pub const SYSLOG: u64 = 103;
    pub const ACCEPT4: u64 = 288;
    pub const MEMFD_CREATE: u64 = 319;
    pub const TIMERFD_CREATE: u64 = 283;
    pub const EVENTFD: u64 = 284;
    pub const TIMERFD_SETTIME: u64 = 286;
    pub const TIMERFD_GETTIME: u64 = 287;
    pub const EVENTFD2: u64 = 290;
}

mod clone_flags {
    pub const VM: u64 = 0x100;
    pub const FS: u64 = 0x200;
    pub const FILES: u64 = 0x400;
    pub const SIGHAND: u64 = 0x800;
    pub const VFORK: u64 = 0x4000;
    pub const PARENT: u64 = 0x8000;
    pub const THREAD: u64 = 0x10000;
    pub const SYSVSEM: u64 = 0x40000;
    pub const SETTLS: u64 = 0x80000;
    pub const PARENT_SETTID: u64 = 0x100000;
    pub const CHILD_CLEARTID: u64 = 0x200000;
    pub const DETACHED: u64 = 0x400000;
    pub const CHILD_SETTID: u64 = 0x1000000;
    /// Everything Aetherion implements (plus the exit signal byte).
    pub const SUPPORTED: u64 = 0xff
        | VM
        | FS
        | FILES
        | SIGHAND
        | VFORK
        | PARENT
        | THREAD
        | SYSVSEM
        | SETTLS
        | PARENT_SETTID
        | CHILD_CLEARTID
        | DETACHED
        | CHILD_SETTID;
}

mod futex_op {
    pub const WAIT: u64 = 0;
    pub const WAKE: u64 = 1;
    pub const REQUEUE: u64 = 3;
    pub const CMP_REQUEUE: u64 = 4;
    pub const WAKE_OP: u64 = 5;
    pub const WAIT_BITSET: u64 = 9;
    pub const WAKE_BITSET: u64 = 10;
    pub const PRIVATE: u64 = 128;
    pub const CLOCK_REALTIME: u64 = 256;
}

/// A decoded `FUTEX_WAKE_OP` operation (Linux's `FUTEX_OP(op, oparg, cmp,
/// cmparg)` encoding: op in bits 31:28 with bit 31 = `FUTEX_OP_OPARG_SHIFT`,
/// cmp in 27:24, a signed 12-bit oparg in 23:12, a signed 12-bit cmparg in
/// 11:0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WakeOp {
    rmw: crate::mm::Rmw,
    cmp: u32,
    cmparg: i32,
}

impl WakeOp {
    /// Decode `val3`. An unknown operation or comparison is `ENOSYS`, as on
    /// Linux (which checks the comparison only after the store; here
    /// nothing is stored for either).
    pub(crate) fn decode(enc: u32) -> Result<Self, Errno> {
        let sext12 = |v: u32| ((v << 20) as i32) >> 20;
        let op = (enc >> 28) & 7;
        let cmp = (enc >> 24) & 15;
        let mut oparg = sext12(enc >> 12);
        if enc & (8 << 28) != 0 {
            // FUTEX_OP_OPARG_SHIFT: Linux masks a shift out of range.
            oparg = 1i32.wrapping_shl((oparg & 31) as u32);
        }
        use crate::mm::Rmw;
        let v = oparg as u32;
        let rmw = match op {
            0 => Rmw::Set(v),
            1 => Rmw::Add(v),
            2 => Rmw::Or(v),
            3 => Rmw::AndNot(v),
            4 => Rmw::Xor(v),
            _ => return Err(ENOSYS),
        };
        if cmp > 5 {
            return Err(ENOSYS);
        }
        Ok(Self { rmw, cmp, cmparg: sext12(enc) })
    }

    /// The update of the word (SET, ADD, OR, ANDN, XOR).
    pub(crate) fn rmw(self) -> crate::mm::Rmw {
        self.rmw
    }

    /// The new value of the word for `old`.
    #[cfg(test)]
    pub(crate) fn apply(self, old: u32) -> u32 {
        self.rmw.apply(old)
    }

    /// Whether the old value (signed) passes the comparison (EQ, NE, LT,
    /// LE, GT, GE).
    pub(crate) fn holds(self, old: u32) -> bool {
        let (v, c) = (old as i32, self.cmparg);
        match self.cmp {
            0 => v == c,
            1 => v != c,
            2 => v < c,
            3 => v <= c,
            4 => v > c,
            _ => v >= c,
        }
    }
}

const NS: u64 = 1_000_000_000;
/// Most bytes of a file one *writable* private `mmap` copies in (more:
/// `ENOMEM`; past the end of the file the mapping reads as zeros).
/// Read-only private mappings are filled on demand, without a limit.
const MAX_FILE_MAP: u64 = 64 << 20;

/// `PR_SET_NO_NEW_PRIVS` / `PR_GET_NO_NEW_PRIVS` (issue #39).
pub(crate) mod nnp {
    pub const PR_SET_NO_NEW_PRIVS: u64 = 38;
    pub const PR_GET_NO_NEW_PRIVS: u64 = 39;
}

/// `PR_SET_MDWE` / `PR_GET_MDWE` (Linux 6.3+): memory-deny-write-execute.
/// Writable and executable memory is refused for every process anyway; a
/// process that asks also loses `mprotect` adding `PROT_EXEC`.
pub(crate) mod mdwe {
    use crate::errno::*;

    pub const PR_SET_MDWE: u64 = 65;
    pub const PR_GET_MDWE: u64 = 66;
    pub const REFUSE_EXEC_GAIN: u8 = 1;
    pub const NO_INHERIT: u8 = 2;

    /// The flags after `PR_SET_MDWE` with `a` (Linux's checks: unknown bits,
    /// `NO_INHERIT` alone and trailing arguments `EINVAL`; flags once set
    /// cannot change, `EPERM`).
    pub fn set(cur: u8, a: [u64; 6]) -> Result<u8, Errno> {
        let bits = a[1];
        if a[2] | a[3] | a[4] != 0 || bits & !u64::from(REFUSE_EXEC_GAIN | NO_INHERIT) != 0 {
            return Err(EINVAL);
        }
        let bits = bits as u8;
        if bits & NO_INHERIT != 0 && bits & REFUSE_EXEC_GAIN == 0 {
            return Err(EINVAL);
        }
        if cur != 0 && cur != bits {
            return Err(EPERM);
        }
        Ok(bits)
    }

    /// What a child (`fork`) or a new image (`execve`) keeps.
    pub fn inherited(bits: u8) -> u8 {
        if bits & NO_INHERIT != 0 { 0 } else { bits }
    }
}

pub(crate) mod membarrier {
    use crate::errno::*;

    pub const QUERY: u64 = 0;
    pub const GLOBAL: u64 = 1;
    pub const GLOBAL_EXPEDITED: u64 = 2;
    pub const REGISTER_GLOBAL_EXPEDITED: u64 = 4;
    pub const PRIVATE_EXPEDITED: u64 = 8;
    pub const REGISTER_PRIVATE_EXPEDITED: u64 = 16;
    pub const PRIVATE_EXPEDITED_SYNC_CORE: u64 = 32;
    pub const REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: u64 = 64;
    pub const GET_REGISTRATIONS: u64 = 512;
    /// The registrations a process can hold.
    pub const REGISTERABLE: u32 =
        (REGISTER_GLOBAL_EXPEDITED | REGISTER_PRIVATE_EXPEDITED | REGISTER_PRIVATE_EXPEDITED_SYNC_CORE) as u32;
    /// `MEMBARRIER_CMD_QUERY`'s answer (no RSEQ commands: no rseq).
    pub const SUPPORTED: u64 = GLOBAL
        | GLOBAL_EXPEDITED
        | REGISTER_GLOBAL_EXPEDITED
        | PRIVATE_EXPEDITED
        | REGISTER_PRIVATE_EXPEDITED
        | PRIVATE_EXPEDITED_SYNC_CORE
        | REGISTER_PRIVATE_EXPEDITED_SYNC_CORE
        | GET_REGISTRATIONS;

    /// What a command does to a process holding `regs`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Act {
        /// Answer this value, nothing else.
        Value(u64),
        /// Add these registrations, answer 0.
        Register(u32),
        /// A barrier on every CPU, answer 0.
        Barrier,
    }

    /// Decide command `cmd` with `flags` (Linux's checks: flags only for the
    /// RSEQ commands, which need rseq: `EINVAL`; an expedited private
    /// barrier without its registration `EPERM`).
    pub fn decide(regs: u32, cmd: u64, flags: u64) -> Result<Act, Errno> {
        if flags != 0 || cmd & SUPPORTED != cmd || (cmd != QUERY && !cmd.is_power_of_two()) {
            return Err(EINVAL);
        }
        let has = |r: u64| u64::from(regs) & r != 0;
        Ok(match cmd {
            QUERY => Act::Value(SUPPORTED),
            GET_REGISTRATIONS => Act::Value(u64::from(regs)),
            GLOBAL | GLOBAL_EXPEDITED => Act::Barrier,
            PRIVATE_EXPEDITED if !has(REGISTER_PRIVATE_EXPEDITED) => return Err(EPERM),
            PRIVATE_EXPEDITED_SYNC_CORE if !has(REGISTER_PRIVATE_EXPEDITED_SYNC_CORE) => return Err(EPERM),
            PRIVATE_EXPEDITED | PRIVATE_EXPEDITED_SYNC_CORE => Act::Barrier,
            r => Act::Register(r as u32),
        })
    }
}

fn io_block(nr: u64) -> Ret {
    Ret::Block(Pending { nr, deadline: None, wait: Wait::Other })
}

pub(crate) fn timespec(b: [u8; 16]) -> Result<u64, Errno> {
    let sec = i64::from_le_bytes(b[..8].try_into().expect("8"));
    let nsec = i64::from_le_bytes(b[8..].try_into().expect("8"));
    if sec < 0 || !(0..NS as i64).contains(&nsec) {
        return Err(EINVAL);
    }
    Ok((sec as u64).saturating_mul(NS).saturating_add(nsec as u64))
}

pub(crate) fn ts_bytes(ns: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&(ns / NS).to_le_bytes());
    b[8..].copy_from_slice(&(ns % NS).to_le_bytes());
    b
}

/// Nanoseconds per clock tick (`USER_HZ` = 100: `times`, `/proc`).
pub(crate) const TICK_NS: u64 = 10_000_000;

/// `struct rusage` (144 bytes) with `ru_utime` / `ru_stime` from `t`.
/// `waitid` id types.
const P_ALL: u64 = 0;
const P_PID: u64 = 1;
const P_PGID: u64 = 2;
const P_PIDFD: u64 = 3;

/// Which children a `wait4` / `waitid` selects.
#[derive(Clone, Copy)]
enum WaitFor {
    Any,
    Pid(Id),
    Group(Id),
}

/// The fields of a `waitid` `siginfo_t` Linux writes, as two pieces:
/// `si_signo`, `si_errno` (0), `si_code` at offset 0, and `si_pid`,
/// `si_uid` (0), `si_status` at offset 16 (the padding between is left
/// alone).
fn waitid_info(signo: i32, code: i32, pid: Id, status: i32) -> ([u8; 12], [u8; 12]) {
    let (mut a, mut b) = ([0u8; 12], [0u8; 12]);
    a[0..4].copy_from_slice(&signo.to_le_bytes());
    a[8..12].copy_from_slice(&code.to_le_bytes());
    b[0..4].copy_from_slice(&pid.to_le_bytes());
    b[8..12].copy_from_slice(&status.to_le_bytes());
    (a, b)
}

fn rusage_bytes(t: crate::linux::CpuTime) -> [u8; 144] {
    let tv = |ns: u64| {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(ns / NS).to_le_bytes());
        b[8..].copy_from_slice(&(ns % NS / 1000).to_le_bytes());
        b
    };
    let mut r = [0u8; 144];
    r[..16].copy_from_slice(&tv(t.user_ns));
    r[16..32].copy_from_slice(&tv(t.system_ns));
    r
}

impl<S: UserSpace> Linux<S> {
    /// CPU time of thread `tid` so far.
    fn thread_cpu<H: Host<Space = S>>(&self, host: &H, tid: Id) -> crate::linux::CpuTime {
        self.threads.get(&tid).and_then(|t| t.host).map_or_else(Default::default, |h| host.thread_time(h))
    }

    fn user_str(&mut self, tid: Id, addr: u64) -> Result<String, Errno> {
        let b = self.mm(tid)?.read_cstr(addr, vfs::PATH_MAX)?;
        String::from_utf8(b).map_err(|_| EINVAL)
    }

    fn read_ts(&mut self, tid: Id, addr: u64) -> Result<u64, Errno> {
        let mut b = [0u8; 16];
        self.mm(tid)?.copy_in(addr, &mut b)?;
        timespec(b)
    }

    fn put(&mut self, tid: Id, addr: u64, data: &[u8]) -> Result<(), Errno> {
        self.mm(tid)?.copy_out(addr, data)
    }

    /// NULL-terminated array of string pointers (argv / envp).
    fn string_array(&mut self, tid: Id, addr: u64) -> Result<Vec<Vec<u8>>, Errno> {
        let mut out = Vec::new();
        if addr == 0 {
            return Ok(out);
        }
        let mut total = 0;
        for i in 0..=MAX_ARGS as u64 {
            let p = self.mm(tid)?.read_u64(addr + i * 8)?;
            if p == 0 {
                return Ok(out);
            }
            let s = self.mm(tid)?.read_cstr(p, MAX_ARG_BYTES)?;
            total += s.len() + 1;
            if total > MAX_ARG_BYTES {
                return Err(E2BIG);
            }
            out.push(s);
        }
        Err(E2BIG)
    }

    pub(crate) fn dispatch<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        ctx: &mut UserContext,
        n: u64,
        a: [u64; 6],
        pending: Option<Pending>,
    ) -> SysResult {
        let pid = self.pid_of(tid)?;
        let fd0 = a[0] as i32;
        let v = |x: i64| Ok(Ret::Val(x));
        if n == crate::win32::WIN32_IMPORT || n == crate::win32::WIN32_CALL {
            return self.win32(host, tid, n, a, pending);
        }
        match n {
            // ---- files -------------------------------------------------
            nr::READ | nr::PREAD64 => {
                let at = (n == nr::PREAD64).then_some(a[3]);
                match self.read_fd(host, tid, fd0, &[(a[1], a[2] as usize)], at)? {
                    Some(k) => v(k as i64),
                    None => Ok(Ret::Block(Pending { nr: n, deadline: self.block_until.take(), wait: Wait::Other })),
                }
            }
            nr::WRITE | nr::PWRITE64 => {
                let at = (n == nr::PWRITE64).then_some(a[3]);
                match self.write_fd(host, tid, fd0, &[(a[1], a[2] as usize)], at)? {
                    Some(k) => v(k as i64),
                    None => Ok(io_block(n)),
                }
            }
            nr::READV | nr::WRITEV => self.rw_vec(host, tid, n, fd0, a[1], a[2], None),
            nr::PREADV | nr::PWRITEV => {
                let at = i64::try_from(a[3]).map_err(|_| EINVAL)?;
                self.rw_vec(host, tid, n, fd0, a[1], a[2], Some(at as u64))
            }
            // musl's `pwrite` is `pwritev2(.., RWF_NOAPPEND)` (and `pread`
            // in some builds `preadv2`), falling back on EOPNOTSUPP. Offset
            // -1 is the file position. `pwrite` here always writes at the
            // offset, so RWF_NOAPPEND is what every positioned write does;
            // every other flag is EOPNOTSUPP, as for flags Linux lacks.
            nr::PREADV2 | nr::PWRITEV2 => {
                const RWF_NOAPPEND: u64 = 0x20;
                if a[5] & !RWF_NOAPPEND != 0 {
                    return Err(EOPNOTSUPP);
                }
                let at = match a[3] as i64 {
                    -1 => None,
                    x if x < 0 => return Err(EINVAL),
                    x => Some(x as u64),
                };
                self.rw_vec(host, tid, n, fd0, a[1], a[2], at)
            }
            nr::OPEN | nr::OPENAT | nr::CREAT => {
                let (dirfd, path, flags, mode) = match n {
                    nr::OPEN => (AT_FDCWD, a[0], a[1] as u32, a[2] as u32),
                    nr::CREAT => (AT_FDCWD, a[0], o::CREAT | o::WRONLY | o::TRUNC, a[1] as u32),
                    _ => (a[0] as i32, a[1], a[2] as u32, a[3] as u32),
                };
                let path = self.user_str(tid, path)?;
                v(i64::from(self.open_path(host, pid, dirfd, &path, flags, mode)?))
            }
            nr::CLOSE => self.close_fd(host, pid, fd0).map(|()| Ret::Val(0)),
            nr::CLOSE_RANGE => self.close_range(host, pid, a),
            nr::STAT | nr::LSTAT | nr::NEWFSTATAT => {
                let (dirfd, path, buf, flags) =
                    if n == nr::NEWFSTATAT { (a[0] as i32, a[1], a[2], a[3]) } else { (AT_FDCWD, a[0], a[1], 0) };
                let path = self.user_str(tid, path)?;
                let st = if path.is_empty() && flags & 0x1000 != 0 {
                    self.fstat_file(host, pid, dirfd)?
                } else {
                    let follow = n == nr::STAT || n == nr::NEWFSTATAT && flags & AT_SYMLINK_NOFOLLOW == 0;
                    let abs = self.path_at(pid, dirfd, &path, follow)?;
                    self.stat_path(host, pid, &abs)?
                };
                self.put(tid, buf, &st.encode())?;
                v(0)
            }
            nr::FSTAT => {
                let st = self.fstat_file(host, pid, fd0)?;
                self.put(tid, a[1], &st.encode())?;
                v(0)
            }
            nr::LSEEK => v(self.seek(host, pid, fd0, a[1] as i64, a[2] as u32)?),
            nr::GETDENTS64 => v(self.getdents(host, tid, fd0, a[1], a[2] as usize)?),
            nr::PIPE | nr::PIPE2 => {
                let flags = if n == nr::PIPE2 { a[1] as u32 } else { 0 };
                let fds = self.pipe(host, pid, flags)?;
                let mut b = [0u8; 8];
                b[..4].copy_from_slice(&fds[0].to_le_bytes());
                b[4..].copy_from_slice(&fds[1].to_le_bytes());
                if let Err(e) = self.put(tid, a[0], &b) {
                    let _ = self.close_fd(host, pid, fds[0]);
                    let _ = self.close_fd(host, pid, fds[1]);
                    return Err(e);
                }
                v(0)
            }
            nr::EVENTFD | nr::EVENTFD2 => {
                let flags = if n == nr::EVENTFD2 { a[1] as u32 } else { 0 };
                self.eventfd(host, pid, a[0] as u32, flags)
            }
            nr::TIMERFD_CREATE => self.timerfd_create(host, pid, a[0] as u32, a[1] as u32),
            nr::TIMERFD_SETTIME => self.timerfd_settime(host, tid, fd0, a[1], a[2], a[3]),
            nr::TIMERFD_GETTIME => self.timerfd_gettime(tid, fd0, a[1]),
            nr::DUP => v(i64::from(self.dup(host, pid, fd0, None, 0, false)?)),
            nr::DUP2 => {
                self.fd(pid, fd0)?;
                v(i64::from(self.dup(host, pid, fd0, Some(a[1] as i32), 0, false)?))
            }
            nr::DUP3 => {
                if fd0 == a[1] as i32 || a[2] as u32 & !o::CLOEXEC != 0 {
                    return Err(EINVAL);
                }
                v(i64::from(self.dup(host, pid, fd0, Some(a[1] as i32), 0, a[2] as u32 & o::CLOEXEC != 0)?))
            }
            nr::FCNTL => self.fcntl(host, tid, pid, fd0, a[1] as u32, a[2]),
            nr::IOCTL => self.ioctl(host, tid, pid, fd0, a[1] as u32, a[2], pending),
            nr::GETCWD => {
                let cwd = self.procs[&pid].cwd.clone();
                if (a[1] as usize) < cwd.len() + 1 {
                    return Err(ERANGE);
                }
                let mut b = cwd.into_bytes();
                b.push(0);
                self.put(tid, a[0], &b)?;
                v(b.len() as i64)
            }
            nr::CHDIR | nr::FCHDIR => {
                let path = if n == nr::CHDIR {
                    let p = self.user_str(tid, a[0])?;
                    self.path_at(pid, AT_FDCWD, &p, true)?
                } else {
                    self.base_dir(pid, fd0)?
                };
                let st = self.stat_path(host, pid, &path)?;
                if st.mode & 0o170000 != 0o040000 {
                    return Err(ENOTDIR);
                }
                self.procs.get_mut(&pid).ok_or(ESRCH)?.cwd = path;
                v(0)
            }
            nr::MKDIR | nr::MKDIRAT | nr::RMDIR | nr::UNLINK | nr::UNLINKAT => {
                let (dirfd, p) =
                    if matches!(n, nr::MKDIRAT | nr::UNLINKAT) { (a[0] as i32, a[1]) } else { (AT_FDCWD, a[0]) };
                let path = self.user_str(tid, p)?;
                // The last component itself: mkdir over a link is EEXIST,
                // unlink removes the link.
                let path = self.path_at(pid, dirfd, &path, false)?;
                let op = match n {
                    nr::MKDIR | nr::MKDIRAT => DirOp::Mkdir,
                    nr::RMDIR => DirOp::Rmdir,
                    nr::UNLINKAT if a[2] & 0x200 != 0 => DirOp::Rmdir,
                    _ => DirOp::Unlink,
                };
                let mode = match n {
                    nr::MKDIR => a[1] as u32,
                    nr::MKDIRAT => a[2] as u32,
                    _ => 0,
                };
                self.dir_op(host, pid, &path, op, mode)?;
                v(0)
            }
            // Modes are stored per AetherionFS inode (`chmod`), ownership is
            // single-user (uid/gid 0): see `crate::files::Linux::chmod_path`.
            nr::FCHMOD => {
                self.chmod_fd(host, pid, fd0, a[1] as u32)?;
                v(0)
            }
            nr::CHMOD | nr::FCHMODAT | nr::FCHMODAT2 => {
                let (dirfd, p, mode, flags) = match n {
                    nr::CHMOD => (AT_FDCWD, a[0], a[1] as u32, 0),
                    nr::FCHMODAT => (a[0] as i32, a[1], a[2] as u32, 0),
                    _ => (a[0] as i32, a[1], a[2] as u32, a[3]),
                };
                // AT_SYMLINK_NOFOLLOW (on a link: EOPNOTSUPP, as Linux) and
                // AT_EMPTY_PATH.
                if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
                    return Err(EINVAL);
                }
                let path = self.user_str(tid, p)?;
                if path.is_empty() && flags & AT_EMPTY_PATH != 0 && dirfd != AT_FDCWD {
                    self.chmod_fd(host, pid, dirfd, mode)?;
                } else {
                    let abs = self.empty_or_abs(pid, dirfd, &path, flags)?;
                    if flags & AT_SYMLINK_NOFOLLOW != 0 && self.stat_path(host, pid, &abs)?.mode & 0o170000 == 0o120000
                    {
                        return Err(EOPNOTSUPP);
                    }
                    self.chmod_path(host, pid, &abs, mode)?;
                }
                v(0)
            }
            nr::UTIMENSAT => self.utimensat(host, tid, pid, a),
            nr::FCHOWN => {
                self.file(pid, fd0)?;
                chown_ids(a[1], a[2])?;
                v(0)
            }
            nr::CHOWN | nr::LCHOWN | nr::FCHOWNAT => {
                let (dirfd, p, uid, gid, flags) = match n {
                    nr::FCHOWNAT => (a[0] as i32, a[1], a[2], a[3], a[4]),
                    _ => (AT_FDCWD, a[0], a[1], a[2], 0),
                };
                if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
                    return Err(EINVAL);
                }
                let path = self.user_str(tid, p)?;
                if path.is_empty() && flags & AT_EMPTY_PATH != 0 && dirfd != AT_FDCWD {
                    self.file(pid, dirfd)?;
                } else {
                    let flags = if n == nr::LCHOWN { flags | AT_SYMLINK_NOFOLLOW } else { flags };
                    let abs = self.empty_or_abs(pid, dirfd, &path, flags)?;
                    self.stat_path(host, pid, &abs)?;
                }
                chown_ids(uid, gid)?;
                v(0)
            }
            // Not provided; callers (Rust's std among them) fall back to
            // `stat` and `read`/`write`. Refused quietly: no log line.
            nr::STATX | nr::SENDFILE | nr::COPY_FILE_RANGE => Err(ENOSYS),
            nr::ACCESS | nr::FACCESSAT | nr::FACCESSAT2 => {
                let (dirfd, p) = if n == nr::ACCESS { (AT_FDCWD, a[0]) } else { (a[0] as i32, a[1]) };
                let path = self.user_str(tid, p)?;
                let follow = n != nr::FACCESSAT2 || a[3] & AT_SYMLINK_NOFOLLOW == 0;
                let path = self.path_at(pid, dirfd, &path, follow)?;
                self.stat_path(host, pid, &path)?;
                v(0)
            }
            nr::SYMLINK | nr::SYMLINKAT => {
                let (target, dirfd, p) =
                    if n == nr::SYMLINK { (a[0], AT_FDCWD, a[1]) } else { (a[0], a[1] as i32, a[2]) };
                let target = self.user_str(tid, target)?;
                let path = self.user_str(tid, p)?;
                let path = self.path_at(pid, dirfd, &path, false)?;
                self.symlink_path(pid, &target, &path)?;
                v(0)
            }
            nr::LINK | nr::LINKAT => {
                const AT_SYMLINK_FOLLOW: u64 = 0x400;
                let (olddir, old, newdir, new, flags) = if n == nr::LINK {
                    (AT_FDCWD, a[0], AT_FDCWD, a[1], 0)
                } else {
                    (a[0] as i32, a[1], a[2] as i32, a[3], a[4])
                };
                if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
                    return Err(EINVAL);
                }
                let (old, new) = (self.user_str(tid, old)?, self.user_str(tid, new)?);
                // An empty name is ENOENT (only the source takes AT_EMPTY_PATH).
                if new.is_empty() || old.is_empty() && flags & AT_EMPTY_PATH == 0 {
                    return Err(ENOENT);
                }
                let to = self.path_at(pid, newdir, &new, false)?;
                if old.is_empty() && flags & AT_EMPTY_PATH != 0 {
                    // The open description `olddir` names (never followed).
                    let (from, obj) = self.link_source_fd(pid, olddir)?;
                    self.link_path(pid, &from, &to, Some(obj))?;
                } else {
                    // A link itself unless AT_SYMLINK_FOLLOW (Linux's `link`
                    // never follows).
                    let from = self.path_at(pid, olddir, &old, flags & AT_SYMLINK_FOLLOW != 0)?;
                    self.link_path(pid, &from, &to, None)?;
                }
                v(0)
            }
            nr::READLINK | nr::READLINKAT => {
                let (dirfd, p, buf, len) =
                    if n == nr::READLINK { (AT_FDCWD, a[0], a[1], a[2]) } else { (a[0] as i32, a[1], a[2], a[3]) };
                let path = self.user_str(tid, p)?;
                let path = self.path_at(pid, dirfd, &path, false)?;
                let target = self.readlink_path(host, pid, &path)?;
                let k = target.len().min(len as usize);
                self.put(tid, buf, &target.as_bytes()[..k])?;
                v(k as i64)
            }
            nr::RENAME | nr::RENAMEAT | nr::RENAMEAT2 => {
                let (olddir, old, newdir, new, flags) = match n {
                    nr::RENAME => (AT_FDCWD, a[0], AT_FDCWD, a[1], 0),
                    nr::RENAMEAT => (a[0] as i32, a[1], a[2] as i32, a[3], 0),
                    _ => (a[0] as i32, a[1], a[2] as i32, a[3], a[4] as u32),
                };
                let (from, to) = (self.user_str(tid, old)?, self.user_str(tid, new)?);
                // Links themselves are renamed, never their targets.
                let from = self.path_at(pid, olddir, &from, false)?;
                let to = self.path_at(pid, newdir, &to, false)?;
                self.rename_path(host, pid, &from, &to, flags)?;
                v(0)
            }
            nr::FSYNC | nr::FDATASYNC => {
                let file = self.fd(pid, fd0)?;
                if let Some(Obj::Vol { obj, .. }) = self.files.get(&file).map(|f| &f.obj)
                    && let Some(c) = self.file_cache(*obj)
                {
                    self.shm_writeback(c)?;
                }
                self.commit()?;
                v(0)
            }
            nr::SYNC | nr::SYNCFS => {
                self.commit()?;
                v(0)
            }
            nr::FTRUNCATE => {
                self.truncate_fd(host, pid, fd0, a[1])?;
                v(0)
            }
            nr::TRUNCATE => {
                let path = self.user_str(tid, a[0])?;
                let path = self.path_at(pid, AT_FDCWD, &path, true)?;
                self.truncate_path(host, pid, &path, a[1])?;
                v(0)
            }
            nr::UMASK => {
                let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
                let old = p.umask;
                p.umask = a[0] as u32 & 0o777;
                v(i64::from(old))
            }
            nr::STATFS | nr::FSTATFS => {
                if n == nr::FSTATFS {
                    self.fd(pid, fd0)?;
                }
                let mut b = [0u8; 120];
                b[0..8].copy_from_slice(&0x4854_4541u64.to_le_bytes());
                b[8..16].copy_from_slice(&PAGE.to_le_bytes());
                b[64..72].copy_from_slice(&255u64.to_le_bytes());
                b[72..80].copy_from_slice(&PAGE.to_le_bytes());
                self.put(tid, a[1], &b)?;
                v(0)
            }
            nr::POLL | nr::PPOLL => {
                let timeout = if n == nr::POLL {
                    let t = a[2] as i32;
                    (t >= 0).then(|| t as u64 * 1_000_000)
                } else if a[2] == 0 {
                    None
                } else {
                    Some(self.read_ts(tid, a[2])?)
                };
                self.poll(host, tid, n, a[0], a[1] as usize, timeout, pending)
            }
            nr::EPOLL_CREATE | nr::EPOLL_CREATE1 => {
                if n == nr::EPOLL_CREATE && a[0] as i32 <= 0 || n == nr::EPOLL_CREATE1 && a[0] as u32 & !o::CLOEXEC != 0
                {
                    return Err(EINVAL);
                }
                let id = self.new_file(Obj::Epoll { set: Default::default() }, o::RDWR);
                let cloexec = n == nr::EPOLL_CREATE1 && a[0] as u32 & o::CLOEXEC != 0;
                v(i64::from(self.install_new(host, pid, id, cloexec)?))
            }
            nr::EPOLL_CTL => self.epoll_ctl(tid, pid, fd0, a[1] as u32, a[2] as i32, a[3]),
            nr::EPOLL_WAIT | nr::EPOLL_PWAIT => {
                let t = a[3] as i32;
                let timeout = (t >= 0).then(|| t as u64 * 1_000_000);
                self.epoll_wait(host, tid, n, fd0, a[1], a[2] as i32, timeout, pending)
            }
            nr::EPOLL_PWAIT2 => {
                let timeout = if a[3] == 0 { None } else { Some(self.read_ts(tid, a[3])?) };
                self.epoll_wait(host, tid, n, fd0, a[1], a[2] as i32, timeout, pending)
            }
            // ---- memory ------------------------------------------------
            nr::BRK => v(self.mm(tid)?.set_brk(a[0]) as i64),
            nr::MMAP => self.mmap(host, tid, a),
            nr::MUNMAP => {
                self.mm(tid)?.munmap(a[0], a[1])?;
                self.shm_note();
                v(0)
            }
            nr::MPROTECT => {
                let prot = Prot::from_linux(a[2])?;
                // MDWE: no mapping gains PROT_EXEC it was not mapped with,
                // and none becomes W+X (Linux's `map_deny_write_exec`).
                if self.procs.get(&pid).is_some_and(|p| p.mdwe & mdwe::REFUSE_EXEC_GAIN != 0)
                    && prot.contains(Prot::EXEC)
                    && (prot.is_wx() || self.mm(tid)?.gains(a[0], a[1], Prot::EXEC))
                {
                    return Err(EACCES);
                }
                self.mm(tid)?.mprotect(a[0], a[1], prot).map(|()| Ret::Val(0))
            }
            nr::MADVISE => self.madvise(tid, a),
            nr::MEMBARRIER => self.membarrier(pid, a),
            nr::MINCORE => self.mincore(tid, a),
            nr::MSYNC => self.sys_msync(tid, a),
            // Resizes in place, or moves the pages with MREMAP_MAYMOVE /
            // MREMAP_FIXED (`Mm::mremap`).
            nr::MREMAP => {
                let at = self.mm(tid)?.mremap(a[0], a[1], a[2], a[3], a[4])?;
                if at != a[0] {
                    self.stats.mremap_moves += 1;
                }
                v(at as i64)
            }
            // ---- processes and threads ----------------------------------
            nr::GETPID => v(i64::from(pid)),
            nr::GETTID => v(i64::from(tid)),
            nr::GETPPID => v(i64::from(self.procs[&pid].ppid)),
            nr::GETUID | nr::GETEUID | nr::GETGID | nr::GETEGID | nr::GETGROUPS => v(0),
            nr::SETUID | nr::SETGID => {
                if a[0] == 0 {
                    v(0)
                } else {
                    Err(EPERM)
                }
            }
            nr::GETRESUID | nr::GETRESGID => {
                for p in &a[..3] {
                    self.put(tid, *p, &0u32.to_le_bytes())?;
                }
                v(0)
            }
            nr::GETPGRP => v(i64::from(self.getpgid(pid, 0)?)),
            nr::GETPGID => v(i64::from(self.getpgid(pid, a[0] as i32)?)),
            nr::GETSID => v(i64::from(self.getsid(pid, a[0] as i32)?)),
            nr::SETSID => v(i64::from(self.setsid(pid)?)),
            nr::SETPGID => self.setpgid(pid, a[0] as i32, a[1] as i32).map(|()| Ret::Val(0)),
            nr::SET_TID_ADDRESS => {
                if let Some(t) = self.threads.get_mut(&tid) {
                    t.clear_tid = a[0];
                }
                v(i64::from(tid))
            }
            nr::SET_ROBUST_LIST => v(0),
            nr::ARCH_PRCTL => self.arch_prctl(tid, ctx, a[0], a[1]),
            crate::i386::call::SET_THREAD_AREA => self.set_thread_area(tid, ctx, a[0]),
            crate::i386::call::GET_THREAD_AREA => self.get_thread_area(tid, ctx, a[0]),
            crate::i386::call::MODIFY_LDT => crate::i386::as_int(self.modify_ldt(tid, a[0], a[1], a[2])),
            nr::PRCTL if a[0] == crate::caps::PR_AETHERION_CAPS => self.caps_prctl(host, tid, pid, a),
            nr::PRCTL if a[0] == crate::wx::PR_AETHERION_WX => self.wx_prctl(host, tid, pid, a),
            crate::landlock::call::CREATE_RULESET => self.landlock_create_ruleset(host, tid, pid, a[0], a[1], a[2]),
            crate::landlock::call::ADD_RULE => self.landlock_add_rule(tid, pid, a),
            crate::landlock::call::RESTRICT_SELF => self.landlock_restrict_self(host, pid, a),
            nr::PRCTL => self.prctl(tid, pid, ctx, a),
            nr::EXIT => {
                let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
                if p.threads.len() == 1 && p.exiting.is_none() {
                    p.exiting = Some(ExitStatus::Code(a[0] as i32));
                }
                self.exit_thread(host, tid);
                Ok(Ret::Exit)
            }
            nr::EXIT_GROUP => {
                self.exit_group(host, pid, ExitStatus::Code(a[0] as i32), Some(tid));
                Ok(Ret::Exit)
            }
            nr::CLONE => self.clone(host, tid, ctx, n, a[0], a[1], a[2], a[3], a[4], pending),
            nr::FORK => self.clone(host, tid, ctx, n, 17, 0, 0, 0, 0, pending),
            nr::VFORK => self.clone(host, tid, ctx, n, clone_flags::VM | clone_flags::VFORK | 17, 0, 0, 0, 0, pending),
            nr::CLONE3 => {
                if a[1] < 64 {
                    return Err(EINVAL);
                }
                let mut b = [0u8; 64];
                self.mm(tid)?.copy_in(a[0], &mut b)?;
                let w = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().expect("8"));
                let (flags, child_tid, parent_tid, exit_signal, stack, size, tls) =
                    (w(0), w(2), w(3), w(4), w(5), w(6), w(7));
                if exit_signal > 64 || (stack == 0) != (size == 0) {
                    return Err(EINVAL);
                }
                let sp = if stack == 0 { 0 } else { stack.checked_add(size).ok_or(EINVAL)? };
                self.clone(host, tid, ctx, n, flags | exit_signal, sp, parent_tid, child_tid, tls, pending)
            }
            nr::EXECVE => self.execve(host, tid, ctx, a[0], a[1], a[2]),
            nr::WAIT4 => self.wait4(tid, pid, a[0] as i32, a[1], a[2] as u32, a[3]),
            nr::WAITID => self.waitid(tid, pid, a[0], a[1] as i32, a[2], a[3], a[4]),
            nr::KILL => self.sys_kill(host, tid, pid, a[0] as i32, a[1] as i32),
            nr::TKILL | nr::TGKILL => {
                let (to, signo) = if n == nr::TKILL { (a[0] as i32, a[1] as i32) } else { (a[1] as i32, a[2] as i32) };
                if to <= 0 || !(0..=64).contains(&signo) || (n == nr::TGKILL && a[0] as i32 <= 0) {
                    return Err(EINVAL);
                }
                let target = self.threads.get(&to).ok_or(ESRCH)?.pid;
                if n == nr::TGKILL && target != a[0] as i32 {
                    return Err(ESRCH);
                }
                let info = crate::asig::Info::from(crate::asig::SI_TKILL, pid);
                let by = (target == pid).then_some(tid);
                if self.deliver_to(host, target, Some(to), signo, info, by) && by.is_some() {
                    return Ok(Ret::Exit);
                }
                Ok(Ret::Val(0))
            }
            crate::asig::call::RT_SIGPENDING => self.rt_sigpending(tid, a[0], a[1]),
            crate::asig::call::RT_SIGTIMEDWAIT => self.rt_sigtimedwait(tid, a, pending),
            crate::asig::call::RT_SIGSUSPEND => self.rt_sigsuspend(tid, a[0], a[1], pending),
            nr::RT_SIGACTION => self.rt_sigaction(tid, a[0] as i32, a[1], a[2], a[3]),
            nr::RT_SIGPROCMASK => self.rt_sigprocmask(tid, a[0], a[1], a[2], a[3]),
            nr::SIGALTSTACK => self.sigaltstack(tid, ctx, a[0], a[1]),
            nr::RT_SIGRETURN => self.rt_sigreturn(host, tid, ctx),
            nr::PAUSE => Ok(io_block(n)),
            nr::SCHED_YIELD => Ok(Ret::Yield),
            nr::SCHED_GETAFFINITY => {
                if (a[1] as usize) < 8 {
                    return Err(EINVAL);
                }
                let cpus = host.system().cpus.clamp(1, 64);
                let mask: u64 = if cpus == 64 { u64::MAX } else { (1 << cpus) - 1 };
                self.put(tid, a[2], &mask.to_le_bytes())?;
                v(8)
            }
            nr::SCHED_SETAFFINITY => v(0),
            nr::UNAME => {
                self.put(tid, a[0], &vfs::utsname("aetherion", procfs::RELEASE, procfs::VERSION))?;
                v(0)
            }
            nr::SYSINFO => {
                let sys = host.system();
                let mut b = [0u8; 112];
                b[0..8].copy_from_slice(&(sys.uptime_ns / NS).to_le_bytes());
                b[32..40].copy_from_slice(&sys.mem_total.to_le_bytes());
                b[40..48].copy_from_slice(&sys.mem_free.to_le_bytes());
                b[80..82].copy_from_slice(&(self.procs.len() as u16).to_le_bytes());
                b[104..108].copy_from_slice(&1u32.to_le_bytes());
                self.put(tid, a[0], &b)?;
                v(0)
            }
            nr::GETRLIMIT | nr::PRLIMIT64 | nr::SETRLIMIT => {
                let (res, old) = match n {
                    nr::GETRLIMIT => (a[0], a[1]),
                    nr::SETRLIMIT => (a[0], 0),
                    _ => (a[1], a[3]),
                };
                if res > 15 {
                    return Err(EINVAL);
                }
                if old != 0 {
                    let (cur, max) = match res {
                        3 => (crate::mm::STACK_SIZE, u64::MAX),
                        7 => (crate::files::MAX_FDS as u64, crate::files::MAX_FDS as u64),
                        _ => (u64::MAX, u64::MAX),
                    };
                    let mut b = [0u8; 16];
                    b[..8].copy_from_slice(&cur.to_le_bytes());
                    b[8..].copy_from_slice(&max.to_le_bytes());
                    self.put(tid, old, &b)?;
                }
                v(0)
            }
            nr::GETRUSAGE => {
                const SELF: i32 = 0;
                const CHILDREN: i32 = -1;
                const THREAD: i32 = 1;
                let t = match a[0] as i32 {
                    SELF => self.proc_cpu(host, pid).0,
                    CHILDREN => self.proc_cpu(host, pid).1,
                    THREAD => self.thread_cpu(host, tid),
                    _ => return Err(EINVAL),
                };
                self.put(tid, a[1], &rusage_bytes(t))?;
                v(0)
            }
            nr::TIMES => {
                if a[0] != 0 {
                    let (own, kids) = self.proc_cpu(host, pid);
                    let mut b = [0u8; 32];
                    for (i, ns) in [own.user_ns, own.system_ns, kids.user_ns, kids.system_ns].into_iter().enumerate() {
                        b[8 * i..8 * i + 8].copy_from_slice(&(ns / TICK_NS).to_le_bytes());
                    }
                    self.put(tid, a[0], &b)?;
                }
                v((host.now_ns().saturating_sub(self.boot_ns) / TICK_NS) as i64)
            }
            // ---- time --------------------------------------------------
            nr::CLOCK_GETTIME | nr::CLOCK_GETRES => {
                let cpu = |t: crate::linux::CpuTime| t.user_ns + t.system_ns;
                let now = match a[0] {
                    0 | 5 => host.realtime_ns(),
                    2 => cpu(self.proc_cpu(host, pid).0), // CLOCK_PROCESS_CPUTIME_ID
                    3 => cpu(self.thread_cpu(host, tid)), // CLOCK_THREAD_CPUTIME_ID
                    1 | 4 | 6 | 7 => host.now_ns(),
                    _ => return Err(EINVAL),
                };
                if a[1] != 0 {
                    let val = if n == nr::CLOCK_GETRES { 1 } else { now };
                    self.put(tid, a[1], &ts_bytes(val))?;
                }
                v(0)
            }
            nr::GETTIMEOFDAY => {
                if a[0] != 0 {
                    let now = host.realtime_ns();
                    let mut b = [0u8; 16];
                    b[..8].copy_from_slice(&(now / NS).to_le_bytes());
                    b[8..].copy_from_slice(&(now % NS / 1000).to_le_bytes());
                    self.put(tid, a[0], &b)?;
                }
                v(0)
            }
            nr::TIME => {
                let secs = host.realtime_ns() / NS;
                if a[0] != 0 {
                    self.put(tid, a[0], &secs.to_le_bytes())?;
                }
                v(secs as i64)
            }
            nr::NANOSLEEP | nr::CLOCK_NANOSLEEP => {
                let deadline = match pending.and_then(|p| p.deadline) {
                    Some(d) => d,
                    None => {
                        let (req, abs) = if n == nr::NANOSLEEP {
                            (a[0], false)
                        } else {
                            if !matches!(a[0], 0 | 1 | 7) {
                                return Err(EINVAL);
                            }
                            (a[2], a[1] & 1 != 0)
                        };
                        let t = self.read_ts(tid, req)?;
                        if abs {
                            if a[0] == 0 { t.saturating_sub(host.realtime_ns() - host.now_ns()) } else { t }
                        } else {
                            host.now_ns().saturating_add(t)
                        }
                    }
                };
                if host.now_ns() >= deadline {
                    return v(0);
                }
                Ok(Ret::Block(Pending { nr: n, deadline: Some(deadline), wait: Wait::Other }))
            }
            nr::GETRANDOM => {
                let len = (a[1] as usize).min(1 << 20);
                let mut b = alloc::vec![0u8; len];
                host.random(&mut b);
                self.put(tid, a[0], &b)?;
                v(len as i64)
            }
            nr::FUTEX => self.futex(host, tid, n, a, pending),
            nr::PTRACE => self.ptrace(host, pid, a[0], a[1] as Id),
            nr::PROCESS_VM_READV | nr::PROCESS_VM_WRITEV => {
                let write = n == nr::PROCESS_VM_WRITEV;
                self.process_vm(host, tid, pid, a[0] as Id, (a[1], a[2]), (a[3], a[4]), a[5], write)
            }
            // ---- AF_UNIX and AF_INET sockets -------------------------------
            nr::SOCKET => self.sys_socket(host, pid, a),
            nr::SOCKETPAIR => self.sys_socketpair(host, tid, pid, a),
            nr::BIND => self.sys_bind(host, tid, pid, a),
            nr::LISTEN => self.sys_listen(pid, fd0, a[1] as i32),
            nr::CONNECT => self.sys_connect(host, tid, pid, n, a),
            nr::ACCEPT => self.sys_accept(host, tid, pid, n, [a[0], a[1], a[2], 0, 0, 0]),
            nr::ACCEPT4 => self.sys_accept(host, tid, pid, n, a),
            nr::SHUTDOWN => self.sys_shutdown(pid, fd0, a[1]),
            nr::GETSOCKNAME => self.sys_sockname(tid, pid, a, false),
            nr::GETPEERNAME => self.sys_sockname(tid, pid, a, true),
            nr::GETSOCKOPT => self.sys_getsockopt(tid, pid, a),
            nr::SETSOCKOPT => self.sys_setsockopt(tid, pid, a),
            nr::SENDTO => self.sys_sendto(host, tid, pid, n, a),
            nr::RECVFROM => self.sys_recvfrom(host, tid, pid, n, a),
            nr::SENDMSG => self.sys_sendmsg(host, tid, pid, n, a),
            nr::RECVMSG => self.sys_recvmsg(host, tid, pid, n, a),
            nr::SENDMMSG => self.sys_sendmmsg(host, tid, pid, n, a),
            nr::RECVMMSG => self.sys_recvmmsg(host, tid, pid, n, a),
            // ---- shared memory, power ------------------------------------
            nr::MEMFD_CREATE => self.sys_memfd_create(host, tid, pid, a),
            nr::REBOOT => self.sys_reboot(host, pid, a),
            nr::SYSLOG => self.sys_syslog(host, tid, pid, a),
            _ => {
                let first = !self.stats.unknown.contains_key(&n);
                *self.stats.unknown.entry(n).or_default() += 1;
                if first {
                    let comm = self.procs[&pid].comm.clone();
                    if n & crate::i386::TAG != 0 {
                        let i = n & !crate::i386::TAG;
                        host.log(format_args!(
                            "linux: pid {pid} ({comm}): i386 system call {i} not implemented (ENOSYS)"
                        ));
                    } else {
                        host.log(format_args!("linux: pid {pid} ({comm}): system call {n} not implemented (ENOSYS)"));
                    }
                }
                Err(ENOSYS)
            }
        }
    }

    fn fcntl<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id, pid: Id, fd: i32, cmd: u32, arg: u64) -> SysResult {
        const F_DUPFD: u32 = 0;
        const F_GETFD: u32 = 1;
        const F_SETFD: u32 = 2;
        const F_GETFL: u32 = 3;
        const F_SETFL: u32 = 4;
        const F_DUPFD_CLOEXEC: u32 = 1030;
        let slot = *self.procs.get(&pid).and_then(|p| p.fds.get(&fd)).ok_or(EBADF)?;
        let r = match cmd {
            F_DUPFD | F_DUPFD_CLOEXEC => {
                i64::from(self.dup(host, pid, fd, None, arg as i32, cmd == F_DUPFD_CLOEXEC)?)
            }
            F_GETFD => i64::from(slot.cloexec),
            F_SETFD => {
                self.procs.get_mut(&pid).ok_or(ESRCH)?.fds.insert(fd, Fd { file: slot.file, cloexec: arg & 1 != 0 });
                0
            }
            F_GETFL => i64::from(self.file(pid, fd)?.flags),
            F_SETFL => {
                let f = self.file_mut(pid, fd)?;
                f.flags = (f.flags & !(o::APPEND | o::NONBLOCK)) | (arg as u32 & (o::APPEND | o::NONBLOCK));
                0
            }
            5..=7 | 36..=38 => return self.fcntl_lock(host, tid, pid, nr::FCNTL, fd, cmd, arg),
            1033 | 1034 => {
                // F_ADD_SEALS / F_GET_SEALS: memfds only.
                let Obj::Memfd(m) = self.file(pid, fd)?.obj else { return Err(EINVAL) };
                if cmd == 1033 && self.file(pid, fd)?.flags & o::ACCMODE == o::RDONLY {
                    return Err(EPERM);
                }
                return self.shm_seals(m, (cmd == 1033).then_some(arg as u32));
            }
            1031 | 1032 => crate::linux::PIPE_BUF_BYTES as i64,
            _ => return Err(EINVAL),
        };
        Ok(Ret::Val(r))
    }

    #[allow(clippy::too_many_arguments)]
    fn ioctl<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        fd: i32,
        req: u32,
        arg: u64,
        pending: Option<Pending>,
    ) -> SysResult {
        let file = self.fd(pid, fd)?;
        let nr_here = pending.map_or(crate::syscalls::nr::IOCTL, |p| p.nr);
        match self.files[&file].obj {
            Obj::Drm { client, .. } if req == crate::lanes::ioc::DRM_LANE_CREATE => {
                return self.drm_lane_create(host, tid, pid, client, arg);
            }
            Obj::Drm { client, .. } => return self.drm_ioctl(tid, file, client, req, arg, nr_here, pending),
            Obj::Input(_) => return self.input_ioctl(tid, file, req, arg),
            Obj::NetDev => return self.netdev_ioctl(host, tid, pid, req, arg),
            Obj::NetLane(l) => return self.netlane_ioctl(host, tid, l, req, arg),
            Obj::Vol { dir: true, obj, .. } if crate::dirsnap::is_snap_ioctl(req) => {
                let Obj::Vol { path, .. } = &self.files[&file].obj else { unreachable!() };
                let path = path.clone();
                return self.dirsnap_ioctl(tid, pid, obj, path, req, arg);
            }
            Obj::BlkLanes => return self.blk_lanes_ioctl(host, tid, pid, req, arg),
            Obj::Lane { lane } => return self.lane_ioctl(host, pid, lane, req, arg),
            Obj::NtSyncDev { dev } => return self.ntsync_dev_ioctl(host, tid, pid, dev, req, arg, pending),
            Obj::NtObject { obj, .. } => return self.ntsync_obj_ioctl(host, tid, pid, obj, req, arg),
            _ => {}
        }
        let obj = &self.files[&file].obj;
        let pty = obj.pty();
        let term = match (obj, pty) {
            (Obj::Dev(crate::vfs::Dev::Console, _), _) => Some(crate::tty::Term::Console),
            (_, Some((n, _))) => Some(crate::tty::Term::Pty(n)),
            _ => None,
        };
        if let Some((n, true)) = pty {
            if let Some(r) = self.ptm_ioctl(tid, n, req, arg) {
                return r.map(|()| Ret::Val(0));
            }
            if req == 0x540e {
                return Err(EINVAL); // TIOCSCTTY: only a slave can become one
            }
        }
        if let Some(t) = term
            && req != 0x541b
            && let Some(r) = self.term_ioctl(tid, pid, t, req, arg)
        {
            return r;
        }
        match req {
            0x541b => {
                let n = match &self.files[&file].obj {
                    Obj::PipeR(p) => self.pipes.get(p).map_or(0, |p| p.buf.len()),
                    Obj::Synth { data, .. } => data.len().saturating_sub(self.files[&file].off as usize),
                    Obj::Unix(s) => {
                        self.unix.socks.get(s).map_or(0, |s| s.rx_bytes() + s.prov.map_or(0, |r| self.prov_pending(r)))
                    }
                    Obj::Dev(crate::vfs::Dev::Console, _) => self.tty_pending(),
                    Obj::Ptm(n) => self.pty_pending((*n, true)),
                    Obj::Pts(n) => self.pty_pending((*n, false)),
                    Obj::BusNode(d) => self.bus_node_pending(*d),
                    Obj::InetDev(_) => self.inet_dev_pending(),
                    _ => 0,
                };
                self.put(tid, arg, &(n as i32).to_le_bytes())?;
                Ok(Ret::Val(0))
            }
            0x5421 => {
                let on = self.mm(tid)?.read_u32(arg)? != 0;
                let f = self.files.get_mut(&file).ok_or(EBADF)?;
                f.flags = if on { f.flags | o::NONBLOCK } else { f.flags & !o::NONBLOCK };
                Ok(Ret::Val(0))
            }
            0x5450 | 0x5451 => {
                let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
                p.fds.insert(fd, Fd { file, cloexec: req == 0x5451 });
                Ok(Ret::Val(0))
            }
            _ => Err(ENOTTY),
        }
    }

    fn arch_prctl(&mut self, tid: Id, ctx: &mut UserContext, code: u64, addr: u64) -> SysResult {
        const SET_GS: u64 = 0x1001;
        const SET_FS: u64 = 0x1002;
        const GET_FS: u64 = 0x1003;
        const GET_GS: u64 = 0x1004;
        match code {
            SET_FS | SET_GS => {
                if addr >= crate::elf::USER_TOP {
                    return Err(EPERM);
                }
                if code == SET_FS {
                    ctx.set_fs_base(addr);
                } else {
                    ctx.set_gs_base(addr);
                }
                Ok(Ret::Val(0))
            }
            GET_FS | GET_GS => {
                let val = if code == GET_FS { ctx.fs_base } else { ctx.gs_base };
                self.mm(tid)?.write_u64(addr, val)?;
                Ok(Ret::Val(0))
            }
            _ => Err(EINVAL),
        }
    }

    fn prctl(&mut self, tid: Id, pid: Id, ctx: &mut UserContext, a: [u64; 6]) -> SysResult {
        match a[0] {
            seraph_frame::signal::dispatch::PR_SET_SYSCALL_USER_DISPATCH => self.set_syscall_dispatch(ctx, a),
            15 => {
                let mut b = self.mm(tid)?.read_cstr(a[1], 4096)?;
                b.truncate(15);
                self.procs.get_mut(&pid).ok_or(ESRCH)?.comm = String::from_utf8_lossy(&b).into();
                Ok(Ret::Val(0))
            }
            16 => {
                let mut b = [0u8; 16];
                let c = self.procs[&pid].comm.as_bytes();
                b[..c.len().min(15)].copy_from_slice(&c[..c.len().min(15)]);
                self.put(tid, a[1], &b)?;
                Ok(Ret::Val(0))
            }
            1 | 4 | 0x5356_4d41 => Ok(Ret::Val(0)),
            3 => Ok(Ret::Val(1)),
            mdwe::PR_SET_MDWE => {
                let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
                p.mdwe = mdwe::set(p.mdwe, a)?;
                Ok(Ret::Val(0))
            }
            mdwe::PR_GET_MDWE => {
                if a[1..5].iter().any(|&x| x != 0) {
                    return Err(EINVAL);
                }
                Ok(Ret::Val(i64::from(self.procs.get(&pid).ok_or(ESRCH)?.mdwe)))
            }
            // Linux's checks: only `1` sets the flag, and nothing clears it.
            nnp::PR_SET_NO_NEW_PRIVS => {
                if a[1] != 1 || a[2..5].iter().any(|&x| x != 0) {
                    return Err(EINVAL);
                }
                self.procs.get_mut(&pid).ok_or(ESRCH)?.no_new_privs = true;
                Ok(Ret::Val(0))
            }
            nnp::PR_GET_NO_NEW_PRIVS => {
                if a[1..5].iter().any(|&x| x != 0) {
                    return Err(EINVAL);
                }
                Ok(Ret::Val(i64::from(self.procs.get(&pid).ok_or(ESRCH)?.no_new_privs)))
            }
            _ => Err(EINVAL),
        }
    }

    /// `readv`/`writev` and their positioned forms: one transfer over all
    /// the buffers (one volume job, so a replay sees the same request).
    #[allow(clippy::too_many_arguments)]
    fn rw_vec<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        n: u64,
        fd: i32,
        iov_at: u64,
        cnt: u64,
        at: Option<u64>,
    ) -> SysResult {
        if cnt > 1024 {
            return Err(EINVAL);
        }
        let mut iov = Vec::with_capacity(cnt as usize);
        for i in 0..cnt {
            let base = self.mm(tid)?.read_u64(iov_at + i * 16)?;
            let len = self.mm(tid)?.read_u64(iov_at + i * 16 + 8)? as usize;
            if len > 0 {
                iov.push((base, len));
            }
        }
        if iov.is_empty() {
            return Ok(Ret::Val(0));
        }
        let read = matches!(n, nr::READV | nr::PREADV | nr::PREADV2);
        let r = if read { self.read_fd(host, tid, fd, &iov, at)? } else { self.write_fd(host, tid, fd, &iov, at)? };
        match r {
            Some(k) => Ok(Ret::Val(k as i64)),
            None => Ok(Ret::Block(Pending { nr: n, deadline: self.block_until.take(), wait: Wait::Other })),
        }
    }

    /// `membarrier`: registrations are the process's; a barrier is a host
    /// job (every online CPU acknowledges an IPI, so every thread of the
    /// process has passed a full barrier and a serializing return when it
    /// completes), skipped when the caller is the process's only thread
    /// (as Linux skips a single-user mm).
    fn membarrier(&mut self, pid: Id, a: [u64; 6]) -> SysResult {
        use membarrier::Act;
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        match membarrier::decide(p.membarrier, a[0], a[1])? {
            Act::Value(v) => Ok(Ret::Val(v as i64)),
            Act::Register(r) => {
                self.procs.get_mut(&pid).ok_or(ESRCH)?.membarrier |= r;
                Ok(Ret::Val(0))
            }
            Act::Barrier
                if p.threads.len() <= 1
                    && a[0] & (membarrier::PRIVATE_EXPEDITED | membarrier::PRIVATE_EXPEDITED_SYNC_CORE) != 0 =>
            {
                Ok(Ret::Val(0))
            }
            Act::Barrier => {
                self.host_job(crate::jobs::HostJob::Membarrier)?;
                Ok(Ret::Val(0))
            }
        }
    }

    /// `utimensat(dirfd, path, times, flags)` (and `futimens`: a null path
    /// names `dirfd`). AetherionFS keeps one time per object, the
    /// modification time (`stat` reports it for all three): `UTIME_NOW` is
    /// the volume clock, `UTIME_OMIT` keeps it, and the access time is
    /// validated but not stored. A time before 1970 is `EINVAL` (it cannot
    /// be stored); a call that changes nothing only resolves its target.
    fn utimensat<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id, pid: Id, a: [u64; 6]) -> SysResult {
        use crate::jobs::Attr;
        const UTIME_NOW: i64 = (1 << 30) - 1;
        const UTIME_OMIT: i64 = (1 << 30) - 2;
        let (dirfd, p, times, flags) = (a[0] as i32, a[1], a[2], a[3]);
        if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
            return Err(EINVAL);
        }
        // `Some(None)`: now; `Some(Some(t))`: t; `None`: keep.
        let mtime = if times == 0 {
            Some(None)
        } else {
            let mut b = [0u8; 32];
            self.mm(tid)?.copy_in(times, &mut b)?;
            let ts = |o: usize| {
                let sec = i64::from_le_bytes(b[o..o + 8].try_into().expect("8"));
                let nsec = i64::from_le_bytes(b[o + 8..o + 16].try_into().expect("8"));
                (sec, nsec)
            };
            let (at, mt) = (ts(0), ts(16));
            for (sec, nsec) in [at, mt] {
                let special = nsec == UTIME_NOW || nsec == UTIME_OMIT;
                if !special && (!(0..NS as i64).contains(&nsec) || sec < 0) {
                    return Err(EINVAL);
                }
            }
            match mt {
                (_, UTIME_OMIT) => None,
                (_, UTIME_NOW) => Some(None),
                (sec, nsec) => {
                    let t = (sec as u64).checked_mul(NS).and_then(|t| t.checked_add(nsec as u64)).ok_or(EINVAL)?;
                    Some(Some(t))
                }
            }
        };
        let on_fd = p == 0 && dirfd != AT_FDCWD;
        if p == 0 && !on_fd {
            return Err(EFAULT);
        }
        if on_fd && flags != 0 {
            return Err(EINVAL);
        }
        let path = if on_fd { String::new() } else { self.user_str(tid, p)? };
        let fd_target = on_fd || path.is_empty() && flags & AT_EMPTY_PATH != 0 && dirfd != AT_FDCWD;
        match (fd_target, mtime) {
            (true, None) => self.file(pid, dirfd).map(|_| ())?,
            (true, Some(t)) => self.set_attr_fd(host, pid, dirfd, Attr::Mtime(t))?,
            (false, m) => {
                let abs = self.empty_or_abs(pid, dirfd, &path, flags)?;
                match m {
                    None => self.stat_path(host, pid, &abs).map(|_| ())?,
                    Some(t) => self.set_attr_path(host, pid, &abs, Attr::Mtime(t))?,
                }
            }
        }
        Ok(Ret::Val(0))
    }

    /// `madvise`: the advice Linux knows, checked as Linux checks it.
    /// `MADV_DONTNEED` drops what [`Mm::dont_need`](crate::mm::Mm::dont_need)
    /// can refill; the other accepted advice changes nothing. A range with
    /// an unmapped page answers `ENOMEM` (after the mapped parts were
    /// advised), which programs use to probe for unmapped memory.
    /// `MADV_WIPEONFORK` / `KEEPONFORK` answer `EINVAL` (as before Linux
    /// 4.14): accepting them without wiping a child's copy would let a
    /// forked child share its parent's random-number state.
    fn madvise(&mut self, tid: Id, a: [u64; 6]) -> SysResult {
        const DONTNEED: i32 = 4;
        const DONTNEED_LOCKED: i32 = 24;
        let (addr, len, advice) = (a[0], a[1], a[2] as i32);
        // NORMAL..DONTNEED, FREE, DONTFORK..DODUMP, COLD, PAGEOUT,
        // DONTNEED_LOCKED. Not REMOVE (shared only), WIPEONFORK,
        // KEEPONFORK, POPULATE_*, COLLAPSE or the poisoning ones.
        if !matches!(advice, 0..=4 | 8 | 10..=17 | 20 | 21 | 24) || !addr.is_multiple_of(PAGE) {
            return Err(EINVAL);
        }
        let span = crate::mm::page_up(len);
        if len != 0 && span < len {
            return Err(EINVAL);
        }
        let end = addr.checked_add(span).ok_or(EINVAL)?;
        if end == addr {
            return Ok(Ret::Val(0));
        }
        let mm = self.mm(tid)?;
        if matches!(advice, DONTNEED | DONTNEED_LOCKED) {
            mm.dont_need(addr, end);
        }
        if mm.fully_mapped(addr, end) { Ok(Ret::Val(0)) } else { Err(ENOMEM) }
    }

    /// `mincore`: one byte per page, bit 0 set for a resident page.
    /// `EINVAL` for an unaligned start, `ENOMEM` for a range outside the
    /// user half or with an unmapped page, `EFAULT` for a bad vector.
    fn mincore(&mut self, tid: Id, a: [u64; 6]) -> SysResult {
        const CHUNK_PAGES: u64 = 4096;
        let (addr, len, vec) = (a[0], a[1], a[2]);
        if !addr.is_multiple_of(PAGE) {
            return Err(EINVAL);
        }
        let end = addr
            .checked_add(crate::mm::page_up(len))
            .filter(|&e| e <= crate::elf::USER_TOP && crate::mm::page_up(len) >= len)
            .ok_or(ENOMEM)?;
        if end == addr {
            return Ok(Ret::Val(0));
        }
        if !self.mm(tid)?.fully_mapped(addr, end) {
            return Err(ENOMEM);
        }
        let mut at = addr;
        while at < end {
            let next = at.saturating_add(CHUNK_PAGES * PAGE).min(end);
            let bytes = self.mm(tid)?.residency(at, next);
            self.put(tid, vec + (at - addr) / PAGE, &bytes)?;
            at = next;
        }
        Ok(Ret::Val(0))
    }

    fn mmap<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id, a: [u64; 6]) -> SysResult {
        const SHARED: u64 = 1;
        const FIXED: u64 = 0x10;
        const ANON: u64 = 0x20;
        const NOREPLACE: u64 = 0x10_0000;
        let (addr, len, prot, flags, fd, off) = (a[0], a[1], Prot::from_linux(a[2])?, a[3], a[4] as i32, a[5]);
        if off % PAGE != 0 || len == 0 || flags & 3 == 0 {
            return Err(EINVAL);
        }
        let fixed = flags & FIXED != 0;
        let noreplace = flags & NOREPLACE != 0;
        // Nothing is ever mapped below `mmap_min_addr` (the personality's
        // USER_BOTTOM, readable in /proc/sys/vm): Linux's answer there.
        if (fixed || noreplace) && addr.is_multiple_of(PAGE) && addr < crate::elf::USER_BOTTOM {
            return Err(EPERM);
        }
        // W+X only for private memory of a process that opted in (PUI-42),
        // never under MDWE (Linux's `map_deny_write_exec`).
        if prot.is_wx() {
            let pid = self.pid_of(tid)?;
            let strict = self.procs.get(&pid).ok_or(ESRCH)?.mdwe & mdwe::REFUSE_EXEC_GAIN != 0;
            if flags & 3 == SHARED || strict || !self.mm(tid)?.wx() {
                return Err(EACCES);
            }
        }
        if flags & ANON != 0 && flags & 3 == SHARED && prot != Prot::NONE {
            // Anonymous shared memory: shared with fork children (a
            // PROT_NONE reservation stays a private one: nothing is stored).
            return self.shm_anon(host, tid, addr, len, prot, fixed, noreplace);
        }
        if flags & ANON != 0 {
            return self
                .mm(tid)?
                .map_anon(addr, len, prot, VmaKind::Anon, fixed, noreplace)
                .map(|x| Ret::Val(x as i64));
        }
        // A GPU dumb buffer: shared device memory.
        let pid = self.pid_of(tid)?;
        if let Obj::Drm { client, .. } = self.file(pid, fd)?.obj {
            let writable_fd = self.file(pid, fd)?.flags & o::ACCMODE != o::RDONLY;
            return self.drm_mmap(tid, client, writable_fd, addr, len, prot, flags & SHARED != 0, fixed, off);
        }
        // A lane's ring or data area.
        if let Obj::Lane { lane } = self.file(pid, fd)?.obj {
            return self.lane_mmap(tid, lane, addr, len, prot, flags & SHARED != 0, fixed, off);
        }
        if let Obj::InetDev(token) = self.file(pid, fd)?.obj {
            return self.inet_dev_mmap(tid, token, addr, len, prot, flags & SHARED != 0, fixed, off);
        }
        if let Obj::NetLane(lane) = self.file(pid, fd)?.obj {
            return self.netlane_mmap(tid, lane, addr, len, prot, flags & SHARED != 0, fixed, off);
        }
        let shared = flags & SHARED != 0;
        let f = self.file(pid, fd)?;
        let acc = f.flags & o::ACCMODE;
        if acc == o::WRONLY || (shared && prot.contains(Prot::WRITE) && acc == o::RDONLY) {
            return Err(EACCES);
        }
        // A memfd: its pages.
        if let Obj::Memfd(m) = f.obj {
            return self.shm_mmap(host, tid, m, addr, len, prot, shared, fixed, off);
        }
        let file = self.fd(pid, fd)?;
        let f = self.file(pid, fd)?;
        let Obj::Vol { cap, obj, dir: false, .. } = f.obj else { return Err(ENODEV) };
        // MAP_SHARED of a volume file: its shared cache (made on first use;
        // read and written back through jobs). A private mapping of a
        // cached file copies the cache.
        if shared || self.file_cache(obj).is_some() {
            if prot.contains(Prot::EXEC) {
                return Err(EACCES);
            }
            let c = self.cache_for(host, file)?;
            return self.shm_mmap(host, tid, c, addr, len, prot, shared, fixed, off);
        }
        if prot.is_wx() && !self.mm(tid)?.wx() {
            return Err(EACCES);
        }
        // Read-only: pieces of the file, each page filled on demand from the
        // personality's own handle (the descriptor may close first).
        if !prot.contains(Prot::WRITE)
            && let Some(r) = self.map_file_backed(tid, file, obj, addr, len, prot, fixed, noreplace, off)
        {
            return r;
        }
        // Writable: a private copy of the file's bytes, read now (a job,
        // then the mapping: nothing changes before it), at most
        // MAX_FILE_MAP of them: a mapping that would need more is refused
        // (one byte past the limit is probed first, so nothing big is read
        // only to be refused).
        let agent = self.cfg.agent;
        if crate::mm::page_up(len) > MAX_FILE_MAP {
            let at = off.checked_add(MAX_FILE_MAP).ok_or(EINVAL)?;
            let FsVal::Data(probe) = self.fs(FsJob::Read { agent, cap, off: at, len: 1 })? else {
                return Err(EIO);
            };
            if !probe.is_empty() {
                return Err(ENOMEM);
            }
        }
        let span = crate::mm::page_up(len).min(MAX_FILE_MAP);
        let FsVal::Data(data) = self.fs(FsJob::Read { agent, cap, off, len: span as usize })? else {
            return Err(EIO);
        };
        let mm = self.mm(tid)?;
        let start = mm.map_anon(addr, len, prot, VmaKind::File, fixed, noreplace)?;
        for (i, chunk) in data.chunks(PAGE as usize).enumerate() {
            if let Err(e) = mm.fill(start + i as u64 * PAGE, chunk) {
                let _ = mm.munmap(start, len);
                return Err(e);
            }
        }
        Ok(Ret::Val(start as i64))
    }

    /// A read-only private mapping of volume description `file` (object
    /// `obj`) backed by the file: `None` if the file at its path is no
    /// longer that object (then it is copied like a writable one).
    #[allow(clippy::too_many_arguments)]
    fn map_file_backed(
        &mut self,
        tid: Id,
        file: u64,
        obj: u64,
        addr: u64,
        len: u64,
        prot: Prot,
        fixed: bool,
        noreplace: bool,
        off: u64,
    ) -> Option<SysResult> {
        let existing = match self.mm(tid) {
            Ok(mm) => mm.backings().find(|b| b.obj == obj && !b.pinned()).cloned(),
            Err(e) => return Some(Err(e)),
        };
        let (backing, fresh) = match existing {
            Some(b) => (b, false),
            None => {
                let Some(Obj::Vol { path, .. }) = self.files.get(&file).map(|f| &f.obj) else {
                    return Some(Err(ENODEV));
                };
                let path = path.clone();
                let (agent, vol) = match self.own_vol(&path) {
                    Some(v) => (self.cfg.agent, v),
                    None => return Some(Err(ENODEV)),
                };
                let opened = self.fs(FsJob::Open {
                    agent,
                    vol,
                    path,
                    flags: o::RDONLY,
                    mode: None,
                    busy: Vec::new(),
                    scope: None,
                });
                let (own, st) = match opened {
                    Ok(FsVal::Opened { cap, stat, .. }) => (cap, stat),
                    Ok(_) => return Some(Err(EIO)),
                    // The path names nothing now: copy through the descriptor.
                    Err(crate::jobs::EDEFER) => return Some(Err(crate::jobs::EDEFER)),
                    Err(_) => return None,
                };
                if st.obj != obj {
                    self.close_vol(own, false);
                    return None;
                }
                let ticket = self.tally.ticket();
                let b = Backing { obj, handle: Some((agent, own)), size: st.size, digests: None, ticket };
                (alloc::sync::Arc::new(b), true)
            }
        };
        let mm = match self.mm(tid) {
            Ok(mm) => mm,
            Err(e) => return Some(Err(e)),
        };
        let r = mm.map_anon(addr, len, prot, VmaKind::File, fixed, noreplace);
        if let Ok(start) = r {
            mm.add_piece(start, crate::mm::page_up(len), off, &backing);
        }
        if fresh {
            // Held by the mapping now, or let go (the last holder closes it).
            self.deferred.backings.push(backing);
        }
        Some(r.map(|start| Ret::Val(start as i64)))
    }

    #[allow(clippy::too_many_arguments)]
    fn clone<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        ctx: &UserContext,
        n: u64,
        flags: u64,
        newsp: u64,
        ptid: u64,
        ctid: u64,
        tls: u64,
        pending: Option<Pending>,
    ) -> SysResult {
        use clone_flags as cf;
        if let Some(Pending { wait: Wait::Vfork { child }, .. }) = pending {
            return if self.procs.get(&child).is_some_and(|c| c.vfork_parent == Some(tid)) {
                Ok(Ret::Block(pending.expect("matched")))
            } else {
                Ok(Ret::Val(i64::from(child)))
            };
        }
        if flags & !cf::SUPPORTED != 0
            || (flags & cf::THREAD != 0 && flags & (cf::VM | cf::SIGHAND) != (cf::VM | cf::SIGHAND))
            || (flags & cf::SIGHAND != 0 && flags & cf::VM == 0)
        {
            return Err(EINVAL);
        }
        if flags & cf::SETTLS != 0 && tls >= crate::elf::USER_TOP {
            return Err(EPERM);
        }
        let pid = self.pid_of(tid)?;
        // fork: copy the address space first (a job; the parent's space is
        // checked out meanwhile). Nothing below runs before it is done.
        let forked = if flags & (cf::THREAD | cf::VM) == 0 {
            let parent = self.procs.get(&pid).ok_or(ESRCH)?;
            let parent_mm = parent.mm;
            // The W^X opt-in (PUI-42) survives only into a child that
            // receives the capability (its parent's child scope keeps kind 15).
            let wx = parent.child_limits().get(crate::caps::kind::WX_COMPAT).contains(cherub_cap::Rights::EXECUTE)
                && self.may_wx(host, pid);
            Some(self.fork_job(parent_mm, wx)?)
        } else {
            None
        };
        let mut c = ctx.clone();
        c.set_return(0);
        // New threads and processes start without Syscall User Dispatch.
        c.set_syscall_dispatch(None);
        if newsp != 0 {
            c.regs.rsp = newsp;
        }
        if flags & cf::SETTLS != 0 {
            c.set_fs_base(tls);
        }
        let new = self.alloc_id();
        let clear_tid = if flags & cf::CHILD_CLEARTID != 0 { ctid } else { 0 };
        let mut new_thread = Thread::new(pid, clear_tid);
        new_thread.sig = self.threads.get(&tid).ok_or(ESRCH)?.sig.inherited();
        if flags & cf::VM != 0 && flags & cf::VFORK == 0 {
            // A thread sharing the address space gets no alternate stack.
            new_thread.sig.alt = Default::default();
        }

        if flags & cf::THREAD != 0 {
            if flags & cf::PARENT_SETTID != 0 {
                self.mm(tid)?.write_u32(ptid, new as u32)?;
            }
            if flags & cf::CHILD_SETTID != 0 {
                self.mm(tid)?.write_u32(ctid, new as u32)?;
            }
            let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
            p.threads.insert(new);
            let (agent, name) = (p.agent, p.comm.clone());
            self.threads.insert(new, new_thread);
            self.effects.spawn.push(crate::linux::NewThread { tid: new, pid, agent, name, ctx: c });
            self.stats.threads += 1;
            return Ok(Ret::Val(i64::from(new)));
        }

        // A new process: shared memory (vfork / CLONE_VM) or a copy (fork).
        let parent = &self.procs[&pid];
        let (comm, rights, parent_mm) = (parent.comm.clone(), parent.rights, parent.mm);
        // A child holds at most its parent's rights, masked by the parent's
        // child scope (`PR_AETHERION_CAPS`).
        let (limits, scope) = (parent.child_limits(), parent.scope);
        let narrowed = parent.narrowed || scope != crate::caps::Scope::initial();
        let crate::linux::NewAgent {
            agent,
            to: to_agent,
            vol,
            gpu,
            ntsync,
            blk,
            attest,
            input,
            power,
            net,
            netpolicy,
            app,
            logs,
            inet,
            klog,
            data,
            wx,
            intents,
            rights,
        } = match self.new_agent(host, &comm, rights, &limits) {
            Ok(a) => a,
            Err(e) => {
                if let Some(m) = forked {
                    self.deferred.release.push(m);
                }
                return Err(e);
            }
        };
        let sealed = self.mms.get(&parent_mm).and_then(|m| m.sealed);
        let mm = match forked {
            Some(m) => {
                // A copy of sealed memory stays sealed.
                let id = self.install_mm(m);
                self.mms.get_mut(&id).expect("installed").sealed = sealed;
                id
            }
            None => {
                self.mms.get_mut(&parent_mm).ok_or(EFAULT)?.users += 1;
                parent_mm
            }
        };
        let parent = &self.procs[&pid];
        let fds = parent.fds.clone();
        for f in fds.values() {
            if let Some(of) = self.files.get_mut(&f.file) {
                of.refs += 1;
            }
        }
        let parent = &self.procs[&pid];
        let ppid = if flags & cf::PARENT != 0 { parent.ppid } else { pid };
        let child = Proc {
            frozen: false,
            ppid,
            mm,
            fds,
            cwd: parent.cwd.clone(),
            exe: parent.exe.clone(),
            cmdline: parent.cmdline.clone(),
            comm: comm.clone(),
            threads: BTreeSet::from([new]),
            children: BTreeSet::new(),
            waiters: BTreeSet::new(),
            agent,
            to_agent,
            vol,
            gpu,
            ntsync,
            blk,
            attest,
            input,
            power,
            net,
            netpolicy,
            app,
            logs,
            inet,
            klog,
            data,
            wx,
            intents,
            scope,
            scopes: Vec::new(),
            layers: parent.layers,
            narrowed,
            exe_digest: parent.exe_digest,
            session: None,
            actions: parent.actions.clone(),
            sigq: Default::default(),
            rights,
            exiting: None,
            zombie: None,
            vfork_parent: (flags & cf::VFORK != 0).then_some(tid),
            autoreap: ppid == 0,
            start_ns: host.now_ns(),
            cpu_exited: crate::linux::CpuTime::default(),
            cpu_children: crate::linux::CpuTime::default(),
            umask: parent.umask,
            sid: parent.sid,
            pgid: parent.pgid,
            ctty: parent.ctty,
            execed: false,
            mdwe: crate::syscalls::mdwe::inherited(parent.mdwe),
            no_new_privs: parent.no_new_privs,
            membarrier: parent.membarrier,
            // Windows has no fork: handles and imports are not inherited.
            win32: None,
        };
        // A restricted parent's child holds the same directory scopes (at
        // most its child scope's volume rights): Landlock is inherited.
        let scoped: Vec<crate::landlock::Entry> = self.procs[&pid]
            .scopes
            .iter()
            .map(|s| {
                let data = self.cfg.data.is_some() && crate::jobs::data_rel(&s.path).is_some();
                let k = if data { crate::caps::kind::DATA_VOLUME } else { crate::caps::kind::VOLUME };
                crate::landlock::Entry { path: s.path.clone(), obj: s.obj, rights: s.rights & limits.get(k) }
            })
            .collect();
        self.procs.insert(new, child);
        if !scoped.is_empty() {
            // Fails closed: no volume capability at all.
            let _ = self.set_scopes(host, new, &scoped);
        }
        if let Some(pp) = self.procs.get_mut(&ppid) {
            pp.children.insert(new);
        }
        self.threads.insert(new, Thread { pid: new, ..new_thread });
        if flags & cf::PARENT_SETTID != 0 {
            let _ = self.mm(tid).and_then(|m| m.write_u32(ptid, new as u32));
        }
        if flags & cf::CHILD_SETTID != 0 {
            let _ = self.mm(new).and_then(|m| m.write_u32(ctid, new as u32));
        }
        self.effects.spawn.push(crate::linux::NewThread { tid: new, pid: new, agent, name: comm, ctx: c });
        self.stats.processes += 1;
        self.stats.threads += 1;
        if flags & cf::VFORK != 0 {
            return Ok(Ret::Block(Pending { nr: n, deadline: None, wait: Wait::Vfork { child: new } }));
        }
        Ok(Ret::Val(i64::from(new)))
    }

    fn execve<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        ctx: &mut UserContext,
        path: u64,
        argv: u64,
        envp: u64,
    ) -> SysResult {
        let pid = self.pid_of(tid)?;
        let path = self.user_str(tid, path)?;
        let argv = self.string_array(tid, argv)?;
        let envp = self.string_array(tid, envp)?;
        let mut abs = self.path_at(pid, AT_FDCWD, &path, true)?;
        if let Route::Proc(rest) = vfs::route(&abs)? {
            abs = procfs::readlink(self, pid, &rest).map_err(|_| EACCES)?;
        }
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let scoped = !p.scopes.is_empty();
        let job = LoadJob {
            auth: (!scoped).then_some((p.agent, p.vol, p.data)),
            scopes: scoped.then(|| (p.agent, p.scopes.iter().map(|s| s.cap).collect())),
            agent: self.cfg.agent,
            vol: self.cfg.vol,
            data: self.cfg.data,
            path: abs,
            argv,
            envp,
            prefill: self.prefill,
        };
        let loaded = self.load_job(job)?;
        // Point of no return: the old image goes, other threads die.
        self.kill_threads(pid, Some(tid));
        self.win32_drop(host, pid);
        self.stats.prefilled_pages += loaded.mm.prefilled;
        let new_mm = self.install_mm(loaded.mm);
        let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
        let old_mm = core::mem::replace(&mut p.mm, new_mm);
        p.exe = loaded.exe;
        p.exe_digest = loaded.digest;
        p.execed = true;
        p.mdwe = mdwe::inherited(p.mdwe);
        // `no_new_privs` stays: a new image never clears it.
        p.membarrier = 0;
        // A new program leaves the enclave (the session was the old image's).
        let ended = p.session.take();
        p.comm = comm_of(&p.exe);
        p.cmdline = loaded.cmdline;
        p.actions.reset_for_exec();
        let vfork_parent = p.vfork_parent.take();
        let cloexec: Vec<i32> = p.fds.iter().filter(|(_, f)| f.cloexec).map(|(&fd, _)| fd).collect();
        self.put_mm(old_mm);
        if let Some(session) = ended {
            self.deferred.close.push(crate::jobs::Close::Unseal { session });
        }
        for fd in cloexec {
            let _ = self.close_fd(host, pid, fd);
        }
        if let Some(t) = self.threads.get_mut(&tid) {
            t.clear_tid = 0;
            t.sig.alt = Default::default();
        }
        if let Some(parent) = vfork_parent {
            self.wake_tid(parent);
        }
        *ctx = loaded.ctx;
        self.stats.execs += 1;
        Ok(Ret::Exec)
    }

    /// The caller's children a wait selects; `ECHILD` when there is none.
    fn wait_children(&self, pid: Id, sel: WaitFor) -> Result<Vec<Id>, Errno> {
        let me = self.procs.get(&pid).ok_or(ESRCH)?;
        let matching: Vec<Id> = me
            .children
            .iter()
            .copied()
            .filter(|&c| match sel {
                WaitFor::Any => true,
                WaitFor::Pid(p) => c == p,
                WaitFor::Group(g) => self.procs.get(&c).is_some_and(|p| p.pgid == g),
            })
            .collect();
        if matching.is_empty() {
            return Err(ECHILD);
        }
        Ok(matching)
    }

    /// A zombie among `children`, if any: its pid, exit status and final
    /// CPU time (its threads have all exited).
    fn wait_zombie(&self, children: &[Id]) -> Option<(Id, ExitStatus, crate::linux::CpuTime)> {
        children.iter().find_map(|c| {
            let p = self.procs.get(c)?;
            Some((*c, p.zombie?, p.cpu_exited.plus(p.cpu_children)))
        })
    }

    /// Reap zombie `child` of `pid`: its time moves to the parent's
    /// children total.
    fn reap_child(&mut self, pid: Id, child: Id, time: crate::linux::CpuTime) {
        self.procs.remove(&child);
        if let Some(me) = self.procs.get_mut(&pid) {
            me.children.remove(&child);
            me.cpu_children = me.cpu_children.plus(time);
        }
    }

    /// Write a `waitid` `siginfo_t`'s fields; the whole 128-byte
    /// structure must be writable (`EFAULT`), as Linux checks it, before
    /// any is written.
    fn put_waitid_info(&mut self, tid: Id, infop: u64, (a, b): ([u8; 12], [u8; 12])) -> Result<(), Errno> {
        let mut whole = [0u8; 128];
        self.mm(tid)?.copy_in(infop, &mut whole)?;
        whole[..12].copy_from_slice(&a);
        whole[16..28].copy_from_slice(&b);
        self.put(tid, infop, &whole)
    }

    fn wait4(&mut self, tid: Id, pid: Id, which: i32, status: u64, options: u32, rusage: u64) -> SysResult {
        const WNOHANG: u32 = 1;
        // which > 0: that child; -1: any; 0: any in the caller's process
        // group; < -1: any in group -which.
        let sel = match which {
            -1 => WaitFor::Any,
            0 => WaitFor::Group(self.procs.get(&pid).ok_or(ESRCH)?.pgid),
            i32::MIN..=-2 => WaitFor::Group(which.saturating_neg()),
            _ => WaitFor::Pid(which),
        };
        let matching = self.wait_children(pid, sel)?;
        if let Some((c, st, time)) = self.wait_zombie(&matching) {
            if status != 0 {
                self.put(tid, status, &st.wstatus().to_le_bytes())?;
            }
            if rusage != 0 {
                self.put(tid, rusage, &rusage_bytes(time))?;
            }
            self.reap_child(pid, c, time);
            return Ok(Ret::Val(i64::from(c)));
        }
        if options & WNOHANG != 0 {
            return Ok(Ret::Val(0));
        }
        self.procs.get_mut(&pid).ok_or(ESRCH)?.waiters.insert(tid);
        Ok(io_block(nr::WAIT4))
    }

    /// `waitid(idtype, id, infop, options, rusage)` as Linux answers it:
    /// `P_ALL`, `P_PID` (id > 0), `P_PGID` (id 0 = the caller's group);
    /// `WEXITED` reports exited and killed children (`CLD_EXITED` /
    /// `CLD_KILLED` in a `SIGCHLD` `siginfo_t`), `WNOWAIT` leaves them to be
    /// waited for again, `WNOHANG` answers 0 with a zeroed `siginfo_t`.
    /// There is no job control, so `WSTOPPED` / `WCONTINUED` are accepted
    /// and never match; `__WALL` / `__WCLONE` / `__WNOTHREAD` are accepted
    /// (every child is a process here). No pidfds: `P_PIDFD` is `EBADF`.
    #[allow(clippy::too_many_arguments)]
    fn waitid(&mut self, tid: Id, pid: Id, idtype: u64, id: i32, infop: u64, options: u64, rusage: u64) -> SysResult {
        const WNOHANG: u64 = 1;
        const WSTOPPED: u64 = 2;
        const WEXITED: u64 = 4;
        const WCONTINUED: u64 = 8;
        const WNOWAIT: u64 = 0x0100_0000;
        const WNOTHREAD: u64 = 0x2000_0000;
        const WALL: u64 = 0x4000_0000;
        const WCLONE: u64 = 0x8000_0000;
        let known = WNOHANG | WSTOPPED | WEXITED | WCONTINUED | WNOWAIT | WNOTHREAD | WALL | WCLONE;
        if options & !known != 0 || options & (WEXITED | WSTOPPED | WCONTINUED) == 0 {
            return Err(EINVAL);
        }
        let sel = match idtype {
            P_ALL => WaitFor::Any,
            P_PID if id > 0 => WaitFor::Pid(id),
            P_PGID if id > 0 => WaitFor::Group(id),
            P_PGID if id == 0 => WaitFor::Group(self.procs.get(&pid).ok_or(ESRCH)?.pgid),
            P_PIDFD => return Err(EBADF),
            _ => return Err(EINVAL),
        };
        let matching = self.wait_children(pid, sel)?;
        let found = if options & WEXITED != 0 { self.wait_zombie(&matching) } else { None };
        if let Some((c, st, time)) = found {
            if infop != 0 {
                let (code, status) = match st {
                    ExitStatus::Code(c) => (crate::asig::CLD_EXITED, c & 0xff),
                    ExitStatus::Signal(s) => (crate::asig::CLD_KILLED, s),
                };
                self.put_waitid_info(tid, infop, waitid_info(crate::asig::SIGCHLD, code, c, status))?;
            }
            if rusage != 0 {
                self.put(tid, rusage, &rusage_bytes(time))?;
            }
            if options & WNOWAIT == 0 {
                self.reap_child(pid, c, time);
            }
            return Ok(Ret::Val(0));
        }
        if options & WNOHANG != 0 {
            // Linux zeroes the fields it would have filled.
            if infop != 0 {
                self.put_waitid_info(tid, infop, waitid_info(0, 0, 0, 0))?;
            }
            return Ok(Ret::Val(0));
        }
        self.procs.get_mut(&pid).ok_or(ESRCH)?.waiters.insert(tid);
        Ok(io_block(nr::WAITID))
    }

    fn futex<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        n: u64,
        a: [u64; 6],
        pending: Option<Pending>,
    ) -> SysResult {
        use futex_op as f;
        let (uaddr, op, val) = (a[0], a[1], a[2] as u32);
        let cmd = op & !(f::PRIVATE | f::CLOCK_REALTIME);
        if uaddr % 4 != 0 {
            return Err(EINVAL);
        }
        let mm = self.mm_id(tid)?;
        let private = op & f::PRIVATE != 0;
        match cmd {
            f::WAIT | f::WAIT_BITSET => {
                if let Some(p @ Pending { wait: Wait::Futex { key }, .. }) = pending {
                    let t = self.threads.get_mut(&tid).ok_or(ESRCH)?;
                    if core::mem::take(&mut t.futex_woken) {
                        return Ok(Ret::Val(0));
                    }
                    if p.deadline.is_some_and(|d| host.now_ns() >= d) {
                        self.futexes.leave(key, tid);
                        return Err(ETIMEDOUT);
                    }
                    return Ok(Ret::Block(p));
                }
                let bitset = if cmd == f::WAIT_BITSET { a[5] as u32 } else { u32::MAX };
                if bitset == 0 {
                    return Err(EINVAL);
                }
                if self.mm(tid)?.read_u32(uaddr)? != val {
                    return Err(EAGAIN);
                }
                let deadline = if a[3] == 0 {
                    None
                } else {
                    let t = self.read_ts(tid, a[3])?;
                    Some(if cmd == f::WAIT {
                        host.now_ns().saturating_add(t)
                    } else if op & f::CLOCK_REALTIME != 0 {
                        t.saturating_sub(host.realtime_ns().saturating_sub(host.now_ns()))
                    } else {
                        t
                    })
                };
                if deadline.is_some_and(|d| host.now_ns() >= d) {
                    return Err(ETIMEDOUT);
                }
                if let Some(t) = self.threads.get_mut(&tid) {
                    t.futex_woken = false;
                }
                let key = self.futex_key(tid, mm, uaddr, private)?;
                if crate::futex::is_shared(key) {
                    self.stats.shared_futex_waits += 1;
                }
                self.futexes.enqueue(key, tid, bitset);
                Ok(Ret::Block(Pending { nr: n, deadline, wait: Wait::Futex { key } }))
            }
            f::WAKE | f::WAKE_BITSET => {
                let mask = if cmd == f::WAKE_BITSET { a[5] as u32 } else { u32::MAX };
                if mask == 0 {
                    return Err(EINVAL);
                }
                let key = self.futex_key(tid, mm, uaddr, private)?;
                Ok(Ret::Val(self.futex_wake(key, u64::from(val), mask) as i64))
            }
            f::REQUEUE | f::CMP_REQUEUE => {
                if cmd == f::CMP_REQUEUE && self.mm(tid)?.read_u32(uaddr)? != a[5] as u32 {
                    return Err(EAGAIN);
                }
                if a[4] % 4 != 0 {
                    return Err(EINVAL);
                }
                let (from, to) = (self.futex_key(tid, mm, uaddr, private)?, self.futex_key(tid, mm, a[4], private)?);
                let woken = self.futex_wake(from, u64::from(val), u32::MAX);
                let moved = self.futexes.requeue(from, to, a[3]);
                for w in &moved {
                    if let Some(Pending { wait: Wait::Futex { key }, .. }) =
                        self.threads.get_mut(w).and_then(|t| t.pending.as_mut())
                    {
                        *key = to;
                    }
                }
                Ok(Ret::Val((woken + moved.len() as u64) as i64))
            }
            f::WAKE_OP => {
                // futex(uaddr, FUTEX_WAKE_OP, nr_wake, nr_wake2, uaddr2, op):
                // one atomic update of *uaddr2, then wake uaddr's waiters and,
                // if the old value passes the comparison, uaddr2's.
                let (uaddr2, nr_wake2) = (a[4], u64::from(a[3] as u32));
                if uaddr2 % 4 != 0 {
                    return Err(EINVAL);
                }
                let wop = WakeOp::decode(a[5] as u32)?;
                let old = self.mm(tid)?.atomic_u32(uaddr2, wop.rmw())?;
                let (k1, k2) = (self.futex_key(tid, mm, uaddr, private)?, self.futex_key(tid, mm, uaddr2, private)?);
                let mut woken = self.futex_wake(k1, u64::from(val), u32::MAX);
                if wop.holds(old) {
                    woken += self.futex_wake(k2, nr_wake2, u32::MAX);
                }
                Ok(Ret::Val(woken as i64))
            }
            _ => Err(ENOSYS),
        }
    }

    /// The queue key of the futex word at `addr` of `tid`'s address space
    /// `mm` ([`crate::futex::key`]).
    fn futex_key(&mut self, tid: Id, mm: u64, addr: u64, private: bool) -> Result<crate::futex::Key, Errno> {
        Ok(crate::futex::key(self.mm(tid)?, mm, addr, private))
    }

    #[allow(clippy::too_many_arguments)]
    fn poll<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        n: u64,
        fds: u64,
        nfds: usize,
        timeout: Option<u64>,
        pending: Option<Pending>,
    ) -> SysResult {
        if nfds > 1024 {
            return Err(EINVAL);
        }
        let pid = self.pid_of(tid)?;
        let mut b = alloc::vec![0u8; nfds * 8];
        self.mm(tid)?.copy_in(fds, &mut b)?;
        let mut ready = 0;
        let mut files = Vec::new();
        for e in b.as_chunks_mut::<8>().0 {
            let fd = i32::from_le_bytes(e[..4].try_into().expect("4"));
            let mut events = u32::from(u16::from_le_bytes([e[4], e[5]]));
            if events & 0x40 != 0 {
                events |= ev::IN; // POLLRDNORM
            }
            if events & 0x100 != 0 {
                events |= ev::OUT; // POLLWRNORM
            }
            let r = if fd < 0 {
                0
            } else {
                match self.fd(pid, fd) {
                    Ok(f) => {
                        files.push(f);
                        let raw = self.readiness(f);
                        let mut r = raw & (events | ev::ERR | ev::HUP | ev::NVAL);
                        if r & ev::IN != 0 && events & 0x40 != 0 {
                            r |= 0x40;
                        }
                        if r & ev::OUT != 0 && events & 0x100 != 0 {
                            r |= 0x100;
                        }
                        r
                    }
                    Err(_) => ev::NVAL,
                }
            };
            e[6..8].copy_from_slice(&(r as u16).to_le_bytes());
            if r != 0 {
                ready += 1;
            }
        }
        let deadline = pending.and_then(|p| p.deadline).or_else(|| timeout.map(|t| host.now_ns().saturating_add(t)));
        if ready > 0 || timeout == Some(0) || deadline.is_some_and(|d| host.now_ns() >= d) {
            self.mm(tid)?.copy_out(fds, &b)?;
            return Ok(Ret::Val(ready));
        }
        self.wait_on(tid, &files);
        Ok(Ret::Block(Pending { nr: n, deadline: self.wake_at(deadline, &files), wait: Wait::Other }))
    }

    /// A blocked poller's wake-up time: its own deadline, or earlier if a
    /// timed event it watches becomes ready first. The pending deadline is
    /// kept as the caller's (a timed event re-checks on wake-up).
    pub(crate) fn wake_at(&self, deadline: Option<u64>, files: &[u64]) -> Option<u64> {
        match (deadline, self.timed_deadline(files)) {
            (Some(d), Some(t)) => Some(d.min(t)),
            (d, t) => d.or(t),
        }
    }

    /// `rename` / `renameat` / `renameat2` (`RENAME_NOREPLACE`,
    /// `RENAME_EXCHANGE`): on the volume with the process's authority, then
    /// every open description and working directory below the old path
    /// follows. Bound socket names move in the personality's namespace.
    fn rename_path<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        from: &str,
        to: &str,
        flags: u32,
    ) -> Result<(), Errno> {
        const NOREPLACE: u32 = 1;
        const EXCHANGE: u32 = 2;
        if flags & !(NOREPLACE | EXCHANGE) != 0 || flags == NOREPLACE | EXCHANGE {
            return Err(EINVAL);
        }
        if vfs::route(from)? != Route::Volume || vfs::route(to)? != Route::Volume {
            return Err(EXDEV);
        }
        if self.unix.names.contains_key(from.as_bytes()) {
            if flags & EXCHANGE != 0 {
                return Err(EINVAL);
            }
            if flags & NOREPLACE != 0 && self.unix.names.contains_key(to.as_bytes()) {
                return Err(EEXIST);
            }
            self.authorize(host, pid, cherub_cap::Rights::WRITE, Some((from, true)))?;
            self.authorize(host, pid, cherub_cap::Rights::WRITE, Some((to, true)))?;
            if let Some(sock) = self.unix.names.remove(from.as_bytes()) {
                self.unix.names.insert(to.as_bytes().to_vec(), sock);
                self.unix.rename_sock(sock, to.as_bytes());
            }
            return Ok(());
        }
        // Across the root and `/data` volumes, `EXDEV`; a restricted
        // process also renames within one directory scope (Landlock without
        // `REFER`): across two, `EXDEV`.
        if self.on_data(from) != self.on_data(to) {
            return Err(EXDEV);
        }
        let (agent, vol) = self.vol_cap(pid, cherub_cap::Rights::WRITE, from, true)?;
        if self.vol_cap(pid, cherub_cap::Rights::WRITE, to, true)?.1 != vol {
            return Err(EXDEV);
        }
        let commit = (self.cfg.agent, self.own_vol(from).ok_or(EROFS)?);
        // A file renamed over keeps what processes mapped of it.
        let doomed = if flags & EXCHANGE == 0 { self.before_removal(agent, vol, to)? } else { None };
        self.fs(FsJob::Rename {
            agent,
            vol,
            from: from.into(),
            to: to.into(),
            noreplace: flags & NOREPLACE != 0,
            exchange: flags & EXCHANGE != 0,
            commit,
        })?;
        // After the last job: mappings of a replaced file let go of it,
        // paths follow the move.
        self.after_removal(doomed);
        let moved = |p: &str, a: &str, b: &str| -> Option<String> {
            if p == a {
                Some(b.into())
            } else {
                p.strip_prefix(a).filter(|r| r.starts_with('/') || a == "/").map(|r| alloc::format!("{b}{r}"))
            }
        };
        let swap = flags & EXCHANGE != 0;
        let fix = |p: &str| moved(p, from, to).or_else(|| if swap { moved(p, to, from) } else { None });
        for f in self.files.values_mut() {
            if let Obj::Vol { path, .. } = &mut f.obj
                && let Some(n) = fix(path)
            {
                *path = n;
            }
        }
        for p in self.procs.values_mut() {
            if let Some(n) = fix(&p.cwd) {
                p.cwd = n;
            }
        }
        Ok(())
    }
}

/// `AT_SYMLINK_NOFOLLOW`.
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
/// `AT_EMPTY_PATH`.
const AT_EMPTY_PATH: u64 = 0x1000;

/// `chown` family: ownership is single-user. Changing the owner or group to
/// 0 (root) or leaving it (-1) succeeds and changes nothing; any other id is
/// `EPERM` (there is no one else to give a file to).
fn chown_ids(uid: u64, gid: u64) -> Result<(), Errno> {
    let ok = |id: u64| id as u32 == 0 || id as u32 == u32::MAX;
    if ok(uid) && ok(gid) { Ok(()) } else { Err(EPERM) }
}

impl<S: crate::mm::UserSpace> Linux<S> {
    /// The absolute path a `*at` call names: an empty `path` is `ENOENT`
    /// unless `AT_EMPTY_PATH` is set, when it names `dirfd` itself (here the
    /// working directory: the caller handles real descriptors).
    fn empty_or_abs(&mut self, pid: Id, dirfd: i32, path: &str, flags: u64) -> Result<String, Errno> {
        if path.is_empty() {
            if flags & AT_EMPTY_PATH == 0 {
                return Err(ENOENT);
            }
            return self.base_dir(pid, dirfd);
        }
        self.path_at(pid, dirfd, path, flags & AT_SYMLINK_NOFOLLOW == 0)
    }
}
