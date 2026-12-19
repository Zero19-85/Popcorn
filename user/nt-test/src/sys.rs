//! Everything `unsafe` in nt-test, behind safe wrappers.
//!
//! This is the documented exception to "user programs are safe Rust"
//! (CLAUDE.md): Wine/Proton-style primitives need a `syscall` instruction at
//! an address of our choosing (outside / inside the Syscall User Dispatch
//! exclusion range), an `rt_sigreturn` restorer, a SIGSYS handler that edits
//! the interrupted context, GS-relative loads and shared ring mappings (and,
//! for the `shared` test, `MAP_SHARED` mappings of files and memfds; for
//! `shfutex`, futexes in such mappings and in anonymous shared memory), and
//! for the `faults` test, loads, stores, `ud2` and `int3` that fault on
//! purpose with a SIGSEGV/SIGBUS/SIGILL/SIGTRAP/SIGFPE handler that moves
//! the interrupted RIP past them.
//! `cargo xtask check-unsafe` checks that no other file of this crate uses
//! `unsafe`, `asm!`/`global_asm!` or `allow(unsafe_code)`, and that every
//! line here naming `unsafe` follows a `// SAFETY:` comment.
//!
//! The wrappers are sound for any arguments: buffers are Rust slices whose
//! length covers what the kernel may write (checked against the ioctl
//! size), only requests without kernel-written embedded pointers pass the
//! generic ioctl wrapper, mappings are owned and unmapped on drop, and the
//! "Windows" syscall stub only accepts `getpid` or numbers no Linux system
//! call uses.

#![allow(unsafe_code)]

use std::arch::{asm, global_asm};
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// An errno value.
pub type Errno = i32;

pub const EINVAL: Errno = 22;

mod nr {
    pub const POLL: u64 = 7;
    pub const IOCTL: u64 = 16;
    pub const MMAP: u64 = 9;
    pub const MPROTECT: u64 = 10;
    pub const MUNMAP: u64 = 11;
    pub const RT_SIGACTION: u64 = 13;
    pub const EXIT_GROUP: u64 = 231;
    pub const GETPID: u64 = 39;
    pub const PRCTL: u64 = 157;
    pub const ARCH_PRCTL: u64 = 158;
    pub const CLOCK_GETTIME: u64 = 228;
    pub const MEMFD_CREATE: u64 = 319;
    pub const FORK: u64 = 57;
    pub const WAIT4: u64 = 61;
    pub const FUTEX: u64 = 202;
    pub const SENDMSG: u64 = 46;
    pub const RECVMSG: u64 = 47;
    pub const STATFS: u64 = 137;
    pub const FSTATFS: u64 = 138;
}

/// One raw system call. Private: every caller in this module passes only
/// pointers to live buffers large enough for what the call may write.
fn raw(n: u64, a: [u64; 6]) -> i64 {
    let r: i64;
    // SAFETY: `syscall` clobbers rcx/r11 (declared) and memory only through
    // the pointer arguments, which the callers below derive from live Rust
    // buffers of sufficient size (or which the kernel only reads).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") n as i64 => r,
            in("rdi") a[0], in("rsi") a[1], in("rdx") a[2],
            in("r10") a[3], in("r8") a[4], in("r9") a[5],
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
    }
    r
}

fn ret(r: i64) -> Result<u64, Errno> {
    if (-4095..0).contains(&r) { Err(-r as Errno) } else { Ok(r as u64) }
}

/// `ioctl` request size field.
fn ioc_size(req: u32) -> usize {
    ((req >> 16) & 0x3fff) as usize
}

const fn ioc(dir: u32, ty: u8, n: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | ((ty as u32) << 8) | n
}

/// Requests the generic wrapper accepts: their structures embed no pointer
/// the kernel writes through (the ntsync wait's object array is only read).
const STRUCT_IOCTLS: &[u32] = &[
    // ntsync
    ioc(1, b'N', 0x80, 8),
    ioc(3, b'N', 0x81, 4),
    ioc(3, b'N', 0x82, 40),
    ioc(3, b'N', 0x83, 40),
    ioc(1, b'N', 0x84, 8),
    ioc(3, b'N', 0x85, 8),
    ioc(1, b'N', 0x86, 4),
    ioc(1, b'N', 0x87, 8),
    ioc(2, b'N', 0x88, 4),
    ioc(2, b'N', 0x89, 4),
    ioc(2, b'N', 0x8a, 4),
    ioc(2, b'N', 0x8b, 8),
    ioc(2, b'N', 0x8c, 8),
    ioc(2, b'N', 0x8d, 8),
    // /dev/aetherion-net: STATUS, OPEN, lane INFO, lane ENTER (no argument),
    // NIC_INFO, POLICY_ADD, POLICY_DEL, lane SET_IPV4 (POLICY_LIST embeds an
    // output pointer: not here)
    ioc(2, b'N', 0x01, 24),
    ioc(1, b'N', 0x02, 64),
    ioc(2, b'N', 0x03, 48),
    ioc(0, b'N', 0x04, 0),
    ioc(3, b'N', 0x05, 48),
    ioc(3, b'N', 0x06, 96),
    ioc(1, b'N', 0x07, 8),
    ioc(1, b'N', 0x09, 16),
    // directory snapshots: CREATE, ROLLBACK, DROP (LIST embeds an output
    // pointer: `snap_list`)
    ioc(2, b'P', 0x10, 40),
    ioc(1, b'P', 0x11, 8),
    ioc(1, b'P', 0x13, 8),
    // lanes
    ioc(3, b'P', 0x01, 56),
    ioc(3, b'd', 0x40, 56),
    // DRM: SETCRTC (reads its connector array), RMFB, CREATE/MAP/DESTROY_DUMB, ADDFB
    ioc(3, b'd', 0xa2, 104),
    ioc(3, b'd', 0xaf, 4),
    ioc(3, b'd', 0xb2, 32),
    ioc(3, b'd', 0xb3, 16),
    ioc(3, b'd', 0xb4, 4),
    ioc(3, b'd', 0xae, 28),
    // ptys: TIOCGPTN (writes an int), TIOCSPTLCK (reads one)
    ioc(2, b'T', 0x30, 4),
    ioc(1, b'T', 0x31, 4),
];

/// `TIOCSWINSZ` (an old-style number without a size): the kernel only
/// reads its 8-byte `struct winsize`.
pub fn set_winsize(fd: &impl AsRawFd, rows: u16, cols: u16) -> Result<u64, Errno> {
    let ws = [rows, cols, 0, 0];
    ret(raw(nr::IOCTL, [fd.as_raw_fd() as u64, 0x5414, ws.as_ptr() as u64, 0, 0, 0]))
}

/// `ioctl(fd, req, buf)` for the requests in [`STRUCT_IOCTLS`]; `buf` must
/// hold the request's structure.
pub fn ioctl(fd: &impl AsRawFd, req: u32, buf: &mut [u8]) -> Result<u64, Errno> {
    if !STRUCT_IOCTLS.contains(&req) || ioc_size(req) > buf.len() {
        return Err(EINVAL);
    }
    ret(raw(nr::IOCTL, [fd.as_raw_fd() as u64, u64::from(req), buf.as_mut_ptr() as u64, 0, 0, 0]))
}

/// `EVIOCGRAB` (`_IOW('E', 0x90, int)`) on an evdev node: `arg` is the
/// value (grab or release), not a pointer.
pub fn evdev_grab(fd: &impl AsRawFd, on: bool) -> Result<u64, Errno> {
    ret(raw(nr::IOCTL, [fd.as_raw_fd() as u64, u64::from(ioc(1, b'E', 0x90, 4)), u64::from(on), 0, 0, 0]))
}

/// `TIOCSPGRP`: make process group `pgrp` the foreground group of the
/// terminal `fd` (the kernel reads the `pid_t` it points to).
pub fn set_foreground(fd: &impl AsRawFd, pgrp: i32) -> Result<u64, Errno> {
    let id = pgrp.to_le_bytes();
    ret(raw(nr::IOCTL, [fd.as_raw_fd() as u64, 0x5410, id.as_ptr() as u64, 0, 0, 0]))
}

/// Whether `fd` is readable right now (`poll` with a zero timeout; the
/// kernel writes `revents` into the local `struct pollfd`).
pub fn readable_now(fd: &impl AsRawFd) -> Result<bool, Errno> {
    let mut p = [0u8; 8];
    p[..4].copy_from_slice(&fd.as_raw_fd().to_le_bytes());
    p[4..6].copy_from_slice(&1i16.to_le_bytes()); // POLLIN
    let n = ret(raw(nr::POLL, [p.as_mut_ptr() as u64, 1, 0, 0, 0, 0]))?;
    Ok(n > 0 && i16::from_le_bytes([p[6], p[7]]) & 1 != 0)
}

/// Lane `ENTER` (`_IO('P', 2)`): `arg` is a count, not a pointer.
pub fn lane_enter(fd: &impl AsRawFd, max: u32) -> Result<u64, Errno> {
    ret(raw(nr::IOCTL, [fd.as_raw_fd() as u64, u64::from(ioc(0, b'P', 0x02, 0)), u64::from(max), 0, 0, 0]))
}

/// `DRM_IOCTL_MODE_GETRESOURCES` twice: (crtcs, connectors).
pub fn drm_resources(fd: &impl AsRawFd) -> Result<(Vec<u32>, Vec<u32>), Errno> {
    let req = ioc(3, b'd', 0xa0, 64);
    let mut q = [0u8; 64];
    ret(raw(nr::IOCTL, [fd.as_raw_fd() as u64, u64::from(req), q.as_mut_ptr() as u64, 0, 0, 0]))?;
    let n = |o: usize| u32::from_le_bytes(q[o..o + 4].try_into().unwrap()).min(64) as usize;
    let (mut fbs, mut crtcs, mut conns, mut encs) =
        (vec![0u32; n(32)], vec![0u32; n(36)], vec![0u32; n(40)], vec![0u32; n(44)]);
    let mut q2 = [0u8; 64];
    for (i, v) in [&mut fbs, &mut crtcs, &mut conns, &mut encs].into_iter().enumerate() {
        q2[8 * i..8 * i + 8].copy_from_slice(&(v.as_mut_ptr() as u64).to_le_bytes());
        q2[32 + 4 * i..36 + 4 * i].copy_from_slice(&(v.len() as u32).to_le_bytes());
    }
    // The kernel writes at most the counts given (each array's length).
    ret(raw(nr::IOCTL, [fd.as_raw_fd() as u64, u64::from(req), q2.as_mut_ptr() as u64, 0, 0, 0]))?;
    Ok((crtcs, conns))
}

/// `DRM_IOCTL_MODE_GETCONNECTOR` twice: (connected, modes as raw
/// `drm_mode_modeinfo`s).
pub fn drm_connector(fd: &impl AsRawFd, id: u32) -> Result<(bool, Vec<[u8; 68]>), Errno> {
    let req = ioc(3, b'd', 0xa7, 80);
    let mut q = [0u8; 80];
    q[48..52].copy_from_slice(&id.to_le_bytes());
    ret(raw(nr::IOCTL, [fd.as_raw_fd() as u64, u64::from(req), q.as_mut_ptr() as u64, 0, 0, 0]))?;
    let count = u32::from_le_bytes(q[32..36].try_into().unwrap()).min(64) as usize;
    let connected = u32::from_le_bytes(q[60..64].try_into().unwrap()) == 1;
    let mut modes = vec![[0u8; 68]; count];
    let mut q2 = [0u8; 80];
    q2[48..52].copy_from_slice(&id.to_le_bytes());
    q2[8..16].copy_from_slice(&(modes.as_mut_ptr() as u64).to_le_bytes());
    q2[32..36].copy_from_slice(&(count as u32).to_le_bytes());
    ret(raw(nr::IOCTL, [fd.as_raw_fd() as u64, u64::from(req), q2.as_mut_ptr() as u64, 0, 0, 0]))?;
    Ok((connected, modes))
}

/// Take ownership of a descriptor an ioctl just returned.
pub fn adopt(fd: u64) -> OwnedFd {
    // SAFETY: the kernel just created this descriptor for us (CREATE_* /
    // lane creation return value); nothing else in the program owns it.
    unsafe { OwnedFd::from_raw_fd(fd as i32) }
}

/// `memfd_create(name, MFD_CLOEXEC)`: the kernel only reads the
/// NUL-terminated name.
pub fn memfd_create(name: &std::ffi::CStr) -> Result<OwnedFd, Errno> {
    const MFD_CLOEXEC: u64 = 1;
    let fd = ret(raw(nr::MEMFD_CREATE, [name.as_ptr() as u64, MFD_CLOEXEC, 0, 0, 0, 0]))?;
    Ok(adopt(fd))
}

/// A shared mapping of a device descriptor (rw-), seen as 64-bit atomics
/// (the kernel and devices write it concurrently). Unmapped on drop.
pub struct Mapping {
    ptr: *mut AtomicU64,
    len: usize,
}

// SAFETY: the mapping is plain memory exposed only as atomics; moving the
// owner to another thread or sharing `&Mapping` cannot cause data races.
unsafe impl Send for Mapping {}
// SAFETY: as above: every access goes through `AtomicU64`.
unsafe impl Sync for Mapping {}

const PROT_READ: u64 = 1;
const PROT_RW: u64 = 3;
const MAP_SHARED: u64 = 1;

impl Mapping {
    /// `mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED, fd, off)`.
    pub fn new(fd: &impl AsRawFd, off: u64, len: usize) -> Result<Self, Errno> {
        Self::map(fd, off, len, PROT_RW)
    }

    fn map(fd: &impl AsRawFd, off: u64, len: usize, prot: u64) -> Result<Self, Errno> {
        if len == 0 || len % 4096 != 0 {
            return Err(EINVAL);
        }
        let va = ret(raw(nr::MMAP, [0, len as u64, prot, MAP_SHARED, fd.as_raw_fd() as u64, off]))?;
        Ok(Self { ptr: va as *mut AtomicU64, len })
    }

    /// `mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS)`:
    /// zeroed memory a `fork` child shares.
    pub fn anonymous(len: usize) -> Result<Self, Errno> {
        const MAP_ANONYMOUS: u64 = 0x20;
        if len == 0 || len % 4096 != 0 {
            return Err(EINVAL);
        }
        let va = ret(raw(nr::MMAP, [0, len as u64, PROT_RW, MAP_SHARED | MAP_ANONYMOUS, u64::MAX, 0]))?;
        Ok(Self { ptr: va as *mut AtomicU64, len })
    }

    /// The address of the mapping (another process may map the same
    /// memory elsewhere).
    pub fn addr(&self) -> u64 {
        self.ptr as u64
    }

    /// `FUTEX_WAIT` (`FUTEX_PRIVATE_FLAG` if `private`) on the low 32 bits
    /// of word `i` while they equal `val`, for at most `timeout_ns`:
    /// `Ok` when woken, `ETIMEDOUT`, `EAGAIN` (another value), `EINTR`.
    pub fn futex_wait(&self, i: usize, val: u32, private: bool, timeout_ns: u64) -> Result<(), Errno> {
        let word = self.words().get(i).ok_or(EINVAL)?;
        let ts = [timeout_ns / 1_000_000_000, timeout_ns % 1_000_000_000];
        let op = if private { 128 } else { 0 };
        ret(raw(nr::FUTEX, [word.as_ptr() as u64, op, u64::from(val), ts.as_ptr() as u64, 0, 0])).map(|_| ())
    }

    /// `FUTEX_WAKE` (`FUTEX_PRIVATE_FLAG` if `private`) of up to `n`
    /// waiters on word `i`: how many were woken.
    pub fn futex_wake(&self, i: usize, n: u32, private: bool) -> Result<u64, Errno> {
        let word = self.words().get(i).ok_or(EINVAL)?;
        let op = if private { 128 | 1 } else { 1 };
        ret(raw(nr::FUTEX, [word.as_ptr() as u64, op, u64::from(n), 0, 0, 0]))
    }

    /// The memory as words.
    pub fn words(&self) -> &[AtomicU64] {
        // SAFETY: the kernel mapped `len` bytes rw- at `ptr` (page-aligned,
        // so 8-byte aligned); they stay mapped until `drop` unmaps them, and
        // `AtomicU64` tolerates the concurrent writes of the kernel/device.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len / 8) }
    }

    /// Bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Try `mprotect` to `prot`; a success is undone (back to rw-).
    pub fn mprotect_probe(&self, prot: u64) -> Result<(), Errno> {
        ret(raw(nr::MPROTECT, [self.ptr as u64, self.len as u64, prot, 0, 0, 0]))?;
        let _ = raw(nr::MPROTECT, [self.ptr as u64, self.len as u64, PROT_RW, 0, 0, 0]);
        Ok(())
    }
}

/// What [`Mapping::fixed`] maps the file over at its address.
#[derive(Clone, Copy, Debug)]
pub enum Over {
    /// Nothing (the range must be free).
    Nothing,
    /// A private anonymous rw- mapping of its own.
    AnonymousRw,
    /// A `PROT_NONE` reservation of its own (as Wine reserves its areas).
    Reservation,
}

impl Mapping {
    /// `mmap(addr, len, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_FIXED, fd, off)`
    /// over a range this call owns: it is claimed with `MAP_FIXED_NOREPLACE`
    /// first (`EEXIST` if anything is mapped there, so nothing of the
    /// program is ever replaced), as `over` says, then the file is mapped
    /// over it. A failure unmaps whatever was claimed.
    pub fn fixed(fd: &impl AsRawFd, addr: u64, off: u64, len: usize, over: Over) -> Result<Self, Errno> {
        const MAP_PRIVATE: u64 = 2;
        const MAP_FIXED: u64 = 0x10;
        const MAP_ANONYMOUS: u64 = 0x20;
        const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
        if len == 0 || len % 4096 != 0 || addr % 4096 != 0 {
            return Err(EINVAL);
        }
        let (fd, len64) = (fd.as_raw_fd() as u64, len as u64);
        let claim = match over {
            Over::Nothing => None,
            Over::AnonymousRw => Some(PROT_RW),
            Over::Reservation => Some(0),
        };
        let va = match claim {
            None => ret(raw(nr::MMAP, [addr, len64, PROT_RW, MAP_SHARED | MAP_FIXED_NOREPLACE, fd, off]))?,
            Some(prot) => {
                let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;
                let at = ret(raw(nr::MMAP, [addr, len64, prot, flags, u64::MAX, 0]))?;
                if at != addr {
                    // An old kernel that took the flag as a hint.
                    let _ = raw(nr::MUNMAP, [at, len64, 0, 0, 0, 0]);
                    return Err(EINVAL);
                }
                // Only the range just claimed is replaced.
                match ret(raw(nr::MMAP, [addr, len64, PROT_RW, MAP_SHARED | MAP_FIXED, fd, off])) {
                    Ok(va) => va,
                    Err(e) => {
                        let _ = raw(nr::MUNMAP, [addr, len64, 0, 0, 0, 0]);
                        return Err(e);
                    }
                }
            }
        };
        if va != addr {
            let _ = raw(nr::MUNMAP, [va, len64, 0, 0, 0, 0]);
            return Err(EINVAL);
        }
        Ok(Self { ptr: va as *mut AtomicU64, len })
    }

    /// Copy `out.len()` bytes from byte offset `off` (8-byte aligned);
    /// `false` if the range is not inside the mapping.
    pub fn read(&self, off: usize, out: &mut [u8]) -> bool {
        if off % 8 != 0 || off.checked_add(out.len()).is_none_or(|end| end > self.len) {
            return false;
        }
        let words = self.words();
        for (i, chunk) in out.chunks_mut(8).enumerate() {
            let w = words[off / 8 + i].load(Ordering::Acquire).to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        true
    }

    /// Store `data` at byte offset `off` (both 8-byte multiples); `false`
    /// if the range is not inside the mapping.
    pub fn write(&self, off: usize, data: &[u8]) -> bool {
        if off % 8 != 0 || data.len() % 8 != 0 || off.checked_add(data.len()).is_none_or(|end| end > self.len) {
            return false;
        }
        let words = self.words();
        for (i, chunk) in data.chunks(8).enumerate() {
            let mut w = [0u8; 8];
            w.copy_from_slice(chunk);
            words[off / 8 + i].store(u64::from_le_bytes(w), Ordering::Release);
        }
        true
    }
}

/// The fields of a `struct statfs` the tests read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatFs {
    pub magic: u64,
    pub bsize: u64,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub fsid: u64,
    pub namelen: u64,
}

impl StatFs {
    fn from(b: &[u64; 15]) -> Self {
        Self { magic: b[0], bsize: b[1], blocks: b[2], bfree: b[3], bavail: b[4], fsid: b[7], namelen: b[8] }
    }
}

/// `statfs(path)`.
pub fn statfs(path: &std::ffi::CStr) -> Result<StatFs, Errno> {
    let mut b = [0u64; 15];
    ret(raw(nr::STATFS, [path.as_ptr() as u64, b.as_mut_ptr() as u64, 0, 0, 0, 0]))?;
    Ok(StatFs::from(&b))
}

/// `fstatfs(fd)`.
pub fn fstatfs(fd: &impl AsRawFd) -> Result<StatFs, Errno> {
    let mut b = [0u64; 15];
    ret(raw(nr::FSTATFS, [fd.as_raw_fd() as u64, b.as_mut_ptr() as u64, 0, 0, 0, 0]))?;
    Ok(StatFs::from(&b))
}

/// Send one byte and descriptor `fd` (`SCM_RIGHTS`) on Unix socket `sock`.
pub fn send_fd(sock: &impl AsRawFd, fd: &impl AsRawFd) -> Result<(), Errno> {
    let byte = *b"!";
    let iov = [byte.as_ptr() as u64, 1];
    // cmsghdr { len: u64 = 20, level: i32 = SOL_SOCKET, type: i32 = SCM_RIGHTS } + one int, padded.
    let mut ctl = [0u64; 3];
    ctl[0] = 20;
    ctl[1] = 1 | (1 << 32);
    ctl[2] = fd.as_raw_fd() as u32 as u64;
    // msghdr: name, namelen, iov, iovlen, control, controllen, flags.
    let msg = [0u64, 0, iov.as_ptr() as u64, 1, ctl.as_ptr() as u64, 24, 0];
    let n = ret(raw(nr::SENDMSG, [sock.as_raw_fd() as u64, msg.as_ptr() as u64, 0, 0, 0, 0]))?;
    if n != 1 { Err(EINVAL) } else { Ok(()) }
}

/// Receive one byte and the one descriptor it carries on `sock`
/// (`MSG_CMSG_CLOEXEC`).
pub fn recv_fd(sock: &impl AsRawFd) -> Result<OwnedFd, Errno> {
    const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
    let mut byte = [0u8; 1];
    let iov = [byte.as_mut_ptr() as u64, 1];
    let mut ctl = [0u64; 3];
    let mut msg = [0u64, 0, iov.as_ptr() as u64, 1, ctl.as_mut_ptr() as u64, 24, 0];
    let n = ret(raw(nr::RECVMSG, [sock.as_raw_fd() as u64, msg.as_mut_ptr() as u64, MSG_CMSG_CLOEXEC, 0, 0, 0]))?;
    // The kernel wrote the control length back into msg[5].
    if n != 1 || msg[5] < 20 || ctl[0] != 20 || ctl[1] != 1 | (1 << 32) {
        return Err(EINVAL);
    }
    Ok(adopt(ctl[2] & 0xffff_ffff))
}

/// A read-only shared mapping (`PROT_READ`, e.g. a mesh lane's receive
/// area): only byte copies out of it, never a store (which would fault).
pub struct RoMapping(Mapping);

impl RoMapping {
    /// `mmap(NULL, len, PROT_READ, MAP_SHARED, fd, off)`.
    pub fn new(fd: &impl AsRawFd, off: u64, len: usize) -> Result<Self, Errno> {
        Mapping::map(fd, off, len, PROT_READ).map(Self)
    }

    /// Copy `out.len()` bytes from byte offset `off` (8-byte aligned);
    /// `false` if the range is not inside the mapping.
    pub fn read(&self, off: usize, out: &mut [u8]) -> bool {
        // Atomic loads are plain reads: valid on read-only memory.
        self.0.read(off, out)
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        let _ = raw(nr::MUNMAP, [self.ptr as u64, self.len as u64, 0, 0, 0, 0]);
    }
}

/// Try `mmap(NULL, len, prot, flags, fd, off)` at a kernel-chosen address;
/// a mapping that was made is unmapped at once.
pub fn mmap_probe(fd: &impl AsRawFd, off: u64, len: u64, prot: u64, flags: u64) -> Result<(), Errno> {
    const FIXED: u64 = 0x10 | 0x10_0000;
    let va = ret(raw(nr::MMAP, [0, len, prot, flags & !FIXED, fd.as_raw_fd() as u64, off]))?;
    let _ = raw(nr::MUNMAP, [va, len, 0, 0, 0, 0]);
    Ok(())
}

/// `CLOCK_MONOTONIC` in nanoseconds (the clock ntsync deadlines use).
pub fn monotonic_ns() -> u64 {
    let mut ts = [0u64; 2];
    let _ = raw(nr::CLOCK_GETTIME, [1, ts.as_mut_ptr() as u64, 0, 0, 0, 0]);
    ts[0] * 1_000_000_000 + ts[1]
}

// ---- Syscall User Dispatch ---------------------------------------------------

// The exclusion range ("Unix side") holds a getpid stub and the signal
// restorer; the "Windows side" stub lies outside it.
global_asm!(
    ".text",
    ".p2align 6",
    ".globl nt_allowed_start",
    "nt_allowed_start:",
    "nt_allowed_getpid:",
    "    mov eax, 39",
    "    syscall",
    "    ret",
    "nt_restore_rt:",
    "    mov eax, 15",
    "    syscall",
    "    ud2",
    ".globl nt_allowed_end",
    "nt_allowed_end:",
    "    int3",
    ".p2align 6",
    "nt_win_syscall:",
    "    mov rax, rdi",
    "    mov rdi, rsi",
    "    syscall",
    "nt_win_after:",
    "    ret",
);

// SAFETY: these name the labels above; only `nt_allowed_getpid` and
// `nt_win_syscall` are ever called (with the C ABI they implement), the
// others are used for their addresses only.
unsafe extern "C" {
    fn nt_allowed_start();
    fn nt_allowed_getpid() -> u64;
    fn nt_restore_rt();
    fn nt_allowed_end();
    fn nt_win_syscall(n: u64, a0: u64) -> u64;
    fn nt_win_after();
}

/// The exclusion range `[start, end)`.
pub fn allowed_range() -> (u64, u64) {
    (nt_allowed_start as *const () as usize as u64, nt_allowed_end as *const () as usize as u64)
}

/// The address right after the "Windows side" `syscall` (what SIGSYS
/// reports as `si_call_addr`).
pub fn win_call_site() -> u64 {
    nt_win_after as *const () as usize as u64
}

/// `getpid` from inside the exclusion range.
pub fn allowed_getpid() -> u64 {
    // SAFETY: the stub issues getpid (no memory arguments) and returns per
    // the C ABI, clobbering only rax/rcx/r11.
    unsafe { nt_allowed_getpid() }
}

/// A system call from outside the exclusion range: `getpid` (39) or a
/// number no Linux system call uses (>= 0x1000, `ENOSYS` if it runs).
pub fn win_syscall(n: u64, a0: u64) -> u64 {
    assert!(n == nr::GETPID || n >= 0x1000, "win_syscall: {n} could be a real system call");
    // SAFETY: getpid ignores its arguments and unknown numbers fail with
    // ENOSYS, so `a0` is never used as a pointer; the stub follows the C ABI.
    unsafe { nt_win_syscall(n, a0) }
}

/// What the SIGSYS handler saw last, and how often it ran.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sigsys {
    pub count: u64,
    pub signo: u64,
    pub code: u64,
    pub call_addr: u64,
    pub syscall: u64,
    pub arch: u64,
    pub rax: u64,
    pub rip: u64,
}

static SIG: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

/// Counters of the handler.
pub fn sigsys() -> Sigsys {
    let g = |i: usize| SIG[i].load(Ordering::Acquire);
    Sigsys { count: g(0), signo: g(1), code: g(2), call_addr: g(3), syscall: g(4), arch: g(5), rax: g(6), rip: g(7) }
}

/// The "Windows system call" the handler emulates.
pub fn emulated(n: u64, a0: u64) -> u64 {
    n.wrapping_mul(3).wrapping_add(a0)
}

/// SIGSYS handler: records the siginfo and ucontext fields, emulates the
/// call into the context's rax and returns (through `nt_restore_rt`).
/// Makes no system call (the selector may still say BLOCK).
extern "C" fn sigsys_handler(sig: i32, info: *const u8, uc: *mut u8) {
    // SAFETY: the kernel passes this delivery's siginfo (128 bytes) and
    // ucontext (uc_mcontext.gregs at byte 40, 23 u64s) on our stack; they
    // live until we return. Unaligned accessors are used throughout.
    unsafe {
        let code = info.add(8).cast::<i32>().read_unaligned();
        let call = info.add(16).cast::<u64>().read_unaligned();
        let n = info.add(24).cast::<i32>().read_unaligned();
        let arch = info.add(28).cast::<u32>().read_unaligned();
        let gregs = uc.add(40).cast::<u64>();
        let rax = gregs.add(13).read_unaligned();
        let rdi = gregs.add(8).read_unaligned();
        let rip = gregs.add(16).read_unaligned();
        for (i, v) in [sig as u64, code as u64, call, n as u64, u64::from(arch), rax, rip].into_iter().enumerate() {
            SIG[i + 1].store(v, Ordering::Relaxed);
        }
        gregs.add(13).write_unaligned(emulated(n as u64, rdi));
    }
    SIG[0].fetch_add(1, Ordering::Release);
}

/// Install the SIGSYS handler (SA_SIGINFO | SA_RESTORER, restorer in the
/// exclusion range).
pub fn install_sigsys() -> Result<(), Errno> {
    const SIGSYS: u64 = 31;
    const SA_SIGINFO: u64 = 4;
    const SA_RESTORER: u64 = 0x0400_0000;
    let handler: extern "C" fn(i32, *const u8, *mut u8) = sigsys_handler;
    let act =
        [handler as *const () as usize as u64, SA_SIGINFO | SA_RESTORER, nt_restore_rt as *const () as usize as u64, 0];
    ret(raw(nr::RT_SIGACTION, [SIGSYS, act.as_ptr() as u64, 0, 8, 0, 0])).map(|_| ())
}

/// `prctl(PR_SET_SYSCALL_USER_DISPATCH, ON, start, len, selector)`.
pub fn sud_on(selector: &'static AtomicU8) -> Result<(), Errno> {
    let (s, e) = allowed_range();
    ret(raw(nr::PRCTL, [59, 1, s, e - s, selector as *const AtomicU8 as u64, 0])).map(|_| ())
}

/// `prctl(PR_SET_SYSCALL_USER_DISPATCH, OFF)` (set the selector to ALLOW first).
pub fn sud_off() -> Result<(), Errno> {
    ret(raw(nr::PRCTL, [59, 0, 0, 0, 0, 0])).map(|_| ())
}

/// A raw `prctl(PR_SET_SYSCALL_USER_DISPATCH, ...)` whose selector argument
/// is a number (for refusal checks; the kernel only validates it).
pub fn sud_raw(mode: u64, offset: u64, len: u64, selector: u64) -> Result<(), Errno> {
    ret(raw(nr::PRCTL, [59, mode, offset, len, selector, 0])).map(|_| ())
}

// ---- GS base ("TEB") ------------------------------------------------------------

/// A thread environment block stand-in: what GS points at.
#[repr(C, align(64))]
pub struct Teb {
    pub words: [AtomicU64; 8],
}

/// Proof that this thread's GS base points at a live [`Teb`].
pub struct GsGuard {
    _thread: PhantomData<*const ()>,
}

/// `arch_prctl(ARCH_SET_GS, teb)` for the calling thread.
pub fn set_gs(teb: &'static Teb) -> Result<GsGuard, Errno> {
    ret(raw(nr::ARCH_PRCTL, [0x1001, teb as *const Teb as u64, 0, 0, 0, 0]))?;
    Ok(GsGuard { _thread: PhantomData })
}

impl GsGuard {
    /// `mov rax, gs:[8 * i]`.
    pub fn read(&self, i: usize) -> u64 {
        assert!(i < 8);
        let v: u64;
        // SAFETY: this thread's GS base is a live `'static` Teb (the guard
        // is !Send and only made by `set_gs`), `8 * i` lies inside it, and
        // its words are atomics (an aligned 8-byte load is atomic).
        unsafe {
            asm!("mov {v}, qword ptr gs:[{off}]", v = out(reg) v, off = in(reg) 8 * i as u64, options(nostack, readonly))
        };
        v
    }
}

/// `arch_prctl(ARCH_GET_GS)` / `ARCH_GET_FS`: (gs, fs).
pub fn bases() -> (u64, u64) {
    let (mut gs, mut fs) = (0u64, 0u64);
    let _ = raw(nr::ARCH_PRCTL, [0x1004, &mut gs as *mut u64 as u64, 0, 0, 0, 0]);
    let _ = raw(nr::ARCH_PRCTL, [0x1003, &mut fs as *mut u64 as u64, 0, 0, 0, 0]);
    (gs, fs)
}

// ---- native Win32 fast paths (virtue-win32) ------------------------------
//
// Two system calls outside the Linux numbering: `WIN32_IMPORT` resolves a
// (dll, symbol, signature hint) to a slot, `WIN32_CALL` calls a slot with an
// array of 64-bit arguments. The wrappers below are typed: every pointer
// they pass names a live Rust buffer of the size the function writes, and
// the untyped [`win32_values`] sets `VALUES_ONLY`, so the kernel refuses any
// function that would write through an argument (shims never touch memory).

/// `GetProcAddress`.
const WIN32_IMPORT: u64 = 0x5732_0001;
/// Call an import slot.
const WIN32_CALL: u64 = 0x5732_0002;
/// The caller passed no pointer the kernel may write through.
const VALUES_ONLY: u64 = 1 << 63;

/// NTSTATUS values used here.
pub mod status {
    pub const SUCCESS: u32 = 0;
    pub const TIMEOUT: u32 = 0x102;
    pub const ENTRYPOINT_NOT_FOUND: u32 = 0xC000_0139;
    pub const DYNAMIC_CODE_BLOCKED: u32 = 0xC000_0604;
}

/// Page protections.
pub mod page {
    pub const READWRITE: u32 = 0x04;
    pub const EXECUTE_READ: u32 = 0x20;
    pub const EXECUTE_READWRITE: u32 = 0x40;
}

/// Resolve `dll!symbol` (with a signature hint, may be empty) to a slot.
pub fn win32_import(dll: &str, symbol: &str, hint: &str) -> Result<u64, Errno> {
    let (d, s, h) = (dll.as_bytes(), symbol.as_bytes(), hint.as_bytes());
    ret(raw(
        WIN32_IMPORT,
        [d.as_ptr() as u64, d.len() as u64, s.as_ptr() as u64, s.len() as u64, h.as_ptr() as u64, h.len() as u64],
    ))
}

/// Call `slot` with `args`; `values_only` must be set unless every pointer
/// in `args` names a live buffer large enough for what the function writes.
fn call(slot: u64, args: &[u64], values_only: bool) -> u64 {
    assert!(args.len() <= 16);
    let flag = if values_only { VALUES_ONLY } else { 0 };
    raw(WIN32_CALL, [slot, args.as_ptr() as u64, args.len() as u64 | flag, 0, 0, 0]) as u64
}

/// Call `slot` with plain values (any function that would write through an
/// argument is refused with `STATUS_INVALID_PARAMETER`). This is how a
/// program calls a symbol that may be provided by a soft-start shim.
pub fn win32_values(slot: u64, args: &[u64]) -> u64 {
    call(slot, args, true)
}

fn slot(dll: &str, symbol: &str) -> Result<u64, Errno> {
    win32_import(dll, symbol, "")
}

fn nt(symbol: &str, args: &[u64]) -> Result<u32, Errno> {
    Ok(call(slot("ntdll.dll", symbol)?, args, false) as u32)
}

/// `QueryPerformanceFrequency`.
pub fn qpf() -> Result<u64, Errno> {
    let mut v = 0u64;
    let ok = call(slot("kernel32.dll", "QueryPerformanceFrequency")?, &[&raw mut v as u64], false);
    if ok == 1 { Ok(v) } else { Err(EINVAL) }
}

/// `QueryPerformanceCounter`.
pub fn qpc() -> Result<u64, Errno> {
    let mut v = 0u64;
    let ok = call(slot("kernel32.dll", "QueryPerformanceCounter")?, &[&raw mut v as u64], false);
    if ok == 1 { Ok(v) } else { Err(EINVAL) }
}

/// `NtCreateEvent(&h, EVENT_ALL_ACCESS, NULL, manual ? Notification :
/// Synchronization, initial)`: (status, handle).
pub fn nt_create_event(manual: bool, initial: bool) -> Result<(u32, u64), Errno> {
    let mut h = 0u64;
    let ty = if manual { 0 } else { 1 };
    let s = nt("NtCreateEvent", &[&raw mut h as u64, 0x1F_0003, 0, ty, u64::from(initial)])?;
    Ok((s, h))
}

/// `NtSetEvent(h, NULL)`.
pub fn nt_set_event(h: u64) -> Result<u32, Errno> {
    nt("NtSetEvent", &[h, 0])
}

/// `NtWaitForSingleObject(h, FALSE, timeout)`: `None` waits forever, a
/// timeout is relative, in 100 ns units.
pub fn nt_wait(h: u64, timeout_100ns: Option<u64>) -> Result<u32, Errno> {
    let t = timeout_100ns.map(|t| -(t as i64));
    let ptr = t.as_ref().map_or(0, |t| t as *const i64 as u64);
    nt("NtWaitForSingleObject", &[h, 0, ptr])
}

/// `NtClose(h)`.
pub fn nt_close(h: u64) -> Result<u32, Errno> {
    nt("NtClose", &[h])
}

/// `NtAllocateVirtualMemory(CURRENT_PROCESS, &base = NULL, 0, &size,
/// MEM_COMMIT | MEM_RESERVE, prot)`.
pub fn nt_allocate(size: u64, prot: u32) -> Result<Result<NtMemory, u32>, Errno> {
    let (mut base, mut len) = (0u64, size);
    let s = nt(
        "NtAllocateVirtualMemory",
        &[u64::MAX, &raw mut base as u64, 0, &raw mut len as u64, 0x3000, u64::from(prot)],
    )?;
    Ok(if s == status::SUCCESS { Ok(NtMemory { base: base as *mut u8, len: len as usize, prot }) } else { Err(s) })
}

/// Private memory from `NtAllocateVirtualMemory`, freed on drop. Its
/// protection changes only through [`NtMemory::protect`], so the copies
/// below know when it is readable / writable.
pub struct NtMemory {
    base: *mut u8,
    len: usize,
    prot: u32,
}

impl NtMemory {
    /// `NtProtectVirtualMemory` of the whole allocation; the status.
    pub fn protect(&mut self, prot: u32) -> Result<u32, Errno> {
        let (mut base, mut len, mut old) = (self.base as u64, self.len as u64, 0u32);
        let s = nt(
            "NtProtectVirtualMemory",
            &[u64::MAX, &raw mut base as u64, &raw mut len as u64, u64::from(prot), &raw mut old as u64],
        )?;
        if s == status::SUCCESS {
            self.prot = prot;
        }
        Ok(s)
    }

    /// Copy `data` in at `off` (only while it is read-write).
    pub fn write(&mut self, off: usize, data: &[u8]) -> Result<(), Errno> {
        if self.prot != page::READWRITE || off.checked_add(data.len()).is_none_or(|e| e > self.len) {
            return Err(EINVAL);
        }
        // SAFETY: [base + off, + len) lies inside this allocation, which the
        // kernel mapped rw- (`prot` tracks every change made through
        // `protect`, the only way to change it) and which only this owner
        // references; `data` is a distinct Rust buffer.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), self.base.add(off), data.len()) };
        Ok(())
    }

    /// Copy `n` bytes out from `off` (while it is readable).
    pub fn read(&self, off: usize, n: usize) -> Result<Vec<u8>, Errno> {
        let readable = matches!(self.prot, page::READWRITE | page::EXECUTE_READ);
        if !readable || off.checked_add(n).is_none_or(|e| e > self.len) {
            return Err(EINVAL);
        }
        let mut out = vec![0u8; n];
        // SAFETY: the range lies inside this allocation, mapped readable
        // (see `write`); `out` is a fresh buffer of `n` bytes.
        unsafe { std::ptr::copy_nonoverlapping(self.base.add(off), out.as_mut_ptr(), n) };
        Ok(out)
    }
}

impl Drop for NtMemory {
    fn drop(&mut self) {
        let (mut base, mut len) = (self.base as u64, 0u64);
        let _ = nt("NtFreeVirtualMemory", &[u64::MAX, &raw mut base as u64, &raw mut len as u64, 0x8000]);
    }
}

/// `NtCreateFile(&h, access, {name}, &iosb, NULL, NORMAL, 0, disposition,
/// SYNCHRONOUS_IO_NONALERT, NULL, 0)` of an NT path (`\??\Z:\...` or
/// relative to the working directory): (status, handle).
pub fn nt_create_file(path: &str, access: u32, disposition: u32) -> Result<(u32, u64), Errno> {
    let units: Vec<u16> = path.encode_utf16().collect();
    let bytes = u16::try_from(units.len() * 2).map_err(|_| EINVAL)?;
    let mut name = [0u8; 16];
    name[0..2].copy_from_slice(&bytes.to_le_bytes());
    name[2..4].copy_from_slice(&bytes.to_le_bytes());
    name[8..16].copy_from_slice(&(units.as_ptr() as u64).to_le_bytes());
    let mut oa = [0u8; 48];
    oa[0..4].copy_from_slice(&48u32.to_le_bytes());
    oa[16..24].copy_from_slice(&(name.as_ptr() as u64).to_le_bytes());
    let (mut h, mut iosb) = (0u64, [0u64; 2]);
    let args = [
        &raw mut h as u64,
        u64::from(access),
        oa.as_ptr() as u64,
        iosb.as_mut_ptr() as u64,
        0,
        0x80,
        0,
        u64::from(disposition),
        0x20,
        0,
        0,
    ];
    let s = nt("NtCreateFile", &args)?;
    Ok((s, h))
}

/// `NtReadFile` / `NtWriteFile` at the file pointer: (status, bytes).
fn file_io(symbol: &str, h: u64, buf: u64, len: usize) -> Result<(u32, u64), Errno> {
    let mut iosb = [0u64; 2];
    let len = u32::try_from(len).map_err(|_| EINVAL)?;
    let s = nt(symbol, &[h, 0, 0, 0, iosb.as_mut_ptr() as u64, buf, u64::from(len), 0, 0])?;
    Ok((s, iosb[1]))
}

/// `NtWriteFile(h, data)` at the file pointer.
pub fn nt_write_file(h: u64, data: &[u8]) -> Result<(u32, u64), Errno> {
    file_io("NtWriteFile", h, data.as_ptr() as u64, data.len())
}

/// `NtReadFile(h, buf)` at the file pointer.
pub fn nt_read_file(h: u64, buf: &mut [u8]) -> Result<(u32, u64), Errno> {
    file_io("NtReadFile", h, buf.as_mut_ptr() as u64, buf.len())
}

/// `SNAP_LIST` (`_IOWR('P', 0x12, 16)`) on a directory descriptor: up to
/// `out.len() / 48` entries (`u64 id; u64 generation; u8 digest[32]`);
/// returns how many snapshots the directory has.
pub fn snap_list(fd: &impl AsRawFd, out: &mut [u8]) -> Result<usize, Errno> {
    let mut arg = [0u8; 16];
    arg[..8].copy_from_slice(&(out.as_mut_ptr() as u64).to_le_bytes());
    arg[8..12].copy_from_slice(&((out.len() / 48).min(64) as u32).to_le_bytes());
    let req = ioc(3, b'P', 0x12, 16);
    // The kernel writes at most `capacity * 48 <= out.len()` bytes at `buf`.
    ret(raw(nr::IOCTL, [fd.as_raw_fd() as u64, u64::from(req), arg.as_mut_ptr() as u64, 0, 0, 0]))?;
    Ok(u32::from_le_bytes(arg[12..16].try_into().expect("4 bytes")) as usize)
}

/// `prctl(PR_AETHERION_CAPS, LIST, out, capacity)`: entries of 16 bytes
/// (`u32 kind; u32 rights; u64 handle`); returns how many the process holds.
pub fn caps_list(out: &mut [u8]) -> Result<usize, Errno> {
    let cap = (out.len() / 16) as u64;
    // The kernel writes at most `capacity * 16 <= out.len()` bytes.
    ret(raw(nr::PRCTL, [0x5043_0001, 1, out.as_mut_ptr() as u64, cap, 0, 0])).map(|n| n as usize)
}

/// `prctl(PR_AETHERION_CAPS, op, a, b)` for the operations without a buffer
/// (RESTRICT 2, SET_CHILD_SCOPE 3, GET_CHILD_SCOPE 4).
pub fn caps_op(op: u64, a: u64, b: u64) -> Result<u64, Errno> {
    if !(2..=4).contains(&op) {
        return Err(EINVAL);
    }
    ret(raw(nr::PRCTL, [0x5043_0001, op, a, b, 0, 0]))
}

// ---- Fault signals ----------------------------------------------------------------

// Instructions that fault on purpose; each `_end` label is where the
// handler resumes (an `int3` traps with RIP already past it).
global_asm!(
    ".text",
    ".p2align 4",
    "nt_fault_read:",
    "    mov rax, qword ptr [rdi]",
    "nt_fault_read_end:",
    "    ret",
    "nt_fault_write:",
    "    mov qword ptr [rdi], rsi",
    "nt_fault_write_end:",
    "    ret",
    "nt_fault_ud2:",
    "    ud2",
    "nt_fault_ud2_end:",
    "    ret",
    "nt_fault_int3:",
    "    int3",
    "nt_fault_int3_end:",
    "    ret",
);

// SAFETY: these name the labels above. The four stubs are called with the
// C ABI they implement (an argument in rdi/rsi, a result in rax, `ret`);
// the `_end` labels are used for their addresses only.
unsafe extern "C" {
    fn nt_fault_read(addr: u64) -> u64;
    fn nt_fault_read_end();
    fn nt_fault_write(addr: u64, v: u64);
    fn nt_fault_write_end();
    fn nt_fault_ud2();
    fn nt_fault_ud2_end();
    fn nt_fault_int3();
    fn nt_fault_int3_end();
}

/// Where each probe faults and where the handler resumes it:
/// (read, write, ud2, int3) x (start, end).
pub fn probe_sites() -> [(u64, u64); 4] {
    [
        (nt_fault_read as *const () as usize as u64, nt_fault_read_end as *const () as usize as u64),
        (nt_fault_write as *const () as usize as u64, nt_fault_write_end as *const () as usize as u64),
        (nt_fault_ud2 as *const () as usize as u64, nt_fault_ud2_end as *const () as usize as u64),
        (nt_fault_int3 as *const () as usize as u64, nt_fault_int3_end as *const () as usize as u64),
    ]
}

/// What the fault handler saw last.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fault {
    pub signo: u64,
    /// `si_code`.
    pub code: i64,
    /// `si_addr`.
    pub addr: u64,
    /// `uc_mcontext.gregs[REG_TRAPNO]`, `[REG_ERR]`, `[REG_CR2]`, `[REG_RIP]`.
    pub trapno: u64,
    pub err: u64,
    pub cr2: u64,
    pub rip: u64,
}

/// [count, signo, code, addr, trapno, err, cr2, rip]
static FAULT: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
static FAULT_INSTALLED: AtomicU8 = AtomicU8::new(0);
/// Fault again inside the handler (the kernel must kill the process).
static FAULT_NESTED: AtomicU8 = AtomicU8::new(0);
/// Resume at `2^47` (the first non-canonical address) instead of past the
/// probe: `rt_sigreturn` then asks the kernel to return there.
static FAULT_TOP: AtomicU8 = AtomicU8::new(0);
/// The first address past the user half (Linux's `TASK_SIZE_MAX` + 4 KiB).
pub const USER_END: u64 = 1 << 47;

/// Faults handled so far, and the last one.
pub fn last_fault() -> (u64, Fault) {
    let g = |i: usize| FAULT[i].load(Ordering::Acquire);
    let f = Fault { signo: g(1), code: g(2) as i64, addr: g(3), trapno: g(4), err: g(5), cr2: g(6), rip: g(7) };
    (g(0), f)
}

/// The handler: records siginfo and the ucontext's exception fields, then
/// resumes after the probe that faulted (an unknown RIP ends the process
/// with status 99 rather than fault forever). Async-signal-safe: atomics
/// and at most one raw `exit_group`.
extern "C" fn fault_handler(sig: i32, info: *const u8, uc: *mut u8) {
    // SAFETY: the kernel passes this delivery's siginfo (128 bytes) and
    // ucontext (uc_mcontext.gregs at byte 40, 23 u64s) on our stack; they
    // live until we return. Unaligned accessors are used throughout.
    unsafe {
        let code = info.add(8).cast::<i32>().read_unaligned();
        let addr = info.add(16).cast::<u64>().read_unaligned();
        let gregs = uc.add(40).cast::<u64>();
        let (err, trapno, cr2, rip) = (
            gregs.add(19).read_unaligned(),
            gregs.add(20).read_unaligned(),
            gregs.add(22).read_unaligned(),
            gregs.add(16).read_unaligned(),
        );
        for (i, v) in [sig as u64, code as i64 as u64, addr, trapno, err, cr2, rip].into_iter().enumerate() {
            FAULT[i + 1].store(v, Ordering::Relaxed);
        }
        let sites = probe_sites();
        if FAULT_TOP.load(Ordering::Acquire) != 0 {
            gregs.add(16).write_unaligned(USER_END);
        } else {
            match sites.iter().find(|s| s.0 == rip) {
                Some(&(_, end)) => gregs.add(16).write_unaligned(end),
                None if rip == sites[3].1 => {}
                None => {
                    raw(nr::EXIT_GROUP, [99, 0, 0, 0, 0, 0]);
                }
            }
        }
    }
    FAULT[0].fetch_add(1, Ordering::Release);
    if FAULT_NESTED.load(Ordering::Acquire) != 0 {
        // A second SIGSEGV while this one's handler runs (it is blocked):
        // the kernel ends the process.
        probe_read(8);
    }
}

/// Install [`fault_handler`] for SIGILL, SIGTRAP, SIGBUS, SIGFPE and SIGSEGV
/// (SA_SIGINFO | SA_RESTORER, nothing else blocked).
pub fn install_fault_handlers() -> Result<(), Errno> {
    const SA_SIGINFO: u64 = 4;
    const SA_RESTORER: u64 = 0x0400_0000;
    let handler: extern "C" fn(i32, *const u8, *mut u8) = fault_handler;
    let act =
        [handler as *const () as usize as u64, SA_SIGINFO | SA_RESTORER, nt_restore_rt as *const () as usize as u64, 0];
    for signo in [4u64, 5, 7, 8, 11] {
        ret(raw(nr::RT_SIGACTION, [signo, act.as_ptr() as u64, 0, 8, 0, 0]))?;
    }
    FAULT_INSTALLED.store(1, Ordering::Release);
    Ok(())
}

/// Make the handler fault again on its next run.
pub fn fault_inside_handler() {
    FAULT_NESTED.store(1, Ordering::Release);
}

/// Make the handler return to [`USER_END`] (`rt_sigreturn` with RIP = 2^47):
/// the kernel must end the process with SIGSEGV, never resume there.
pub fn resume_at_user_end() {
    FAULT_TOP.store(1, Ordering::Release);
}

/// `mmap(addr, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | flags)`: the
/// mapped address, or the error. Used on the reserved top user page, where
/// it must fail; a page it does map is unmapped again at once.
pub fn mmap_anon_at(addr: u64, flags: u64) -> Result<u64, Errno> {
    let va = ret(raw(nr::MMAP, [addr, 4096, 1, 0x22 | flags, u64::MAX, 0]))?;
    ret(raw(nr::MUNMAP, [va, 4096, 0, 0, 0, 0]))?;
    Ok(va)
}

fn installed() {
    assert!(FAULT_INSTALLED.load(Ordering::Acquire) != 0, "install_fault_handlers first");
}

/// Load 8 bytes at `addr` with an instruction of our own: a fault there is
/// caught (see [`last_fault`]) and the load then returns whatever RAX held.
pub fn probe_read(addr: u64) -> u64 {
    installed();
    // SAFETY: the load is an asm instruction, not a Rust access, so it
    // asserts nothing about `addr`; if it faults, the handler installed
    // above resumes at `nt_fault_read_end`, which returns per the C ABI.
    unsafe { nt_fault_read(addr) }
}

/// `ud2`, caught as SIGILL and skipped.
pub fn probe_ud2() {
    installed();
    // SAFETY: the handler resumes after the `ud2` at `nt_fault_ud2_end`.
    unsafe { nt_fault_ud2() }
}

/// `int3`, caught as SIGTRAP (RIP already past it).
pub fn probe_int3() {
    installed();
    // SAFETY: `int3` traps after the instruction; the handler returns there.
    unsafe { nt_fault_int3() }
}

/// An anonymous private page this module maps and never hands out as Rust
/// memory: stores into it go through [`AnonPage::probe_write`] only.
pub struct AnonPage {
    addr: u64,
}

impl AnonPage {
    /// `mmap(NULL, 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)`.
    pub fn new(prot: u64) -> Result<Self, Errno> {
        let addr = ret(raw(nr::MMAP, [0, 4096, prot, 0x22, u64::MAX, 0]))?;
        Ok(Self { addr })
    }

    pub fn addr(&self) -> u64 {
        self.addr
    }

    /// Store `v` at byte `off` (< 4096, 8-aligned) with an instruction of
    /// our own: a fault is caught and the store skipped.
    pub fn probe_write(&self, off: u64, v: u64) {
        installed();
        assert!(off < 4096 && off % 8 == 0, "probe_write: offset {off}");
        // SAFETY: the page is ours and no Rust reference ever points into
        // it, so a store there aliases nothing; a fault is skipped by the
        // handler, which resumes at `nt_fault_write_end`.
        unsafe { nt_fault_write(self.addr + off, v) }
    }

    /// Unmap it; its address (now unmapped) stays usable for probes.
    pub fn unmap(self) -> u64 {
        let a = self.addr;
        drop(self);
        a
    }
}

impl Drop for AnonPage {
    fn drop(&mut self) {
        let _ = raw(nr::MUNMAP, [self.addr, 4096, 0, 0, 0, 0]);
    }
}

/// `fork()`: `Ok(0)` in the child, the child's pid in the parent. Refused
/// (`EINVAL`) unless this process has exactly one thread
/// (`/proc/self/status`): with one thread nothing can start another
/// meanwhile, and the child cannot inherit a lock some other thread held
/// half-way, so it may run any code. (musl's cached thread id stays the
/// parent's in the child; nothing here uses it.)
pub fn fork() -> Result<u32, Errno> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|_| EINVAL)?;
    if !status.lines().any(|l| l.split_whitespace().eq(["Threads:", "1"])) {
        return Err(EINVAL);
    }
    ret(raw(nr::FORK, [0; 6])).map(|pid| pid as u32)
}

/// Wait for child `pid` to end: its raw wait status.
pub fn wait_pid(pid: u32) -> Result<i32, Errno> {
    let mut status = 0i32;
    ret(raw(nr::WAIT4, [u64::from(pid), &raw mut status as u64, 0, 0, 0, 0]))?;
    Ok(status)
}

/// End the process at once with `code` (no exit handlers: a forked child).
pub fn exit_now(code: i32) -> ! {
    raw(nr::EXIT_GROUP, [code as u64, 0, 0, 0, 0, 0]);
    unreachable!("exit_group returned")
}

// ---------------------------------------------------------------------------
// `nt-test abi`: the v4.2.0 M1 calls, probed raw (`abi.rs` decides what is
// right). Every wrapper is sound for any argument: memory the kernel may
// change or drop is an [`Anon`] region no Rust reference ever points into,
// buffers are Rust slices, and nothing closes a descriptor it does not own.
// ---------------------------------------------------------------------------

mod abi_nr {
    pub const FCNTL: u64 = 72;
    pub const MSYNC: u64 = 26;
    pub const SOCKET: u64 = 41;
    pub const CONNECT: u64 = 42;
    pub const GETSOCKOPT: u64 = 55;
    pub const SYSLOG: u64 = 103;
    pub const MINCORE: u64 = 27;
    pub const MADVISE: u64 = 28;
    pub const UTIMENSAT: u64 = 280;
    pub const EVENTFD2: u64 = 290;
    pub const EPOLL_CREATE1: u64 = 291;
    pub const EPOLL_CTL: u64 = 233;
    pub const RECVMMSG: u64 = 299;
    pub const SENDMMSG: u64 = 307;
    pub const MEMBARRIER: u64 = 324;
    pub const PREADV2: u64 = 327;
    pub const PWRITEV2: u64 = 328;
    pub const CLOSE_RANGE: u64 = 436;
    pub const EPOLL_PWAIT2: u64 = 441;
}

/// Private anonymous memory that Rust code never reads or writes through a
/// reference (only its address is handed out), so `madvise`, `mprotect`
/// and partial unmapping by the kernel can never invalidate one. Unmapped
/// on drop.
pub struct Anon {
    addr: u64,
    len: u64,
}

impl Anon {
    /// `pages` fresh read-write pages.
    pub fn new(pages: u64) -> Result<Self, Errno> {
        const MAP_PRIVATE_ANON: u64 = 0x22;
        let len = pages.checked_mul(4096).filter(|&l| l != 0).ok_or(EINVAL)?;
        let addr = ret(raw(nr::MMAP, [0, len, PROT_RW, MAP_PRIVATE_ANON, u64::MAX, 0]))?;
        Ok(Self { addr, len })
    }

    /// `[addr + off, + len)` if it lies inside the region.
    fn span(&self, off: u64, len: u64) -> Result<(u64, u64), Errno> {
        match off.checked_add(len) {
            Some(end) if end <= self.len => Ok((self.addr + off, len)),
            _ => Err(EINVAL),
        }
    }

    /// Unmap page `page` of the region, leaving a hole.
    pub fn punch(&self, page: u64) -> Result<(), Errno> {
        let (a, l) = self.span(page * 4096, 4096)?;
        ret(raw(nr::MUNMAP, [a, l, 0, 0, 0, 0])).map(|_| ())
    }

    /// `madvise` over part of the region (any advice: nothing here is
    /// referenced, so even `MADV_DONTNEED` is harmless).
    pub fn madvise(&self, off: u64, len: u64, advice: u64) -> Result<u64, Errno> {
        let (a, l) = self.span(off, len)?;
        ret(raw(abi_nr::MADVISE, [a, l, advice, 0, 0, 0]))
    }

    /// `msync` over part of the region (`MS_ASYNC` 1 / `MS_SYNC` 4).
    pub fn msync(&self, off: u64, len: u64, flags: u64) -> Result<u64, Errno> {
        let (a, l) = self.span(off, len)?;
        ret(raw(abi_nr::MSYNC, [a, l, flags, 0, 0, 0]))
    }

    /// `mincore` over part of the region into `vec` (one byte per page,
    /// checked to fit).
    pub fn mincore(&self, off: u64, len: u64, vec: &mut [u8]) -> Result<u64, Errno> {
        let (a, l) = self.span(off, len)?;
        if (vec.len() as u64) < l.div_ceil(4096) {
            return Err(EINVAL);
        }
        ret(raw(abi_nr::MINCORE, [a, l, vec.as_mut_ptr() as u64, 0, 0, 0]))
    }

    /// `mprotect` the whole region to `prot` (it is never executed, read or
    /// written through Rust, whatever `prot` allows).
    pub fn mprotect(&self, prot: u64) -> Result<u64, Errno> {
        ret(raw(nr::MPROTECT, [self.addr, self.len, prot, 0, 0, 0]))
    }

    /// Make the page at `off` resident without a Rust reference into it:
    /// `read(2)` one byte of `src` there (the kernel writes it).
    pub fn fill_from(&self, src: &impl AsRawFd, off: u64) -> Result<u64, Errno> {
        const READ: u64 = 0;
        let (a, l) = self.span(off, 1)?;
        ret(raw(READ, [src.as_raw_fd() as u64, a, l, 0, 0, 0]))
    }
}

impl Drop for Anon {
    fn drop(&mut self) {
        let _ = raw(nr::MUNMAP, [self.addr, self.len, 0, 0, 0, 0]);
    }
}

/// `madvise` / `msync` / `mincore` at the null page, which is never mapped
/// (`mmap_min_addr`): `which` 0 = madvise(MADV_NORMAL), 1 = msync(MS_ASYNC),
/// 2 = mincore (into a one-byte vector).
pub fn null_page(which: u32) -> Result<u64, Errno> {
    let mut v = [0u8; 1];
    match which {
        0 => ret(raw(abi_nr::MADVISE, [0, 4096, 0, 0, 0, 0])),
        1 => ret(raw(abi_nr::MSYNC, [0, 4096, 1, 0, 0, 0])),
        _ => ret(raw(abi_nr::MINCORE, [0, 4096, v.as_mut_ptr() as u64, 0, 0, 0])),
    }
}

/// `mmap(addr, 4096, rw-, MAP_PRIVATE | MAP_ANONYMOUS | fixed)` below
/// `mmap_min_addr` (`addr` < 65536, nothing of the program lives there);
/// `noreplace`: `MAP_FIXED_NOREPLACE`, else `MAP_FIXED`. A mapping that was
/// made is unmapped at once.
pub fn mmap_low(addr: u64, noreplace: bool) -> Result<u64, Errno> {
    if addr >= 65536 {
        return Err(EINVAL);
    }
    let fixed = if noreplace { 0x10_0000 } else { 0x10 };
    let va = ret(raw(nr::MMAP, [addr, 4096, PROT_RW, 0x22 | fixed, u64::MAX, 0]))?;
    let _ = raw(nr::MUNMAP, [va, 4096, 0, 0, 0, 0]);
    Ok(va)
}

/// `mmap(hint, 4096, rw-, MAP_PRIVATE | MAP_ANONYMOUS)`: where a hint lands
/// (unmapped at once).
pub fn mmap_hint(hint: u64) -> Result<u64, Errno> {
    let va = ret(raw(nr::MMAP, [hint, 4096, PROT_RW, 0x22, u64::MAX, 0]))?;
    let _ = raw(nr::MUNMAP, [va, 4096, 0, 0, 0, 0]);
    Ok(va)
}

/// `pwritev2(fd, bufs, off, flags)`: the kernel only reads the slices.
pub fn pwritev2(fd: &impl AsRawFd, bufs: &[&[u8]], off: i64, flags: u64) -> Result<u64, Errno> {
    let iov: Vec<[u64; 2]> = bufs.iter().map(|b| [b.as_ptr() as u64, b.len() as u64]).collect();
    let a = [fd.as_raw_fd() as u64, iov.as_ptr() as u64, iov.len() as u64, off as u64, 0, flags];
    ret(raw(abi_nr::PWRITEV2, a))
}

/// `preadv2(fd, [buf], off, flags)`: the kernel writes at most `buf.len()`.
pub fn preadv2(fd: &impl AsRawFd, buf: &mut [u8], off: i64, flags: u64) -> Result<u64, Errno> {
    let iov = [[buf.as_mut_ptr() as u64, buf.len() as u64]];
    let a = [fd.as_raw_fd() as u64, iov.as_ptr() as u64, 1, off as u64, 0, flags];
    ret(raw(abi_nr::PREADV2, a))
}

/// `prctl(PR_SET_MDWE, bits, 0, 0, 0)`.
pub fn mdwe_set(bits: u64) -> Result<u64, Errno> {
    ret(raw(nr::PRCTL, [65, bits, 0, 0, 0, 0]))
}

/// `prctl(PR_GET_MDWE, 0, 0, 0, 0)`.
pub fn mdwe_get() -> Result<u64, Errno> {
    ret(raw(nr::PRCTL, [66, 0, 0, 0, 0, 0]))
}

/// `prctl(PR_SET_NO_NEW_PRIVS, arg2, arg3, arg4, arg5)` (only `1, 0, 0, 0`
/// is valid; the others are passed to see `EINVAL`). No pointers.
pub fn no_new_privs_set(args: [u64; 4]) -> Result<u64, Errno> {
    ret(raw(nr::PRCTL, [38, args[0], args[1], args[2], args[3], 0]))
}

/// `prctl(PR_GET_NO_NEW_PRIVS, arg2, arg3, arg4, arg5)`: 0 or 1. No pointers.
pub fn no_new_privs_get(args: [u64; 4]) -> Result<u64, Errno> {
    ret(raw(nr::PRCTL, [39, args[0], args[1], args[2], args[3], 0]))
}

/// `membarrier(cmd, flags, 0)`.
pub fn membarrier(cmd: u64, flags: u64) -> Result<u64, Errno> {
    ret(raw(abi_nr::MEMBARRIER, [cmd, flags, 0, 0, 0, 0]))
}

/// `close_range(first, last, CLOSE_RANGE_CLOEXEC | extra)`: with
/// `CLOEXEC` set the call never closes anything (only marks), whatever
/// `extra` holds.
pub fn close_range_cloexec(first: u32, last: u32, extra: u64) -> Result<u64, Errno> {
    const CLOEXEC: u64 = 4;
    ret(raw(abi_nr::CLOSE_RANGE, [u64::from(first), u64::from(last), CLOEXEC | extra, 0, 0, 0]))
}

/// `close_range(first, last, 0)` over descriptors this program owns: `fds`
/// must be exactly the numbers `first..=last` (every one of them, so nothing
/// else is closed); they are consumed.
pub fn close_range_owned(fds: Vec<OwnedFd>) -> Result<u64, Errno> {
    use std::os::fd::IntoRawFd;
    let mut raw_fds: Vec<i32> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    raw_fds.sort_unstable();
    let (Some(&first), Some(&last)) = (raw_fds.first(), raw_fds.last()) else { return Err(EINVAL) };
    if raw_fds.windows(2).any(|w| w[1] != w[0] + 1) {
        return Err(EINVAL);
    }
    for fd in fds {
        let _ = fd.into_raw_fd(); // closed by the call below
    }
    ret(raw(abi_nr::CLOSE_RANGE, [first as u64, last as u64, 0, 0, 0, 0]))
}

/// `utimensat(dirfd, path, times, flags)`: `times` are `[atime, mtime]` as
/// `(sec, nsec)` (`None`: a null pointer); the kernel only reads them and
/// the path.
pub fn utimensat(
    dirfd: i32,
    path: Option<&std::ffi::CStr>,
    times: Option<[(i64, i64); 2]>,
    flags: u64,
) -> Result<u64, Errno> {
    let ts = times.map(|t| [t[0].0, t[0].1, t[1].0, t[1].1]);
    let tp = ts.as_ref().map_or(0, |t| t.as_ptr() as u64);
    let pp = path.map_or(0, |p| p.as_ptr() as u64);
    ret(raw(abi_nr::UTIMENSAT, [dirfd as i64 as u64, pp, tp, flags, 0, 0]))
}

/// `eventfd2(0, EFD_CLOEXEC)`.
pub fn eventfd() -> Result<OwnedFd, Errno> {
    ret(raw(abi_nr::EVENTFD2, [0, 0o2_000_000, 0, 0, 0, 0])).map(adopt)
}

/// `epoll_create1(EPOLL_CLOEXEC)`.
pub fn epoll_create() -> Result<OwnedFd, Errno> {
    ret(raw(abi_nr::EPOLL_CREATE1, [0o2_000_000, 0, 0, 0, 0, 0])).map(adopt)
}

/// `epoll_ctl(ep, EPOLL_CTL_ADD, fd, { events, data })`.
pub fn epoll_add(ep: &impl AsRawFd, fd: &impl AsRawFd, events: u32, data: u64) -> Result<u64, Errno> {
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&events.to_le_bytes());
    ev[4..].copy_from_slice(&data.to_le_bytes());
    ret(raw(abi_nr::EPOLL_CTL, [ep.as_raw_fd() as u64, 1, fd.as_raw_fd() as u64, ev.as_ptr() as u64, 0, 0]))
}

/// `epoll_pwait2(ep, events, max, timeout, NULL, 8)`: `(events, data)` of
/// what was ready; `timeout` `None` is a null pointer (wait forever).
pub fn epoll_pwait2(ep: &impl AsRawFd, max: usize, timeout: Option<(i64, i64)>) -> Result<Vec<(u32, u64)>, Errno> {
    let mut out = vec![0u8; 12 * max.max(1)];
    let ts = timeout.map(|(s, n)| [s, n]);
    let tp = ts.as_ref().map_or(0, |t| t.as_ptr() as u64);
    let n = ret(raw(abi_nr::EPOLL_PWAIT2, [ep.as_raw_fd() as u64, out.as_mut_ptr() as u64, max as u64, tp, 0, 8]))?;
    let n = (n as usize).min(max);
    Ok(out[..12 * n]
        .chunks(12)
        .map(|e| (u32::from_le_bytes(e[..4].try_into().unwrap()), u64::from_le_bytes(e[4..].try_into().unwrap())))
        .collect())
}

/// `struct mmsghdr` array for `msgs` iovecs (pointers into the caller's
/// buffers, kept alive by the caller for the call).
fn mmsghdrs(iov: &[[u64; 2]]) -> Vec<[u64; 8]> {
    iov.iter()
        .map(|v| {
            let mut h = [0u64; 8];
            h[2] = v as *const [u64; 2] as u64; // msg_iov
            h[3] = 1; // msg_iovlen
            h
        })
        .collect()
}

/// `sendmmsg(fd, msgs, flags)`: each message one datagram; the kernel only
/// reads the payloads. The `msg_len`s of the messages sent.
pub fn sendmmsg(fd: &impl AsRawFd, msgs: &[&[u8]], flags: u64) -> Result<Vec<u32>, Errno> {
    let iov: Vec<[u64; 2]> = msgs.iter().map(|m| [m.as_ptr() as u64, m.len() as u64]).collect();
    let mut hdrs = mmsghdrs(&iov);
    let n =
        ret(raw(abi_nr::SENDMMSG, [fd.as_raw_fd() as u64, hdrs.as_mut_ptr() as u64, hdrs.len() as u64, flags, 0, 0]))?;
    Ok(hdrs.iter().take((n as usize).min(hdrs.len())).map(|h| h[7] as u32).collect())
}

/// `recvmmsg(fd, bufs, flags, timeout)`: one datagram into each buffer
/// (the kernel writes at most each buffer's length). The `msg_len`s.
pub fn recvmmsg(
    fd: &impl AsRawFd,
    bufs: &mut [Vec<u8>],
    flags: u64,
    timeout: Option<(i64, i64)>,
) -> Result<Vec<u32>, Errno> {
    let iov: Vec<[u64; 2]> = bufs.iter_mut().map(|b| [b.as_mut_ptr() as u64, b.len() as u64]).collect();
    let mut hdrs = mmsghdrs(&iov);
    let ts = timeout.map(|(s, n)| [s, n]);
    let tp = ts.as_ref().map_or(0, |t| t.as_ptr() as u64);
    let n =
        ret(raw(abi_nr::RECVMMSG, [fd.as_raw_fd() as u64, hdrs.as_mut_ptr() as u64, hdrs.len() as u64, flags, tp, 0]))?;
    Ok(hdrs.iter().take((n as usize).min(hdrs.len())).map(|h| h[7] as u32).collect())
}

/// `socket(AF_INET, ty | SOCK_CLOEXEC, 0)`.
pub fn inet_socket(ty: u64) -> Result<OwnedFd, Errno> {
    ret(raw(abi_nr::SOCKET, [2, ty | 0o2_000_000, 0, 0, 0, 0])).map(adopt)
}

/// `fcntl(fd, cmd, &flock)`: a record-lock command on a 32-byte
/// `struct flock`, which the kernel may write back (`F_GETLK`).
pub fn fcntl_lock(fd: &impl AsRawFd, cmd: u32, flock: &mut [u8; 32]) -> Result<u64, Errno> {
    ret(raw(abi_nr::FCNTL, [fd.as_raw_fd() as u64, u64::from(cmd), flock.as_mut_ptr() as u64, 0, 0, 0]))
}

/// `syslog(action, buf, buf.len())`: the kernel writes at most `buf.len()`
/// bytes into `buf` (`READ_ALL`) or none.
pub fn syslog(action: u64, buf: &mut [u8]) -> Result<u64, Errno> {
    ret(raw(abi_nr::SYSLOG, [action, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]))
}

/// `connect(fd, { AF_INET, port, ip }, 16)`: the kernel only reads the
/// address.
pub fn connect_in(fd: &impl AsRawFd, ip: [u8; 4], port: u16) -> Result<u64, Errno> {
    let mut sin = [0u8; 16];
    sin[..2].copy_from_slice(&2u16.to_le_bytes());
    sin[2..4].copy_from_slice(&port.to_be_bytes());
    sin[4..8].copy_from_slice(&ip);
    ret(raw(abi_nr::CONNECT, [fd.as_raw_fd() as u64, sin.as_ptr() as u64, 16, 0, 0, 0]))
}

/// `getsockopt(fd, SOL_SOCKET, SO_ERROR)`: the pending error (read once).
pub fn so_error(fd: &impl AsRawFd) -> Result<i32, Errno> {
    let mut v = 0i32;
    let mut len = 4u32;
    let (vp, lp) = (&raw mut v as u64, &raw mut len as u64);
    ret(raw(abi_nr::GETSOCKOPT, [fd.as_raw_fd() as u64, 1, 4, vp, lp, 0]))?;
    Ok(v)
}

// ---- Asynchronous signals (`signals`) ----------------------------------------------

/// Deliveries per signal (1..=64).
static ASIG_COUNT: [AtomicU64; 65] = [const { AtomicU64::new(0) }; 65];
/// The latest delivery: signal, `si_code`, `si_pid`, `si_status`.
static ASIG_LAST: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// The handler of [`on_signal`]: counts the delivery and keeps its
/// `siginfo`. Async-signal-safe: atomics only.
extern "C" fn async_handler(sig: i32, info: *const u8, _uc: *mut u8) {
    // SAFETY: the kernel passes this delivery's 128-byte siginfo on our
    // stack, alive until we return; the reads stay inside it, unaligned.
    let (code, pid, status) = unsafe {
        (
            info.add(8).cast::<i32>().read_unaligned(),
            info.add(16).cast::<i32>().read_unaligned(),
            info.add(24).cast::<i32>().read_unaligned(),
        )
    };
    for (i, v) in [sig, code, pid, status].into_iter().enumerate() {
        ASIG_LAST[i].store(v as u32 as u64, Ordering::Relaxed);
    }
    if let Some(c) = ASIG_COUNT.get(sig as usize) {
        c.fetch_add(1, Ordering::Release);
    }
}

/// Handle `signo` with a counting handler (SA_SIGINFO | SA_RESTORER, and
/// SA_RESTART if `restart`).
pub fn on_signal(signo: u64, restart: bool) -> Result<(), Errno> {
    const SA_SIGINFO: u64 = 4;
    const SA_RESTORER: u64 = 0x0400_0000;
    const SA_RESTART: u64 = 0x1000_0000;
    let handler: extern "C" fn(i32, *const u8, *mut u8) = async_handler;
    let flags = SA_SIGINFO | SA_RESTORER | if restart { SA_RESTART } else { 0 };
    let act = [handler as *const () as usize as u64, flags, nt_restore_rt as *const () as usize as u64, 0];
    ret(raw(nr::RT_SIGACTION, [signo, act.as_ptr() as u64, 0, 8, 0, 0])).map(|_| ())
}

/// How many times [`on_signal`]'s handler ran for `signo`.
pub fn signal_count(signo: u64) -> u64 {
    ASIG_COUNT.get(signo as usize).map_or(0, |c| c.load(Ordering::Acquire))
}

/// The latest delivery's (signal, `si_code`, `si_pid`, `si_status`).
pub fn last_signal() -> [i32; 4] {
    core::array::from_fn(|i| ASIG_LAST[i].load(Ordering::Relaxed) as u32 as i32)
}

mod sig_nr {
    pub const RT_SIGPROCMASK: u64 = 14;
    pub const GETTID: u64 = 186;
    pub const KILL: u64 = 62;
    pub const TGKILL: u64 = 234;
    pub const SETSID: u64 = 112;
    pub const RT_SIGPENDING: u64 = 127;
    pub const RT_SIGTIMEDWAIT: u64 = 128;
    pub const RT_SIGSUSPEND: u64 = 130;
}

/// `rt_sigprocmask(how, &set, &old)`: the previous mask.
pub fn sigprocmask(how: u64, set: u64) -> Result<u64, Errno> {
    let mut old = 0u64;
    ret(raw(sig_nr::RT_SIGPROCMASK, [how, (&raw const set) as u64, (&raw mut old) as u64, 8, 0, 0]))?;
    Ok(old)
}

/// The current signal mask.
pub fn sigmask() -> Result<u64, Errno> {
    let mut old = 0u64;
    ret(raw(sig_nr::RT_SIGPROCMASK, [0, 0, (&raw mut old) as u64, 8, 0, 0]))?;
    Ok(old)
}

/// `rt_sigpending`.
pub fn sigpending() -> Result<u64, Errno> {
    let mut set = 0u64;
    ret(raw(sig_nr::RT_SIGPENDING, [(&raw mut set) as u64, 8, 0, 0, 0, 0]))?;
    Ok(set)
}

/// `rt_sigsuspend(&mask)`: it only ever fails (`EINTR` after a handler).
pub fn sigsuspend(mask: u64) -> Errno {
    ret(raw(sig_nr::RT_SIGSUSPEND, [(&raw const mask) as u64, 8, 0, 0, 0, 0])).err().unwrap_or(0)
}

/// `rt_sigtimedwait(&set, &info, timeout)`: the signal taken and its
/// (`si_code`, `si_pid`).
pub fn sigtimedwait(set: u64, timeout_ns: Option<u64>) -> Result<(i32, i32, i32), Errno> {
    let mut info = [0u8; 128];
    let ts = timeout_ns.map(|ns| [ns / 1_000_000_000, ns % 1_000_000_000]);
    let tsp = ts.as_ref().map_or(0, |t| t.as_ptr() as u64);
    let signo = ret(raw(sig_nr::RT_SIGTIMEDWAIT, [(&raw const set) as u64, info.as_mut_ptr() as u64, tsp, 8, 0, 0]))?;
    let g = |o: usize| i32::from_le_bytes(info[o..o + 4].try_into().expect("4 bytes"));
    Ok((signo as i32, g(8), g(16)))
}

pub fn gettid() -> u32 {
    raw(sig_nr::GETTID, [0; 6]) as u32
}

pub fn kill(pid: u32, signo: u64) -> Result<(), Errno> {
    ret(raw(sig_nr::KILL, [u64::from(pid), signo, 0, 0, 0, 0])).map(|_| ())
}

pub fn tgkill(tgid: u32, tid: u32, signo: u64) -> Result<(), Errno> {
    ret(raw(sig_nr::TGKILL, [u64::from(tgid), u64::from(tid), signo, 0, 0, 0])).map(|_| ())
}

pub fn setsid() -> Result<u64, Errno> {
    ret(raw(sig_nr::SETSID, [0; 6]))
}

// ---- Landlock + directory scopes ---------------------------------------------------

mod landlock_nr {
    pub const CREATE_RULESET: u64 = 444;
    pub const ADD_RULE: u64 = 445;
    pub const RESTRICT_SELF: u64 = 446;
}

/// `landlock_create_ruleset(NULL, 0, VERSION)`: the ABI version.
pub fn landlock_abi() -> Result<u64, Errno> {
    ret(raw(landlock_nr::CREATE_RULESET, [0, 0, 1, 0, 0, 0]))
}

/// `landlock_create_ruleset` handling `handled` (`handled_access_fs`; the
/// next 8 bytes `handled_access_net`, `attr_size` 8 or 16).
pub fn landlock_ruleset(handled: u64, net: u64, size: u64) -> Result<OwnedFd, Errno> {
    let attr = [handled, net];
    if size > 16 {
        return Err(EINVAL);
    }
    // The kernel reads `size <= 16` bytes of `attr`.
    ret(raw(landlock_nr::CREATE_RULESET, [attr.as_ptr() as u64, size, 0, 0, 0, 0])).map(adopt)
}

/// `landlock_add_rule(ruleset, PATH_BENEATH, {allowed, parent}, 0)`.
pub fn landlock_add_rule(ruleset: &impl AsRawFd, allowed: u64, parent: &impl AsRawFd) -> Result<u64, Errno> {
    // struct landlock_path_beneath_attr is packed: u64 then s32.
    let mut attr = [0u8; 12];
    attr[..8].copy_from_slice(&allowed.to_le_bytes());
    attr[8..].copy_from_slice(&parent.as_raw_fd().to_le_bytes());
    let fd = ruleset.as_raw_fd() as u64;
    ret(raw(landlock_nr::ADD_RULE, [fd, 1, attr.as_ptr() as u64, 0, 0, 0]))
}

/// `landlock_restrict_self(ruleset, 0)`.
pub fn landlock_restrict_self(ruleset: &impl AsRawFd) -> Result<u64, Errno> {
    ret(raw(landlock_nr::RESTRICT_SELF, [ruleset.as_raw_fd() as u64, 0, 0, 0, 0, 0]))
}

/// `prctl(PR_AETHERION_CAPS, SCOPE_PATH, handle, buf, len)`.
pub fn caps_scope_path(handle: u64) -> Result<String, Errno> {
    let mut buf = [0u8; 256];
    let n = ret(raw(nr::PRCTL, [0x5043_0001, 6, handle, buf.as_mut_ptr() as u64, buf.len() as u64, 0]))?;
    Ok(String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

/// `prctl(PR_AETHERION_CAPS, RESTRICT_DIRS, entries, n)` with
/// `(directory, rights)` pairs.
pub fn caps_restrict_dirs(dirs: &[(&dyn AsRawFd, u32)]) -> Result<u64, Errno> {
    let mut b = Vec::with_capacity(dirs.len() * 8);
    for (fd, rights) in dirs {
        b.extend_from_slice(&fd.as_raw_fd().to_le_bytes());
        b.extend_from_slice(&rights.to_le_bytes());
    }
    // The kernel reads `dirs.len() * 8` bytes.
    ret(raw(nr::PRCTL, [0x5043_0001, 5, b.as_ptr() as u64, dirs.len() as u64, 0, 0]))
}

// ---- mremap -----------------------------------------------------------------------

const MREMAP: u64 = 25;
/// `MREMAP_MAYMOVE`.
pub const MREMAP_MAYMOVE: u64 = 1;
/// `MREMAP_FIXED`.
pub const MREMAP_FIXED: u64 = 2;
/// `MREMAP_DONTUNMAP`.
pub const MREMAP_DONTUNMAP: u64 = 4;

/// An anonymous read-write mapping this module owns, reached only through
/// atomic words: never Rust memory that `mremap` could move from under a
/// reference. [`remap`](Self::remap) and [`remap_onto`](Self::remap_onto)
/// take `&mut self`, so no word is borrowed while the mapping moves; every
/// range a call may change (this mapping's, a target's) is owned here.
/// Unmapped on drop.
pub struct AnonMap {
    addr: u64,
    len: u64,
}

impl AnonMap {
    /// `len` bytes (whole pages) of fresh `MAP_PRIVATE | MAP_ANONYMOUS`
    /// memory, rw-.
    pub fn new(len: u64) -> Result<Self, Errno> {
        Self::map(0, len, 0x22)
    }

    /// The same at exactly `addr`, with `MAP_FIXED_NOREPLACE`: never
    /// replaces anything (`EEXIST` if something is mapped there).
    pub fn at(addr: u64, len: u64) -> Result<Self, Errno> {
        Self::map(addr, len, 0x22 | 0x10_0000)
    }

    fn map(addr: u64, len: u64, flags: u64) -> Result<Self, Errno> {
        if len == 0 || len % 4096 != 0 {
            return Err(EINVAL);
        }
        let va = ret(raw(nr::MMAP, [addr, len, PROT_RW, flags, u64::MAX, 0]))?;
        if addr != 0 && va != addr {
            let _ = raw(nr::MUNMAP, [va, len, 0, 0, 0, 0]);
            return Err(EINVAL);
        }
        Ok(Self { addr: va, len })
    }

    /// Start address.
    pub fn addr(&self) -> u64 {
        self.addr
    }

    /// Length in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// The memory as words.
    pub fn words(&self) -> &[AtomicU64] {
        // SAFETY: `[addr, addr + len)` is mapped rw- (page-aligned, so
        // 8-byte aligned) and owned by `self`; only `&mut self` methods and
        // `drop` move or unmap it, and those cannot run while this borrow
        // lives. Atomics tolerate a forked process's concurrent stores to a
        // shared mapping.
        unsafe { std::slice::from_raw_parts(self.addr as *const AtomicU64, (self.len / 8) as usize) }
    }

    /// `mremap(addr, len, new_len, flags)` without `MREMAP_FIXED` (the
    /// kernel picks any new address: refused here with `EINVAL`, nothing
    /// sent). On success the mapping is wherever the kernel put it, `new_len`
    /// long.
    pub fn remap(&mut self, new_len: u64, flags: u64) -> Result<(), Errno> {
        if flags & MREMAP_FIXED != 0 || new_len % 4096 != 0 {
            return Err(EINVAL);
        }
        let va = ret(raw(MREMAP, [self.addr, self.len, new_len, flags, 0, 0]))?;
        self.addr = va;
        self.len = new_len;
        Ok(())
    }

    /// `mremap(addr, len, target.len(), flags | MREMAP_FIXED, target.addr())`:
    /// move (and resize) onto `target`, whose range is ours to replace. It is
    /// consumed either way: on success its range is this mapping's, on a
    /// refusal it is unmapped.
    pub fn remap_onto(&mut self, target: AnonMap, flags: u64) -> Result<(), Errno> {
        let (to, len) = (target.addr, target.len);
        let r = ret(raw(MREMAP, [self.addr, self.len, len, flags | MREMAP_FIXED, to, 0]));
        match r {
            Ok(va) if va == to => {
                std::mem::forget(target);
                self.addr = to;
                self.len = len;
                Ok(())
            }
            Ok(va) => {
                // Not where asked (no Linux kernel does this): follow it,
                // and let the target go.
                self.addr = va;
                self.len = len;
                Err(EINVAL)
            }
            Err(e) => Err(e),
        }
    }

    /// `mremap(addr, 8192, 8192, MAYMOVE | FIXED, addr + 4096)`: a target
    /// overlapping the old range (the mapping must have at least three
    /// pages), which Linux refuses. Consumes the mapping: whatever the call
    /// did happened inside its range, which is unmapped afterwards.
    pub fn remap_overlapping(self) -> Result<u64, Errno> {
        if self.len < 3 * 4096 {
            return Err(EINVAL);
        }
        ret(raw(MREMAP, [self.addr, 8192, 8192, MREMAP_MAYMOVE | MREMAP_FIXED, self.addr + 4096, 0]))
    }
}

impl Drop for AnonMap {
    fn drop(&mut self) {
        let _ = raw(nr::MUNMAP, [self.addr, self.len, 0, 0, 0, 0]);
    }
}

/// `mremap(0x1000, 4096, 8192, MREMAP_MAYMOVE)`: below `mmap_min_addr`,
/// where nothing is ever mapped (so no memory of ours can move; Linux and
/// Aetherion answer `EFAULT`). A mapping a broken kernel made anyway would
/// only leak.
pub fn mremap_low_page() -> Result<u64, Errno> {
    ret(raw(MREMAP, [0x1000, 4096, 8192, MREMAP_MAYMOVE, 0, 0]))
}

/// What `waitid` reported: `si_signo`, `si_code`, `si_pid`, `si_uid`,
/// `si_status` (all 0 for a `WNOHANG` call that found nobody).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitInfo {
    pub signo: i32,
    pub code: i32,
    pub pid: i32,
    pub uid: u32,
    pub status: i32,
}

/// `waitid(idtype, id, &info, options, NULL)` (system call 247). The
/// kernel writes at most the 128-byte `siginfo_t` it is given; the buffer
/// starts as 0xff so a field it leaves alone shows.
pub fn waitid(idtype: u32, id: i32, options: u64) -> Result<WaitInfo, Errno> {
    let mut b = [0xffu8; 128];
    ret(raw(247, [u64::from(idtype), id as u32 as u64, b.as_mut_ptr() as u64, options, 0, 0]))?;
    let g = |o: usize| i32::from_le_bytes(b[o..o + 4].try_into().expect("4"));
    Ok(WaitInfo { signo: g(0), code: g(8), pid: g(16), uid: g(20) as u32, status: g(24) })
}

/// `link(from, to)` (system call 86).
pub fn link(from: &std::ffi::CStr, to: &std::ffi::CStr) -> Result<(), Errno> {
    ret(raw(86, [from.as_ptr() as u64, to.as_ptr() as u64, 0, 0, 0, 0])).map(|_| ())
}

/// `linkat(olddir, from, newdir, to, flags)` (system call 265); a
/// directory of `None` is `AT_FDCWD`.
pub fn linkat(
    olddir: Option<&impl AsRawFd>,
    from: &std::ffi::CStr,
    newdir: Option<&impl AsRawFd>,
    to: &std::ffi::CStr,
    flags: u64,
) -> Result<(), Errno> {
    ret(raw(265, [at_dir(olddir), from.as_ptr() as u64, at_dir(newdir), to.as_ptr() as u64, flags, 0])).map(|_| ())
}

fn at_dir(d: Option<&impl AsRawFd>) -> u64 {
    d.map_or(-100i64 as u64, |f| f.as_raw_fd() as u32 as u64)
}

// ---------------------------------------------------------------------------
// `nt-test wow64` (PUI-41): 32-bit code on the Linux selectors. A blob of
// compatibility-mode code (assembled into .rodata, copied to a fixed page
// below 4 GiB and made r-x) is entered with a far return to 0x23 and comes
// back with a far return to 0x33. It makes `int $0x80` calls
// (`getpid`, `set_thread_area`), loads FS from its TLS slot and GS from LDT
// entry 0, spins through preemptions checking both, and raises `ud2`,
// a compat-mode `SYSCALL` and `SYSENTER`, each caught by an asm handler
// (64-bit, no TLS: FS still holds the 32-bit slot) that records the
// signal and `REG_CSGSFS` and returns through `rt_sigreturn` to 32-bit code.
// The fixed layout below is shared with the asm (numbers repeated there).

/// The code page and the data area (results, descriptors, the 32-bit
/// stack, which signal frames land on too).
pub const WOW_CODE: u64 = 0x1000_0000;
pub const WOW_DATA: u64 = 0x1001_0000;
const WOW_DATA_LEN: u64 = 0x1_0000;

/// Offsets into the data area.
pub mod wow {
    pub const GETPID: u64 = 0x10;
    pub const SET_TLS_RET: u64 = 0x14;
    pub const FS0: u64 = 0x18;
    pub const GS0: u64 = 0x1c;
    pub const SPIN_OK: u64 = 0x20;
    pub const FS_AFTER_SIGNAL: u64 = 0x24;
    pub const AFTER_SYSCALL: u64 = 0x28;
    pub const AFTER_SYSENTER: u64 = 0x2c;
    pub const ITERATIONS: u64 = 0x30;
    pub const MAGIC_FS: u64 = 0x34;
    pub const MAGIC_GS: u64 = 0x38;
    pub const SIGNALS: u64 = 0x58;
    pub const GETPID_AGAIN: u64 = 0x60;
    pub const USER_DESC: u64 = 0x100;
    /// 8 records of (signo, trapno, csgsfs, rip), 32 bytes each.
    pub const RECORDS: u64 = 0x200;
    pub const TLS_MEM: u64 = 0x800;
    pub const LDT_MEM: u64 = 0xa00;
}

global_asm!(
    ".section .rodata.nt32,\"a\"",
    ".p2align 4",
    ".globl nt32_start",
    "nt32_start:",
    ".code64",
    // Offset 0: the way back from 32-bit code (far return to 0x33 here).
    "nt32_back:",
    "    xor eax, eax",
    "    mov fs, ax",
    "    mov gs, ax",
    "    mov rcx, 0x10010000",
    "    mov rsp, qword ptr [rcx]",
    // FS base back for musl (arch_prctl(ARCH_SET_FS, saved)); no TLS
    // access before it.
    "    mov rsi, qword ptr [rcx + 8]",
    "    mov edi, 0x1002",
    "    mov eax, 158",
    "    syscall",
    "    pop r15",
    "    pop r14",
    "    pop r13",
    "    pop r12",
    "    pop rbp",
    "    pop rbx",
    "    ret",
    // Offset 0x80: the 32-bit entry (an assembly error if the stub grew
    // past it).
    ".org nt32_start + 0x80",
    ".code32",
    // int $0x80 getpid
    "    mov eax, 20",
    "    int 0x80",
    "    mov dword ptr [0x10010010], eax",
    // int $0x80 set_thread_area(&desc): entry -1, written back
    "    mov ebx, 0x10010100",
    "    mov eax, 243",
    "    int 0x80",
    "    mov dword ptr [0x10010014], eax",
    // FS = (entry << 3) | 3, then fs:[0]
    "    mov eax, dword ptr [0x10010100]",
    "    shl eax, 3",
    "    or eax, 3",
    "    mov fs, ax",
    "    mov eax, dword ptr fs:[0]",
    "    mov dword ptr [0x10010018], eax",
    // GS = LDT entry 0 (0x07), then gs:[0]
    "    mov eax, 7",
    "    mov gs, ax",
    "    mov eax, dword ptr gs:[0]",
    "    mov dword ptr [0x1001001c], eax",
    // Spin through preemptions: both bases must hold every time.
    "    mov ecx, dword ptr [0x10010030]",
    "2:",
    "    mov eax, dword ptr fs:[0]",
    "    cmp eax, dword ptr [0x10010034]",
    "    jne 3f",
    "    mov eax, dword ptr gs:[0]",
    "    cmp eax, dword ptr [0x10010038]",
    "    jne 3f",
    "    dec ecx",
    "    jnz 2b",
    "    mov dword ptr [0x10010020], 1",
    "3:",
    // A signal from 32-bit code, back into it through rt_sigreturn.
    "    ud2",
    "    mov eax, dword ptr fs:[0]",
    "    mov dword ptr [0x10010024], eax",
    // Compat-mode SYSCALL (CSTAR) and SYSENTER: both refused as signals.
    "    .byte 0x0f, 0x05",
    "    mov dword ptr [0x10010028], 1",
    "    .byte 0x0f, 0x34",
    "    mov dword ptr [0x1001002c], 1",
    "    mov eax, 20",
    "    int 0x80",
    "    mov dword ptr [0x10010060], eax",
    // Back to 64-bit: far return to 0x33 at the stub below.
    "    push 0x33",
    "    push 0x10000000",
    "    retf",
    ".code64",
    ".globl nt32_end",
    "nt32_end:",
    ".text",
    ".p2align 4",
    // nt_wow64_enter(eip): save the 64-bit state, DS/ES = 0x2b, the low
    // stack, far return to 0x23:eip.
    ".globl nt_wow64_enter",
    "nt_wow64_enter:",
    "    push rbx",
    "    push rbp",
    "    push r12",
    "    push r13",
    "    push r14",
    "    push r15",
    "    mov rax, qword ptr fs:[0]",
    "    mov rcx, 0x10010000",
    "    mov qword ptr [rcx + 8], rax",
    "    mov qword ptr [rcx], rsp",
    "    mov eax, 0x2b",
    "    mov ds, ax",
    "    mov es, ax",
    "    mov rsp, 0x10020000",
    "    push 0x23",
    "    push rdi",
    "    retfq",
    // The SIGILL / SIGSEGV handler of the 32-bit code: records (signo,
    // trapno, csgsfs, rip) and skips the 2-byte instruction. Touches no TLS.
    ".globl nt_wow64_handler",
    "nt_wow64_handler:",
    "    mov rcx, 0x10010000",
    "    mov eax, dword ptr [rcx + 0x58]",
    "    cmp eax, 8",
    "    jae 4f",
    "    shl eax, 5",
    "    lea r8, [rcx + rax + 0x200]",
    "    mov dword ptr [r8], edi",
    "    mov dword ptr [r8 + 4], 0",
    "    mov rax, qword ptr [rdx + 40 + 20 * 8]",
    "    mov qword ptr [r8 + 8], rax",
    "    mov rax, qword ptr [rdx + 40 + 18 * 8]",
    "    mov qword ptr [r8 + 16], rax",
    "    mov rax, qword ptr [rdx + 40 + 16 * 8]",
    "    mov qword ptr [r8 + 24], rax",
    "4:",
    "    inc dword ptr [rcx + 0x58]",
    "    add qword ptr [rdx + 40 + 16 * 8], 2",
    "    ret",
    // int $0x80 from 64-bit code: getpid.
    ".globl nt_int80_getpid",
    "nt_int80_getpid:",
    "    push rbx",
    "    mov eax, 20",
    "    int 0x80",
    "    pop rbx",
    "    ret",
);

// SAFETY: these name the labels above. `nt32_start` / `nt32_end` bound the
// 32-bit blob (used for their addresses only); `nt_wow64_enter` takes the
// entry EIP in rdi, preserves the C ABI's callee-saved registers and
// returns (from the blob's stub) with musl's FS base back; the handler is a
// SA_SIGINFO handler; `nt_int80_getpid` returns the call's result in rax.
unsafe extern "C" {
    static nt32_start: u8;
    static nt32_end: u8;
    fn nt_wow64_enter(eip: u64);
    fn nt_wow64_handler();
    fn nt_int80_getpid() -> i64;
}

/// `int $0x80` with EAX = 20 from 64-bit code.
pub fn int80_getpid() -> i64 {
    // SAFETY: the stub only makes the call (clobbering rax, rbx saved).
    unsafe { nt_int80_getpid() }
}

static WOW_TAKEN: AtomicU8 = AtomicU8::new(0);

/// The fixed low pages: owned (mapped with `MAP_FIXED_NOREPLACE`, never a
/// Rust reference) and unmapped on drop. One at a time.
pub struct Wow64 {
    _not_send: PhantomData<*const ()>,
}

impl Wow64 {
    /// Map the blob r-x at [`WOW_CODE`] and the data area rw- at
    /// [`WOW_DATA`].
    pub fn new() -> Result<Self, Errno> {
        if WOW_TAKEN.swap(1, Ordering::AcqRel) != 0 {
            return Err(EINVAL);
        }
        let noreplace = 0x10_0000;
        let fail = |e| {
            let _ = raw(nr::MUNMAP, [WOW_CODE, 4096, 0, 0, 0, 0]);
            let _ = raw(nr::MUNMAP, [WOW_DATA, WOW_DATA_LEN, 0, 0, 0, 0]);
            WOW_TAKEN.store(0, Ordering::Release);
            e
        };
        ret(raw(nr::MMAP, [WOW_CODE, 4096, PROT_RW, 0x22 | noreplace, u64::MAX, 0])).map_err(fail)?;
        ret(raw(nr::MMAP, [WOW_DATA, WOW_DATA_LEN, PROT_RW, 0x22 | noreplace, u64::MAX, 0])).map_err(fail)?;
        let (start, end) = (&raw const nt32_start as u64, &raw const nt32_end as u64);
        let len = (end - start) as usize;
        if len > 4096 {
            return Err(fail(EINVAL));
        }
        // SAFETY: the source is the blob in .rodata (`len` bytes between
        // its labels); the destination is the page mapped rw- just above,
        // which nothing else uses.
        unsafe { std::ptr::copy_nonoverlapping(start as *const u8, WOW_CODE as *mut u8, len) };
        ret(raw(nr::MPROTECT, [WOW_CODE, 4096, 5, 0, 0, 0])).map_err(fail)?;
        Ok(Self { _not_send: PhantomData })
    }

    fn check(off: u64, len: u64) {
        assert!(off.checked_add(len).is_some_and(|e| e <= 0x1000), "outside the result area");
    }

    pub fn read_u32(&self, off: u64) -> u32 {
        Self::check(off, 4);
        // SAFETY: inside the data area this value owns (mapped rw-).
        unsafe { ((WOW_DATA + off) as *const u32).read_volatile() }
    }

    pub fn read_u64(&self, off: u64) -> u64 {
        Self::check(off, 8);
        // SAFETY: as `read_u32`.
        unsafe { ((WOW_DATA + off) as *const u64).read_unaligned() }
    }

    pub fn write(&self, off: u64, data: &[u8]) {
        Self::check(off, data.len() as u64);
        // SAFETY: inside the data area this value owns (mapped rw-).
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), (WOW_DATA + off) as *mut u8, data.len()) };
    }

    /// Install the asm handler for SIGILL and SIGSEGV.
    pub fn install_handlers(&self) -> Result<(), Errno> {
        const SA_SIGINFO: u64 = 4;
        const SA_RESTORER: u64 = 0x0400_0000;
        let act = [
            nt_wow64_handler as *const () as usize as u64,
            SA_SIGINFO | SA_RESTORER,
            nt_restore_rt as *const () as usize as u64,
            0,
        ];
        for signo in [4u64, 11] {
            ret(raw(nr::RT_SIGACTION, [signo, act.as_ptr() as u64, 0, 8, 0, 0]))?;
        }
        Ok(())
    }

    /// Run the blob from its start: returns once it far-returned to 64-bit
    /// code (the results are in the data area).
    pub fn run(&self) {
        // SAFETY: the blob is mapped r-x at WOW_CODE, the data area and its
        // stack at WOW_DATA; the enter stub saves every callee-saved
        // register and RSP there, and the blob's 64-bit stub restores them
        // and musl's FS base before it returns here. Nothing of Rust runs
        // in between (signals go to the asm handler, installed by the
        // caller, which uses no TLS).
        unsafe { nt_wow64_enter(WOW_CODE + 0x80) }
    }
}

impl Drop for Wow64 {
    fn drop(&mut self) {
        let _ = raw(nr::MUNMAP, [WOW_CODE, 4096, 0, 0, 0, 0]);
        let _ = raw(nr::MUNMAP, [WOW_DATA, WOW_DATA_LEN, 0, 0, 0, 0]);
        WOW_TAKEN.store(0, Ordering::Release);
    }
}

/// `set_thread_area` / `get_thread_area` / `modify_ldt` on a 16-byte
/// `user_desc` buffer (the kernel reads and writes exactly that).
pub fn set_thread_area(desc: &mut [u8; 16]) -> Result<u64, Errno> {
    ret(raw(205, [desc.as_mut_ptr() as u64, 0, 0, 0, 0, 0]))
}

pub fn get_thread_area(desc: &mut [u8; 16]) -> Result<u64, Errno> {
    ret(raw(211, [desc.as_mut_ptr() as u64, 0, 0, 0, 0, 0]))
}

/// `modify_ldt(func, buf, buf.len())`: the raw (unsigned int) result.
pub fn modify_ldt(func: u64, buf: &mut [u8]) -> u64 {
    raw(154, [func, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]) as u64
}

/// How [`forge_handler`] rewrites the frame it returns through.
static FORGE: AtomicU8 = AtomicU8::new(0);

/// A SIGILL handler that returns through a forged `REG_CSGSFS`: mode 1 =
/// the kernel code selector, 2 = the 32-bit code selector with RIP left
/// above 4 GiB. The kernel must end the process with SIGSEGV either way.
extern "C" fn forge_handler(_sig: i32, _info: *const u8, uc: *mut u8) {
    // SAFETY: the ucontext the kernel passed (gregs at byte 40, REG_CSGSFS
    // = index 18), live until we return.
    unsafe {
        let csgsfs = uc.add(40 + 18 * 8).cast::<u64>();
        let v = csgsfs.read_unaligned() & !0xffff;
        let cs = if FORGE.load(Ordering::Acquire) == 1 { 0x08 } else { 0x23 };
        csgsfs.write_unaligned(v | cs);
        // Past the `ud2`: were the forged frame ever resumed, the probe
        // would simply return (and the child report it).
        let rip = uc.add(40 + 16 * 8).cast::<u64>();
        rip.write_unaligned(rip.read_unaligned() + 2);
    }
}

/// In a forked child: return from a `ud2` through a forged frame (see
/// [`forge_handler`]). Returns only if the kernel resumed it.
pub fn forged_sigreturn(mode: u8) -> Result<(), Errno> {
    const SA_SIGINFO: u64 = 4;
    const SA_RESTORER: u64 = 0x0400_0000;
    FORGE.store(mode, Ordering::Release);
    let handler: extern "C" fn(i32, *const u8, *mut u8) = forge_handler;
    let act =
        [handler as *const () as usize as u64, SA_SIGINFO | SA_RESTORER, nt_restore_rt as *const () as usize as u64, 0];
    ret(raw(nr::RT_SIGACTION, [4, act.as_ptr() as u64, 0, 8, 0, 0]))?;
    // SAFETY: the handler moves RIP past the `ud2` to its `_end` label,
    // which returns per the C ABI, if the kernel resumes at all.
    unsafe { nt_fault_ud2() };
    Ok(())
}

// ---- `nt-test wx`: the W^X compatibility opt-in (PUI-42) -------------------------

/// `prctl(PR_AETHERION_WX, op, 0, 0, 0)`: ENABLE 1, GET 2.
pub fn wx_prctl(op: u64) -> Result<u64, Errno> {
    ret(raw(nr::PRCTL, [0x5043_0002, op, 0, 0, 0, 0]))
}

/// `mmap(NULL, 4096, prot, flags | MAP_ANONYMOUS, -1, 0)` and unmap it at
/// once: whether such a mapping is allowed.
pub fn anon_probe(prot: u64, flags: u64) -> Result<(), Errno> {
    let a = ret(raw(nr::MMAP, [0, 4096, prot, flags | 0x20, u64::MAX, 0]))?;
    let _ = raw(nr::MUNMAP, [a, 4096, 0, 0, 0, 0]);
    Ok(())
}

/// One private anonymous page of generated code: `mov eax, imm32; ret` at
/// offset 0, written only by [`Jit::set_return`] and run only by
/// [`Jit::call`]. No Rust reference ever points into it. Unmapped on drop.
pub struct Jit {
    addr: u64,
    prot: u64,
    armed: bool,
}

impl Jit {
    /// The page, mapped `prot` (`PROT_READ|WRITE|EXEC` needs the opt-in).
    pub fn new(prot: u64) -> Result<Self, Errno> {
        let addr = ret(raw(nr::MMAP, [0, 4096, prot, 0x22, u64::MAX, 0]))?;
        Ok(Self { addr, prot, armed: false })
    }

    pub fn addr(&self) -> u64 {
        self.addr
    }

    /// `mprotect` it.
    pub fn protect(&mut self, prot: u64) -> Result<(), Errno> {
        ret(raw(nr::MPROTECT, [self.addr, 4096, prot, 0, 0, 0]))?;
        self.prot = prot;
        Ok(())
    }

    /// Write `mov eax, v; ret` (needs PROT_WRITE): code that touches no
    /// memory and returns `v`.
    pub fn set_return(&mut self, v: u32) -> Result<(), Errno> {
        if self.prot & 2 == 0 {
            return Err(EINVAL);
        }
        let mut code = [0xb8, 0, 0, 0, 0, 0xc3];
        code[1..5].copy_from_slice(&v.to_le_bytes());
        for (i, b) in code.iter().enumerate() {
            // SAFETY: the page is ours, mapped writable (checked above), and
            // no Rust reference points into it; a volatile byte store.
            unsafe { std::ptr::write_volatile((self.addr + i as u64) as *mut u8, *b) };
        }
        self.armed = true;
        Ok(())
    }

    /// Run the generated code: `Some(eax)`, or `None` when nothing was
    /// written or the page is not executable (as far as this process set it;
    /// a page the kernel made rw- faults with SIGSEGV, killing the process).
    pub fn call(&self) -> Option<u32> {
        if !self.armed || self.prot & 4 == 0 {
            return None;
        }
        let r: u32;
        // SAFETY: offset 0 holds exactly `mov eax, imm32; ret`
        // (`set_return`): it reads and writes no memory, clobbers only eax,
        // and returns to the call site. x86 keeps instruction fetches
        // coherent with this thread's earlier stores.
        unsafe {
            asm!("call {f}", f = in(reg) self.addr, lateout("eax") r, clobber_abi("C"));
        }
        Some(r)
    }
}

impl Drop for Jit {
    fn drop(&mut self) {
        let _ = raw(nr::MUNMAP, [self.addr, 4096, 0, 0, 0, 0]);
    }
}

/// `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN)`.
pub fn mdwe_refuse_exec_gain() -> Result<u64, Errno> {
    ret(raw(nr::PRCTL, [65, 1, 0, 0, 0, 0]))
}
