//! Everything `unsafe` in nt-test, behind safe wrappers.
//!
//! This is the documented exception to "user programs are safe Rust"
//! (CLAUDE.md): Wine/Proton-style primitives need a `syscall` instruction at
//! an address of our choosing (outside / inside the Syscall User Dispatch
//! exclusion range), an `rt_sigreturn` restorer, a SIGSYS handler that edits
//! the interrupted context, GS-relative loads and shared ring mappings (and,
//! for the `shared` test, `MAP_SHARED` mappings of files and memfds), and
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
    #[cfg(feature = "big")]
    pub const FORK: u64 = 57;
    #[cfg(feature = "big")]
    pub const WAIT4: u64 = 61;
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
];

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
        if off % 8 != 0 || off.checked_add(out.len()).is_none_or(|end| end > self.0.len) {
            return false;
        }
        // Atomic loads are plain reads: valid on read-only memory.
        let words = self.0.words();
        for (i, chunk) in out.chunks_mut(8).enumerate() {
            let w = words[off / 8 + i].load(Ordering::Acquire).to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        true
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
#[cfg(feature = "big")]
pub fn fork() -> Result<u32, Errno> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|_| EINVAL)?;
    if !status.lines().any(|l| l.split_whitespace().eq(["Threads:", "1"])) {
        return Err(EINVAL);
    }
    ret(raw(nr::FORK, [0; 6])).map(|pid| pid as u32)
}

/// Wait for child `pid` to end: its raw wait status.
#[cfg(feature = "big")]
pub fn wait_pid(pid: u32) -> Result<i32, Errno> {
    let mut status = 0i32;
    ret(raw(nr::WAIT4, [u64::from(pid), &raw mut status as u64, 0, 0, 0, 0]))?;
    Ok(status)
}

/// End the process at once with `code` (no exit handlers: a forked child).
#[cfg(feature = "big")]
pub fn exit_now(code: i32) -> ! {
    raw(nr::EXIT_GROUP, [code as u64, 0, 0, 0, 0, 0]);
    unreachable!("exit_group returned")
}
