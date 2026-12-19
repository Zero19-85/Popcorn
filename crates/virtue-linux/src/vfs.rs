//! Paths and the virtual filesystems: everything that is not AetherionFS.
//!
//! Paths on the volume are resolved one component at a time through its
//! symbolic links (`Linux::path_at`, a [`crate::jobs`] walk); paths in the
//! kernel-backed trees lexically (`.`, `..`, repeated `/`): relative ones
//! are taken from the working directory or a directory descriptor. The
//! namespace is AetherionFS at `/`, with three kernel-backed trees mounted
//! over it: `/proc` (processes and kernel state), `/sys` (CPU topology,
//! AetherionFS info) and `/dev` (null, zero, full, console, tty, random,
//! urandom, the GPU nodes `dri/card0` and `dri/renderD128`, the evdev
//! nodes `input/event0` (keyboard) and `input/event1` (mouse), and the
//! Aetherion devices `ntsync`, `nvme-lane`, `aetherion-attest`,
//! `aetherion-net` and `aetherion-bus`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::errno::{ENAMETOOLONG, ENOENT, Errno};

/// Longest path accepted.
pub const PATH_MAX: usize = 4096;

/// Top-level names of the trees mounted over the volume's root: a path
/// walk through the volume's links stops there ([`is_mount`]).
pub const MOUNTS: &[&str] = &["proc", "sys", "dev"];

/// Whether top-level name `name` is a mount point ([`MOUNTS`]).
pub fn is_mount(name: &str) -> bool {
    MOUNTS.contains(&name)
}

/// Whether `path` has a `..` component (a path walk must then resolve it
/// physically, through the volume's links).
pub fn has_dotdot(path: &str) -> bool {
    path.split('/').any(|c| c == "..")
}

/// Join `path` onto `base` (absolute) and normalise.
pub fn resolve(base: &str, path: &str) -> Result<String, Errno> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    if path.len() >= PATH_MAX {
        return Err(ENAMETOOLONG);
    }
    let mut parts: Vec<&str> = Vec::new();
    let start = if path.starts_with('/') { "" } else { base };
    for c in start.split('/').chain(path.split('/')) {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    let mut out = String::new();
    for c in &parts {
        out.push('/');
        out.push_str(c);
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

/// Parent directory and final name of a normalised path (`None` for `/`).
pub fn split(path: &str) -> Option<(&str, &str)> {
    if path == "/" {
        return None;
    }
    let i = path.rfind('/')?;
    Some((if i == 0 { "/" } else { &path[..i] }, &path[i + 1..]))
}

/// Devices under `/dev`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dev {
    /// Discards writes, reads EOF.
    Null,
    /// Reads zeros.
    Zero,
    /// Reads zeros, writes fail with ENOSPC.
    Full,
    /// The kernel console (write: kernel log; read: the console terminal).
    Console,
    /// `/dev/tty`: the opener's controlling terminal (resolved at open).
    Tty,
    /// `/dev/ptmx`: a new pseudo-terminal pair (opened as its master).
    Ptmx,
    /// Random bytes.
    Random,
    /// `/dev/kmsg`: the kernel's record log (opened as its own object).
    Kmsg,
    /// `/dev/ntsync` (NT synchronization; opened as its own object).
    NtSync,
    /// `/dev/nvme-lane` (zero-copy block lanes; opened as its own object).
    NvmeLane,
    /// `/dev/aetherion-attest` (quotes, sealed enclaves, signed input).
    Attest,
    /// `/dev/aetherion-net` (Ring-3 mesh stream lanes; opened as its own object).
    Net,
    /// `/dev/aetherion-bus` (intents from Ring 3; opened as its own object).
    Bus,
    /// `/dev/aetherion-inet` (the Ring-3 network provider; opened as its
    /// own object).
    Inet,
    /// `/dev/input/eventN` (evdev; opened as its own object).
    Input(u8),
    /// `/dev/aetherion-data` (unlocking the encrypted `/data` volume).
    Data,
}

/// Device names and their (major, minor) numbers.
pub const DEVICES: &[(&str, Dev, u32, u32)] = &[
    ("null", Dev::Null, 1, 3),
    ("zero", Dev::Zero, 1, 5),
    ("full", Dev::Full, 1, 7),
    ("random", Dev::Random, 1, 8),
    ("urandom", Dev::Random, 1, 9),
    ("kmsg", Dev::Kmsg, 1, 11),
    ("tty", Dev::Tty, 5, 0),
    ("console", Dev::Console, 5, 1),
    ("ptmx", Dev::Ptmx, 5, 2),
    ("ntsync", Dev::NtSync, 10, 125),
    ("nvme-lane", Dev::NvmeLane, 10, 240),
    ("aetherion-attest", Dev::Attest, 10, 241),
    ("aetherion-net", Dev::Net, 10, 242),
    ("aetherion-bus", Dev::Bus, 10, 243),
    ("aetherion-inet", Dev::Inet, 10, 244),
    ("aetherion-data", Dev::Data, 10, 245),
];

/// evdev nodes under `/dev/input`: (name, device, major, minor).
pub const INPUT_NODES: &[(&str, Dev, u32, u32)] =
    &[("event0", Dev::Input(crate::input::KEYBOARD), 13, 64), ("event1", Dev::Input(crate::input::MOUSE), 13, 65)];

/// DRM nodes under `/dev/dri`: (name, node, major, minor).
pub const DRI_NODES: &[(&str, seraph_gpu::kms::Node, u32, u32)] =
    &[("card0", seraph_gpu::kms::Node::Primary, 226, 0), ("renderD128", seraph_gpu::kms::Node::Render, 226, 128)];

/// Encode a device number like glibc's `makedev`.
pub fn makedev(major: u32, minor: u32) -> u64 {
    (u64::from(major & 0xfff) << 8) | u64::from(minor & 0xff) | (u64::from(minor & !0xff) << 12)
}

/// Which filesystem a normalised path lives in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// AetherionFS.
    Volume,
    /// `/proc` (with the rest of the path).
    Proc(String),
    /// `/sys`.
    Sys(String),
    /// `/dev` itself.
    DevDir,
    /// A device.
    Dev(Dev, u64),
    /// `/dev/dri`.
    DriDir,
    /// A DRM node (with its device number).
    Dri(seraph_gpu::kms::Node, u64),
    /// `/dev/input`.
    InputDir,
    /// `/dev/pts`.
    PtsDir,
    /// `/dev/pts/N` (whether pair `N` exists is the personality's to say).
    Pts(u32),
    /// `/dev/aetherion-logs` (whether it exists is the personality's to say).
    LogsDir,
    /// `/dev/aetherion-logs/<name>`.
    Log(String),
}

/// Route a normalised path.
pub fn route(path: &str) -> Result<Route, Errno> {
    let under = |prefix: &str| -> Option<String> {
        if path == prefix {
            Some(String::new())
        } else {
            path.strip_prefix(prefix).and_then(|r| r.strip_prefix('/')).map(String::from)
        }
    };
    if let Some(r) = under("/proc") {
        return Ok(Route::Proc(r));
    }
    if let Some(r) = under("/sys") {
        return Ok(Route::Sys(r));
    }
    if let Some(r) = under("/dev") {
        if r.is_empty() {
            return Ok(Route::DevDir);
        }
        if r == "dri" {
            return Ok(Route::DriDir);
        }
        if r == "input" {
            return Ok(Route::InputDir);
        }
        if r == "pts" {
            return Ok(Route::PtsDir);
        }
        if r == "aetherion-logs" {
            return Ok(Route::LogsDir);
        }
        if let Some(name) = r.strip_prefix("aetherion-logs/") {
            return Ok(Route::Log(name.into()));
        }
        if let Some(name) = r.strip_prefix("pts/") {
            return name
                .parse::<u32>()
                .ok()
                .filter(|n| *n < crate::pty::MAX_PTYS && name == alloc::format!("{n}"))
                .map(Route::Pts)
                .ok_or(ENOENT);
        }
        if let Some(name) = r.strip_prefix("input/") {
            return INPUT_NODES.iter().find(|d| d.0 == name).map(|d| Route::Dev(d.1, makedev(d.2, d.3))).ok_or(ENOENT);
        }
        if let Some(name) = r.strip_prefix("dri/") {
            return DRI_NODES.iter().find(|d| d.0 == name).map(|d| Route::Dri(d.1, makedev(d.2, d.3))).ok_or(ENOENT);
        }
        return DEVICES.iter().find(|d| d.0 == r).map(|d| Route::Dev(d.1, makedev(d.2, d.3))).ok_or(ENOENT);
    }
    Ok(Route::Volume)
}

/// File types for `getdents64` (`d_type`) and `st_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Character device.
    Char,
    /// Pipe.
    Fifo,
    /// Symbolic link (AetherionFS, `/proc`).
    Link,
    /// A bound `AF_UNIX` socket name.
    Sock,
}

impl Kind {
    /// `d_type`.
    pub fn dtype(self) -> u8 {
        match self {
            Kind::Fifo => 1,
            Kind::Char => 2,
            Kind::Dir => 4,
            Kind::File => 8,
            Kind::Link => 10,
            Kind::Sock => 12,
        }
    }
    /// `st_mode`.
    pub fn mode(self) -> u32 {
        match self {
            Kind::Fifo => 0o010600,
            Kind::Char => 0o020666,
            Kind::Dir => 0o040755,
            Kind::File => 0o100755,
            Kind::Link => 0o120777,
            Kind::Sock => 0o140777,
        }
    }
}

/// A directory entry (for `getdents64`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dirent {
    /// Inode number.
    pub ino: u64,
    /// Type.
    pub kind: Kind,
    /// Name.
    pub name: String,
}

/// Fields of `struct stat` that Aetherion fills.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatBuf {
    /// Device.
    pub dev: u64,
    /// Inode.
    pub ino: u64,
    /// Mode (type + permissions).
    pub mode: u32,
    /// Device number of a device node.
    pub rdev: u64,
    /// Size.
    pub size: u64,
    /// Modification time, nanoseconds since the Unix epoch (also reported
    /// as the access and change times).
    pub mtime: u64,
    /// Names (hard links); 1 for everything but a linked volume file.
    pub nlink: u32,
}

impl StatBuf {
    /// A stat for `kind`.
    pub fn new(dev: u64, ino: u64, kind: Kind, size: u64) -> Self {
        Self { dev, ino, mode: kind.mode(), rdev: 0, size, mtime: 0, nlink: 1 }
    }

    /// The same with `n` names (AetherionFS hard links; 0: an open file
    /// whose last name was unlinked, as Linux reports it).
    pub fn with_nlink(mut self, n: u32) -> Self {
        self.nlink = n;
        self
    }

    /// The same with stored permission bits `perm` (AetherionFS keeps them per
    /// inode once `chmod` or a create set them); `None` keeps the kind's
    /// default (files and directories `0o755`).
    pub fn with_perm(mut self, perm: Option<u16>) -> Self {
        if let Some(p) = perm {
            self.mode = (self.mode & 0o170_000) | u32::from(p & 0o7777);
        }
        self
    }

    /// The same with modification time `ns` (Unix nanoseconds; AetherionFS
    /// keeps it per inode, 0 when never known).
    pub fn with_mtime(mut self, ns: u64) -> Self {
        self.mtime = ns;
        self
    }

    /// The x86-64 `struct stat` (144 bytes).
    pub fn encode(&self) -> [u8; 144] {
        let mut b = [0u8; 144];
        let put = |b: &mut [u8; 144], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
        put(&mut b, 0, self.dev);
        put(&mut b, 8, self.ino);
        put(&mut b, 16, u64::from(self.nlink));
        b[24..28].copy_from_slice(&self.mode.to_le_bytes());
        put(&mut b, 40, self.rdev);
        put(&mut b, 48, self.size);
        put(&mut b, 56, 4096); // blksize
        put(&mut b, 64, self.size.div_ceil(512)); // blocks
        // st_atim, st_mtim, st_ctim: { tv_sec, tv_nsec }.
        for o in [72, 88, 104] {
            put(&mut b, o, self.mtime / 1_000_000_000);
            put(&mut b, o + 8, self.mtime % 1_000_000_000);
        }
        b
    }
}

/// Append one `linux_dirent64` to `out` if it fits in `room` bytes.
pub fn put_dirent64(out: &mut Vec<u8>, room: usize, e: &Dirent, next_off: u64) -> bool {
    let reclen = (19 + e.name.len() + 1).next_multiple_of(8);
    if out.len() + reclen > room {
        return false;
    }
    let start = out.len();
    out.extend_from_slice(&e.ino.to_le_bytes());
    out.extend_from_slice(&next_off.to_le_bytes());
    out.extend_from_slice(&(reclen as u16).to_le_bytes());
    out.push(e.kind.dtype());
    out.extend_from_slice(e.name.as_bytes());
    out.resize(start + reclen, 0);
    true
}

/// `struct utsname` (6 fields of 65 bytes).
pub fn utsname(nodename: &str, release: &str, version: &str) -> [u8; 390] {
    let mut b = [0u8; 390];
    for (i, s) in ["Linux", nodename, release, version, "x86_64", "(none)"].iter().enumerate() {
        let n = s.len().min(64);
        b[i * 65..i * 65 + n].copy_from_slice(&s.as_bytes()[..n]);
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_normalise_lexically() {
        assert_eq!(resolve("/", "a/b").unwrap(), "/a/b");
        assert_eq!(resolve("/x/y", "../z/./w//").unwrap(), "/x/z/w");
        assert_eq!(resolve("/x", "/p/../q").unwrap(), "/q");
        assert_eq!(resolve("/", "../..").unwrap(), "/");
        assert_eq!(resolve("/", ""), Err(ENOENT));
        assert_eq!(resolve("/", &"a".repeat(PATH_MAX)), Err(ENAMETOOLONG));
        assert_eq!(split("/a/b"), Some(("/a", "b")));
        assert_eq!(split("/a"), Some(("/", "a")));
        assert_eq!(split("/"), None);
    }

    #[test]
    fn routes() {
        assert_eq!(route("/proc").unwrap(), Route::Proc(String::new()));
        assert_eq!(route("/proc/self/stat").unwrap(), Route::Proc("self/stat".into()));
        assert_eq!(route("/procfoo").unwrap(), Route::Volume);
        assert_eq!(route("/dev/null").unwrap(), Route::Dev(Dev::Null, makedev(1, 3)));
        assert_eq!(route("/dev/nope"), Err(ENOENT));
        assert_eq!(route("/sys/devices").unwrap(), Route::Sys("devices".into()));
        assert_eq!(route("/bin/sh").unwrap(), Route::Volume);
    }

    #[test]
    fn encodings() {
        let st = StatBuf::new(1, 42, Kind::Dir, 4096).encode();
        assert_eq!(u64::from_le_bytes(st[8..16].try_into().unwrap()), 42);
        assert_eq!(u32::from_le_bytes(st[24..28].try_into().unwrap()), 0o040755);
        let mut out = Vec::new();
        let e = Dirent { ino: 7, kind: Kind::File, name: "abc".into() };
        assert!(put_dirent64(&mut out, 64, &e, 1));
        assert_eq!(out.len(), 24, "19 + 4 rounded to 8");
        assert_eq!(out[18], 8);
        assert_eq!(&out[19..22], b"abc");
        assert!(!put_dirent64(&mut out, 40, &e, 2), "no room");
        let u = utsname("aetherion", "6.6.0", "#1");
        assert_eq!(&u[0..5], b"Linux");
        assert_eq!(&u[4 * 65..4 * 65 + 6], b"x86_64");
    }
}
