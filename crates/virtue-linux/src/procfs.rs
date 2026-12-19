//! `/proc` and `/sys`: files generated from personality and kernel state
//! when opened (a consistent snapshot per open).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

use crate::errno::*;
use crate::linux::{Host, Id, Linux, Obj};
use crate::mm::{PAGE, UserSpace};
use crate::vfs::{Dirent, Kind, makedev};

/// Kernel release reported by `uname` and `/proc/version`.
pub const RELEASE: &str = "6.6.0-aetherion";
/// Kernel version string.
pub const VERSION: &str = "#1 SMP Aetherion framekernel (Linux x86-64 personality)";

/// What opening a node yields.
pub(crate) enum Opened {
    File(Vec<u8>),
    Dir(Vec<Dirent>),
    /// A link to an AetherionFS path, followed.
    Follow(String),
}

/// Metadata of a node.
pub(crate) struct Node {
    pub ino: u64,
    pub kind: Kind,
    pub size: u64,
}

/// Stable inode number for a virtual path (FNV-1a).
pub(crate) fn ino(path: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.bytes() {
        h = (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
    }
    h | 1 << 40
}

const TOP_FILES: &[&str] = &["cpuinfo", "filesystems", "loadavg", "meminfo", "mounts", "stat", "uptime", "version"];
const PID_FILES: &[&str] = &["cmdline", "comm", "maps", "stat", "status"];

fn dir(path: &str, names: &[(&str, Kind)]) -> Opened {
    Opened::Dir(
        names.iter().map(|&(n, k)| Dirent { ino: ino(&format!("{path}/{n}")), kind: k, name: n.into() }).collect(),
    )
}

/// Split `rest` into (pid, remainder) for `self` / `<pid>` paths.
pub(crate) fn pid_path<S: UserSpace>(l: &Linux<S>, me: Id, rest: &str) -> Option<(Id, String)> {
    let (head, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let pid = if head == "self" { me } else { head.parse::<Id>().ok()? };
    l.procs.contains_key(&pid).then(|| (pid, tail.to_string()))
}

/// Open `/proc/<rest>` for process `me`.
pub(crate) fn open<S: UserSpace, H: Host<Space = S>>(
    l: &Linux<S>,
    host: &mut H,
    me: Id,
    rest: &str,
) -> Result<Opened, Errno> {
    let sys = host.system();
    if rest.is_empty() {
        let mut entries: Vec<Dirent> = TOP_FILES
            .iter()
            .map(|n| Dirent { ino: ino(&format!("/proc/{n}")), kind: Kind::File, name: (*n).into() })
            .collect();
        entries.push(Dirent { ino: ino("/proc/self"), kind: Kind::Link, name: "self".into() });
        entries.push(Dirent { ino: ino("/proc/sys"), kind: Kind::Dir, name: "sys".into() });
        for &pid in l.procs.keys() {
            entries.push(Dirent { ino: ino(&format!("/proc/{pid}")), kind: Kind::Dir, name: pid.to_string() });
        }
        return Ok(Opened::Dir(entries));
    }
    if let Some((pid, tail)) = pid_path(l, me, rest) {
        return open_pid(l, host, pid, &tail);
    }
    // `/proc/sys`: only `vm/mmap_min_addr`, which programs read to learn
    // that the lowest pages can never be mapped (Bun's compiled code relies
    // on it for its null checks).
    match rest {
        "sys" => return Ok(dir("/proc/sys", &[("vm", Kind::Dir)])),
        "sys/vm" => return Ok(dir("/proc/sys/vm", &[("mmap_min_addr", Kind::File)])),
        _ => {}
    }
    let text = match rest {
        "sys/vm/mmap_min_addr" => format!("{}\n", crate::elf::USER_BOTTOM),
        "meminfo" => format!(
            "MemTotal:       {:>8} kB\nMemFree:        {:>8} kB\nMemAvailable:   {:>8} kB\nBuffers:               0 kB\nCached:                0 kB\n",
            sys.mem_total / 1024,
            sys.mem_free / 1024,
            sys.mem_free / 1024
        ),
        "cpuinfo" => crate::sysfs::cpuinfo(&l.hw, sys.cpus),
        "uptime" => {
            let cs = sys.uptime_ns / 10_000_000;
            format!("{}.{:02} 0.00\n", cs / 100, cs % 100)
        }
        "version" => format!("Linux version {RELEASE} (aetherion@aetherion) {VERSION}\n"),
        "mounts" => {
            let data = if l.data_visible() { "aetherionfs /data aetherionfs rw 0 0\n" } else { "" };
            format!(
                "aetherionfs / aetherionfs rw 0 0\n{data}proc /proc proc rw 0 0\nsysfs /sys sysfs rw 0 0\ndevtmpfs /dev devtmpfs rw 0 0\n"
            )
        }
        "filesystems" => "\taetherionfs\nnodev\tproc\nnodev\tsysfs\nnodev\tdevtmpfs\n".into(),
        "loadavg" => {
            let ([a, b, c], _) = host.load();
            let f = |x: u32| format!("{}.{:02}", x / 100, x % 100);
            format!("{} {} {} {}/{} {}\n", f(a), f(b), f(c), l.threads.len(), l.threads.len(), l.next_id - 1)
        }
        "stat" => stat(l, host, &sys),
        _ => return Err(ENOENT),
    };
    Ok(Opened::File(text.into_bytes()))
}

/// `/proc/stat`: the `cpu` line is the sum of the `cpuN` lines (each in
/// clock ticks, user / nice / system / idle / iowait / irq / softirq /
/// steal / guest / guest_nice; only user, system and idle are measured).
fn stat<S: UserSpace, H: Host<Space = S>>(l: &Linux<S>, host: &H, sys: &crate::linux::SystemInfo) -> String {
    let mut cpus: Vec<[u64; 3]> = host
        .cpu_times()
        .iter()
        .map(|t| [t.user_ns, t.system_ns, t.idle_ns].map(|ns| ns / crate::syscalls::TICK_NS))
        .collect();
    if cpus.is_empty() {
        cpus = alloc::vec![[0; 3]; sys.cpus.max(1)];
    }
    let line = |name: &str, [u, sy, i]: [u64; 3]| format!("{name} {u} 0 {sy} {i} 0 0 0 0 0 0\n");
    let sum = cpus.iter().fold([0u64; 3], |a, c| [a[0] + c[0], a[1] + c[1], a[2] + c[2]]);
    let mut s = line("cpu ", sum);
    for (i, c) in cpus.iter().enumerate() {
        s.push_str(&line(&format!("cpu{i}"), *c));
    }
    let (_, ctxt) = host.load();
    let btime = host.realtime_ns().saturating_sub(sys.uptime_ns) / 1_000_000_000;
    let _ = write!(
        s,
        "intr 0\nctxt {ctxt}\nbtime {btime}\nprocesses {}\nprocs_running {}\nprocs_blocked 0\n",
        l.stats.processes,
        l.threads.len()
    );
    s
}

fn open_pid<S: UserSpace, H: Host<Space = S>>(
    l: &Linux<S>,
    host: &mut H,
    pid: Id,
    tail: &str,
) -> Result<Opened, Errno> {
    let p = l.procs.get(&pid).ok_or(ENOENT)?;
    let base = format!("/proc/{pid}");
    if tail.is_empty() {
        let mut names: Vec<(&str, Kind)> = PID_FILES.iter().map(|&n| (n, Kind::File)).collect();
        names.extend([("cwd", Kind::Link), ("exe", Kind::Link), ("fd", Kind::Dir)]);
        return Ok(dir(&base, &names));
    }
    let mm = l.mms.get(&p.mm).and_then(|m| m.mm.as_ref());
    let (vsize, rss) = mm.map_or((0, 0), |m| (m.vsize(), m.pages() as u64));
    let text = match tail {
        "cmdline" => return Ok(Opened::File(p.cmdline.clone())),
        "comm" => format!("{}\n", p.comm),
        "maps" => mm.map(|m| m.maps(&p.exe)).unwrap_or_default(),
        "stat" => {
            let state = if p.zombie.is_some() { 'Z' } else { 'R' };
            let start = p.start_ns.saturating_sub(l.boot_ns) / crate::syscalls::TICK_NS;
            let (own, kids) = l.proc_cpu(host, pid);
            let t = |ns: u64| ns / crate::syscalls::TICK_NS;
            // The controlling terminal and its foreground group (-1: none).
            let tty_nr = p.ctty.dev();
            let fg = match p.ctty {
                crate::tty::Ctty::None => 0,
                crate::tty::Ctty::Console => l.input.tty.fg,
                crate::tty::Ctty::Pty(n) => l.ptys.pairs.get(&n).map_or(0, |q| q.tty.fg),
            };
            let tpgid = if fg > 0 { i64::from(fg) } else { -1 };
            format!(
                "{pid} ({}) {state} {} {} {} {} {} 4194304 0 0 0 0 {} {} {} {} 20 0 {} 0 {start} {vsize} {rss} \
                 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
                p.comm,
                p.ppid,
                p.pgid,
                p.sid,
                tty_nr,
                tpgid,
                t(own.user_ns),
                t(own.system_ns),
                t(kids.user_ns),
                t(kids.system_ns),
                p.threads.len().max(1),
            )
        }
        "status" => format!(
            "Name:\t{}\nUmask:\t{:04o}\nState:\t{}\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t{}\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n\
             Threads:\t{}\nVmSize:\t{:>8} kB\nVmRSS:\t{:>8} kB\nNoNewPrivs:\t{}\nAgent:\t{}\n",
            p.comm,
            p.umask,
            if p.zombie.is_some() { "Z (zombie)" } else { "R (running)" },
            p.ppid,
            p.threads.len(),
            vsize / 1024,
            rss * PAGE / 1024,
            u8::from(p.no_new_privs),
            p.agent,
        ),
        "exe" => return Ok(Opened::Follow(p.exe.clone())),
        "fd" => {
            let fds: Vec<String> = p.fds.keys().map(|fd| fd.to_string()).collect();
            let names: Vec<(&str, Kind)> = fds.iter().map(|s| (s.as_str(), Kind::Link)).collect();
            return Ok(dir(&format!("{base}/fd"), &names));
        }
        "cwd" => return Err(EISDIR),
        _ => {
            let _ = host;
            return Err(ENOENT);
        }
    };
    Ok(Opened::File(text.into_bytes()))
}

/// Metadata of `/proc/<rest>`.
pub(crate) fn lookup<S: UserSpace, H: Host<Space = S>>(
    l: &mut Linux<S>,
    host: &mut H,
    me: Id,
    rest: &str,
) -> Result<Node, Errno> {
    let path = format!("/proc/{rest}");
    // The magic links are links (`lstat`; a `stat` that follows them was
    // sent to their target by `follow` already), as `readdir` lists them.
    if rest == "self" {
        return Ok(Node { ino: ino(&path), kind: Kind::Link, size: 0 });
    }
    if let Some((_, tail)) = pid_path(l, me, rest)
        && (tail == "cwd" || tail == "exe" || tail.starts_with("fd/"))
    {
        readlink(l, me, rest)?;
        return Ok(Node { ino: ino(&path), kind: Kind::Link, size: 0 });
    }
    match open(l, host, me, rest)? {
        Opened::File(d) => Ok(Node { ino: ino(&path), kind: Kind::File, size: d.len() as u64 }),
        Opened::Dir(_) => Ok(Node { ino: ino(&path), kind: Kind::Dir, size: 0 }),
        Opened::Follow(_) => Ok(Node { ino: ino(&path), kind: Kind::Link, size: 0 }),
    }
}

/// Where Linux's path walk goes from `/proc/<rest>`: `self` becomes the
/// caller's pid, `<pid>/exe` and `<pid>/cwd` their targets (the rest of
/// the path appended). A link that is the last component is followed only
/// with `follow`. `None`: no link to follow (the path is resolved
/// lexically from here). `fd/N` is left alone: its target need not be a
/// path (a pipe, an unlinked file), and opening it reaches the description.
pub(crate) fn follow<S: UserSpace>(l: &Linux<S>, me: Id, rest: &str, follow: bool) -> Option<String> {
    let comps: Vec<&str> = rest.split('/').filter(|c| !c.is_empty()).collect();
    let tail = |from: usize| comps.get(from..).map(|c| c.join("/")).unwrap_or_default();
    let join = |base: &str, rest: String| {
        if rest.is_empty() { String::from(base) } else { format!("{}/{rest}", base.trim_end_matches('/')) }
    };
    match comps.as_slice() {
        ["self"] if !follow => None,
        ["self", ..] => Some(join(&format!("/proc/{me}"), tail(1))),
        [pid, link @ ("exe" | "cwd"), more @ ..] if follow || !more.is_empty() => {
            let p = l.procs.get(&pid.parse::<Id>().ok()?)?;
            let target = if *link == "exe" { &p.exe } else { &p.cwd };
            Some(join(target, tail(2)))
        }
        _ => None,
    }
}

/// `readlink` under `/proc`.
pub(crate) fn readlink<S: UserSpace>(l: &Linux<S>, me: Id, rest: &str) -> Result<String, Errno> {
    if rest == "self" {
        return Ok(me.to_string());
    }
    let (pid, tail) = pid_path(l, me, rest).ok_or(ENOENT)?;
    let p = &l.procs[&pid];
    match tail.as_str() {
        "exe" => Ok(p.exe.clone()),
        "cwd" => Ok(p.cwd.clone()),
        t => {
            let fd: i32 = t.strip_prefix("fd/").and_then(|n| n.parse().ok()).ok_or(EINVAL)?;
            let file = p.fds.get(&fd).ok_or(ENOENT)?.file;
            Ok(match l.files.get(&file).map(|f| &f.obj) {
                Some(Obj::Vol { path, .. } | Obj::Synth { path, .. } | Obj::SynthDir { path, .. }) => path.clone(),
                Some(Obj::PipeR(id) | Obj::PipeW(id)) => format!("pipe:[{id}]"),
                Some(Obj::Dev(_, rdev)) => {
                    // By number: `/dev/tty` opens as the console device.
                    match crate::vfs::DEVICES.iter().find(|x| makedev(x.2, x.3) == *rdev) {
                        Some(x) => format!("/dev/{}", x.0),
                        None => format!("/dev/char/{}:{}", rdev >> 8, rdev & 0xff),
                    }
                }
                Some(Obj::Drm { node, .. }) => match node {
                    seraph_gpu::kms::Node::Primary => "/dev/dri/card0".into(),
                    seraph_gpu::kms::Node::Render => "/dev/dri/renderD128".into(),
                },
                Some(Obj::Epoll { .. }) => "anon_inode:[eventpoll]".into(),
                Some(Obj::NtSyncDev { .. }) => "/dev/ntsync".into(),
                Some(Obj::NtObject { .. }) => "anon_inode:ntsync".into(),
                Some(Obj::BlkLanes) => "/dev/nvme-lane".into(),
                Some(Obj::Lane { .. }) => "anon_inode:aetherion-lane".into(),
                Some(Obj::AttestDev { .. }) => "/dev/aetherion-attest".into(),
                Some(Obj::Unix(id)) => Linux::<S>::sock_link(*id),
                Some(Obj::Memfd(id)) => l.memfd_link(*id),
                Some(Obj::Input(r)) => format!("/dev/input/event{}", r.dev),
                Some(Obj::NetDev) => "/dev/aetherion-net".into(),
                Some(Obj::BusNode(_)) => "/dev/aetherion-bus".into(),
                Some(Obj::InetDev(_)) => "/dev/aetherion-inet".into(),
                Some(Obj::Kmsg) => "/dev/kmsg".into(),
                Some(Obj::EventFd(_)) => "anon_inode:[eventfd]".into(),
                Some(Obj::TimerFd(_)) => "anon_inode:[timerfd]".into(),
                Some(Obj::Ruleset(_)) => "anon_inode:landlock-ruleset".into(),
                Some(Obj::NetLane(_)) => "anon_inode:aetherion-net-lane".into(),
                Some(Obj::Ptm(_)) => "/dev/ptmx".into(),
                Some(Obj::Pts(n)) => format!("/dev/pts/{n}"),
                Some(Obj::LogFile { file }) => {
                    let name = l.log_files.get(*file as usize).map_or("?", |f| f.0.as_str());
                    format!("{}/{name}", crate::logs::DIR)
                }
                None => return Err(ENOENT),
            })
        }
    }
}
