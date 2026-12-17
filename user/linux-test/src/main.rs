//! Aetherion's Linux-personality test program.
//!
//! An ordinary Rust std program, statically linked against musl for
//! `x86_64-unknown-linux-musl` and run *unmodified* by Aetherion's Linux
//! personality from AetherionFS. One multi-call binary (dispatched on the
//! base name of `argv[0]`, or on its first argument when called as
//! `lxtest`):
//!
//! * `init`: the first process: bumps `/var/boot-count`, runs `/etc/rc` with
//!   `/bin/sh` and exits with its status.
//! * `sh`: a tiny shell: one pipeline per line (`a | b | c`). Words name
//!   commands of this binary (run with `argv[0]` set to the word) or
//!   absolute paths. A script (`sh FILE`, `sh -c CMD`) stops at the first
//!   failing line; with no arguments it reads stdin line by line, as a
//!   terminal delivers them, and runs each one as it arrives until end of
//!   file (`^D`), exiting with the last line's status.
//! * `setsid CMD [ARGS]`: starts a new session, makes stdin (a terminal)
//!   its controlling terminal (`TIOCSCTTY`) and runs `CMD` in its place.
//! * `family MS`: starts `sleep MS` as a child, prints its pid and sleeps
//!   `MS` itself (a process group of two for `^C`).
//! * `suite`: the integration tests (processes, threads, futexes, pipes,
//!   `/proc`, memory, files, preemption); prints one line per test.
//! * `drm [HOLD_MS]`: the DRM/KMS test: opens `/dev/dri/card0`, queries
//!   modes, creates and maps a dumb buffer, draws [`drm::pattern`], shows
//!   it on the first CRTC, flushes, prints `lxtest-drm: ready` and holds the
//!   picture for `HOLD_MS` (the self-test screenshots it), then tears
//!   everything down.
//! * `game MS`: a foreground game (DRM master, render + logic threads).
//! * `enclave`: a game that seals itself into an Aetherion game enclave
//!   (`/dev/aetherion-attest`), verifies its nonce-bound quote and signed
//!   input in Ring 3 and sets `intruder` on itself; `intruder PID`: a cheat
//!   whose every attempt on the enclave must be refused.
//! * `snap DIR CTL`: the subject of the live-checkpoint self-test (memory,
//!   a sleeping helper thread, files and an open descriptor; mutated and
//!   verified on command, reports in `CTL/state.<pid>`).
//! * `ramroot RUN`: on a RAM root (a boot module): writes
//!   `/tmp/ramroot-marker` and reads it back; run 1 must find it absent
//!   (nothing survives a boot), later runs of the same boot find it.
//! * `logs [ro]`: the boot stick's `SOVLOGS` record files through
//!   `/dev/aetherion-logs`: the next boot record written in place and read
//!   back, the refusals (see [`logs`]); `ro` as a reader.
//! * `cputime`: spins about 2 s, then checks CPU-time accounting: its own
//!   ticks in `/proc/self/stat` against the wall clock and
//!   `CLOCK_PROCESS_CPUTIME_ID`, and `/proc/stat` (the `cpu` line is the sum
//!   of the `cpuN` lines, every CPU's ticks add up to the elapsed time, the
//!   CPUs' user time is this process's, the other CPUs were idle).
//! * `usb [EXPECT...]`: `/sys/bus/usb/devices` read as Linux tools read
//!   it, against Linux's rules and the devices QEMU was given (see [`usb`]).
//! * tools: `echo`, `cat`, `wc`, `upper`, `ls`, `ps`, `sleep`, `exit`,
//!   `true`, `false`.

#![forbid(unsafe_code)]

mod data;
mod desktop;
mod drm;
mod enclave;
mod events;
mod game;
mod logs;
mod snap;
mod sysinfo;
mod unlock;
mod usb;

use std::io::{Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{self, Child, Command, ExitCode, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime};
use std::{env, fs, thread};

/// This binary on the volume.
const SELF: &str = "/bin/lxtest";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let base = args.first().map(|a| a.rsplit('/').next().unwrap_or(a).to_string()).unwrap_or_default();
    let (cmd, rest) =
        if base == "lxtest" && args.len() > 1 { (args[1].clone(), &args[2..]) } else { (base, &args[1..]) };
    let code = match cmd.as_str() {
        "init" => init(),
        "sh" => sh(rest),
        "setsid" => setsid(rest),
        "suite" => suite(),
        "echo" => {
            println!("{}", rest.join(" "));
            0
        }
        "cat" => cat(rest),
        "wc" => wc(),
        "upper" => upper(),
        "ls" => ls(rest),
        "ps" => ps(),
        "sleep" => {
            thread::sleep(Duration::from_millis(rest.first().and_then(|s| s.parse().ok()).unwrap_or(1000)));
            0
        }
        "family" => family(rest),
        "exit" => rest.first().and_then(|s| s.parse().ok()).unwrap_or(0),
        "true" => 0,
        "false" => 1,
        "drm" => drm::run(rest),
        "game" => game::run(rest),
        "enclave" => enclave::enclave(rest),
        "intruder" => enclave::intruder(rest),
        "snap" => snap::run(rest),
        "desktop" => desktop::run(rest),
        "hub" => desktop::hub(rest),
        "unix-peer" => desktop::peer(),
        "unix-client" => desktop::client(rest),
        "reboot" => desktop::reboot(rest),
        "ramroot" => ramroot(rest),
        "logs" => logs::run(rest),
        "data" => data::run(rest),
        "unlock" => unlock::run(rest),
        "unlock-child" => unlock::child(),
        "cputime" => report("cputime", cputime()),
        "overflow" => events::overflow(),
        "sysinfo" => sysinfo::run(rest),
        "usb" => usb::run(rest),
        other => {
            eprintln!("lxtest: unknown command '{other}'");
            127
        }
    };
    ExitCode::from(code as u8)
}

/// `ramroot RUN`: write a file under `/tmp` on the RAM root and read it
/// back. Run 1 of a boot must not find it (the previous boot's copy is
/// gone); later runs of the same boot must.
fn ramroot(args: &[String]) -> i32 {
    const MARK: &str = "/tmp/ramroot-marker";
    let run: u32 = args.first().and_then(|s| s.parse().ok()).unwrap_or(1);
    let found = fs::metadata(MARK).is_ok();
    if found != (run > 1) {
        println!("lxtest-ramroot: run {run}: {MARK} {}", if found { "survived from earlier" } else { "missing" });
        return 1;
    }
    let text = format!("lxtest ramroot run {run}\n");
    if let Err(e) = fs::write(MARK, &text) {
        println!("lxtest-ramroot: write {MARK}: {e}");
        return 1;
    }
    match fs::read_to_string(MARK) {
        Ok(t) if t == text => {
            println!(
                "lxtest-ramroot: run {run}: {MARK} {} at start; written and read back",
                if found { "present (this boot)" } else { "absent" }
            );
            0
        }
        other => {
            println!("lxtest-ramroot: read back {MARK}: {other:?}");
            1
        }
    }
}

/// Shell-style status: the exit code, or 128 + the signal.
fn status_code(s: ExitStatus) -> i32 {
    s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0))
}

// ---- init and sh ------------------------------------------------------------

fn init() -> i32 {
    let cpus = thread::available_parallelism().map_or(1, |n| n.get());
    println!("init: Aetherion Linux personality up: pid {}, {} CPUs", process::id(), cpus);
    let runs = fs::read_to_string("/var/boot-count").ok().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0) + 1;
    match fs::write("/var/boot-count", format!("{runs}\n")) {
        Ok(()) => println!("init: run {runs} (counter persisted in /var/boot-count on AetherionFS)"),
        Err(e) => println!("init: cannot update /var/boot-count: {e}"),
    }
    if !Path::new("/etc/rc").exists() {
        println!("init: no /etc/rc; done");
        return 0;
    }
    match Command::new("/bin/sh").arg("/etc/rc").status() {
        Ok(s) => {
            println!("init: /etc/rc finished: {s}");
            status_code(s)
        }
        Err(e) => {
            println!("init: cannot run /etc/rc: {e}");
            1
        }
    }
}

fn sh(args: &[String]) -> i32 {
    let script = match args {
        [c, cmd, ..] if c == "-c" => cmd.clone(),
        [file, ..] => match fs::read_to_string(file) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("sh: {file}: {e}");
                return 127;
            }
        },
        [] => return interactive(),
    };
    for line in script.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let status = pipeline(line);
        if status != 0 {
            eprintln!("sh: '{line}' failed with status {status}");
            return status;
        }
    }
    0
}

/// `sh` on stdin: one line at a time, read a byte at a time so nothing
/// meant for the commands it runs is taken from their shared stdin.
fn interactive() -> i32 {
    use std::os::fd::AsFd;
    let stdin = std::io::stdin();
    let mut status = 0;
    loop {
        let mut line = Vec::new();
        let eof = loop {
            let mut b = [0u8; 1];
            match rustix::io::read(stdin.as_fd(), &mut b) {
                Ok(0) => break true,
                Ok(_) if b[0] == b'\n' => break false,
                Ok(_) => line.push(b[0]),
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => {
                    eprintln!("sh: stdin: {e}");
                    return 1;
                }
            }
        };
        let text = String::from_utf8_lossy(&line);
        let text = text.trim();
        if !text.is_empty() && !text.starts_with('#') {
            status = pipeline(text);
        }
        if eof {
            return status;
        }
    }
}

/// `family MS`: start `sleep MS` as a child (in this process's group),
/// print `family-child PID`, then sleep `MS` too.
fn family(args: &[String]) -> i32 {
    let ms = args.first().cloned().unwrap_or_else(|| "1000".into());
    let child = match Command::new(SELF).arg0("sleep").arg(&ms).spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("family: {e}");
            return 1;
        }
    };
    println!("family-child {}", child.id());
    thread::sleep(Duration::from_millis(ms.parse().unwrap_or(1000)));
    0
}

/// `setsid CMD [ARGS]`: a new session whose controlling terminal is stdin.
fn setsid(args: &[String]) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("setsid: no command");
        return 2;
    };
    if let Err(e) = rustix::process::setsid() {
        eprintln!("setsid: {e}");
        return 1;
    }
    if let Err(e) = rustix::process::ioctl_tiocsctty(std::io::stdin()) {
        eprintln!("setsid: TIOCSCTTY: {e}");
        return 1;
    }
    let e = command(cmd).args(rest).exec();
    eprintln!("setsid: {cmd}: {e}");
    127
}

/// The command a word names: an absolute path, or this binary as `word`.
fn command(word: &str) -> Command {
    if word.starts_with('/') {
        Command::new(word)
    } else {
        let mut c = Command::new(SELF);
        c.arg0(word);
        c
    }
}

/// Run `a | b | c`; returns the status of the last command.
fn pipeline(line: &str) -> i32 {
    let stages: Vec<Vec<&str>> = line.split('|').map(|s| s.split_whitespace().collect()).collect();
    if stages.iter().any(Vec::is_empty) {
        eprintln!("sh: syntax error: {line}");
        return 2;
    }
    let mut children: Vec<Child> = Vec::new();
    let mut prev = None;
    for (i, words) in stages.iter().enumerate() {
        let mut c = command(words[0]);
        c.args(&words[1..]);
        if let Some(out) = prev.take() {
            c.stdin(Stdio::from(out));
        }
        if i + 1 < stages.len() {
            c.stdout(Stdio::piped());
        }
        match c.spawn() {
            Ok(mut child) => {
                prev = child.stdout.take();
                children.push(child);
            }
            Err(e) => {
                eprintln!("sh: {}: {e}", words[0]);
                return 127;
            }
        }
    }
    let mut status = 0;
    for mut child in children {
        status = child.wait().map_or(1, status_code);
    }
    status
}

// ---- tools -------------------------------------------------------------------

fn cat(files: &[String]) -> i32 {
    let mut out = std::io::stdout().lock();
    if files.is_empty() {
        let mut buf = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut buf);
        let _ = out.write_all(&buf);
        return 0;
    }
    for f in files {
        match fs::read(f) {
            Ok(b) => {
                let _ = out.write_all(&b);
            }
            Err(e) => {
                eprintln!("cat: {f}: {e}");
                return 1;
            }
        }
    }
    0
}

fn wc() -> i32 {
    let mut s = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut s);
    let text = String::from_utf8_lossy(&s);
    println!("{} {} {}", s.iter().filter(|&&b| b == b'\n').count(), text.split_whitespace().count(), s.len());
    0
}

fn upper() -> i32 {
    let mut s = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut s);
    let _ = std::io::stdout().write_all(&s.to_ascii_uppercase());
    0
}

fn ls(dirs: &[String]) -> i32 {
    let dir = dirs.first().map_or(".", String::as_str);
    match fs::read_dir(dir) {
        Ok(rd) => {
            let mut names: Vec<String> =
                rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            names.sort();
            println!("{}", names.join("  "));
            0
        }
        Err(e) => {
            eprintln!("ls: {dir}: {e}");
            1
        }
    }
}

fn ps() -> i32 {
    let Ok(rd) = fs::read_dir("/proc") else { return 1 };
    let mut pids: Vec<u32> = rd.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect();
    pids.sort();
    println!("  PID  PPID THR COMMAND");
    for pid in pids {
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else { continue };
        let field =
            |k: &str| status.lines().find_map(|l| l.strip_prefix(k)).map(|v| v.trim().to_string()).unwrap_or_default();
        println!("{:>5} {:>5} {:>3} {}", pid, field("PPid:"), field("Threads:"), field("Name:"));
    }
    0
}

// ---- suite ---------------------------------------------------------------------

type Outcome = Result<String, String>;
/// A named test.
type Test = (&'static str, fn() -> Outcome);

macro_rules! check {
    ($cond:expr, $($fmt:tt)+) => {
        if !$cond {
            return Err(format!($($fmt)+));
        }
    };
}

fn io<T>(what: &str, r: std::io::Result<T>) -> Result<T, String> {
    r.map_err(|e| format!("{what}: {e}"))
}

fn suite() -> i32 {
    let tests: &[Test] = &[
        ("args-env", t_args_env),
        ("proc", t_proc),
        ("sys-dev", t_sys_dev),
        ("files", t_files),
        ("file-modes", t_modes),
        ("memory", t_memory),
        ("futex-threads", t_threads),
        ("futex-wake-op", t_wake_op),
        ("preemption", t_preemption),
        ("spawn-exec", t_spawn),
        ("pipes", t_pipes),
        ("signals", t_kill),
        ("process-groups", t_pgrp),
        ("time", t_time),
        ("eventfd", events::t_eventfd),
        ("timerfd", events::t_timerfd),
        ("epoll", events::t_epoll),
        ("stack-overflow", events::t_overflow),
    ];
    println!("suite: pid {}, {} tests", process::id(), tests.len());
    let mut failed = 0;
    for (name, t) in tests {
        let start = Instant::now();
        match t() {
            Ok(detail) => println!("suite: {name:<14} ok   {detail} [{} ms]", start.elapsed().as_millis()),
            Err(e) => {
                failed += 1;
                println!("suite: {name:<14} FAILED: {e}");
            }
        }
    }
    if failed == 0 {
        println!("suite: all {} tests passed", tests.len());
        0
    } else {
        println!("suite: {failed} of {} tests FAILED", tests.len());
        1
    }
}

/// Print one subcommand's outcome as `lxtest-NAME: ...`; 0 on success.
fn report(name: &str, r: Outcome) -> i32 {
    match r {
        Ok(detail) => {
            println!("lxtest-{name}: {detail}");
            0
        }
        Err(e) => {
            println!("lxtest-{name}: FAILED: {e}");
            1
        }
    }
}

/// `/proc/stat`: the `cpuN` lines as [user, system, idle] ticks (checked
/// to add up to the `cpu` line) and the context-switch count.
struct ProcStat {
    cpus: Vec<[u64; 3]>,
    ctxt: u64,
}

fn proc_stat() -> Result<ProcStat, String> {
    let s = io("/proc/stat", fs::read_to_string("/proc/stat"))?;
    let mut all = None;
    let mut cpus = Vec::new();
    let mut ctxt = None;
    for line in s.lines() {
        let mut f = line.split_whitespace();
        let name = f.next().unwrap_or("");
        let nums: Vec<u64> = f.map(|x| x.parse().unwrap_or(u64::MAX)).collect();
        if name.starts_with("cpu") {
            check!(nums.len() == 10 && !nums.contains(&u64::MAX), "bad line {line:?}");
            check!(nums[1] == 0 && nums[4..].iter().all(|&n| n == 0), "nice, iowait, irq.. not 0: {line:?}");
            let t = [nums[0], nums[2], nums[3]];
            if name == "cpu" { all = Some(t) } else { cpus.push(t) }
        } else if name == "ctxt" {
            ctxt = nums.first().copied();
        }
    }
    let all = all.ok_or("no cpu line")?;
    check!(!cpus.is_empty(), "no cpuN lines");
    let sum = cpus.iter().fold([0; 3], |a, c| [a[0] + c[0], a[1] + c[1], a[2] + c[2]]);
    check!(all == sum, "cpu line {all:?} is not the sum {sum:?} of the cpuN lines");
    Ok(ProcStat { cpus, ctxt: ctxt.ok_or("no ctxt line")? })
}

/// utime and stime of this process, in ticks (`/proc/self/stat` 14, 15).
fn own_ticks() -> Result<(u64, u64), String> {
    let s = io("/proc/self/stat", fs::read_to_string("/proc/self/stat"))?;
    let f: Vec<u64> =
        s.rsplit_once(") ").ok_or("no comm")?.1.split(' ').skip(11).take(2).filter_map(|x| x.parse().ok()).collect();
    check!(f.len() == 2, "bad /proc/self/stat {s:?}");
    Ok((f[0], f[1]))
}

fn cputime() -> Outcome {
    use rustix::time::{ClockId, clock_gettime};
    const SPIN_MS: u128 = 2000;
    let ns = |t: rustix::time::Timespec| t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64;
    let outer = Instant::now();
    let ProcStat { cpus: before, ctxt: ctxt0 } = proc_stat()?;
    let (u0, s0) = own_ticks()?;
    let inner = Instant::now();
    let mut spins = 0u64;
    while inner.elapsed().as_millis() < SPIN_MS {
        // Few clock reads: each one is a system call (no vDSO).
        for _ in 0..2_000_000 {
            spins = std::hint::black_box(spins + 1);
        }
    }
    let wall_in = inner.elapsed();
    let (u1, s1) = own_ticks()?;
    // The only thread, read first: it cannot be ahead of the process.
    let thread_ns = ns(clock_gettime(ClockId::ThreadCPUTime));
    let cpu_ns = ns(clock_gettime(ClockId::ProcessCPUTime));
    let ProcStat { cpus: after, ctxt: ctxt1 } = proc_stat()?;
    let wall_out = outer.elapsed();
    let (wall, user, system) = ((wall_in.as_millis() / 10) as u64, u1 - u0, s1 - s0);
    // The spin is all this process did: its CPU time is the wall time, and
    // nearly all of it user time.
    check!(
        user + system >= wall * 9 / 10 && user + system <= wall + 5,
        "spun {wall} ticks but charged {user} user + {system} system"
    );
    check!(user >= (user + system) * 9 / 10, "{user} user of {} ticks", user + system);
    let own_ns = (u1 + s1) * 10_000_000;
    check!(
        cpu_ns >= own_ns && cpu_ns < own_ns + 50_000_000,
        "CLOCK_PROCESS_CPUTIME_ID {cpu_ns} ns vs {} ticks",
        u1 + s1
    );
    check!(
        thread_ns <= cpu_ns && thread_ns + 50_000_000 >= cpu_ns,
        "CLOCK_THREAD_CPUTIME_ID {thread_ns} vs process {cpu_ns}"
    );
    // Every CPU's ticks add up to the time that passed; together the CPUs'
    // user time is this spin; the rest was idle.
    check!(after.len() == before.len(), "{} CPUs, then {}", before.len(), after.len());
    let n = after.len() as u64;
    let d: Vec<[u64; 3]> = after.iter().zip(&before).map(|(a, b)| [a[0] - b[0], a[1] - b[1], a[2] - b[2]]).collect();
    let (lo, hi) = (wall, (wall_out.as_millis() / 10) as u64 + 3);
    for (i, c) in d.iter().enumerate() {
        let total = c.iter().sum::<u64>();
        check!(total + 3 >= lo && total <= hi, "cpu{i}: {c:?} = {total} ticks in {lo}..={hi}");
    }
    let cpus_user: u64 = d.iter().map(|c| c[0]).sum();
    check!(
        cpus_user + 5 >= user && cpus_user <= user + 5 + n,
        "the CPUs ran {cpus_user} user ticks, this process {user}"
    );
    let idle: u64 = d.iter().map(|c| c[2]).sum();
    let others = (n - 1) * wall;
    check!(idle >= others * 8 / 10, "only {idle} idle ticks of {others} on the other CPUs");
    check!(ctxt1 > ctxt0, "ctxt {ctxt0} -> {ctxt1}");
    Ok(format!(
        "spun {} ms: {user} user + {system} system ticks (CLOCK_PROCESS_CPUTIME_ID {} ms); {n} CPUs: cpu line = sum of the cpuN lines, each CPU's ticks = elapsed, CPUs' user time = this process's, others {}% idle; {} context switches",
        wall_in.as_millis(),
        cpu_ns / 1_000_000,
        idle * 100 / others.max(1),
        ctxt1 - ctxt0,
    ))
}

fn t_args_env() -> Outcome {
    let args: Vec<String> = env::args().collect();
    check!(args.first().map(String::as_str) == Some("suite"), "argv[0] = {:?}", args.first());
    check!(env::var("HOME").as_deref() == Ok("/"), "HOME = {:?}", env::var("HOME"));
    let exe = io("current_exe", env::current_exe())?;
    check!(exe == Path::new(SELF), "current_exe = {exe:?}");
    io("chdir /tmp", env::set_current_dir("/tmp"))?;
    let cwd = io("getcwd", env::current_dir())?;
    io("chdir /", env::set_current_dir("/"))?;
    check!(cwd == Path::new("/tmp"), "cwd = {cwd:?}");
    Ok(format!("argv/envp/auxv ok, exe {}, {} env vars", exe.display(), env::vars().count()))
}

fn t_proc() -> Outcome {
    let me = process::id();
    let stat = io("/proc/self/stat", fs::read_to_string("/proc/self/stat"))?;
    check!(stat.split(' ').next() == Some(&me.to_string()), "/proc/self/stat = {stat}");
    let maps = io("/proc/self/maps", fs::read_to_string("/proc/self/maps"))?;
    for line in maps.lines() {
        let perms = line.split_whitespace().nth(1).unwrap_or("");
        check!(!(perms.contains('w') && perms.contains('x')), "W+X mapping: {line}");
    }
    check!(maps.contains("[stack]"), "no [stack] in maps");
    check!(maps.lines().any(|l| l.contains("r-xp") && l.ends_with(SELF)), "no r-x text of {SELF} in maps");
    let meminfo = io("/proc/meminfo", fs::read_to_string("/proc/meminfo"))?;
    check!(meminfo.starts_with("MemTotal:"), "meminfo = {meminfo}");
    let cpus = thread::available_parallelism().map_or(0, |n| n.get());
    let cpuinfo = io("/proc/cpuinfo", fs::read_to_string("/proc/cpuinfo"))?;
    let listed = cpuinfo.lines().filter(|l| l.starts_with("processor")).count();
    check!(listed == cpus, "{listed} processors in cpuinfo, sched_getaffinity says {cpus}");
    let pids: Vec<String> = io("/proc", fs::read_dir("/proc"))?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    check!(pids.contains(&me.to_string()), "pid {me} not in /proc");
    let fd0 = io("/proc/self/fd/0", fs::read_link("/proc/self/fd/1"))?;
    Ok(format!(
        "stat/maps ({} areas, none W+X)/meminfo/cpuinfo ({cpus} CPUs), stdout -> {}",
        maps.lines().count(),
        fd0.display()
    ))
}

fn t_sys_dev() -> Outcome {
    let online = io("/sys/devices/system/cpu/online", fs::read_to_string("/sys/devices/system/cpu/online"))?;
    check!(online.starts_with('0'), "online = {online:?}");
    io("/dev/null", fs::write("/dev/null", b"discarded"))?;
    let mut zero = [0xffu8; 4096];
    io("/dev/zero", io("open /dev/zero", fs::File::open("/dev/zero"))?.read_exact(&mut zero))?;
    check!(zero.iter().all(|&b| b == 0), "/dev/zero returned non-zero bytes");
    let mut rnd = [0u8; 32];
    io("/dev/urandom", io("open /dev/urandom", fs::File::open("/dev/urandom"))?.read_exact(&mut rnd))?;
    check!(rnd.iter().any(|&b| b != 0), "/dev/urandom returned zeros");
    Ok(format!("cpus online {}, /dev/null /dev/zero /dev/urandom ok", online.trim()))
}

fn t_files() -> Outcome {
    let dir = format!("/tmp/suite-{}", process::id());
    io("mkdir", fs::create_dir(&dir))?;
    let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let a = format!("{dir}/a.bin");
    io("write", fs::write(&a, &data))?;
    check!(io("read", fs::read(&a))? == data, "read back differs");
    check!(io("metadata", fs::metadata(&a))?.len() == data.len() as u64, "size mismatch");
    let b = format!("{dir}/b.txt");
    {
        let mut f = io("create", fs::OpenOptions::new().create(true).append(true).open(&b))?;
        io("append", f.write_all(b"one\n"))?;
        io("append", f.write_all(b"two\n"))?;
    }
    check!(io("read b", fs::read_to_string(&b))? == "one\ntwo\n", "append failed");
    let mut names: Vec<String> = io("read_dir", fs::read_dir(&dir))?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    check!(names == ["a.bin", "b.txt"], "listing = {names:?}");
    check!(fs::read("/no/such/file").is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound), "ENOENT expected");
    io("unlink", fs::remove_file(&a))?;
    io("unlink", fs::remove_file(&b))?;
    io("rmdir", fs::remove_dir(&dir))?;
    check!(!Path::new(&dir).exists(), "{dir} still exists");
    Ok(format!("100000-byte file round trip, append, readdir, unlink, rmdir in {dir}"))
}

/// Permission bits on AetherionFS (stored per inode, reported by `stat`) and
/// what depends on them: `std::fs::copy` (it `fchmod`s the copy),
/// `set_permissions`, `DirBuilder::mode` / `OpenOptions::mode` under the
/// umask, and single-user `chown`.
fn t_modes() -> Outcome {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, chown};
    let mode = |p: &str| -> Result<u32, String> { Ok(io(p, fs::metadata(p))?.permissions().mode() & 0o7777) };
    let dir = format!("/tmp/modes-{}", process::id());
    io("mkdir", fs::DirBuilder::new().mode(0o750).create(&dir))?;
    check!(mode(&dir)? == 0o750, "dir mode {:o}", mode(&dir)?);
    let src = format!("{dir}/src");
    let data: Vec<u8> = (0..20_000u32).map(|i| (i % 253) as u8).collect();
    {
        let mut f = io("create src", fs::OpenOptions::new().write(true).create_new(true).mode(0o666).open(&src))?;
        io("write src", f.write_all(&data))?;
    }
    check!(mode(&src)? == 0o644, "0o666 under umask 022 gave {:o}", mode(&src)?);
    io("set_permissions", fs::set_permissions(&src, fs::Permissions::from_mode(0o640)))?;
    check!(mode(&src)? == 0o640, "set_permissions gave {:o}", mode(&src)?);
    let dst = format!("{dir}/dst");
    let n = io("fs::copy", fs::copy(&src, &dst))?;
    check!(n == data.len() as u64, "fs::copy copied {n} bytes");
    check!(io("read dst", fs::read(&dst))? == data, "copy differs");
    check!(mode(&dst)? == 0o640, "copy has mode {:o}", mode(&dst)?);
    io("chown root", chown(&dst, Some(0), Some(0)))?;
    let other = chown(&dst, Some(1000), None);
    check!(other.as_ref().is_err_and(|e| e.raw_os_error() == Some(1)), "chown 1000: {other:?}");
    let proc = fs::set_permissions("/proc/self/status", fs::Permissions::from_mode(0o600));
    check!(proc.as_ref().is_err_and(|e| e.raw_os_error() == Some(1)), "chmod /proc: {proc:?}");
    let missing = fs::set_permissions(format!("{dir}/none"), fs::Permissions::from_mode(0o600));
    check!(missing.is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound), "chmod of a missing file");
    io("unlink src", fs::remove_file(&src))?;
    io("unlink dst", fs::remove_file(&dst))?;
    io("rmdir", fs::remove_dir(&dir))?;
    Ok(format!("std::fs::copy of {} bytes kept mode 0640; umask, set_permissions, chown checked", data.len()))
}

fn t_memory() -> Outcome {
    const MB: usize = 32;
    let mut v = vec![0u8; MB << 20];
    for (i, page) in v.chunks_mut(4096).enumerate() {
        page[0] = i as u8;
        page[4095] = !(i as u8);
    }
    let sum: u64 = v.chunks(4096).enumerate().map(|(i, p)| u64::from(p[0] == i as u8 && p[4095] == !(i as u8))).sum();
    check!(sum == (MB << 8) as u64, "lost writes: {sum}");
    drop(v);
    // Many small allocations (brk heap) and a realloc chain.
    let mut boxes: Vec<Box<[u64; 8]>> = (0..20_000).map(|i| Box::new([i; 8])).collect();
    boxes.retain(|b| b[0] % 3 == 0);
    let mut grow = Vec::new();
    for i in 0..1_000_000u32 {
        grow.push(i);
    }
    check!(boxes.len() == 6667 && grow.iter().map(|&x| u64::from(x)).sum::<u64>() == 499_999_500_000, "heap corrupt");
    Ok(format!("{MB} MiB anonymous mmap demand-paged + freed, 20000 small + 4 MiB growing allocations"))
}

/// `FUTEX_WAKE_OP` from Ring 3: atomic updates of a word that three other
/// threads hammer with their own atomics (none lost on either side: ADD is
/// the kernel's `LOCK XADD`, XOR its `LOCK CMPXCHG` loop), then a waiter
/// woken only when the comparison holds.
fn t_wake_op() -> Outcome {
    use rustix::thread::futex::{self, Flags, WakeOp, WakeOpCmp};
    use std::sync::atomic::{AtomicBool, AtomicU32};
    const HAMMERS: usize = 3;
    const ADDS: u32 = 2000;
    const XORS: u32 = 1001;
    static NOBODY: AtomicU32 = AtomicU32::new(0);
    static WORD: AtomicU32 = AtomicU32::new(0);
    static GO: AtomicBool = AtomicBool::new(false);
    static STOP: AtomicBool = AtomicBool::new(false);
    let hammers: Vec<_> = (0..HAMMERS)
        .map(|_| {
            thread::spawn(|| {
                while !GO.load(Ordering::Acquire) {
                    std::hint::spin_loop();
                }
                let mut n = 0u32;
                while !STOP.load(Ordering::Acquire) {
                    WORD.fetch_add(1, Ordering::Relaxed);
                    n += 1;
                }
                n
            })
        })
        .collect();
    GO.store(true, Ordering::Release);
    let wake = |op, oparg| futex::wake_op(&NOBODY, Flags::PRIVATE, 1, 1, &WORD, op, WakeOpCmp::Eq, oparg, 0);
    let mut seen_moving = 0u32;
    let mut last = 0;
    for i in 0..ADDS + XORS {
        let r = if i % 2 == 1 && i / 2 < XORS { wake(WakeOp::XOrShift, 31) } else { wake(WakeOp::Add, 1) };
        check!(r == Ok(0), "wake_op {i}: {r:?}");
        let now = WORD.load(Ordering::Relaxed) & 0x7fff_ffff;
        if now > last + 1 {
            seen_moving += 1;
        }
        last = now;
    }
    STOP.store(true, Ordering::Release);
    let mut hammered = 0u32;
    for h in hammers {
        hammered += h.join().map_err(|_| "a hammer thread panicked".to_string())?;
    }
    let want = (hammered + ADDS) ^ if XORS % 2 == 1 { 1 << 31 } else { 0 };
    let got = WORD.load(Ordering::Relaxed);
    check!(
        got == want,
        "word {got:#x}, want {want:#x}: an update was lost ({hammered} increments, {ADDS} adds, {XORS} xors)"
    );
    check!(seen_moving > 0, "the other threads never ran during the wake-ops");
    // The comparison decides whether the second word's waiter is woken.
    static FLAG: AtomicU32 = AtomicU32::new(0);
    let waiter = thread::spawn(|| {
        while FLAG.load(Ordering::Acquire) == 0 {
            let _ = futex::wait(&FLAG, Flags::PRIVATE, 0, None);
        }
    });
    thread::sleep(Duration::from_millis(100));
    let r = futex::wake_op(&NOBODY, Flags::PRIVATE, 1, 1, &FLAG, WakeOp::Set, WakeOpCmp::Ne, 0, 0);
    check!(r == Ok(0), "old 0 != 0 is false, nobody woken: {r:?}");
    check!(FLAG.load(Ordering::Relaxed) == 0, "SET 0");
    let r = futex::wake_op(&NOBODY, Flags::PRIVATE, 1, 1, &FLAG, WakeOp::Set, WakeOpCmp::Eq, 7, 0);
    check!(r == Ok(1), "old 0 == 0: the waiter is woken: {r:?}");
    waiter.join().map_err(|_| "the waiter panicked".to_string())?;
    check!(FLAG.load(Ordering::Relaxed) == 7, "SET 7");
    Ok(format!(
        "{} atomic updates beside {hammered} increments from {HAMMERS} threads, none lost; a waiter woken by the comparison",
        ADDS + XORS
    ))
}

fn t_threads() -> Outcome {
    const THREADS: u64 = 8;
    const ITERS: u64 = 20_000;
    let state = Arc::new((Mutex::new((0u64, 0u64)), Condvar::new()));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let s = state.clone();
            thread::spawn(move || {
                for _ in 0..ITERS {
                    s.0.lock().expect("lock").0 += 1;
                }
                let mut g = s.0.lock().expect("lock");
                g.1 += 1;
                s.1.notify_all();
            })
        })
        .collect();
    {
        let (m, cv) = &*state;
        let g = cv.wait_while(m.lock().expect("lock"), |g| g.1 < THREADS).expect("wait");
        check!(g.0 == THREADS * ITERS, "counter = {}", g.0);
    }
    for h in handles {
        check!(h.join().is_ok(), "thread panicked");
    }
    // Channel ping-pong: every message is a futex wake + wait.
    let (to_peer, peer_rx) = mpsc::channel::<u32>();
    let (to_main, main_rx) = mpsc::channel::<u32>();
    let peer = thread::Builder::new()
        .name("pong".into())
        .spawn(move || {
            while let Ok(x) = peer_rx.recv() {
                if to_main.send(x + 1).is_err() {
                    break;
                }
            }
        })
        .map_err(|e| format!("spawn: {e}"))?;
    let mut x = 0;
    for _ in 0..2000 {
        to_peer.send(x).map_err(|e| e.to_string())?;
        x = main_rx.recv().map_err(|e| e.to_string())?;
    }
    drop(to_peer);
    check!(peer.join().is_ok() && x == 2000, "ping-pong ended at {x}");
    Ok(format!("{THREADS} threads x {ITERS} mutex increments + condvar, 2000 channel round trips"))
}

fn t_preemption() -> Outcome {
    // More spinners than CPUs, and none of them ever makes a system call:
    // they can only all arrive if the kernel preempts them.
    let cpus = thread::available_parallelism().map_or(1, |n| n.get());
    let n = 2 * cpus + 1;
    let arrived = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();
    let handles: Vec<_> = (0..n)
        .map(|_| {
            let a = arrived.clone();
            thread::spawn(move || {
                a.fetch_add(1, Ordering::SeqCst);
                let mut spins = 0u64;
                while a.load(Ordering::SeqCst) < n {
                    spins += 1;
                    std::hint::spin_loop();
                }
                spins
            })
        })
        .collect();
    let mut total = 0;
    for h in handles {
        total += h.join().map_err(|_| "spinner panicked".to_string())?;
    }
    Ok(format!(
        "{n} syscall-free spinners on {cpus} CPUs all met after {} ms ({total} spins)",
        start.elapsed().as_millis()
    ))
}

fn t_spawn() -> Outcome {
    let st = io("spawn exit 7", Command::new(SELF).arg0("exit").arg("7").status())?;
    check!(st.code() == Some(7), "exit status {st}");
    let out = io("echo", Command::new(SELF).arg0("echo").args(["hello", "aetherion"]).output())?;
    check!(out.status.success() && out.stdout == b"hello aetherion\n" && out.stderr.is_empty(), "echo output {out:?}");
    let via_proc = io("/proc/self/exe", Command::new("/proc/self/exe").arg0("true").status())?;
    check!(via_proc.success(), "/proc/self/exe true: {via_proc}");
    let missing = Command::new("/bin/does-not-exist").status();
    check!(missing.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound), "missing program: {missing:?}");
    let not_elf = Command::new("/etc/motd").status();
    check!(!not_elf.as_ref().is_ok_and(ExitStatus::success), "/etc/motd executed: {not_elf:?}");
    Ok("posix_spawn (vfork + execve) status/output, exec via /proc/self/exe, ENOENT and ENOEXEC reported".into())
}

fn t_pipes() -> Outcome {
    let mut child =
        io("spawn upper", Command::new(SELF).arg0("upper").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn())?;
    let mut input = child.stdin.take().ok_or("no stdin")?;
    let text = "the aetherion kernel runs linux binaries\n".repeat(2000);
    let writer = {
        let text = text.clone();
        thread::spawn(move || input.write_all(text.as_bytes()))
    };
    let out = io("wait", child.wait_with_output())?;
    check!(matches!(writer.join(), Ok(Ok(()))), "writer failed");
    check!(
        out.status.success() && out.stdout == text.to_ascii_uppercase().as_bytes(),
        "{} bytes back",
        out.stdout.len()
    );
    let sh = io("sh -c", Command::new("/bin/sh").args(["-c", "echo one two three | upper | wc"]).output())?;
    check!(sh.status.success() && sh.stdout == b"1 3 14\n", "pipeline gave {:?}", String::from_utf8_lossy(&sh.stdout));
    Ok(format!("{} bytes through a child and back (> 64 KiB pipe buffer), 3-stage shell pipeline", text.len()))
}

fn t_kill() -> Outcome {
    let mut child = io("spawn sleep", Command::new(SELF).arg0("sleep").arg("60000").spawn())?;
    thread::sleep(Duration::from_millis(50));
    check!(io("try_wait", child.try_wait())?.is_none(), "sleeper exited early");
    io("kill", child.kill())?;
    let st = io("wait", child.wait())?;
    check!(st.signal() == Some(9), "status {st}");
    Ok("SIGKILL ends a child sleeping in nanosleep; wait4 reports signal 9".into())
}

/// Process groups: a child inherits the group, moves to its own, is
/// signalled through it (`kill(-pgid)`) and the group is gone afterwards;
/// `wait4(-pgid)` collects it; `kill(0, 0)` reaches the caller's group.
fn t_pgrp() -> Outcome {
    use rustix::io::Errno;
    use rustix::process::{Pid, Signal, getpgid, getpgrp, kill_process_group, setpgid, test_kill_process_group};
    let me = getpgrp();
    // A child inherits the group; once it has exec'd, setpgid on it is EACCES.
    let mut child = io("spawn sleep", Command::new(SELF).arg0("sleep").arg("60000").spawn())?;
    let pid = Pid::from_child(&child);
    let (inherited, moved) = (getpgid(Some(pid)), setpgid(Some(pid), None));
    let _ = child.kill();
    let _ = child.wait();
    check!(inherited == Ok(me), "the child's group is {inherited:?}, not the parent's {me:?}");
    check!(moved == Err(Errno::ACCESS), "setpgid(child, 0) after its exec: {moved:?}, not EACCES");
    // A child that moved itself into a group of its own (setpgid(0, 0)
    // before its exec) leads it alone; kill(-pgid) ends it, then ESRCH.
    let mut child = io("spawn sleep", Command::new(SELF).arg0("sleep").arg("60000").process_group(0).spawn())?;
    let pid = Pid::from_child(&child);
    let own = getpgid(Some(pid));
    if own != Ok(pid) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("the child's own group is {own:?}, not {pid:?}"));
    }
    check!(getpgrp() == me, "the child's setpgid moved the parent");
    rustix::process::test_kill_current_process_group().map_err(|e| format!("kill(0, 0): {e}"))?;
    kill_process_group(pid, Signal::TERM).map_err(|e| format!("kill(-child, SIGTERM): {e}"))?;
    let st = io("wait", child.wait())?;
    check!(st.signal() == Some(15), "the child ended with {st}, not SIGTERM");
    let gone = test_kill_process_group(pid);
    check!(gone == Err(Errno::SRCH), "kill(-pgid, 0) after its last member: {gone:?}");
    Ok("a child inherits the group (setpgid after its exec: EACCES), one in its own group ends by kill(-pgid), then ESRCH".into())
}

fn t_time() -> Outcome {
    let t = Instant::now();
    thread::sleep(Duration::from_millis(30));
    let dt = t.elapsed();
    check!(dt >= Duration::from_millis(30) && dt < Duration::from_secs(5), "slept {dt:?}");
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_err(|e| e.to_string())?;
    check!(now.as_secs() > 1_700_000_000, "wall clock {now:?}");
    Ok(format!("nanosleep 30 ms took {} ms; monotonic + realtime clocks", dt.as_millis()))
}
