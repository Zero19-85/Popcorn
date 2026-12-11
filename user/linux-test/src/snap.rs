//! `lxtest snap DIR CTL`: the subject of the live-checkpoint self-test.
//!
//! State A (what a checkpoint captures):
//! * 2 MiB of heap filled with pattern A, a helper thread sleeping in a loop
//!   that counts in a thread-local and a shared atomic (TLS through the FS
//!   base, a parked `nanosleep` to restart);
//! * `DIR/a.txt`, `DIR/sub/b.bin` (64 KiB, pattern A), `DIR/go` = `0`;
//! * `DIR/log` open read-write at offset 1 (`A` written).
//!
//! Then it polls `DIR/go` (`SEQ COMMAND`, acted on once per sequence number
//! greater than the last one it handled) and reports in `CTL/state.<pid>`:
//! * `mutate`: memory -> pattern B, `a.txt` rewritten, `sub/b.bin` deleted,
//!   `c.txt` created, `BBBB` appended through the open descriptor;
//! * `verify`: everything must be state A again (after a restore, or in a
//!   process forked from the checkpoint): `verified SEQ ok` or the first
//!   difference;
//! * `exit`: exit 0.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

const MEMORY: usize = 2 << 20;
const ALPHA: &[u8] = b"alpha: the state at the checkpoint";
const BETA: &[u8] = b"beta: changed after the checkpoint";

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    let mut x = u32::from(seed).wrapping_mul(0x9E37_79B9) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn report(ctl: &str, s: &str) {
    let path = format!("{ctl}/state.{}", std::process::id());
    if let Err(e) = fs::write(&path, s) {
        eprintln!("lxtest snap: cannot write {path}: {e}");
    }
}

thread_local! {
    static LOCAL: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The differences from state A, if any.
fn check(dir: &str, mem: &[u8], log: &mut File, ticks: &AtomicU64) -> Result<(), String> {
    if mem != pattern(b'A', MEMORY).as_slice() {
        let at = mem.iter().zip(pattern(b'A', MEMORY)).position(|(a, b)| *a != b).unwrap_or(0);
        return Err(format!("memory differs at offset {at}"));
    }
    match fs::read(format!("{dir}/a.txt")) {
        Ok(b) if b == ALPHA => {}
        Ok(b) => return Err(format!("a.txt is {:?}", String::from_utf8_lossy(&b))),
        Err(e) => return Err(format!("a.txt: {e}")),
    }
    match fs::read(format!("{dir}/sub/b.bin")) {
        Ok(b) if b == pattern(b'A', 64 << 10) => {}
        Ok(_) => return Err("sub/b.bin differs".into()),
        Err(e) => return Err(format!("sub/b.bin: {e}")),
    }
    if Path::new(&format!("{dir}/c.txt")).exists() {
        return Err("c.txt exists".into());
    }
    match log.stream_position() {
        Ok(1) => {}
        Ok(n) => return Err(format!("log offset {n}")),
        Err(e) => return Err(format!("log offset: {e}")),
    }
    let mut content = Vec::new();
    let mut f = File::open(format!("{dir}/log")).map_err(|e| format!("log: {e}"))?;
    f.read_to_end(&mut content).map_err(|e| format!("log: {e}"))?;
    if content != b"A" {
        return Err(format!("log is {:?}", String::from_utf8_lossy(&content)));
    }
    let before = ticks.load(Ordering::Relaxed);
    for _ in 0..200 {
        thread::sleep(Duration::from_millis(10));
        if ticks.load(Ordering::Relaxed) > before + 2 {
            return Ok(());
        }
    }
    Err("helper thread stopped".into())
}

pub fn run(args: &[String]) -> i32 {
    let (Some(dir), Some(ctl)) = (args.first(), args.get(1)) else {
        eprintln!("usage: lxtest snap DIR CTL");
        return 2;
    };
    let _ = fs::remove_dir_all(dir);
    for d in [dir.clone(), format!("{dir}/sub"), ctl.clone()] {
        if let Err(e) = fs::create_dir_all(&d) {
            eprintln!("lxtest snap: mkdir {d}: {e}");
            return 1;
        }
    }
    let setup = fs::write(format!("{dir}/a.txt"), ALPHA)
        .and_then(|()| fs::write(format!("{dir}/sub/b.bin"), pattern(b'A', 64 << 10)))
        .and_then(|()| fs::write(format!("{dir}/go"), b"0"));
    if let Err(e) = setup {
        eprintln!("lxtest snap: setup: {e}");
        return 1;
    }
    let mut log = match OpenOptions::new().read(true).write(true).create(true).truncate(true).open(format!("{dir}/log"))
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("lxtest snap: log: {e}");
            return 1;
        }
    };
    if let Err(e) = log.write_all(b"A") {
        eprintln!("lxtest snap: log: {e}");
        return 1;
    }
    let mut mem = pattern(b'A', MEMORY);
    let ticks = Arc::new(AtomicU64::new(0));
    let t = ticks.clone();
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_millis(5));
            let n = LOCAL.with(|c| {
                c.set(c.get() + 1);
                c.get()
            });
            t.store(n, Ordering::Relaxed);
        }
    });
    let mut last = 0u64;
    report(ctl, "ready");
    loop {
        thread::sleep(Duration::from_millis(10));
        let Ok(cmd) = fs::read_to_string(format!("{dir}/go")) else { continue };
        let mut parts = cmd.split_whitespace();
        let seq: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        if seq <= last {
            continue;
        }
        last = seq;
        match parts.next() {
            Some("mutate") => {
                mem.copy_from_slice(&pattern(b'B', MEMORY));
                let r = fs::write(format!("{dir}/a.txt"), BETA)
                    .and_then(|()| fs::remove_file(format!("{dir}/sub/b.bin")))
                    .and_then(|()| fs::write(format!("{dir}/c.txt"), b"created after the checkpoint"))
                    .and_then(|()| log.write_all(b"BBBB"));
                match r {
                    Ok(()) => report(ctl, &format!("mutated {seq}")),
                    Err(e) => report(ctl, &format!("mutate failed {seq}: {e}")),
                }
            }
            Some("verify") => match check(dir, &mem, &mut log, &ticks) {
                Ok(()) => report(ctl, &format!("verified {seq} ok")),
                Err(why) => report(ctl, &format!("verified {seq} bad: {why}")),
            },
            Some("exit") => {
                report(ctl, &format!("exit {seq}"));
                return 0;
            }
            other => report(ctl, &format!("unknown command {other:?}")),
        }
    }
}
