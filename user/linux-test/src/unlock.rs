//! `unlock WRONG RIGHT`: unlocking the encrypted `/data` volume through
//! `/dev/aetherion-data` from Ring 3 (issue #27c-2).
//!
//! The kernel serves an encrypted `SOVDATA` volume locked. This checks that
//! `/data` does not exist yet, that a forked child (its `/data` capability
//! carries no EXECUTE) cannot open the device, that a wrong passphrase is
//! refused with `EKEYREJECTED` and makes the next attempt wait (`EAGAIN`),
//! and that the right one, after the wait, mounts `/data` (then
//! `EALREADY`). `unlock-child` is the forked child's half.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::process::Command;
use std::time::Duration;

const DEV: &str = "/dev/aetherion-data";
const README: &str = "/data/README";
const EACCES: i32 = 13;
const EAGAIN: i32 = 11;
const EALREADY: i32 = 114;
const EKEYREJECTED: i32 = 129;
const LOCKED: u32 = 1;
const UNLOCKED: u32 = 2;

pub fn run(args: &[String]) -> i32 {
    let r = match args {
        [wrong, right] => unlock(wrong, right),
        _ => Err("usage: unlock WRONG RIGHT".into()),
    };
    match r {
        Ok(line) => {
            println!("lxtest-unlock: {line}");
            0
        }
        Err(e) => {
            println!("lxtest-unlock: FAILED: {e}");
            1
        }
    }
}

/// The forked child's half: the device is refused.
pub fn child() -> i32 {
    match OpenOptions::new().read(true).write(true).open(DEV) {
        Err(e) if e.raw_os_error() == Some(EACCES) => 0,
        other => {
            println!("lxtest-unlock: FAILED: a forked child opened {DEV}: {other:?}");
            1
        }
    }
}

fn status(f: &mut File) -> Result<(u32, u32, u64), String> {
    let mut b = [0u8; 16];
    let n = f.read(&mut b).map_err(|e| format!("read {DEV}: {e}"))?;
    if n != 16 {
        return Err(format!("read {DEV}: {n} bytes"));
    }
    let w = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    Ok((w(0), w(4), u64::from_le_bytes(b[8..16].try_into().unwrap())))
}

fn command(f: &mut File, pass: &str) -> Result<(), i32> {
    let mut cmd = 1u32.to_le_bytes().to_vec();
    cmd.extend_from_slice(&(pass.len() as u32).to_le_bytes());
    cmd.extend_from_slice(pass.as_bytes());
    match f.write(&cmd) {
        Ok(n) if n == cmd.len() => Ok(()),
        Ok(n) => Err(-(n as i32)),
        Err(e) => Err(e.raw_os_error().unwrap_or(0)),
    }
}

fn unlock(wrong: &str, right: &str) -> Result<String, String> {
    // Locked: no `/data`.
    match fs::metadata(README) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        other => return Err(format!("stat {README} while locked: {other:?}, expected ENOENT")),
    }
    let listed = |name: &str| fs::read_dir("/").map(|d| d.filter_map(|e| e.ok()).any(|e| e.file_name() == name));
    if listed("data").map_err(|e| format!("read_dir /: {e}"))? {
        return Err("`ls /` shows data while it is locked".into());
    }
    let mut f = OpenOptions::new().read(true).write(true).open(DEV).map_err(|e| format!("open {DEV}: {e}"))?;
    let (state, failures, _) = status(&mut f)?;
    if state != LOCKED {
        return Err(format!("state {state} at start, expected locked"));
    }
    // A forked child may not unlock.
    let child = Command::new("/bin/lxtest").arg("unlock-child").status().map_err(|e| format!("spawn: {e}"))?;
    if !child.success() {
        return Err(format!("the forked child: {child:?}"));
    }
    // A wrong passphrase: refused, counted, and the next attempt waits.
    match command(&mut f, wrong) {
        Err(EKEYREJECTED) => {}
        other => return Err(format!("wrong passphrase: {other:?}, expected EKEYREJECTED")),
    }
    let (state, after, backoff) = status(&mut f)?;
    if state != LOCKED || after != failures + 1 || backoff == 0 {
        return Err(format!("status after a wrong passphrase: ({state}, {after}, {backoff} ms)"));
    }
    match command(&mut f, right) {
        Err(EAGAIN) => {}
        other => return Err(format!("an attempt during the wait: {other:?}, expected EAGAIN")),
    }
    std::thread::sleep(Duration::from_millis(backoff + 100));
    command(&mut f, right).map_err(|e| format!("the right passphrase: errno {e}"))?;
    let (state, failures, wait) = status(&mut f)?;
    if (state, failures, wait) != (UNLOCKED, 0, 0) {
        return Err(format!("status after unlocking: ({state}, {failures}, {wait} ms)"));
    }
    match command(&mut f, right) {
        Err(EALREADY) => {}
        other => return Err(format!("a second unlock: {other:?}, expected EALREADY")),
    }
    let readme = fs::read_to_string(README).map_err(|e| format!("read {README}: {e}"))?;
    if !readme.starts_with("Aetherion /data") || !listed("data").unwrap_or(false) {
        return Err(format!("after unlocking: {README} reads {readme:?}"));
    }
    Ok(format!(
        "/data absent while locked; a forked child EACCES; a wrong passphrase EKEYREJECTED ({after} failure(s)), EAGAIN during the {wait_s} s wait; unlocked after it, then EALREADY; {README} reads back",
        wait_s = backoff.div_ceil(1000).max(1)
    ))
}
