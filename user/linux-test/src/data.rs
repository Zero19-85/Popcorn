//! `data [ro]`: the persistent `/data` volume of the boot stick, from Ring 3
//! (issue #27c-1).
//!
//! `/data` is the AetherionFS volume on the boot disk's `SOVDATA`
//! partition, mounted beside the root (here the Linux image in RAM, which
//! starts over every boot). `data` reads the boot counter `/data/boots`
//! (absent on a fresh stick), writes the next one and syncs it, then checks
//! that `/data` is a volume of its own: its own device number, `rename`
//! across the mount point `EXDEV`, a link with an absolute target and `..`
//! at its root both lead back to the root volume. `data ro` runs as a
//! reader: it reads the counter, and a write open is `EACCES`. The
//! self-test's host side reads the counter back from the image.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::MetadataExt;

const COUNTER: &str = "/data/boots";
const README: &str = "/data/README";
const LINK: &str = "/data/motd";

fn errno(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

pub fn run(args: &[String]) -> i32 {
    let ro = args.first().is_some_and(|a| a == "ro");
    match if ro { reader() } else { writer() } {
        Ok(line) => {
            println!("lxtest-data: {line}");
            0
        }
        Err(e) => {
            println!("lxtest-data: FAILED: {e}");
            1
        }
    }
}

/// The counter, 0 if there is none yet.
fn count() -> Result<u64, String> {
    match fs::read_to_string(COUNTER) {
        Ok(s) => s.trim().parse().map_err(|_| format!("{COUNTER} holds {s:?}")),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(0),
        Err(e) => Err(format!("read {COUNTER}: {e}")),
    }
}

fn writer() -> Result<String, String> {
    // A mount of its own, listed and with its own device number.
    let mounts = fs::read_to_string("/proc/mounts").map_err(|e| format!("/proc/mounts: {e}"))?;
    if !mounts.lines().any(|l| l.split(' ').nth(1) == Some("/data")) {
        return Err(format!("/proc/mounts lists no /data: {mounts:?}"));
    }
    let listed = fs::read_dir("/")
        .map_err(|e| format!("read_dir /: {e}"))?
        .filter_map(|e| e.ok())
        .any(|e| e.file_name() == "data");
    if !listed {
        return Err("`ls /` does not show data".into());
    }
    let dev = |p: &str| fs::metadata(p).map(|m| m.dev()).map_err(|e| format!("stat {p}: {e}"));
    let (data_dev, root_dev) = (dev("/data")?, dev("/")?);
    if data_dev == root_dev {
        return Err(format!("/data and / share device {data_dev:#x}"));
    }
    let readme = fs::read_to_string(README).map_err(|e| format!("read {README}: {e}"))?;
    if !readme.starts_with("Aetherion /data") {
        return Err(format!("{README} reads {readme:?}"));
    }
    // The counter, carried over from the previous boot.
    let before = count()?;
    let n = before + 1;
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(COUNTER)
        .map_err(|e| format!("open {COUNTER}: {e}"))?;
    f.write_all(format!("{n}\n").as_bytes()).map_err(|e| format!("write {COUNTER}: {e}"))?;
    f.sync_all().map_err(|e| format!("fsync {COUNTER}: {e}"))?;
    drop(f);
    if count()? != n {
        return Err("the counter did not read back".into());
    }
    // One file per boot, in a directory made on the first.
    fs::create_dir_all("/data/history").map_err(|e| format!("mkdir /data/history: {e}"))?;
    fs::write(format!("/data/history/boot-{n}"), b"booted\n").map_err(|e| format!("history: {e}"))?;
    let history = fs::read_dir("/data/history").map_err(|e| format!("read_dir history: {e}"))?.count() as u64;
    if history != n {
        return Err(format!("/data/history holds {history} files after boot {n}"));
    }
    // Two volumes: no rename between them.
    match fs::rename(COUNTER, "/tmp/boots") {
        Err(e) if errno(&e) == 18 => {}
        other => return Err(format!("rename /data -> /tmp: {other:?}, expected EXDEV")),
    }
    fs::write("/tmp/onroot", b"root").map_err(|e| format!("/tmp/onroot: {e}"))?;
    match fs::rename("/tmp/onroot", "/data/onroot") {
        Err(e) if errno(&e) == 18 => {}
        other => return Err(format!("rename /tmp -> /data: {other:?}, expected EXDEV")),
    }
    // Links leave `/data`: an absolute target, and `..` at its root.
    if fs::symlink_metadata(LINK).is_ok() {
        fs::remove_file(LINK).map_err(|e| format!("unlink {LINK}: {e}"))?;
    }
    std::os::unix::fs::symlink("/etc/motd", LINK).map_err(|e| format!("symlink {LINK}: {e}"))?;
    let motd = fs::read("/etc/motd").map_err(|e| format!("/etc/motd: {e}"))?;
    if fs::read(LINK).ok().as_ref() != Some(&motd) || fs::read("/data/../etc/motd").ok().as_ref() != Some(&motd) {
        return Err("a link out of /data or /data/.. did not reach the root's /etc/motd".into());
    }
    Ok(format!(
        "boot {n}: {COUNTER} counts {n} on its own volume (st_dev {data_dev:#x}, / {root_dev:#x}){}, {history} history file(s); rename across the mount EXDEV both ways, an absolute link and /data/.. lead to the root",
        if before > 0 { format!(", boot {before}'s count found") } else { String::new() }
    ))
}

fn reader() -> Result<String, String> {
    let n = count()?;
    match OpenOptions::new().write(true).open(COUNTER) {
        Err(e) if errno(&e) == 13 => {}
        other => return Err(format!("write open: {other:?}, expected EACCES")),
    }
    match fs::write("/data/new", b"no") {
        Err(e) if errno(&e) == 13 => {}
        other => return Err(format!("create: {other:?}, expected EACCES")),
    }
    Ok(format!("reader: {COUNTER} reads {n}; a write open and a create are EACCES"))
}
