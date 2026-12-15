//! `logs [ro]`: the `SOVLOGS` record files of the boot stick, from Ring 3
//! (issue #27b).
//!
//! `/dev/aetherion-logs` lists the preallocated record files of the boot
//! disk's log partition; the kernel writes them in place, never growing,
//! creating or truncating one. `logs` reads `RECORD00.LOG`'s header line
//! (`aetherion-log v1 boot N`), writes the next one (N + 1, or 1 on a fresh
//! stick) and a payload that crosses a block boundary, reads both back, and
//! checks the refusals: `ENOSPC` past the end, a short write at the end,
//! `ftruncate` -> `EPERM`, a new name -> `EROFS`, `O_TRUNC` -> `EPERM`.
//! `logs ro` runs as a reader: it may read, and a write open is `EACCES`.
//! The self-test's host side reads the same record back from the image.

use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::FileExt;

const DIR: &str = "/dev/aetherion-logs";
const RECORD: &str = "/dev/aetherion-logs/RECORD00.LOG";
const SIZE: u64 = 256 << 10;
const HEADER: &str = "aetherion-log v1 boot ";
/// The payload's offset: it crosses the 4096-byte block boundary, so the
/// kernel reads both partial blocks before it writes them.
const PAYLOAD_AT: u64 = 4000;
const PAYLOAD_LEN: usize = 600;

fn errno(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

/// The payload of boot `n`.
pub fn payload(n: u64) -> Vec<u8> {
    (0..PAYLOAD_LEN).map(|i| (n as usize * 31 + i) as u8).collect()
}

pub fn run(args: &[String]) -> i32 {
    let ro = args.first().is_some_and(|a| a == "ro");
    match if ro { reader() } else { writer() } {
        Ok(line) => {
            println!("lxtest-logs: {line}");
            0
        }
        Err(e) => {
            println!("lxtest-logs: FAILED: {e}");
            1
        }
    }
}

fn listing() -> Result<Vec<String>, String> {
    let mut names: Vec<String> = fs::read_dir(DIR)
        .map_err(|e| format!("read_dir {DIR}: {e}"))?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    names.sort();
    let want: Vec<String> = (0..8).map(|i| format!("RECORD{i:02}.LOG")).collect();
    if names != want {
        return Err(format!("{DIR} lists {names:?}"));
    }
    let m = fs::metadata(RECORD).map_err(|e| format!("stat {RECORD}: {e}"))?;
    if m.len() != SIZE || !m.is_file() {
        return Err(format!("{RECORD}: {} bytes, file {}", m.len(), m.is_file()));
    }
    Ok(names)
}

/// The boot number in a header block, 0 if there is none.
fn boot_of(block: &[u8]) -> Result<u64, String> {
    if block.iter().all(|&b| b == 0) {
        return Ok(0);
    }
    let line = block.split(|&b| b == b'\n').next().unwrap_or(&[]);
    std::str::from_utf8(line)
        .ok()
        .and_then(|l| l.strip_prefix(HEADER))
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| format!("RECORD00.LOG holds no record header: {:?}", String::from_utf8_lossy(line)))
}

fn writer() -> Result<String, String> {
    let names = listing()?;
    let f = OpenOptions::new().read(true).write(true).open(RECORD).map_err(|e| format!("open {RECORD}: {e}"))?;
    let mut block = [0u8; 512];
    f.read_exact_at(&mut block, 0).map_err(|e| format!("read header: {e}"))?;
    let before = boot_of(&block)?;
    let n = before + 1;
    if before > 0 {
        // The previous boot's payload must have survived on the stick.
        let mut old = vec![0u8; PAYLOAD_LEN];
        f.read_exact_at(&mut old, PAYLOAD_AT).map_err(|e| format!("read payload: {e}"))?;
        if old != payload(before) {
            return Err(format!("boot {before}'s payload did not persist"));
        }
    }
    let mut header = vec![0u8; 512];
    let text = format!("{HEADER}{n}\n");
    header[..text.len()].copy_from_slice(text.as_bytes());
    f.write_all_at(&header, 0).map_err(|e| format!("write header: {e}"))?;
    f.write_all_at(&payload(n), PAYLOAD_AT).map_err(|e| format!("write payload: {e}"))?;
    f.sync_all().map_err(|e| format!("fsync: {e}"))?;
    let mut back = vec![0u8; 512];
    f.read_exact_at(&mut back, 0).map_err(|e| format!("read back header: {e}"))?;
    let mut pay = vec![0u8; PAYLOAD_LEN];
    f.read_exact_at(&mut pay, PAYLOAD_AT).map_err(|e| format!("read back payload: {e}"))?;
    if back != header || pay != payload(n) {
        return Err("the record did not read back".into());
    }
    // In place only: the file never grows, shrinks or appears.
    match f.write_at(b"x", SIZE) {
        Err(e) if errno(&e) == 28 => {}
        other => return Err(format!("write past the end: {other:?}, expected ENOSPC")),
    }
    let tail = [0xEEu8; 64];
    match f.write_at(&tail, SIZE - 16) {
        Ok(16) => {}
        other => return Err(format!("write over the end: {other:?}, expected 16 bytes")),
    }
    match f.set_len(0) {
        Err(e) if errno(&e) == 1 => {}
        other => return Err(format!("ftruncate: {other:?}, expected EPERM")),
    }
    match OpenOptions::new().write(true).create(true).truncate(false).open(format!("{DIR}/NEW.LOG")) {
        Err(e) if errno(&e) == 30 => {}
        other => return Err(format!("create: {other:?}, expected EROFS")),
    }
    match OpenOptions::new().write(true).truncate(true).open(RECORD) {
        Err(e) if errno(&e) == 1 => {}
        other => return Err(format!("O_TRUNC: {other:?}, expected EPERM")),
    }
    match OpenOptions::new().append(true).open(RECORD) {
        // O_APPEND: appends start at the size, so there is never room.
        Ok(mut a) => {
            use std::io::Write;
            match a.write(b"y") {
                Err(e) if errno(&e) == 28 => {}
                other => return Err(format!("append: {other:?}, expected ENOSPC")),
            }
        }
        Err(e) => return Err(format!("open O_APPEND: {e}")),
    }
    if fs::metadata(RECORD).map(|m| m.len()).ok() != Some(SIZE) {
        return Err("the record file changed size".into());
    }
    Ok(format!(
        "boot {n}: {} record files; RECORD00.LOG header \"{HEADER}{n}\" + {PAYLOAD_LEN} bytes at {PAYLOAD_AT} written in place and read back{}; ENOSPC past the end, short write at the end, ftruncate/O_TRUNC EPERM, create EROFS",
        names.len(),
        if before > 0 { format!(", boot {before}'s record found") } else { String::new() }
    ))
}

fn reader() -> Result<String, String> {
    listing()?;
    let f = fs::File::open(RECORD).map_err(|e| format!("open {RECORD} read-only: {e}"))?;
    let mut block = [0u8; 512];
    f.read_exact_at(&mut block, 0).map_err(|e| format!("read header: {e}"))?;
    let n = boot_of(&block)?;
    match OpenOptions::new().read(true).write(true).open(RECORD) {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
        other => return Err(format!("write open as a reader: {other:?}, expected EACCES")),
    }
    Ok(format!("reader: RECORD00.LOG reads boot {n}; a write open is EACCES"))
}
