//! `nt-test scope`: the Ring-3 side of directory snapshots, capability
//! scopes and `/dev/aetherion-bus`, written from `docs/abi/aetherion-bus.md`
//! alone (records encoded by hand, no Aetherion crate).
//!
//! 1. `/tmp/scope` is snapshotted, then files inside it and outside it are
//!    changed, created and deleted; the rollback must restore the scope
//!    exactly (digest equal) and leave the outside as it was changed.
//! 2. `PR_AETHERION_CAPS`: a child forked under a read-only volume scope cannot
//!    write; a child that restricts itself cannot write either, and cannot
//!    widen its capability again.
//! 3. The bus: `sys.status` and `agent.query` answered by the kernel; an
//!    `app.nt.echo` intent registered here (PUBLIC) and called by a child.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::process::Command;

use crate::R;
use crate::sys;

macro_rules! check {
    ($cond:expr, $($fmt:tt)*) => {
        if !$cond {
            println!("nt-test: FAIL {}:{}: {}", file!(), line!(), format!($($fmt)*));
            return Err(());
        }
    };
}

const SCOPE: &str = "/tmp/scope";
const OUT: &str = "/tmp/scope-out";
const OUT_GONE: &str = "/tmp/scope-out-gone";

const fn ioc(dir: u32, n: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | ((b'P' as u32) << 8) | n
}
const SNAP_CREATE: u32 = ioc(2, 0x10, 40);
const SNAP_ROLLBACK: u32 = ioc(1, 0x11, 8);
const SNAP_DROP: u32 = ioc(1, 0x13, 8);

const KIND_VOLUME: u32 = 1;
const KIND_INTENT: u32 = 16;
const RESTRICT: u64 = 2;
const SET_CHILD_SCOPE: u64 = 3;

pub fn run() -> R {
    snapshots()?;
    scopes()?;
    bus()?;
    println!("nt-test: scope OK");
    Ok(())
}

// ---- snapshots ------------------------------------------------------------------

fn remove_tree(p: &Path) {
    if let Ok(entries) = fs::read_dir(p) {
        for e in entries.flatten() {
            let path = e.path();
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                remove_tree(&path);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
        let _ = fs::remove_dir(p);
    }
}

fn put(path: &str, data: &[u8]) -> std::io::Result<()> {
    File::create(path)?.write_all(data)
}

fn get(path: &str) -> Option<Vec<u8>> {
    fs::read(path).ok()
}

fn hex(d: &[u8]) -> String {
    d.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn snapshots() -> R {
    remove_tree(Path::new(SCOPE));
    let _ = fs::remove_file(OUT);
    let _ = fs::remove_file(OUT_GONE);
    check!(fs::create_dir(SCOPE).is_ok(), "mkdir {SCOPE}");
    check!(fs::create_dir(format!("{SCOPE}/sub")).is_ok(), "mkdir sub");
    for (p, d) in [
        (format!("{SCOPE}/keep"), &b"kept as it was"[..]),
        (format!("{SCOPE}/edit"), b"first version"),
        (format!("{SCOPE}/gone"), b"deleted after the snapshot"),
        (format!("{SCOPE}/sub/deep"), b"one level down"),
        (OUT.into(), b"outside, before"),
        (OUT_GONE.into(), b"outside, deleted later"),
    ] {
        check!(put(&p, d).is_ok(), "write {p}");
    }
    let dir = File::open(SCOPE);
    check!(dir.is_ok(), "open {SCOPE}");
    let dir = dir.unwrap();
    let mut list = [0u8; 48 * 8];
    check!(sys::snap_list(&dir, &mut list) == Ok(0), "a fresh directory has no snapshot");

    let mut snap = [0u8; 40];
    let r = sys::ioctl(&dir, SNAP_CREATE, &mut snap);
    check!(r.is_ok(), "SNAP_CREATE: {r:?}");
    let id = u64::from_le_bytes(snap[..8].try_into().unwrap());
    let digest: [u8; 32] = snap[8..].try_into().unwrap();

    // Change everything: inside and outside the scope.
    check!(put(&format!("{SCOPE}/edit"), b"second version, longer than the first").is_ok(), "edit");
    check!(fs::remove_file(format!("{SCOPE}/gone")).is_ok(), "unlink gone");
    check!(put(&format!("{SCOPE}/new"), b"created after the snapshot").is_ok(), "create new");
    check!(fs::remove_file(format!("{SCOPE}/sub/deep")).is_ok(), "unlink sub/deep");
    check!(fs::remove_dir(format!("{SCOPE}/sub")).is_ok(), "rmdir sub");
    check!(put(OUT, b"outside, after").is_ok(), "edit outside");
    check!(fs::remove_file(OUT_GONE).is_ok(), "unlink outside");

    let n = sys::snap_list(&dir, &mut list);
    check!(n == Ok(1), "SNAP_LIST: {n:?}");
    check!(list[..8] == id.to_le_bytes() && list[16..48] == digest, "the listed snapshot is ours");

    let mut arg = id.to_le_bytes();
    let r = sys::ioctl(&dir, SNAP_ROLLBACK, &mut arg);
    check!(r.is_ok(), "SNAP_ROLLBACK: {r:?}");
    check!(get(&format!("{SCOPE}/keep")).as_deref() == Some(&b"kept as it was"[..]), "keep");
    check!(get(&format!("{SCOPE}/edit")).as_deref() == Some(&b"first version"[..]), "edit rewound");
    check!(get(&format!("{SCOPE}/gone")).as_deref() == Some(&b"deleted after the snapshot"[..]), "gone is back");
    check!(get(&format!("{SCOPE}/sub/deep")).as_deref() == Some(&b"one level down"[..]), "sub/deep is back");
    check!(get(&format!("{SCOPE}/new")).is_none(), "new is gone");
    check!(get(OUT).as_deref() == Some(&b"outside, after"[..]), "outside untouched (edit kept)");
    check!(get(OUT_GONE).is_none(), "outside untouched (delete kept)");
    // Same directory object, same content digest as at the snapshot.
    let n = sys::snap_list(&dir, &mut list);
    check!(n == Ok(1) && list[16..48] == digest, "digest after the rollback: {n:?}");
    println!(
        "nt-test: scope snapshot {id} of {SCOPE} (digest {}..): 5 changes inside and 2 outside, rolled back; scope digest equal, outside untouched",
        hex(&digest)
    );

    // Gone for good: dropped, and a stale id is refused.
    let mut arg = id.to_le_bytes();
    check!(sys::ioctl(&dir, SNAP_DROP, &mut arg).is_ok(), "SNAP_DROP");
    let mut arg = id.to_le_bytes();
    check!(sys::ioctl(&dir, SNAP_ROLLBACK, &mut arg) == Err(2), "rollback of a dropped snapshot: ENOENT");
    check!(sys::snap_list(&dir, &mut list) == Ok(0), "no snapshot left");
    drop(dir);
    remove_tree(Path::new(SCOPE));
    let _ = fs::remove_file(OUT);
    Ok(())
}

// ---- capability scopes -------------------------------------------------------------

fn rights(kind: u32) -> Option<u32> {
    let mut b = [0u8; 16 * 32];
    let n = sys::caps_list(&mut b).ok()?;
    b.chunks(16)
        .take(n)
        .find(|e| u32::from_le_bytes(e[..4].try_into().unwrap()) == kind)
        .map(|e| u32::from_le_bytes(e[4..8].try_into().unwrap()))
}

fn kinds() -> Vec<u32> {
    let mut b = [0u8; 16 * 32];
    let n = sys::caps_list(&mut b).unwrap_or(0);
    b.chunks(16).take(n).map(|e| u32::from_le_bytes(e[..4].try_into().unwrap())).collect()
}

fn write_refused(path: &str) -> bool {
    matches!(OpenOptions::new().create(true).truncate(false).write(true).open(path), Err(e) if e.kind() == ErrorKind::PermissionDenied)
}

fn child(arg: &str) -> bool {
    Command::new("/bin/nt-test").args(["scope-child", arg]).status().is_ok_and(|s| s.success())
}

fn scopes() -> R {
    check!(rights(KIND_VOLUME) == Some(7), "a writer's volume: READ | WRITE | EXECUTE, got {:?}", rights(KIND_VOLUME));
    check!(kinds().contains(&KIND_INTENT), "kernel intents listed: {:?}", kinds());
    // Children of this process may only read the volume.
    check!(sys::caps_op(SET_CHILD_SCOPE, u64::from(KIND_VOLUME), 1).is_ok(), "SET_CHILD_SCOPE");
    check!(child("read-only"), "a child under a read-only scope");
    check!(sys::caps_op(SET_CHILD_SCOPE, 0, 7).is_ok(), "scope back to everything");
    check!(child("restrict"), "a child restricting itself");
    check!(rights(KIND_VOLUME) == Some(7), "the parent kept its rights");
    println!("nt-test: scope caps: child scope READ -> the child cannot write; RESTRICT drops WRITE for good");
    Ok(())
}

/// `nt-test scope-child read-only|restrict|bus`.
pub fn child_main(what: &str) -> R {
    match what {
        "read-only" => {
            check!(rights(KIND_VOLUME) == Some(1), "volume rights {:?}", rights(KIND_VOLUME));
            check!(write_refused("/tmp/scope-child"), "a read-only child wrote");
            check!(get("/etc/motd").is_some(), "a read-only child cannot read");
            Ok(())
        }
        "restrict" => {
            check!(rights(KIND_VOLUME) == Some(7), "default rights {:?}", rights(KIND_VOLUME));
            check!(sys::caps_op(RESTRICT, u64::from(KIND_VOLUME), 1 | 4).is_ok(), "RESTRICT");
            check!(rights(KIND_VOLUME) == Some(5), "after RESTRICT {:?}", rights(KIND_VOLUME));
            check!(write_refused("/tmp/scope-child"), "wrote after dropping WRITE");
            check!(sys::caps_op(RESTRICT, u64::from(KIND_VOLUME), 7).is_ok(), "RESTRICT to more is a no-op");
            check!(rights(KIND_VOLUME) == Some(5), "rights came back: {:?}", rights(KIND_VOLUME));
            Ok(())
        }
        "bus" => bus_child(),
        _ => Err(()),
    }
}

// ---- the bus -------------------------------------------------------------------------

mod rec {
    pub const CALL: u32 = 1;
    pub const REGISTER: u32 = 2;
    pub const ANSWER: u32 = 3;
    pub const RETIRE: u32 = 5;
    pub const REPLY: u32 = 0x81;
    pub const DELIVERY: u32 = 0x82;
    pub const U64: u8 = 1;
    pub const STR: u8 = 4;
}

fn pad(b: &mut Vec<u8>, data: &[u8]) {
    b.extend_from_slice(data);
    b.resize(b.len().next_multiple_of(8), 0);
}

fn record(op: u32, tag: u64, body: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(16 + body.len());
    b.extend_from_slice(&op.to_le_bytes());
    b.extend_from_slice(&((16 + body.len()) as u32).to_le_bytes());
    b.extend_from_slice(&tag.to_le_bytes());
    b.extend_from_slice(body);
    b
}

/// A field: `u8 index; u8 type; u16 len; u32 0;` then the value padded to 8.
fn field(b: &mut Vec<u8>, index: u8, ty: u8, value: &[u8]) {
    b.extend_from_slice(&[index, ty]);
    b.extend_from_slice(&(value.len() as u16).to_le_bytes());
    b.extend_from_slice(&[0; 4]);
    pad(b, value);
}

fn call(tag: u64, name: &str, fields: &[(u8, u8, Vec<u8>)]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(name.len() as u16).to_le_bytes());
    b.extend_from_slice(&(fields.len() as u16).to_le_bytes());
    b.extend_from_slice(&[0; 4]);
    pad(&mut b, name.as_bytes());
    for (i, t, v) in fields {
        field(&mut b, *i, *t, v);
    }
    record(rec::CALL, tag, &b)
}

/// REGISTER `name` (version 1, PUBLIC) with one required string field `text`.
fn register_echo(name: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(name.len() as u16).to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&[1, 1, 0, 0]);
    pad(&mut b, name.as_bytes());
    b.extend_from_slice(&[rec::STR, 1]);
    b.extend_from_slice(&256u16.to_le_bytes());
    b.extend_from_slice(&4u16.to_le_bytes());
    b.extend_from_slice(&[0; 2]);
    pad(&mut b, b"text");
    record(rec::REGISTER, 0, &b)
}

fn named(op: u32, name: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(name.len() as u16).to_le_bytes());
    b.extend_from_slice(&[0; 6]);
    pad(&mut b, name.as_bytes());
    record(op, 0, &b)
}

fn answer(token: u64, result: i64, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&token.to_le_bytes());
    b.extend_from_slice(&result.to_le_bytes());
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(&[0; 4]);
    pad(&mut b, data);
    record(rec::ANSWER, 0, &b)
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// Read one event: (op, tag, body).
fn event(bus: &mut File) -> Option<(u32, u64, Vec<u8>)> {
    let mut b = vec![0u8; 16384];
    let n = bus.read(&mut b).ok()?;
    (n >= 16 && u32_at(&b, 4) as usize == n).then(|| (u32_at(&b, 0), u64_at(&b, 8), b[16..n].to_vec()))
}

/// A REPLY's (tag, result, data).
fn reply(bus: &mut File) -> Option<(u64, i64, Vec<u8>)> {
    let (op, tag, body) = event(bus)?;
    if op != rec::REPLY {
        return None;
    }
    let n = u32_at(&body, 8) as usize;
    Some((tag, u64_at(&body, 0) as i64, body.get(16..16 + n)?.to_vec()))
}

fn open_bus() -> Option<File> {
    OpenOptions::new().read(true).write(true).open("/dev/aetherion-bus").ok()
}

fn bus() -> R {
    let bus = open_bus();
    check!(bus.is_some(), "open /dev/aetherion-bus");
    let mut bus = bus.unwrap();
    check!(bus.write_all(&call(1, "sys.status", &[])).is_ok(), "CALL sys.status");
    let r = reply(&mut bus);
    check!(matches!(r, Some((1, ms, _)) if ms > 0), "sys.status reply: {r:?}");
    let uptime = r.unwrap().1;
    let q =
        call(2, "agent.query", &[(0, rec::U64, u64::MAX.to_le_bytes().to_vec()), (1, rec::STR, b"alive?".to_vec())]);
    check!(bus.write_all(&q).is_ok(), "CALL agent.query");
    let r = reply(&mut bus);
    check!(matches!(r, Some((2, -3, _))), "agent.query of no agent: -ESRCH, got {r:?}");
    let e = bus.write(&call(3, "app.nt.missing", &[]));
    check!(e.as_ref().is_err_and(|e| e.raw_os_error() == Some(2)), "a missing intent: ENOENT, got {e:?}");

    // Serve `app.nt.echo` (PUBLIC) to a child.
    check!(bus.write_all(&register_echo("app.nt.echo")).is_ok(), "REGISTER app.nt.echo");
    let kid = Command::new("/bin/nt-test").args(["scope-child", "bus"]).spawn();
    check!(kid.is_ok(), "spawn the bus child");
    let mut kid = kid.unwrap();
    // Serve one call; the child is waited for whatever happens.
    let served = serve_echo(&mut bus);
    let ok = kid.wait().is_ok_and(|s| s.success());
    check!(served.is_some(), "serving app.nt.echo failed");
    check!(ok, "the bus child failed");
    let pid = served.unwrap();
    check!(bus.write_all(&named(rec::RETIRE, "app.nt.echo")).is_ok(), "RETIRE");
    println!(
        "nt-test: scope bus: sys.status = {uptime} ms, agent.query -> ESRCH, app.nt.echo served to pid {pid} and answered"
    );
    Ok(())
}

/// Answer one `app.nt.echo` delivery with its text reversed; the caller's pid.
fn serve_echo(bus: &mut File) -> Option<u32> {
    let (op, _, body) = event(bus)?;
    if op != rec::DELIVERY {
        return None;
    }
    let (token, pid) = (u64_at(&body, 0), u32_at(&body, 8));
    let name_len = usize::from(u16::from_le_bytes([body[12], body[13]]));
    let at = 16 + name_len.next_multiple_of(8);
    if body.get(16..16 + name_len)? != b"app.nt.echo" || body.get(at..at + 2)? != [0, rec::STR] {
        return None;
    }
    let len = usize::from(u16::from_le_bytes([body[at + 2], body[at + 3]]));
    let text: Vec<u8> = body.get(at + 8..at + 8 + len)?.iter().rev().copied().collect();
    bus.write_all(&answer(token, len as i64, &text)).ok()?;
    Some(pid)
}

fn bus_child() -> R {
    let bus = open_bus();
    check!(bus.is_some(), "open /dev/aetherion-bus");
    let mut bus = bus.unwrap();
    check!(bus.write_all(&call(9, "app.nt.echo", &[(0, rec::STR, b"aetherion".to_vec())])).is_ok(), "CALL app.nt.echo");
    let r = reply(&mut bus);
    check!(r == Some((9, 9, b"noirehtea".to_vec())), "echo reply: {r:?}");
    Ok(())
}
