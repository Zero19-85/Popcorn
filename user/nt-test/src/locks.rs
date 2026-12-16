//! `nt-test locks`: POSIX record locks from Ring 3 (issue #38), in the
//! order SQLite's Unix VFS uses them on a WAL index (`-shm`):
//!
//! * `F_GETLK` for a write lock on a byte nobody holds answers `F_UNLCK`
//!   (and leaves the rest of the `struct flock` alone);
//! * `F_SETLK` read, upgrade to write, downgrade, unlock;
//! * a child process sees the parent's lock (`l_type`, range, `l_pid`), is
//!   refused it with `EAGAIN`, blocks in `F_SETLKW` and is woken when the
//!   parent closes *another* descriptor of the file (POSIX releases every
//!   lock of the process on it); the child's lock goes when it exits;
//! * an OFD lock (`F_OFD_SETLK`): a child sees `l_pid` -1; it goes with
//!   the description's last close.

use std::fs::{self, File, OpenOptions};
use std::process::Command;
use std::time::Duration;

use crate::R;
use crate::sys;

const F_GETLK: u32 = 5;
const F_SETLK: u32 = 6;
const F_SETLKW: u32 = 7;
const F_OFD_GETLK: u32 = 36;
const F_OFD_SETLK: u32 = 37;
const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;
const EAGAIN: i32 = 11;
const DIR: &str = "/tmp/locks";
const DB: &str = "/tmp/locks/db-shm";
const READY: &str = "/tmp/locks/ready";
/// SQLite's dead-man-switch byte in a `-shm` file (`UNIX_SHM_DMS`).
const DMS: i64 = 128;

fn fail<E: std::fmt::Debug>(what: &str) -> impl Fn(E) {
    move |e| println!("nt-test: FAIL {what}: {e:?}")
}

fn flock(ty: i16, start: i64, len: i64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..2].copy_from_slice(&ty.to_le_bytes());
    b[8..16].copy_from_slice(&start.to_le_bytes());
    b[16..24].copy_from_slice(&len.to_le_bytes());
    b
}

/// `F_GETLK`-style answer: (l_type, l_start, l_len, l_pid).
fn get(f: &File, cmd: u32, ty: i16, start: i64, len: i64) -> Result<(i16, i64, i64, i32), ()> {
    let mut b = flock(ty, start, len);
    sys::fcntl_lock(f, cmd, &mut b).map_err(fail("F_GETLK"))?;
    Ok((
        i16::from_le_bytes([b[0], b[1]]),
        i64::from_le_bytes(b[8..16].try_into().unwrap()),
        i64::from_le_bytes(b[16..24].try_into().unwrap()),
        i32::from_le_bytes(b[24..28].try_into().unwrap()),
    ))
}

fn set(f: &File, cmd: u32, ty: i16, start: i64, len: i64) -> Result<u64, sys::Errno> {
    sys::fcntl_lock(f, cmd, &mut flock(ty, start, len))
}

fn open() -> Result<File, ()> {
    OpenOptions::new().read(true).write(true).create(true).truncate(false).open(DB).map_err(fail("open db-shm"))
}

pub fn run() -> R {
    let _ = fs::remove_dir_all(DIR);
    fs::create_dir_all(DIR).map_err(fail("mkdir"))?;
    let f = open()?;
    // SQLite's probe: nobody holds the DMS byte -> F_UNLCK, rest unchanged.
    let mut b = flock(F_WRLCK, DMS, 1);
    sys::fcntl_lock(&f, F_GETLK, &mut b).map_err(fail("F_GETLK"))?;
    let mut want = flock(F_WRLCK, DMS, 1);
    want[0..2].copy_from_slice(&F_UNLCK.to_le_bytes());
    check!(b == want, "F_GETLK on a free byte: {b:?}");
    check!(set(&f, F_SETLK, F_RDLCK, DMS, 1).is_ok(), "read lock");
    check!(set(&f, F_SETLK, F_WRLCK, DMS, 1).is_ok(), "upgrade");
    check!(get(&f, F_GETLK, F_WRLCK, DMS, 1)?.0 == F_UNLCK, "own lock never conflicts");
    // A child sees it, is refused, then waits for it.
    let me = std::process::id();
    let mut child = Command::new("/bin/nt-test")
        .args(["locks-child", &me.to_string()])
        .spawn()
        .map_err(fail("spawn locks-child"))?;
    // The child has seen and been refused the lock once it says so; give it
    // a moment to block in F_SETLKW.
    let mut waited = 0;
    while fs::metadata(READY).is_err() {
        check!(waited < 500, "locks-child never got ready");
        std::thread::sleep(Duration::from_millis(10));
        waited += 1;
    }
    std::thread::sleep(Duration::from_millis(100));
    // Closing *another* descriptor of the file releases the lock (POSIX).
    drop(File::open(DB).map_err(fail("open again"))?);
    let st = child.wait().map_err(fail("wait"))?;
    check!(st.success(), "locks-child: {st:?}");
    check!(get(&f, F_GETLK, F_WRLCK, 0, 0)?.0 == F_UNLCK, "the child's lock went with it");
    // Downgrade + unlock of a lock we hold again.
    check!(set(&f, F_SETLK, F_WRLCK, 0, 0).is_ok(), "whole-file write lock");
    check!(set(&f, F_SETLK, F_RDLCK, 0, 0).is_ok(), "downgrade");
    check!(set(&f, F_SETLK, F_UNLCK, 0, 0).is_ok(), "unlock");
    // OFD: owned by the description.
    let o = open()?;
    check!(set(&o, F_OFD_SETLK, F_WRLCK, 0, 4).is_ok(), "OFD lock");
    check!(get(&f, F_GETLK, F_RDLCK, 0, 1)? == (F_WRLCK, 0, 4, -1), "POSIX vs OFD in one process");
    let st = Command::new("/bin/nt-test").arg("locks-ofd").status().map_err(fail("spawn locks-ofd"))?;
    check!(st.success(), "locks-ofd: {st:?}");
    drop(o);
    check!(get(&f, F_GETLK, F_WRLCK, 0, 0)?.0 == F_UNLCK, "OFD lock gone with its last close");
    drop(f);
    fs::remove_dir_all(DIR).map_err(fail("cleanup"))?;
    println!(
        "nt-test: locks: F_GETLK -> F_UNLCK on a free byte (SQLite's WAL probe), F_SETLK read/write/unlock, a child sees the parent's lock (l_pid) and EAGAIN, its F_SETLKW woken by the parent's close, OFD locks (l_pid -1) released on last close"
    );
    Ok(())
}

/// The child of `locks`: the parent (`ppid`) holds a write lock on the
/// DMS byte.
pub fn child(ppid: &str) -> R {
    let ppid: i32 = ppid.parse().map_err(fail("ppid"))?;
    let f = open()?;
    let got = get(&f, F_GETLK, F_RDLCK, 0, 0)?;
    check!(got == (F_WRLCK, DMS, 1, ppid), "the parent's lock: {got:?}");
    let e = set(&f, F_SETLK, F_RDLCK, DMS, 1).err();
    check!(e == Some(EAGAIN), "F_SETLK on a held byte: {e:?}");
    fs::write(READY, b"").map_err(fail("ready"))?;
    // Blocks until the parent closes a descriptor of the file.
    check!(set(&f, F_SETLKW, F_WRLCK, DMS, 1).is_ok(), "F_SETLKW");
    Ok(())
}

/// The child of `locks`' OFD part: the parent's description holds [0, 4).
pub fn ofd_child() -> R {
    let f = open()?;
    let got = get(&f, F_OFD_GETLK, F_RDLCK, 2, 1)?;
    check!(got == (F_WRLCK, 0, 4, -1), "the OFD lock: {got:?}");
    check!(set(&f, F_OFD_SETLK, F_RDLCK, 8, 1).is_ok(), "a free range");
    Ok(())
}
