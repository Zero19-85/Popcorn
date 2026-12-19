//! `nt-test wx` (PUI-42): the W^X compatibility opt-in from Ring 3.
//!
//! * by default no mapping is writable and executable (`mmap`, `mprotect`:
//!   `EACCES`), and a forked child (whose child scope lacks kind 15) is
//!   refused the opt-in (`EPERM`);
//! * `prctl(PR_AETHERION_WX, ENABLE)`: then a private anonymous rwx page runs
//!   code written into it, and code rewritten in place (43 after 42);
//! * shared memory stays never executable (`MAP_SHARED | MAP_ANONYMOUS`);
//! * a forked child without the capability sees its copy of the page rw-;
//!   with `SET_CHILD_SCOPE(15, EXECUTE)` it keeps rwx and runs the code;
//!   MDWE there refuses new W+X mappings;
//! * a spawned program (`execve`, a new memory) starts with the opt-in off
//!   and may turn it on (`wx-exec`).

use crate::R;
use crate::sys::{self, Jit};

const EACCES: i32 = 13;
const EPERM: i32 = 1;
const RW: u64 = 3;
const RX: u64 = 5;
const RWX: u64 = 7;

type F<T> = Result<T, String>;

macro_rules! ensure {
    ($c:expr, $($f:tt)*) => {
        if !$c {
            return Err(format!($($f)*));
        }
    };
}

pub fn run() -> R {
    match probe() {
        Ok(s) => {
            println!("nt-test: wx: {s}");
            Ok(())
        }
        Err(e) => {
            println!("nt-test: FAIL wx: {e}");
            Err(())
        }
    }
}

/// `nt-test wx-exec`: a program spawned by `wx` (its child scope keeps kind
/// 15): the opt-in is off after `execve`, and may be turned on again.
pub fn exec_child() -> R {
    let ok = sys::wx_prctl(2) == Ok(0)
        && Jit::new(RWX).err() == Some(EACCES)
        && sys::wx_prctl(1) == Ok(0)
        && Jit::new(RWX).is_ok_and(|mut j| j.set_return(7).is_ok() && j.call() == Some(7));
    if ok { Ok(()) } else { Err(()) }
}

/// The permissions `/proc/self/maps` shows for the page at `addr`.
fn perms(addr: u64) -> F<String> {
    let maps = std::fs::read_to_string("/proc/self/maps").map_err(|e| format!("maps: {e}"))?;
    let head = format!("{addr:x}-");
    let line = maps.lines().find(|l| l.starts_with(&head)).ok_or(format!("{addr:#x} not in maps"))?;
    Ok(line.split_whitespace().nth(1).unwrap_or("").to_owned())
}

/// Fork; the child runs `f` and exits with its code; returns that code.
fn in_child(f: impl FnOnce() -> i32) -> F<i32> {
    let c = sys::fork().map_err(|e| format!("fork: errno {e}"))?;
    if c == 0 {
        sys::exit_now(f());
    }
    let st = sys::wait_pid(c).map_err(|e| format!("wait4: errno {e}"))?;
    ensure!(st & 0x7f == 0, "child killed by signal {}", st & 0x7f);
    Ok((st >> 8) & 0xff)
}

fn probe() -> F<String> {
    // 1. W^X by default.
    ensure!(sys::wx_prctl(2) == Ok(0), "GET: {:?} before ENABLE", sys::wx_prctl(2));
    ensure!(Jit::new(RWX).err() == Some(EACCES), "an rwx mmap without the opt-in");
    let mut j = Jit::new(RW).map_err(|e| format!("rw page: errno {e}"))?;
    ensure!(j.protect(RWX) == Err(EACCES), "mprotect to rwx without the opt-in");
    ensure!(sys::wx_prctl(9) == Err(22), "an unknown op");
    // A child: the default child scope has no kind 15.
    let code = in_child(|| if sys::wx_prctl(1) == Err(EPERM) { 0 } else { 1 })?;
    ensure!(code == 0, "a child without the capability enabled the opt-in");

    // 2. Opted in: generated code, rewritten in place.
    sys::wx_prctl(1).map_err(|e| format!("ENABLE: errno {e}"))?;
    ensure!(sys::wx_prctl(2) == Ok(1), "GET after ENABLE");
    let mut jit = Jit::new(RWX).map_err(|e| format!("rwx mmap after ENABLE: errno {e}"))?;
    ensure!(perms(jit.addr())? == "rwxp", "maps: {}", perms(jit.addr())?);
    jit.set_return(42).map_err(|e| format!("write code: errno {e}"))?;
    ensure!(jit.call() == Some(42), "generated code returned {:?}", jit.call());
    jit.set_return(43).map_err(|e| format!("rewrite: errno {e}"))?;
    ensure!(jit.call() == Some(43), "rewritten code returned {:?}", jit.call());
    // rw- -> rwx -> r-x on an existing page.
    j.protect(RWX).map_err(|e| format!("mprotect rwx: errno {e}"))?;
    j.set_return(5).map_err(|e| format!("write: errno {e}"))?;
    j.protect(RX).map_err(|e| format!("mprotect r-x: errno {e}"))?;
    ensure!(j.call() == Some(5), "r-x code returned {:?}", j.call());
    drop(j);
    // Shared memory: never executable.
    ensure!(sys::anon_probe(RWX, 1) == Err(EACCES), "MAP_SHARED | MAP_ANONYMOUS rwx");
    ensure!(sys::anon_probe(RX, 1) == Err(EACCES), "MAP_SHARED | MAP_ANONYMOUS r-x");

    // 3. fork: without the capability the copy is rw-, with it rwx.
    let at = jit.addr();
    let code = in_child(|| match (sys::wx_prctl(2), perms(at).as_deref()) {
        (Ok(0), Ok("rw-p")) if Jit::new(RWX).err() == Some(EACCES) => 0,
        _ => 1,
    })?;
    ensure!(code == 0, "a child without the capability kept W+X");
    sys::caps_op(3, 15, 4).map_err(|e| format!("SET_CHILD_SCOPE(15, EXECUTE): errno {e}"))?;
    let code = in_child(|| {
        let mut ok = sys::wx_prctl(2) == Ok(1) && perms(at).as_deref() == Ok("rwxp") && jit.call() == Some(43);
        ok &= jit.set_return(44).is_ok() && jit.call() == Some(44);
        // MDWE from here on: no new W+X.
        ok &= sys::mdwe_refuse_exec_gain().is_ok() && Jit::new(RWX).err() == Some(EACCES);
        if ok { 0 } else { 1 }
    })?;
    ensure!(code == 0, "a child with the capability lost W+X (or MDWE let W+X through)");
    ensure!(jit.call() == Some(43), "the parent's page changed with the child's");

    // 4. execve: a new memory, the opt-in off again.
    let st = std::process::Command::new("/bin/nt-test")
        .arg("wx-exec")
        .status()
        .map_err(|e| format!("spawn wx-exec: {e}"))?;
    ensure!(st.success(), "wx-exec: {st}");
    sys::caps_op(3, 15, 0).map_err(|e| format!("SET_CHILD_SCOPE(15, 0): errno {e}"))?;
    Ok(format!(
        "W+X refused by default (mmap, mprotect, a child EPERM), PR_AETHERION_WX enabled: generated code at {:#x} returned 42, rewritten in place 43; shared rwx refused; a child without kind 15 sees rw-, with it rwx (44) and MDWE refusing; execve starts W^X",
        jit.addr()
    ))
}
