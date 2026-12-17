//! `nt-test wait`: `waitid` (system call 247) from Ring 3, the way a shell
//! (brush) reaps the external commands it spawns:
//!
//! * a `std::process::Command` child collected by `waitid(P_PID, WEXITED)`
//!   (`SIGCHLD`, `CLD_EXITED`, its pid and exit status), first looked at with
//!   `WNOWAIT` (it stays to be waited for);
//! * `WNOHANG` while the child still runs answers 0 with `si_pid` 0, then a
//!   blocking `waitid` sleeps until it exits;
//! * a child killed by `SIGKILL` is `CLD_KILLED` with the signal;
//! * forked children by `P_PGID` 0 (the caller's group) and `P_ALL`;
//! * refusals: no `WEXITED`/`WSTOPPED`/`WCONTINUED`, `P_PID` 0, an unknown
//!   id type (`EINVAL`), `P_PIDFD` (`EBADF`: no pidfds), no child (`ECHILD`).

use std::process::Command;
use std::time::Duration;

use crate::R;
use crate::sys::{self, WaitInfo};

const P_ALL: u32 = 0;
const P_PID: u32 = 1;
const P_PGID: u32 = 2;
const P_PIDFD: u32 = 3;
const WNOHANG: u64 = 1;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;
const SIGCHLD: i32 = 17;
const CLD_EXITED: i32 = 1;
const CLD_KILLED: i32 = 2;
const EINVAL: i32 = 22;
const EBADF: i32 = 9;
const ECHILD: i32 = 10;

fn fail<E: std::fmt::Debug>(what: &str) -> impl Fn(E) {
    move |e| println!("nt-test: FAIL {what}: {e:?}")
}

fn exited(pid: u32, status: i32) -> WaitInfo {
    WaitInfo { signo: SIGCHLD, code: CLD_EXITED, pid: pid as i32, uid: 0, status }
}

/// `nt-test wait-child CODE`: exit with CODE; `wait-child sleep MS`: sleep
/// first, then exit 0.
pub fn child(args: &[String]) -> R {
    match args.first().map(String::as_str) {
        Some("sleep") => {
            let ms = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(10_000);
            std::thread::sleep(Duration::from_millis(ms));
            std::process::exit(0)
        }
        Some(code) => std::process::exit(code.parse().unwrap_or(99)),
        None => Err(()),
    }
}

fn spawn(args: &[&str]) -> Result<std::process::Child, ()> {
    Command::new("/bin/nt-test").arg("wait-child").args(args).spawn().map_err(fail("spawn nt-test wait-child"))
}

pub fn run() -> R {
    check!(sys::waitid(P_ALL, 0, WEXITED) == Err(ECHILD), "no child: ECHILD");

    // A spawned command: looked at with WNOWAIT, then collected.
    let c = spawn(&["42"])?;
    let pid = c.id();
    let seen = sys::waitid(P_PID, pid as i32, WEXITED | WNOWAIT).map_err(fail("waitid WNOWAIT"))?;
    check!(seen == exited(pid, 42), "WNOWAIT: {seen:?}");
    let again = sys::waitid(P_PID, pid as i32, WEXITED).map_err(fail("waitid P_PID"))?;
    check!(again == exited(pid, 42), "P_PID: {again:?}");
    check!(sys::waitid(P_PID, pid as i32, WEXITED) == Err(ECHILD), "reaped: ECHILD");

    // Still running: WNOHANG says nobody; a blocking waitid sleeps.
    let c = spawn(&["sleep", "300"])?;
    let pid = c.id();
    let none = sys::waitid(P_PID, pid as i32, WEXITED | WNOHANG).map_err(fail("waitid WNOHANG"))?;
    check!(none == WaitInfo { signo: 0, code: 0, pid: 0, uid: 0, status: 0 }, "WNOHANG: {none:?}");
    let t = sys::monotonic_ns();
    let done = sys::waitid(P_PID, pid as i32, WEXITED).map_err(fail("blocking waitid"))?;
    let waited_ms = (sys::monotonic_ns() - t) / 1_000_000;
    check!(done == exited(pid, 0), "blocking: {done:?}");

    // Killed: CLD_KILLED with the signal number.
    let mut c = spawn(&["sleep", "10000"])?;
    let pid = c.id();
    c.kill().map_err(fail("kill"))?;
    let k = sys::waitid(P_ALL, 0, WEXITED).map_err(fail("waitid P_ALL"))?;
    check!(k == WaitInfo { code: CLD_KILLED, status: 9, ..exited(pid, 0) }, "killed: {k:?}");

    // Forked children: P_PGID 0 is the caller's own group.
    let mut kids = Vec::new();
    for code in [3, 5] {
        match sys::fork().map_err(fail("fork"))? {
            0 => sys::exit_now(code),
            p => kids.push(p),
        }
    }
    let a = sys::waitid(P_PGID, 0, WEXITED).map_err(fail("waitid P_PGID"))?;
    let b = sys::waitid(P_ALL, 0, WEXITED).map_err(fail("waitid P_ALL"))?;
    let mut got = [(a.pid as u32, a.status), (b.pid as u32, b.status)];
    got.sort();
    check!(got == [(kids[0], 3), (kids[1], 5)], "forked: {a:?} {b:?}");
    check!(a.code == CLD_EXITED && b.code == CLD_EXITED, "forked codes");

    // Refusals.
    let c = spawn(&["0"])?;
    let pid = c.id() as i32;
    for (idtype, id, options, want, what) in [
        (P_PID, pid, 0, EINVAL, "no WEXITED / WSTOPPED / WCONTINUED"),
        (P_PID, 0, WEXITED, EINVAL, "P_PID 0"),
        (7, pid, WEXITED, EINVAL, "an unknown id type"),
        (P_PIDFD, 3, WEXITED, EBADF, "P_PIDFD"),
        (P_PID, pid + 1000, WEXITED, ECHILD, "not a child"),
    ] {
        let r = sys::waitid(idtype, id, options);
        check!(r == Err(want), "{what}: {r:?}");
    }
    check!(sys::waitid(P_PID, pid, WEXITED) == Ok(exited(pid as u32, 0)), "the last child");
    println!(
        "nt-test: wait: waitid P_PID collects a spawned command (WNOWAIT first: SIGCHLD CLD_EXITED pid status 42), WNOHANG -> si_pid 0, a blocking waitid slept {waited_ms} ms until the exit, SIGKILL -> CLD_KILLED 9, P_PGID 0 + P_ALL forked children, EINVAL/EBADF (P_PIDFD)/ECHILD"
    );
    Ok(())
}
