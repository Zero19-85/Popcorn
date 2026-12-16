//! `nt-test signals`: asynchronous signals from Ring 3 (issue #31).
//!
//! * a pty's foreground group (a forked session leader) gets `SIGWINCH`
//!   when the master sets a new window size and `SIGINT` for a typed `^C`,
//!   both in handlers;
//! * `kill` of itself runs the handler before `kill` returns to the caller;
//! * a child's exit sends `SIGCHLD` (`CLD_EXITED`, its pid and status);
//! * a pipe read another thread's `tgkill` interrupts fails with `EINTR`,
//!   and runs on to the data under `SA_RESTART`;
//! * `rt_sigsuspend` returns `EINTR` after the handler and gives the old
//!   mask back;
//! * a blocked signal is reported by `rt_sigpending` and taken by
//!   `rt_sigtimedwait` (`SI_TKILL`, the sender's pid), which times out with
//!   `EAGAIN` when nothing comes;
//! * `tgkill` to another thread runs the handler on that thread.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use crate::R;
use crate::sys;

const SIGINT: u64 = 2;
const SIGUSR1: u64 = 10;
const SIGUSR2: u64 = 12;
const SIGCHLD: u64 = 17;
const SIGWINCH: u64 = 28;
const EINTR: i32 = 4;
const EAGAIN: i32 = 11;
const BLOCK: u64 = 0;
const UNBLOCK: u64 = 1;

fn fail<E: std::fmt::Debug>(what: &str) -> impl Fn(E) {
    move |e| println!("nt-test: FAIL {what}: {e:?}")
}

fn bit(signo: u64) -> u64 {
    1 << (signo - 1)
}

/// Wait (at most 2 s) until `signo`'s handler ran more than `n` times.
fn await_count(signo: u64, n: u64) -> bool {
    for _ in 0..200 {
        if sys::signal_count(signo) > n {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// A thread that `tgkill`s this thread with `signo` after `delay_ms`,
/// then (optionally) writes `data` to `w`.
fn poke_me_later(
    signo: u64,
    delay_ms: u64,
    then: Option<(std::io::PipeWriter, &'static [u8])>,
) -> std::thread::JoinHandle<bool> {
    let (pid, tid) = (std::process::id(), sys::gettid());
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(delay_ms));
        let sent = sys::tgkill(pid, tid, signo).is_ok();
        if let Some((mut w, data)) = then {
            std::thread::sleep(Duration::from_millis(50));
            return sent && w.write_all(data).is_ok();
        }
        sent
    })
}

pub fn run() -> R {
    // While single-threaded (fork): the pty part.
    pty()?;
    let me = std::process::id();

    // kill(self): the handler runs before kill returns.
    sys::on_signal(SIGUSR1, false).map_err(fail("sigaction SIGUSR1"))?;
    sys::kill(me, SIGUSR1).map_err(fail("kill"))?;
    check!(sys::signal_count(SIGUSR1) == 1, "SIGUSR1 handled once: {}", sys::signal_count(SIGUSR1));
    let last = sys::last_signal();
    check!(last == [10, 0, me as i32, 0], "SI_USER from itself: {last:?}");

    // SIGCHLD from a child's exit.
    sys::on_signal(SIGCHLD, true).map_err(fail("sigaction SIGCHLD"))?;
    let exe = std::env::current_exe().map_err(fail("current_exe"))?;
    let mut child = std::process::Command::new(&exe).arg("signals-child").spawn().map_err(fail("spawn"))?;
    let cpid = child.id() as i32;
    let st = child.wait().map_err(fail("wait"))?;
    check!(st.code() == Some(3), "signals-child: {st:?}");
    check!(await_count(SIGCHLD, 0), "no SIGCHLD");
    let last = sys::last_signal();
    check!(last == [17, 1, cpid, 3], "SIGCHLD: CLD_EXITED, the child's pid, status 3: {last:?}");

    // EINTR: a read on an empty pipe, interrupted by a tgkill.
    let (mut r, w) = std::io::pipe().map_err(fail("pipe"))?;
    let n = sys::signal_count(SIGUSR1);
    let t = poke_me_later(SIGUSR1, 100, None);
    let mut buf = [0u8; 8];
    let e = r.read(&mut buf).err().and_then(|e| e.raw_os_error());
    check!(t.join().unwrap_or(false), "tgkill");
    check!(e == Some(EINTR), "read without SA_RESTART: {e:?}");
    check!(sys::signal_count(SIGUSR1) == n + 1, "the handler ran");

    // SA_RESTART: the read runs again and gets the data.
    sys::on_signal(SIGUSR1, true).map_err(fail("sigaction SA_RESTART"))?;
    let t = poke_me_later(SIGUSR1, 100, Some((w, b"x")));
    let got = r.read(&mut buf).map_err(fail("restarted read"))?;
    check!(t.join().unwrap_or(false), "tgkill + write");
    check!(got == 1 && buf[0] == b'x', "restarted read: {got}");
    check!(sys::signal_count(SIGUSR1) == n + 2, "the handler ran again");

    // rt_sigsuspend: EINTR, the old mask back.
    let old = sys::sigprocmask(BLOCK, bit(SIGUSR1)).map_err(fail("block"))?;
    let t = poke_me_later(SIGUSR1, 100, None);
    let e = sys::sigsuspend(old & !bit(SIGUSR1));
    check!(t.join().unwrap_or(false), "tgkill");
    check!(e == EINTR, "rt_sigsuspend: {e}");
    check!(sys::signal_count(SIGUSR1) == n + 3, "the handler ran in rt_sigsuspend");
    let mask = sys::sigmask().map_err(fail("mask"))?;
    check!(mask == old | bit(SIGUSR1), "the mask from before: {mask:#x}");
    sys::sigprocmask(UNBLOCK, bit(SIGUSR1)).map_err(fail("unblock"))?;

    // rt_sigpending + rt_sigtimedwait on a blocked signal.
    sys::sigprocmask(BLOCK, bit(SIGUSR2)).map_err(fail("block SIGUSR2"))?;
    sys::tgkill(me, sys::gettid(), SIGUSR2).map_err(fail("tgkill SIGUSR2"))?;
    let p = sys::sigpending().map_err(fail("sigpending"))?;
    check!(p == bit(SIGUSR2), "pending: {p:#x}");
    let got = sys::sigtimedwait(bit(SIGUSR2), None).map_err(fail("sigtimedwait"))?;
    check!(got == (12, -6, me as i32), "SI_TKILL from itself: {got:?}");
    let e = sys::sigtimedwait(bit(SIGUSR2), Some(50_000_000)).err();
    check!(e == Some(EAGAIN), "sigtimedwait timeout: {e:?}");
    check!(sys::sigpending().map_err(fail("sigpending"))? == 0, "nothing left pending");
    sys::sigprocmask(UNBLOCK, bit(SIGUSR2)).map_err(fail("unblock SIGUSR2"))?;

    // tgkill to another thread: its handler runs there.
    static WHERE: AtomicU32 = AtomicU32::new(0);
    let (tx, rx) = mpsc::channel();
    let before = sys::signal_count(SIGUSR1);
    let t = std::thread::spawn(move || {
        let _ = tx.send(sys::gettid());
        let ok = await_count(SIGUSR1, before);
        WHERE.store(sys::gettid(), Ordering::Relaxed);
        ok
    });
    let tid = rx.recv().map_err(fail("thread tid"))?;
    sys::tgkill(me, tid, SIGUSR1).map_err(fail("tgkill thread"))?;
    check!(t.join().unwrap_or(false), "the thread's handler");
    check!(WHERE.load(Ordering::Relaxed) == tid, "on that thread");

    println!(
        "nt-test: signals: pty SIGWINCH + ^C to handlers, kill(self) handled before it returns, SIGCHLD (CLD_EXITED, pid, status), EINTR without and a restarted read with SA_RESTART, rt_sigsuspend EINTR + old mask, rt_sigpending + rt_sigtimedwait (SI_TKILL, EAGAIN), tgkill to a thread"
    );
    Ok(())
}

/// A forked session leader on a fresh pty: `SIGWINCH` and `^C` reach its
/// handlers.
fn pty() -> R {
    const TIOCSPTLCK: u32 = 0x4004_5431;
    const TIOCGPTN: u32 = 0x8004_5430;
    let mut m = OpenOptions::new().read(true).write(true).open("/dev/ptmx").map_err(fail("ptmx"))?;
    sys::ioctl(&m, TIOCSPTLCK, &mut [0u8; 4]).map_err(fail("unlock"))?;
    let mut n = [0u8; 4];
    sys::ioctl(&m, TIOCGPTN, &mut n).map_err(fail("TIOCGPTN"))?;
    let slave = format!("/dev/pts/{}", u32::from_le_bytes(n));
    let (mut ready_r, mut ready_w) = std::io::pipe().map_err(fail("pipe"))?;
    let pid = sys::fork().map_err(fail("fork"))?;
    if pid == 0 {
        drop(m);
        drop(ready_r);
        // The session leader; opening the slave makes it the controlling
        // terminal and this group its foreground group.
        let ok =
            sys::setsid().is_ok() && sys::on_signal(SIGWINCH, true).is_ok() && sys::on_signal(SIGINT, true).is_ok();
        // Held open: the last slave close would hang the master up.
        let tty = OpenOptions::new().read(true).write(true).open(&slave);
        let ok = ok && tty.is_ok() && ready_w.write_all(b"r").is_ok();
        let got = ok && await_count(SIGWINCH, 0) && await_count(SIGINT, 0);
        drop(tty);
        sys::exit_now(if got { 0 } else { 1 });
    }
    drop(ready_w);
    let mut b = [0u8; 1];
    ready_r.read_exact(&mut b).map_err(fail("ready"))?;
    sys::set_winsize(&m, 30, 90).map_err(fail("TIOCSWINSZ"))?;
    m.write_all(b"\x03").map_err(fail("^C"))?;
    let st = sys::wait_pid(pid).map_err(fail("wait"))?;
    check!(st == 0, "the pty's session leader saw SIGWINCH and SIGINT: status {st:#x}");
    Ok(())
}

/// The child `signals` waits for: exits 3.
pub fn child() -> R {
    std::process::exit(3)
}
