//! `nt-test shfutex`: futexes shared between processes, as Linux keys them
//! (by the memory, not the address space):
//!
//! * `MAP_SHARED | MAP_ANONYMOUS` memory shared with a forked child: the
//!   child sleeps in `FUTEX_WAIT` and only the parent's `FUTEX_WAKE` (the
//!   word never changes) wakes it; then the other way round;
//! * a memfd the child maps a second time, at another address: a wait
//!   through the child's own view is woken through the parent's;
//! * private futexes (`FUTEX_PRIVATE_FLAG`) never cross: while a child
//!   sleeps privately on a shared word, every shared and private wake the
//!   parent sends finds nobody, and the child times out.

use std::sync::atomic::Ordering;

use crate::R;
use crate::sys::{self, Mapping};

const ETIMEDOUT: i32 = 110;
const MS: u64 = 1_000_000;
/// How long a side waits for the other before the probe fails.
const PATIENCE: u64 = 10_000 * MS;

// Words of the shared page.
const WAKE_ME: usize = 0;
const READY: usize = 1;
const PRIVATE_WORD: usize = 2;
const PARENT_WORD: usize = 3;
const MEMFD_WORD: usize = 4;

type F<T> = Result<T, String>;

pub fn run() -> R {
    match probe() {
        Ok((child_wakes, refused)) => {
            println!(
                "nt-test: shfutex: MAP_SHARED|MAP_ANONYMOUS futex: child woken by the parent (wake call {child_wakes}), parent woken by the child; memfd mapped at two addresses: child woken through the parent's view; private futexes never cross ({refused} wakes found nobody, the child timed out)"
            );
            Ok(())
        }
        Err(e) => {
            println!("nt-test: FAIL shfutex: {e}");
            Err(())
        }
    }
}

fn probe() -> F<(u64, u64)> {
    let anon = Mapping::anonymous(4096).map_err(|e| format!("mmap(MAP_SHARED|MAP_ANONYMOUS): errno {e}"))?;
    let memfd = sys::memfd_create(c"nt-futex").map_err(|e| format!("memfd_create: errno {e}"))?;
    std::fs::File::from(memfd.try_clone().map_err(|e| format!("dup: {e}"))?)
        .set_len(4096)
        .map_err(|e| format!("ftruncate: {e}"))?;
    let view = Mapping::new(&memfd, 0, 4096).map_err(|e| format!("mmap memfd: errno {e}"))?;
    let child_wakes = parent_wakes_child(&anon)?;
    child_wakes_parent(&anon)?;
    memfd_views(&view, &memfd)?;
    let refused = private_stays_private(&anon)?;
    Ok((child_wakes, refused))
}

/// Fork a child running `f` (its result is the exit status: 0 = passed).
fn child(f: impl FnOnce() -> i32) -> F<u32> {
    match sys::fork().map_err(|e| format!("fork: errno {e}"))? {
        0 => sys::exit_now(f()),
        pid => Ok(pid),
    }
}

fn reap(pid: u32, what: &str) -> F<()> {
    let st = sys::wait_pid(pid).map_err(|e| format!("wait4 ({what}): errno {e}"))?;
    if st != 0 {
        return Err(format!("{what}: child status {st:#x}"));
    }
    Ok(())
}

/// Wake word `i` until one waiter was woken: how many calls that took.
fn wake_until_one(m: &Mapping, i: usize) -> F<u64> {
    let start = sys::monotonic_ns();
    let mut calls = 0;
    while sys::monotonic_ns() - start < PATIENCE {
        calls += 1;
        match m.futex_wake(i, 1, false) {
            Ok(1) => return Ok(calls),
            Ok(0) => std::thread::sleep(std::time::Duration::from_millis(1)),
            r => return Err(format!("FUTEX_WAKE: {r:?}")),
        }
    }
    Err(format!("nobody to wake on word {i} after {calls} calls"))
}

fn parent_wakes_child(m: &Mapping) -> F<u64> {
    let pid = child(|| {
        m.words()[READY].store(1, Ordering::SeqCst);
        // The word stays 0: only a wake ends this wait.
        match m.futex_wait(WAKE_ME, 0, false, PATIENCE) {
            Ok(()) => 0,
            Err(ETIMEDOUT) => 1,
            Err(_) => 2,
        }
    })?;
    while m.words()[READY].load(Ordering::SeqCst) == 0 {
        std::hint::spin_loop();
    }
    let calls = wake_until_one(m, WAKE_ME)?;
    reap(pid, "child woken by the parent")?;
    Ok(calls)
}

fn child_wakes_parent(m: &Mapping) -> F<()> {
    let pid = child(|| match wake_until_one(m, PARENT_WORD) {
        Ok(_) => 0,
        Err(_) => 1,
    })?;
    match m.futex_wait(PARENT_WORD, 0, false, PATIENCE) {
        Ok(()) => {}
        Err(e) => return Err(format!("the parent's wait: errno {e}")),
    }
    reap(pid, "parent woken by the child")
}

fn memfd_views(view: &Mapping, memfd: &impl std::os::fd::AsRawFd) -> F<()> {
    let parent_at = view.addr();
    let pid = child(|| {
        // A second view of the same memfd, at another address.
        let Ok(own) = Mapping::new(memfd, 0, 4096) else { return 3 };
        if own.addr() == parent_at {
            return 4;
        }
        own.words()[READY].store(1, Ordering::SeqCst);
        match own.futex_wait(MEMFD_WORD, 0, false, PATIENCE) {
            Ok(()) => 0,
            Err(ETIMEDOUT) => 1,
            Err(_) => 2,
        }
    })?;
    while view.words()[READY].load(Ordering::SeqCst) == 0 {
        std::hint::spin_loop();
    }
    wake_until_one(view, MEMFD_WORD)?;
    reap(pid, "child woken through its own memfd view")
}

fn private_stays_private(m: &Mapping) -> F<u64> {
    m.words()[READY].store(0, Ordering::SeqCst);
    let pid = child(|| {
        m.words()[READY].store(1, Ordering::SeqCst);
        match m.futex_wait(PRIVATE_WORD, 0, true, 300 * MS) {
            Err(ETIMEDOUT) => 0,
            Ok(()) => 1,
            Err(_) => 2,
        }
    })?;
    while m.words()[READY].load(Ordering::SeqCst) == 0 {
        std::hint::spin_loop();
    }
    let start = sys::monotonic_ns();
    let mut refused = 0;
    while sys::monotonic_ns() - start < 200 * MS {
        for private in [false, true] {
            match m.futex_wake(PRIVATE_WORD, 1, private) {
                Ok(0) => refused += 1,
                r => return Err(format!("a wake (private {private}) reached the child's private wait: {r:?}")),
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    reap(pid, "private waiter timed out")?;
    Ok(refused)
}
