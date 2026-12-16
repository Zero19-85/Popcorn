//! `eventfd` and `timerfd` from Ring 3 (suite tests `eventfd`, `timerfd`):
//! the waker an event loop such as mio/tokio builds on an eventfd, and a
//! periodic timer joined to an epoll set. `epoll`: wake-ups on
//! `EPOLL_CTL_ADD` from another thread, `EPOLLET` edges, interest dropped
//! with the description's close (issue #22). Also `stack-overflow`: Rust's own
//! SIGSEGV handler reports a thread that overflowed its stack (a fault
//! signal delivered on the alternate stack).

use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{EventfdFlags, epoll, eventfd};
use rustix::io::Errno;
use rustix::time::{Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec};

type Outcome = Result<String, String>;

macro_rules! check {
    ($cond:expr, $($fmt:tt)+) => {
        if !$cond {
            return Err(format!($($fmt)+));
        }
    };
}

fn io<T, E: std::fmt::Display>(what: &str, r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{what}: {e}"))
}

fn read_u64(fd: &OwnedFd) -> rustix::io::Result<u64> {
    let mut b = [0u8; 8];
    let n = rustix::io::read(fd, &mut b)?;
    if n != 8 {
        return Err(Errno::IO);
    }
    Ok(u64::from_le_bytes(b))
}

fn write_u64(fd: &OwnedFd, v: u64) -> rustix::io::Result<usize> {
    rustix::io::write(fd, &v.to_le_bytes())
}

/// Wait on `ep` with no timeout; the user data of the first event.
fn wait_one(ep: &OwnedFd) -> Result<u64, String> {
    let mut events = Vec::with_capacity(4);
    let n = io("epoll_wait", epoll::wait(ep, rustix::buffer::spare_capacity(&mut events), None))?;
    check!(n >= 1, "epoll_wait returned {n} events");
    let data = events[0].data;
    Ok(data.u64())
}

/// One tick of the kernel's clock (100 Hz).
const TICK: Duration = Duration::from_millis(10);

/// The hard ceiling for any one wake-up. A host that deschedules the
/// virtual CPU (QEMU under a loaded WSL2) can stretch one round past a
/// tick; a lost wake-up served by a later timeout cannot hide below this.
const CEILING: Duration = Duration::from_millis(100);

/// Rounds allowed past one tick (host scheduling noise, never a pattern).
const SLOW_ALLOWED: usize = 1;

/// A tokio-style loop: `epoll_wait` on an eventfd that a second thread
/// writes, 20 times; every wake-up but at most `SLOW_ALLOWED` comes within
/// one tick of the write, and none takes longer than `CEILING`.
pub fn t_eventfd() -> Outcome {
    // The semantics first: counter, semaphore, EAGAIN, the limit.
    let c = io("eventfd", eventfd(5, EventfdFlags::NONBLOCK | EventfdFlags::CLOEXEC))?;
    io("write", write_u64(&c, 2))?;
    check!(io("read", read_u64(&c))? == 7, "the counter is not 5 + 2");
    check!(read_u64(&c) == Err(Errno::AGAIN), "an empty non-blocking eventfd must give EAGAIN");
    check!(write_u64(&c, u64::MAX) == Err(Errno::INVAL), "u64::MAX must be EINVAL");
    io("write", write_u64(&c, u64::MAX - 1))?;
    check!(write_u64(&c, 1) == Err(Errno::AGAIN), "a full counter must give EAGAIN");
    let s = io("eventfd", eventfd(2, EventfdFlags::SEMAPHORE | EventfdFlags::NONBLOCK))?;
    check!(io("read", read_u64(&s))? == 1 && io("read", read_u64(&s))? == 1, "semaphore reads are not 1");
    check!(read_u64(&s) == Err(Errno::AGAIN), "the semaphore must be empty");

    let waker = io("eventfd", eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK))?;
    let ep = io("epoll_create1", epoll::create(epoll::CreateFlags::CLOEXEC))?;
    io("epoll_ctl", epoll::add(&ep, &waker, epoll::EventData::new_u64(42), epoll::EventFlags::IN))?;
    let theirs = io("dup", rustix::io::dup(&waker))?;
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (at_tx, at_rx) = mpsc::channel::<Instant>();
    const ROUNDS: usize = 20;
    let other = thread::spawn(move || {
        for _ in 0..ROUNDS {
            if go_rx.recv().is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(3));
            let at = Instant::now();
            let _ = write_u64(&theirs, 1);
            let _ = at_tx.send(at);
        }
    });
    let mut worst = Duration::ZERO;
    let mut slow = 0usize;
    for round in 0..ROUNDS {
        io("signal", go_tx.send(()).map_err(|e| e.to_string()))?;
        check!(wait_one(&ep)? == 42, "round {round}: the event is not the waker's");
        let woke = Instant::now();
        let at = io("written at", at_rx.recv().map_err(|e| e.to_string()))?;
        let took = woke.saturating_duration_since(at);
        if took >= TICK {
            slow += 1;
        }
        worst = worst.max(took);
        check!(io("drain", read_u64(&waker))? == 1, "round {round}: the waker did not hold 1");
    }
    check!(other.join().is_ok(), "the writer thread panicked");
    check!(worst < CEILING, "a wake-up took {worst:?}, more than {CEILING:?}");
    check!(slow <= SLOW_ALLOWED, "{slow} of {ROUNDS} wake-ups took more than one tick (worst {worst:?})");
    Ok(format!(
        "{ROUNDS} epoll wake-ups from another thread's write, at most {SLOW_ALLOWED} past one tick ({slow}), none past {} ms (worst {} us)",
        CEILING.as_millis(),
        worst.as_micros()
    ))
}

/// A periodic 10 ms timer in an epoll set reports at least 9 expirations
/// in 100 ms; a one-shot is disarmed after it fired.
pub fn t_timerfd() -> Outcome {
    let ms = |n: i64| Timespec { tv_sec: 0, tv_nsec: n * 1_000_000 };
    let zero = Timespec { tv_sec: 0, tv_nsec: 0 };
    let t = io("timerfd_create", rustix::time::timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::CLOEXEC))?;
    let ep = io("epoll_create1", epoll::create(epoll::CreateFlags::CLOEXEC))?;
    io("epoll_ctl", epoll::add(&ep, &t, epoll::EventData::new_u64(9), epoll::EventFlags::IN))?;
    let start = Instant::now();
    let spec = Itimerspec { it_interval: ms(10), it_value: ms(10) };
    io("timerfd_settime", rustix::time::timerfd_settime(&t, TimerfdTimerFlags::empty(), &spec))?;
    let mut total = 0;
    let mut wakes = 0;
    while start.elapsed() < Duration::from_millis(100) {
        check!(wait_one(&ep)? == 9, "the event is not the timer's");
        wakes += 1;
        total += io("read", read_u64(&t))?;
    }
    let elapsed = start.elapsed();
    check!(total >= 9, "{total} expirations in {elapsed:?}");
    let cur = io("timerfd_gettime", rustix::time::timerfd_gettime(&t))?;
    check!(cur.it_interval.tv_nsec == 10_000_000 && cur.it_interval.tv_sec == 0, "interval {:?}", cur.it_interval);
    // One-shot: fires once, then reads EAGAIN and reports itself disarmed.
    let once = io(
        "timerfd_create",
        rustix::time::timerfd_create(TimerfdClockId::Boottime, TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC),
    )?;
    let spec = Itimerspec { it_interval: zero, it_value: ms(5) };
    io("timerfd_settime", rustix::time::timerfd_settime(&once, TimerfdTimerFlags::empty(), &spec))?;
    check!(read_u64(&once) == Err(Errno::AGAIN), "a one-shot read before its expiry must give EAGAIN");
    thread::sleep(Duration::from_millis(20));
    check!(io("read", read_u64(&once))? == 1, "the one-shot did not fire exactly once");
    check!(read_u64(&once) == Err(Errno::AGAIN), "a fired one-shot must read EAGAIN");
    let cur = io("timerfd_gettime", rustix::time::timerfd_gettime(&once))?;
    check!(cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec == 0, "a fired one-shot is still armed");
    Ok(format!(
        "periodic 10 ms: {total} expirations in {} ms over {wakes} epoll wake-ups; one-shot fired once",
        elapsed.as_millis()
    ))
}

/// `epoll_wait(ep, 8 events, ms)`: the user data reported.
fn wait_ms(ep: &OwnedFd, ms: i64) -> Result<Vec<u64>, String> {
    let mut events = Vec::with_capacity(8);
    let t = Timespec { tv_sec: ms / 1000, tv_nsec: (ms % 1000) * 1_000_000 };
    io("epoll_wait", epoll::wait(ep, rustix::buffer::spare_capacity(&mut events), Some(&t)))?;
    Ok(events.iter().map(|e| e.data.u64()).collect())
}

fn thread_cpu() -> Duration {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

/// Issue #22 from Ring 3: a thread blocked in `epoll_wait` is woken by
/// another thread's `EPOLL_CTL_ADD` of a descriptor that is readable
/// already, and by a later write to one that was not; `EPOLLET` reports a
/// waker 1, 0, 1 and an idle event loop with an undrained ET waker sleeps
/// instead of spinning; a closed descriptor's number can be added again.
pub fn t_epoll() -> Outcome {
    let ep = io("epoll_create1", epoll::create(epoll::CreateFlags::CLOEXEC))?;
    // ADD from another thread while this one is blocked.
    let ready = io("eventfd", eventfd(1, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK))?;
    let (rd, wr) = io("pipe", rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC))?;
    let (add_lat, write_lat) = thread::scope(|sc| -> Result<(Duration, Duration), String> {
        let other = sc.spawn(|| -> Result<(Instant, Instant), String> {
            thread::sleep(Duration::from_millis(30));
            let added = Instant::now();
            // ONESHOT: reported once, so the next wait blocks again.
            let once = epoll::EventFlags::IN | epoll::EventFlags::ONESHOT;
            io("epoll_ctl", epoll::add(&ep, &ready, epoll::EventData::new_u64(1), once))?;
            thread::sleep(Duration::from_millis(30));
            io("epoll_ctl", epoll::delete(&ep, &ready))?;
            io("epoll_ctl", epoll::add(&ep, &rd, epoll::EventData::new_u64(2), epoll::EventFlags::IN))?;
            thread::sleep(Duration::from_millis(30));
            let written = Instant::now();
            io("write", rustix::io::write(&wr, b"x"))?;
            Ok((added, written))
        });
        check!(wait_one(&ep)? == 1, "the ADDed readable eventfd was not reported");
        let woke_add = Instant::now();
        check!(wait_one(&ep)? == 2, "the pipe ADDed while blocked was not reported");
        let woke_write = Instant::now();
        let (added, written) = io("join", other.join().map_err(|_| "the ctl thread panicked"))??;
        Ok((woke_add.saturating_duration_since(added), woke_write.saturating_duration_since(written)))
    })?;
    check!(add_lat < 2 * TICK, "the ADD woke the waiter after {add_lat:?}");
    check!(write_lat < 2 * TICK, "the write woke the waiter after {write_lat:?}");
    io("epoll_ctl", epoll::delete(&ep, &rd))?;
    // EPOLLET: 1, 0, 1 on an eventfd that is never drained.
    let waker = io("eventfd", eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK))?;
    let et = epoll::EventFlags::IN | epoll::EventFlags::ET;
    io("epoll_ctl", epoll::add(&ep, &waker, epoll::EventData::new_u64(3), et))?;
    let mut seq = Vec::new();
    for _ in 0..2 {
        io("write", write_u64(&waker, 1))?;
        seq.push(wait_ms(&ep, 0)?.len());
        seq.push(wait_ms(&ep, 0)?.len());
    }
    check!(seq == [1, 0, 1, 0], "EPOLLET reported {seq:?}, not [1, 0, 1, 0]");
    // An idle loop with the undrained ET waker sleeps out its timeout.
    let (cpu, start) = (thread_cpu(), Instant::now());
    let got = wait_ms(&ep, 300)?;
    let (cpu, idle) = (thread_cpu().saturating_sub(cpu), start.elapsed());
    check!(got.is_empty(), "an idle ET wait reported {got:?}");
    check!(idle >= Duration::from_millis(290), "an idle ET wait returned after {idle:?}");
    check!(cpu < Duration::from_millis(30), "an idle 300 ms ET wait used {cpu:?} of CPU");
    // close() without DEL: the number comes back for a new description.
    let number = rd.as_raw_fd();
    drop(rd);
    let reused = io("eventfd", eventfd(1, EventfdFlags::CLOEXEC))?;
    check!(reused.as_raw_fd() == number, "fd {} instead of the closed {number}", reused.as_raw_fd());
    io("epoll_ctl", epoll::add(&ep, &reused, epoll::EventData::new_u64(4), epoll::EventFlags::IN))
        .map_err(|e| format!("re-adding a closed descriptor's number: {e}"))?;
    let got = wait_ms(&ep, 0)?;
    check!(got == [4], "after reuse epoll reported {got:?}");
    Ok(format!(
        "ADD woke a blocked waiter in {} us, a later write in {} us; EPOLLET 1,0,1,0; idle ET wait {} ms on {} us of CPU; closed fd re-added",
        add_lat.as_micros(),
        write_lat.as_micros(),
        idle.as_millis(),
        cpu.as_micros()
    ))
}

/// `lxtest overflow`: a thread recurses until it runs into its guard page.
/// Rust's runtime catches the SIGSEGV on its alternate stack, prints
/// "thread '...' has overflowed its stack" and aborts (SIGABRT).
pub fn overflow() -> i32 {
    // (The base case is never reached: `black_box` hides that from the
    // optimizer, which would otherwise see a loop.)
    fn deeper(n: u64) -> u64 {
        let frame = std::hint::black_box([n; 32]);
        if std::hint::black_box(n) == u64::MAX {
            return 0;
        }
        deeper(n + 1).wrapping_add(frame[n as usize % 32])
    }
    let t = thread::Builder::new().name("deep".into()).stack_size(128 << 10).spawn(|| deeper(0));
    match t.map(|h| h.join()) {
        Ok(_) => println!("lxtest-overflow: the recursion returned"),
        Err(e) => println!("lxtest-overflow: spawn: {e}"),
    }
    1
}

/// Run `lxtest overflow` and check std's report and the abort.
pub fn t_overflow() -> Outcome {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;
    let out = io("spawn overflow", Command::new("/bin/lxtest").arg("overflow").output())?;
    let err = String::from_utf8_lossy(&out.stderr);
    check!(
        err.contains("thread 'deep'") && err.contains("has overflowed its stack"),
        "stderr {err:?}, stdout {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    check!(out.status.signal() == Some(6), "the child ended with {}", out.status);
    Ok("a thread's stack overflow is reported by Rust's SIGSEGV handler on its alternate stack, then SIGABRT".into())
}
