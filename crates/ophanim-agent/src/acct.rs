//! CPU-time accounting (host-tested): what `/proc/stat`, `/proc/<pid>/stat`,
//! `getrusage`, `times` and the CPU-time clocks report.
//!
//! Time is measured, not sampled: in TSC ticks at every context switch (a
//! thread's time on a CPU), around every Ring-3 run (user time; Ring 3 is
//! preempted at every tick, so a run never spans a switch) and around every
//! halt (idle time). Converted to nanoseconds with the TSC rate the kernel
//! calibrated.
//!
//! * Per CPU ([`CpuClock`], lock-free: only its CPU adds, anyone reads):
//!   user and idle ticks; **system is the rest** of the time since
//!   accounting started, so user + system + idle is always the elapsed time
//!   and the per-CPU lines add up to the aggregate exactly. Interrupts are
//!   counted in whatever they interrupted (`irq`, `softirq` and `steal` are
//!   reported as 0).
//! * Per thread ([`ThreadTime`]): time on a CPU and the Ring-3 part of it
//!   (user); system = on-CPU - user (kernel work done for the thread:
//!   system calls, jobs, faults).
//! * [`LoadAvg`]: Linux's exponentially damped averages of the threads
//!   running or ready, sampled every 5 s (fixed point, `FSHIFT` 11).

use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering::Relaxed;

/// `(user, system, idle)`, in ticks or nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Times {
    /// Ring-3 code.
    pub user: u64,
    /// The kernel (for a CPU: everything that was neither user nor idle).
    pub system: u64,
    /// Halted with nothing to run (always 0 for a thread).
    pub idle: u64,
}

impl Times {
    /// Ticks to nanoseconds at `hz`.
    pub fn to_ns(self, hz: u64) -> Self {
        Self {
            user: ticks_to_ns(self.user, hz),
            system: ticks_to_ns(self.system, hz),
            idle: ticks_to_ns(self.idle, hz),
        }
    }

    /// The sum of the three.
    pub fn total(self) -> u64 {
        self.user + self.system + self.idle
    }
}

/// `ticks` of a counter running at `hz`, in nanoseconds.
pub fn ticks_to_ns(ticks: u64, hz: u64) -> u64 {
    (u128::from(ticks) * 1_000_000_000 / u128::from(hz.max(1))) as u64
}

/// One CPU's counters.
#[derive(Debug)]
pub struct CpuClock {
    user: AtomicU64,
    idle: AtomicU64,
    /// When the current halt began (0: not halted).
    idle_since: AtomicU64,
    /// User ticks of the current slice, not yet charged to its thread.
    slice_user: AtomicU64,
}

impl Default for CpuClock {
    fn default() -> Self {
        Self::new()
    }
}

impl CpuClock {
    /// Nothing counted yet.
    pub const fn new() -> Self {
        Self {
            user: AtomicU64::new(0),
            idle: AtomicU64::new(0),
            idle_since: AtomicU64::new(0),
            slice_user: AtomicU64::new(0),
        }
    }

    /// Ring-3 code ran for `ticks` on this CPU (charged to the running
    /// thread at its next switch, see [`CpuClock::take_slice_user`]).
    pub fn add_user(&self, ticks: u64) {
        self.user.fetch_add(ticks, Relaxed);
        self.slice_user.fetch_add(ticks, Relaxed);
    }

    /// The user ticks of the slice that is ending, for its thread.
    pub fn take_slice_user(&self) -> u64 {
        self.slice_user.swap(0, Relaxed)
    }

    /// The user ticks of the slice running now.
    pub fn slice_user(&self) -> u64 {
        self.slice_user.load(Relaxed)
    }

    /// The CPU halts at `now` with nothing to run.
    pub fn idle_from(&self, now: u64) {
        self.idle_since.store(now.max(1), Relaxed);
    }

    /// The halt (if any) ended at `now`.
    pub fn idle_until(&self, now: u64) {
        let since = self.idle_since.swap(0, Relaxed);
        if since != 0 {
            self.idle.fetch_add(now.saturating_sub(since), Relaxed);
        }
    }

    /// User, system and idle ticks between `start` and `now` (a halt in
    /// progress counts as idle up to `now`).
    pub fn times(&self, start: u64, now: u64) -> Times {
        let elapsed = now.saturating_sub(start);
        let since = self.idle_since.load(Relaxed);
        let halted = if since != 0 { now.saturating_sub(since) } else { 0 };
        let user = self.user.load(Relaxed).min(elapsed);
        let idle = (self.idle.load(Relaxed) + halted).min(elapsed - user);
        Times { user, system: elapsed - user - idle, idle }
    }
}

/// A thread's time on CPUs, in ticks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadTime {
    /// Time on a CPU (user + system).
    pub on_cpu: u64,
    /// The Ring-3 part.
    pub user: u64,
}

impl ThreadTime {
    /// A slice ended: `ran` ticks on a CPU, `user` of them in Ring 3.
    pub fn charge(&mut self, ran: u64, user: u64) {
        self.on_cpu += ran;
        self.user += user;
    }

    /// As [`Times`] (system = on-CPU - user), adding a slice in progress.
    pub fn times(self, running: u64, running_user: u64) -> Times {
        let on = self.on_cpu + running;
        let user = (self.user + running_user).min(on);
        Times { user, system: on - user, idle: 0 }
    }
}

/// The load average (`/proc/loadavg`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadAvg {
    avg: [u64; 3],
}

const FSHIFT: u32 = 11;
const FIXED_1: u64 = 1 << FSHIFT;
/// `FIXED_1 / exp(5 s / 1, 5, 15 min)`, as in Linux.
const EXP: [u64; 3] = [1884, 2014, 2037];

impl LoadAvg {
    /// No load.
    pub const fn new() -> Self {
        Self { avg: [0; 3] }
    }

    /// One 5-second sample: `active` threads running or ready.
    pub fn sample(&mut self, active: usize) {
        let active = active as u64 * FIXED_1;
        for (avg, e) in self.avg.iter_mut().zip(EXP) {
            let mut new = *avg * e + active * (FIXED_1 - e);
            if active >= *avg {
                new += FIXED_1 - 1; // round up while rising, as Linux does
            }
            *avg = new / FIXED_1;
        }
    }

    /// The 1, 5 and 15 minute averages in hundredths.
    pub fn hundredths(&self) -> [u32; 3] {
        self.avg.map(|a| ((a * 100 + FIXED_1 / 2) / FIXED_1) as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_busy_cpu_counts_user_time_and_an_idle_one_idle_time() {
        let (busy, idle) = (CpuClock::new(), CpuClock::new());
        // 1000 ticks: the busy CPU runs Ring 3 in 10-tick runs (preempted at
        // every tick) with a little kernel work between; the idle one halts.
        let mut now = 0;
        idle.idle_from(1);
        while now < 1000 {
            busy.add_user(9);
            now += 10;
        }
        idle.idle_until(now);
        let b = busy.times(0, now);
        assert_eq!(b, Times { user: 900, system: 100, idle: 0 });
        let i = idle.times(0, now);
        assert_eq!((i.user, i.idle), (0, 999));
        assert_eq!(b.total(), 1000);
        assert_eq!(i.total(), 1000);
        // A halt in progress counts up to the moment it is read.
        idle.idle_from(1000);
        assert_eq!(idle.times(0, 1500).idle, 1499);
        idle.idle_until(1500);
        assert_eq!(idle.times(0, 1500).idle, 1499);
    }

    #[test]
    fn per_cpu_lines_add_up_to_the_aggregate() {
        let cpus: Vec<CpuClock> = (0..4).map(|_| CpuClock::new()).collect();
        cpus[0].add_user(700);
        cpus[1].idle_from(10);
        cpus[1].idle_until(990);
        cpus[2].add_user(300);
        cpus[2].idle_from(400);
        cpus[3].idle_from(5);
        let per: Vec<Times> = cpus.iter().map(|c| c.times(0, 1000).to_ns(1_000_000_000)).collect();
        let sum = per.iter().fold(Times::default(), |a, t| Times {
            user: a.user + t.user,
            system: a.system + t.system,
            idle: a.idle + t.idle,
        });
        assert_eq!(sum.total(), 4000, "every CPU accounts for all of its time");
        assert!(per.iter().all(|t| t.total() == 1000));
        assert_eq!((sum.user, sum.idle), (1000, 980 + 600 + 995));
    }

    #[test]
    fn a_thread_is_charged_per_slice_and_reads_its_slice_in_progress() {
        let cpu = CpuClock::new();
        let mut t = ThreadTime::default();
        cpu.add_user(60);
        t.charge(100, cpu.take_slice_user());
        assert_eq!(t.times(0, 0), Times { user: 60, system: 40, idle: 0 });
        // Running now: 30 ticks into a slice, 25 of them in Ring 3.
        cpu.add_user(25);
        assert_eq!(t.times(30, cpu.slice_user()), Times { user: 85, system: 45, idle: 0 });
        assert_eq!(ticks_to_ns(3_000_000_000, 3_000_000_000), 1_000_000_000);
    }

    #[test]
    fn the_load_average_follows_the_runnable_count() {
        let mut l = LoadAvg::new();
        assert_eq!(l.hundredths(), [0, 0, 0]);
        for _ in 0..12 * 15 {
            l.sample(2); // 15 minutes of two busy threads
        }
        let [one, five, fifteen] = l.hundredths();
        assert!((195..=200).contains(&one), "{one}");
        assert!(five > 180 && fifteen > 120 && fifteen < five, "{five} {fifteen}");
        for _ in 0..12 {
            l.sample(0); // a quiet minute
        }
        let [one, five, _] = l.hundredths();
        assert!(one < 80 && five > one, "{one} {five}");
    }
}
