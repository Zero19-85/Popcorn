//! The soft-start state machine. Inputs are what happened (a missing
//! symbol, a finished checkpoint, an installed shim, a fault, the clock);
//! outputs are [`Action`]s for the kernel, which reports the results of the
//! slow ones ([`Engine::checkpointed`], [`Engine::rolled_back`]).
//!
//! One case per process at a time: a second missing symbol of a process
//! with a case open waits (its thread stays blocked) until the first case
//! ends, then gets its own checkpoint.
//!
//! ```text
//!  missing -> Checkpointing -> Waiting -> Trial --clean window / exit 0--> Done (commit + promote)
//!                  |              ^   |      |
//!                  | error        |   |      +-- fault / trap / denial / exit != 0 --> RollingBack
//!                  v              |   v                                                   |
//!                give up      (retry) give up (no shim in time)           restored: retry or give up
//!                                 +------------------------------------------------------+
//! ```

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use popcorn_win32_rs::{MissingSymbol, ShimRef};

use crate::Policy;

/// Where a case is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The kernel is checkpointing the process.
    Checkpointing,
    /// Checkpointed; waiting for a provider's shim (since `since`).
    Waiting {
        /// When the wait began.
        since: u64,
    },
    /// A shim is bound and on trial until `until`.
    Trial {
        /// The shim.
        shim: ShimRef,
        /// End of the verification window.
        until: u64,
    },
    /// The kernel is rewinding the process to the checkpoint.
    RollingBack {
        /// The shim that failed.
        shim: ShimRef,
    },
}

/// One missing symbol of one process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    /// Case number (what providers see).
    pub id: u64,
    /// The process.
    pub pid: i32,
    /// What is missing.
    pub symbol: MissingSymbol,
    /// Where it is.
    pub stage: Stage,
    /// The pre-shim checkpoint.
    pub checkpoint: Option<u64>,
    /// Shims tried so far.
    pub attempts: u32,
}

/// Something that happened to a process on trial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A CPU exception (it was contained: the process is parked).
    Fault,
    /// The shim trapped (fuel included).
    ShimTrap,
    /// A capability check refused the process something.
    Denied,
    /// The process asked to exit with this status (contained: parked).
    Exit(i32),
}

impl Event {
    /// Reason code (audit records; 5 = the shim was retired).
    pub fn code(self) -> u64 {
        match self {
            Event::Fault => 1,
            Event::ShimTrap => 2,
            Event::Denied => 3,
            Event::Exit(_) => 4,
        }
    }
}

/// Reason code of a rollback because the shim was retired.
pub const RETIRED: u64 = 5;

/// What the kernel must do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Freeze `pid`, checkpoint its memory, threads and working directory
    /// (PopcornFS snapshot), thaw it, and report [`Engine::checkpointed`].
    Checkpoint {
        /// Case.
        case: u64,
        /// Process.
        pid: i32,
    },
    /// Send `adapt.missing_symbol` for `case` ([`crate::Adapt::notice`]).
    Notify {
        /// Case.
        case: u64,
    },
    /// Bind `shim` to `symbol` for `pid` only, put the process in the
    /// sandbox (faults and exits are contained) and wake its threads
    /// waiting for the symbol.
    Bind {
        /// Case.
        case: u64,
        /// Process.
        pid: i32,
        /// Symbol.
        symbol: MissingSymbol,
        /// Shim.
        shim: ShimRef,
    },
    /// Rewind `pid` and its working directory to `checkpoint` (kept for
    /// another attempt), unbind `shim`, and report [`Engine::rolled_back`].
    Rollback {
        /// Case.
        case: u64,
        /// Process.
        pid: i32,
        /// Checkpoint.
        checkpoint: u64,
        /// The failed shim.
        shim: ShimRef,
        /// Why ([`Event::code`] or [`RETIRED`]).
        reason: u64,
    },
    /// Take `pid` out of the sandbox: faults and exits act normally again
    /// (a contained exit now completes).
    Leave {
        /// Process.
        pid: i32,
    },
    /// Drop a checkpoint (and its volume snapshot).
    Release {
        /// Checkpoint.
        checkpoint: u64,
    },
    /// Serve `symbol` with `shim` in every process.
    Promote {
        /// Symbol.
        symbol: MissingSymbol,
        /// Shim.
        shim: ShimRef,
    },
    /// Stop trying: `pid`'s calls to `symbol` fail cleanly with
    /// `STATUS_ENTRYPOINT_NOT_FOUND` (its waiting threads are woken).
    GiveUp {
        /// Process.
        pid: i32,
        /// Symbol.
        symbol: MissingSymbol,
    },
    /// Shim `shim` is retired: stop serving it everywhere (promoted or
    /// bound to a process); callers of its symbol miss it again.
    Retire {
        /// Shim id.
        shim: u64,
    },
    /// The process cannot be put back safely: kill it.
    Kill {
        /// Process.
        pid: i32,
    },
}

/// Every open case.
#[derive(Debug)]
pub struct Engine {
    policy: Policy,
    cases: BTreeMap<u64, Case>,
    /// Missing symbols of processes that already have a case open.
    queued: VecDeque<(i32, MissingSymbol)>,
    next: u64,
    /// Cases that ended with a promotion / a give-up (statistics).
    promoted: u64,
    abandoned: u64,
    rollbacks: u64,
}

impl Engine {
    /// No cases.
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            cases: BTreeMap::new(),
            queued: VecDeque::new(),
            next: 1,
            promoted: 0,
            abandoned: 0,
            rollbacks: 0,
        }
    }

    /// The policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Case `id`.
    pub fn case(&self, id: u64) -> Option<&Case> {
        self.cases.get(&id)
    }

    /// Open cases.
    pub fn cases(&self) -> impl Iterator<Item = &Case> {
        self.cases.values()
    }

    /// The open case of `pid`.
    pub fn case_of(&self, pid: i32) -> Option<&Case> {
        self.cases.values().find(|c| c.pid == pid)
    }

    /// Is `pid` on trial (faults and exits contained)?
    pub fn on_trial(&self, pid: i32) -> bool {
        self.case_of(pid).is_some_and(|c| matches!(c.stage, Stage::Trial { .. } | Stage::RollingBack { .. }))
    }

    /// (promoted, given up, rollbacks) so far.
    pub fn stats(&self) -> (u64, u64, u64) {
        (self.promoted, self.abandoned, self.rollbacks)
    }

    /// Missing symbols waiting for their process's current case.
    pub fn queued(&self) -> usize {
        self.queued.len()
    }

    /// `pid` called `symbol`, which nothing provides; its thread is paused.
    pub fn missing(&mut self, pid: i32, symbol: MissingSymbol) -> Vec<Action> {
        if let Some(c) = self.case_of(pid) {
            // The same symbol again (another thread, or the call re-issued
            // after a rollback): it simply waits with the case.
            if c.symbol != symbol && !self.queued.iter().any(|(p, s)| *p == pid && *s == symbol) {
                self.queued.push_back((pid, symbol));
            }
            return Vec::new();
        }
        let id = self.next;
        self.next += 1;
        self.cases.insert(id, Case { id, pid, symbol, stage: Stage::Checkpointing, checkpoint: None, attempts: 0 });
        alloc::vec![Action::Checkpoint { case: id, pid }]
    }

    /// The checkpoint of `case` is taken (`Ok(id)`) or failed.
    pub fn checkpointed(&mut self, case: u64, r: Result<u64, i64>, now: u64) -> Vec<Action> {
        let Some(c) = self.cases.get_mut(&case) else {
            // The case ended meanwhile (process gone): drop the image.
            return r.map(|checkpoint| alloc::vec![Action::Release { checkpoint }]).unwrap_or_default();
        };
        if c.stage != Stage::Checkpointing {
            return Vec::new();
        }
        match r {
            Ok(ck) => {
                c.checkpoint = Some(ck);
                c.stage = Stage::Waiting { since: now };
                alloc::vec![Action::Notify { case }]
            }
            // Without a checkpoint nothing can be tried safely.
            Err(_) => self.give_up(case),
        }
    }

    /// A shim for `case` passed its tests: bind it and start the trial.
    /// `Err(-EBUSY)` if the case is not waiting for one, `-ENOENT` if
    /// there is no such case.
    pub fn installed(&mut self, case: u64, shim: ShimRef, now: u64) -> Result<Vec<Action>, i64> {
        let window = self.policy.window_ns;
        let c = self.cases.get_mut(&case).ok_or(-2)?;
        if !matches!(c.stage, Stage::Waiting { .. }) {
            return Err(-16);
        }
        c.attempts += 1;
        c.stage = Stage::Trial { shim, until: now.saturating_add(window) };
        Ok(alloc::vec![Action::Bind { case, pid: c.pid, symbol: c.symbol.clone(), shim }])
    }

    /// Something happened to `pid`. On trial, anything but a clean exit
    /// rewinds it; a clean exit passes.
    pub fn event(&mut self, pid: i32, ev: Event) -> Vec<Action> {
        let Some((id, Stage::Trial { shim, .. })) = self.case_of(pid).map(|c| (c.id, c.stage)) else {
            return Vec::new();
        };
        if ev == Event::Exit(0) {
            return self.pass(id);
        }
        self.fail(id, shim, ev.code())
    }

    /// Shim `shim` is gone (retired, its capability revoked): a case on
    /// trial with it is rewound.
    pub fn shim_gone(&mut self, shim: u64) -> Vec<Action> {
        let hit: Vec<(u64, ShimRef)> = self
            .cases
            .values()
            .filter_map(|c| match c.stage {
                Stage::Trial { shim: s, .. } if s.id == shim => Some((c.id, s)),
                _ => None,
            })
            .collect();
        hit.into_iter().flat_map(|(case, s)| self.fail(case, s, RETIRED)).collect()
    }

    fn fail(&mut self, case: u64, shim: ShimRef, reason: u64) -> Vec<Action> {
        let c = self.cases.get_mut(&case).expect("open case");
        let checkpoint = c.checkpoint.expect("a trial has a checkpoint");
        c.stage = Stage::RollingBack { shim };
        self.rollbacks += 1;
        alloc::vec![Action::Rollback { case, pid: c.pid, checkpoint, shim, reason }]
    }

    fn pass(&mut self, case: u64) -> Vec<Action> {
        let c = self.cases.remove(&case).expect("open case");
        let Stage::Trial { shim, .. } = c.stage else { unreachable!("pass outside a trial") };
        self.promoted += 1;
        let mut out = alloc::vec![
            Action::Leave { pid: c.pid },
            Action::Release { checkpoint: c.checkpoint.expect("a trial has a checkpoint") },
            Action::Promote { symbol: c.symbol, shim },
        ];
        out.extend(self.next_for(c.pid));
        out
    }

    /// The rewind of `case` finished (`Ok`) or failed.
    pub fn rolled_back(&mut self, case: u64, r: Result<(), i64>, now: u64) -> Vec<Action> {
        let max = self.policy.max_attempts;
        let Some(c) = self.cases.get_mut(&case) else { return Vec::new() };
        if !matches!(c.stage, Stage::RollingBack { .. }) {
            return Vec::new();
        }
        match r {
            Ok(()) if c.attempts < max => {
                c.stage = Stage::Waiting { since: now };
                alloc::vec![Action::Notify { case }]
            }
            Ok(()) => self.give_up(case),
            Err(_) => {
                // The process may hold a half-applied state: it must not
                // run on. Its files were either rewound or untouched.
                let c = self.cases.remove(&case).expect("open case");
                self.abandoned += 1;
                let mut out = alloc::vec![Action::Kill { pid: c.pid }];
                out.extend(c.checkpoint.map(|checkpoint| Action::Release { checkpoint }));
                self.queued.retain(|(p, _)| *p != c.pid);
                out
            }
        }
    }

    /// End `case` without a shim: the symbol fails cleanly from now on.
    pub fn give_up(&mut self, case: u64) -> Vec<Action> {
        let Some(c) = self.cases.remove(&case) else { return Vec::new() };
        self.abandoned += 1;
        let mut out = alloc::vec![Action::GiveUp { pid: c.pid, symbol: c.symbol }, Action::Leave { pid: c.pid }];
        out.extend(c.checkpoint.map(|checkpoint| Action::Release { checkpoint }));
        out.extend(self.next_for(c.pid));
        out
    }

    /// The process is gone (outside containment): its cases end.
    pub fn exited(&mut self, pid: i32) -> Vec<Action> {
        self.queued.retain(|(p, _)| *p != pid);
        let ids: Vec<u64> = self.cases.values().filter(|c| c.pid == pid).map(|c| c.id).collect();
        let mut out = Vec::new();
        for id in ids {
            let c = self.cases.remove(&id).expect("listed");
            self.abandoned += 1;
            out.extend(c.checkpoint.map(|checkpoint| Action::Release { checkpoint }));
        }
        out
    }

    /// Verification windows that ended cleanly pass; cases waiting too
    /// long for a shim give up.
    pub fn tick(&mut self, now: u64) -> Vec<Action> {
        let wait = self.policy.wait_ns;
        let due: Vec<(u64, bool)> = self
            .cases
            .values()
            .filter_map(|c| match c.stage {
                Stage::Trial { until, .. } if now >= until => Some((c.id, true)),
                Stage::Waiting { since } if now.saturating_sub(since) >= wait => Some((c.id, false)),
                _ => None,
            })
            .collect();
        let mut out = Vec::new();
        for (id, pass) in due {
            out.extend(if pass { self.pass(id) } else { self.give_up(id) });
        }
        out
    }

    /// Start the next queued symbol of `pid`, if any.
    fn next_for(&mut self, pid: i32) -> Vec<Action> {
        match self.queued.iter().position(|(p, _)| *p == pid) {
            Some(i) => {
                let (pid, symbol) = self.queued.remove(i).expect("found");
                self.missing(pid, symbol)
            }
            None => Vec::new(),
        }
    }
}
