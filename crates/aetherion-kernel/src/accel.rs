//! Accelerators: the unified CPU / GPU / NPU deadline scheduler
//! ([`dominion_npu::Unified`]) and its executor thread.
//!
//! Devices: the simulated NPU ([`SoftDevice::npu`]: software GEMV with a
//! modelled clock, as QEMU has no NPU) and a CPU int8 engine (the same
//! software kernel, priced at CPU throughput). QEMU's VirtIO-GPU has no
//! compute queue, so no GPU engine is registered; a device that has one
//! implements [`dominion_npu::Accelerator`] and joins the same queues.
//!
//! Jobs are gated by `Object::Accel` capabilities (EXECUTE submits, READ
//! collects results), charged up front to the agent's `AccelMicros`
//! budget and audited (`AccelSubmitted` / `AccelDenied`, `AccelMissed` for
//! a job finished after its deadline). The executor thread (`accel`)
//! polls, dispatches earliest deadline first, settles refunds, and hands
//! the earliest pending deadline to the CPU scheduler as its own urgency
//! (`sched::set_urgency`), so CPU-side deadline work and device work are
//! ordered by one clock. It sleeps until the next device event or a
//! submission; it never polls an idle system.
//!
//! Lock order: `ACCEL` (sleeping) before the registry / `SCHED` spinlocks;
//! never together with `KV`, `GPU` or `STORAGE`. Operands are `KvMem`
//! handles the caller pinned ([`crate::kv::pin`]) or plain shared memory.

#![cfg_attr(not(feature = "selftest-kv"), allow(dead_code))] // first user: the kv self-test

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use cherub_cap::{CapId, Rights};
use dominion_npu::{AccelError, DeviceKind, Finished, JobId, Request, SoftDevice, Unified, UnifiedStats};
use ophanim_agent::sched::{self, Placement, Process, Tid};
use ophanim_agent::sync::Mutex;
use ophanim_agent::{AgentId, AuditKind, Object, with_registry};
use seraph_frame::sync::SpinLock;

use crate::kv::KvMem;
use crate::{ipc, kprintln, platform};

/// The `Object::Accel` id of the boot accelerator set.
pub const ACCEL_ID: u64 = 1;

/// The scheduler and `init`'s original capability.
#[derive(Debug)]
pub struct Accel {
    /// The scheduler.
    pub unified: Unified<KvMem>,
    /// `init`'s original `Object::Accel` capability.
    pub cap: CapId,
}

/// The accelerators (sleeping mutex; see the module docs).
pub static ACCEL: Mutex<Option<Box<Accel>>> = Mutex::new(None);
static EXECUTOR: AtomicU64 = AtomicU64::new(0);
/// Threads waiting for a result.
static WAITERS: SpinLock<Vec<Tid>> = SpinLock::new(Vec::new());

fn now_us() -> u64 {
    platform::now_ns() / 1000
}

fn kick() {
    let t = EXECUTOR.load(Ordering::Acquire);
    if t != 0 {
        sched::wake(Tid(t));
    }
}

fn wake_waiters() {
    let w = core::mem::take(&mut *WAITERS.lock());
    for t in &w {
        sched::wake(*t);
    }
    drop(w);
}

fn executor() {
    loop {
        let (finished, wake_at) = {
            let mut g = ACCEL.lock();
            let Some(a) = g.as_mut() else { break };
            let u = &mut a.unified;
            let now = now_us();
            let done = u.poll(now);
            u.dispatch(now);
            with_registry(|r| {
                u.settle(r);
                for &(job, agent, late) in &done {
                    if late > 0 {
                        let _ = r.record(agent, AuditKind::AccelMissed, job.0, late);
                    }
                }
            });
            sched::set_urgency(u.earliest_deadline().map(|us| us.saturating_mul(1000)));
            (!done.is_empty(), u.next_event().map(|us| us.saturating_mul(1000)))
        };
        if finished {
            wake_waiters();
        }
        sched::block(wake_at);
    }
}

/// Start the accelerators (only alongside the KV subsystem: the boot
/// accelerator set is its compute side). Mints `Object::Accel(1)` for
/// `init`.
pub fn init() {
    if !crate::kv::running() {
        return;
    }
    let init = ipc::init_agent();
    let Ok(cap) = with_registry(|r| r.grant_original(init, Object::Accel(ACCEL_ID), Rights::ALL)) else {
        kprintln!("  accel       \x1b[91mno capability\x1b[0m");
        return;
    };
    let mut unified = Unified::new();
    unified.add(Box::new(SoftDevice::npu()));
    unified.add(Box::new(SoftDevice::new(DeviceKind::Cpu, "cpu-int8", 512, 2, 1, false)));
    let names = unified.devices().iter().map(|(k, n)| alloc::format!("{:?} {}", k, n)).collect::<Vec<_>>().join(", ");
    *ACCEL.lock() = Some(Box::new(Accel { unified, cap }));
    let mut p = Process::kernel("accel");
    match p.spawn_on("accel", None, Placement::Any, executor) {
        Ok(t) => EXECUTOR.store(t.0, Ordering::Release),
        Err(e) => {
            kprintln!("  accel       \x1b[91mexecutor not started: {:?}\x1b[0m", e);
            return;
        }
    }
    kprintln!("  accel       unified EDF deadline scheduler: {}; init holds Object::Accel({})", names, ACCEL_ID);
}

/// Delegate the accelerators from `init` to the agent `to` names.
pub fn grant(to: CapId, rights: Rights) -> Result<CapId, AccelError> {
    let init = ipc::init_agent();
    let orig = ACCEL.lock().as_ref().map(|a| a.cap).ok_or(AccelError::Unsupported)?;
    with_registry(|r| r.delegate(init, orig, to, rights)).map_err(|_| AccelError::NoSuchJob)
}

fn check(agent: AgentId, cap: CapId, needed: Rights) -> Result<(), AccelError> {
    match with_registry(|r| r.lookup(agent, cap, needed)) {
        Ok(Object::Accel(ACCEL_ID)) => Ok(()),
        _ => {
            let _ = with_registry(|r| r.record(agent, AuditKind::AccelDenied, 0, 13));
            Err(AccelError::NoSuchJob)
        }
    }
}

/// Submit a job (EXECUTE). Admission, placement and the budget charge are
/// the unified scheduler's.
pub fn submit(agent: AgentId, cap: CapId, req: Request<KvMem>) -> Result<JobId, AccelError> {
    check(agent, cap, Rights::EXECUTE)?;
    let deadline = req.deadline_us;
    let res = {
        let mut g = ACCEL.lock();
        let a = g.as_mut().ok_or(AccelError::Unsupported)?;
        with_registry(|r| {
            let res = a.unified.submit(r, agent, req, now_us());
            let _ = match res {
                Ok(job) => r.record(agent, AuditKind::AccelSubmitted, job.0, deadline),
                Err(e) => r.record(agent, AuditKind::AccelDenied, 0, e.code()),
            };
            res
        })
    };
    if res.is_ok() {
        kick();
    }
    res
}

/// Wait for `job`'s result (READ), until `deadline_ns` at the latest
/// (`NoSuchJob` for a job that is not the agent's).
pub fn wait(agent: AgentId, cap: CapId, job: JobId, deadline_ns: u64) -> Result<Finished, AccelError> {
    check(agent, cap, Rights::READ)?;
    loop {
        {
            let mut g = ACCEL.lock();
            let a = g.as_mut().ok_or(AccelError::Unsupported)?;
            match a.unified.take(agent, job) {
                Ok(f) => return Ok(f),
                Err(e) if !a.unified.pending(agent, job) => return Err(e),
                Err(_) => {}
            }
            // Registered under `ACCEL`: the executor wakes waiters only after
            // dropping it, so this wake-up cannot be missed.
            WAITERS.lock().push(sched::current());
        }
        let now = platform::now_ns();
        if now >= deadline_ns {
            return Err(AccelError::Infeasible { earliest_us: now / 1000 });
        }
        sched::block(Some(deadline_ns.min(now + 10_000_000)));
    }
}

/// Drop an agent's queued jobs and results (agent teardown).
pub fn cancel_agent(agent: AgentId) -> usize {
    let n = ACCEL.lock().as_mut().map_or(0, |a| a.unified.cancel_agent(agent));
    kick();
    n
}

/// Counters, backlog, results held, refunds unsettled.
pub fn stats() -> Option<(UnifiedStats, usize, usize, usize)> {
    ACCEL.lock().as_ref().map(|a| (a.unified.stats(), a.unified.backlog(), a.unified.results(), a.unified.unsettled()))
}
