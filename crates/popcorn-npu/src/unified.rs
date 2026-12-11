//! The unified deadline scheduler: one admission policy and one EDF order
//! for every device class.
//!
//! * **Placement.** A job may run on any device whose [`Accelerator::cost_us`]
//!   accepts its operation (optionally restricted to one class). Among the
//!   devices on which it is *feasible*, the cheapest wins (ties: NPU, then
//!   GPU, then CPU).
//! * **Admission.** Feasible means: simulating the device's non-preemptive
//!   EDF list schedule (its `slots` engines, the running jobs' remaining
//!   estimated time, then every queued job plus the new one in deadline
//!   order), *every* job still finishes by its deadline. A job that would
//!   make an admitted job late is refused (`Infeasible`, with the earliest
//!   finish any device could offer) unless it is `best_effort` (then it goes
//!   where it would finish first, and only its own deadline is at risk).
//! * **Budget.** The estimated cost is charged to the agent's
//!   `AccelMicros` budget at admission (all or nothing); the unused part
//!   is refunded when the job finishes early, fails or is cancelled.
//!   Refunds are queued and applied by [`Unified::settle`], so device calls
//!   ([`Unified::dispatch`]) never run with the budget holder's lock held.
//! * **Dispatch.** Each device starts its queued jobs earliest deadline first
//!   whenever it has a free engine. [`Unified::earliest_deadline`] is what
//!   the kernel's executor thread hands the CPU scheduler as its urgency, so
//!   CPU-side deadline work is ordered by the same clock.
//! * **Ownership.** Results are kept per job for its agent only;
//!   [`Unified::cancel_agent`] drops an agent's queued jobs (refunded) and
//!   orphans its running ones (their results are discarded).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use popcorn_agent::{AgentId, Registry, Resource};

use crate::{AccelError, Accelerator, DeviceKind, JobId, Op, Operands, TensorMemory, check_operands};

/// Where accelerator time is charged.
pub trait Budgets {
    /// Charge `micros` to `agent`, or change nothing and return `false`.
    fn charge(&mut self, agent: AgentId, micros: u64) -> bool;
    /// Give `micros` back.
    fn refund(&mut self, agent: AgentId, micros: u64);
}

impl Budgets for Registry {
    fn charge(&mut self, agent: AgentId, micros: u64) -> bool {
        Registry::charge(self, agent, Resource::AccelMicros, micros).is_ok()
    }
    fn refund(&mut self, agent: AgentId, micros: u64) {
        let _ = Registry::refund(self, agent, Resource::AccelMicros, micros);
    }
}

/// A job to submit.
#[derive(Clone, Debug)]
pub struct Request<M> {
    /// The operation.
    pub op: Op,
    /// Its operands.
    pub operands: Operands<M>,
    /// Absolute deadline (microseconds, the scheduler's clock).
    pub deadline_us: u64,
    /// Accept even if the deadline cannot be guaranteed.
    pub best_effort: bool,
    /// Only devices of this class.
    pub device: Option<DeviceKind>,
}

/// A finished job, kept for its agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finished {
    /// The job.
    pub job: JobId,
    /// Its agent.
    pub agent: AgentId,
    /// Device class it ran on.
    pub device: DeviceKind,
    /// Result value (GEMV: sum of the output), or the failure.
    pub result: Result<u64, AccelError>,
    /// Its deadline.
    pub deadline_us: u64,
    /// When the scheduler saw it finish.
    pub finished_us: u64,
}

impl Finished {
    /// Microseconds past the deadline (0 = met).
    pub fn lateness_us(&self) -> u64 {
        self.finished_us.saturating_sub(self.deadline_us)
    }
}

/// Scheduler counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnifiedStats {
    /// Jobs admitted.
    pub admitted: u64,
    /// Jobs finished (successfully or not).
    pub finished: u64,
    /// Finished by their deadline.
    pub met: u64,
    /// Finished after their deadline.
    pub missed: u64,
    /// Refused: no device could meet the deadline.
    pub infeasible: u64,
    /// Refused: over budget.
    pub over_budget: u64,
    /// Refused: bad operation / operands / unsupported.
    pub invalid: u64,
    /// Queued jobs dropped by cancellation.
    pub cancelled: u64,
    /// Jobs finished per class: NPU, GPU, CPU.
    pub per_kind: [u64; 3],
    /// Microseconds charged / refunded.
    pub charged_us: u64,
    /// See `charged_us`.
    pub refunded_us: u64,
}

struct Queued<M> {
    agent: AgentId,
    /// Its real deadline (the queue key of a best-effort job that could not
    /// be guaranteed is `u64::MAX`, behind every admitted job).
    deadline: u64,
    op: Op,
    operands: Operands<M>,
    cost: u64,
}

struct Running {
    agent: AgentId,
    deadline: u64,
    cost: u64,
    started: u64,
    orphan: bool,
}

struct Dev<M: TensorMemory> {
    acc: Box<dyn Accelerator<M>>,
    /// Queued jobs by (deadline, id): EDF order.
    queue: BTreeMap<(u64, JobId), Queued<M>>,
    running: BTreeMap<JobId, Running>,
}

impl<M: TensorMemory> Dev<M> {
    /// Admitting a job of `cost` due at `deadline` at `now`: whether every
    /// job (it included) stays on time, and when it would finish.
    fn admit(&self, now: u64, deadline: u64, cost: u64) -> (bool, u64) {
        let slots = self.acc.slots().max(1);
        let mut free: Vec<u64> = self.running.values().map(|r| (r.started + r.cost).max(now)).collect();
        free.sort_unstable();
        free.resize(slots.max(free.len()), now);
        free.sort_unstable();
        free.truncate(slots.max(1));
        let mut feasible = true;
        let mut mine = 0;
        let mut inserted = false;
        let place = |free: &mut Vec<u64>, c: u64| -> u64 {
            let (i, t) = free.iter().copied().enumerate().min_by_key(|&(_, t)| t).unwrap_or((0, now));
            let end = t.max(now) + c;
            if let Some(f) = free.get_mut(i) {
                *f = end;
            }
            end
        };
        for (&(d, _), q) in &self.queue {
            if !inserted && deadline < d {
                mine = place(&mut free, cost);
                feasible &= mine <= deadline;
                inserted = true;
            }
            let end = place(&mut free, q.cost);
            feasible &= end <= d;
        }
        if !inserted {
            mine = place(&mut free, cost);
            feasible &= mine <= deadline;
        }
        (feasible, mine)
    }

    /// When a job of `cost` would finish queued behind every admitted job.
    fn finish_last(&self, now: u64, cost: u64) -> u64 {
        self.admit(now, u64::MAX, cost).1
    }
}

/// The unified CPU / GPU / NPU deadline scheduler.
pub struct Unified<M: TensorMemory> {
    devs: Vec<Dev<M>>,
    finished: BTreeMap<JobId, Finished>,
    refunds: Vec<(AgentId, u64)>,
    next: u64,
    stats: UnifiedStats,
}

impl<M: TensorMemory> core::fmt::Debug for Unified<M> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Unified({} devices, {:?})", self.devs.len(), self.stats)
    }
}

impl<M: TensorMemory> Default for Unified<M> {
    fn default() -> Self {
        Self::new()
    }
}

fn kind_index(k: DeviceKind) -> usize {
    match k {
        DeviceKind::Npu => 0,
        DeviceKind::Gpu => 1,
        DeviceKind::Cpu => 2,
    }
}

impl<M: TensorMemory> Unified<M> {
    /// No devices yet.
    pub fn new() -> Self {
        Self {
            devs: Vec::new(),
            finished: BTreeMap::new(),
            refunds: Vec::new(),
            next: 1,
            stats: UnifiedStats::default(),
        }
    }

    /// Add a device; returns its index.
    pub fn add(&mut self, acc: Box<dyn Accelerator<M>>) -> usize {
        self.devs.push(Dev { acc, queue: BTreeMap::new(), running: BTreeMap::new() });
        self.devs.len() - 1
    }

    /// Remove every device (each must be idle); returns them.
    pub fn take_devices(&mut self) -> Vec<Box<dyn Accelerator<M>>> {
        self.devs.drain(..).map(|d| d.acc).collect()
    }

    /// `(class, name)` of each device.
    pub fn devices(&self) -> Vec<(DeviceKind, &str)> {
        self.devs.iter().map(|d| (d.acc.kind(), d.acc.name())).collect()
    }

    /// Counters.
    pub fn stats(&self) -> UnifiedStats {
        self.stats
    }

    /// Admit a job for `agent` at `now_us` (see the module docs).
    pub fn submit(
        &mut self,
        budgets: &mut dyn Budgets,
        agent: AgentId,
        req: Request<M>,
        now_us: u64,
    ) -> Result<JobId, AccelError> {
        if let Err(e) = check_operands(&req.op, &req.operands) {
            self.stats.invalid += 1;
            return Err(e);
        }
        let mut best: Option<(u64, usize, usize, u64)> = None; // (cost, kind, dev, finish)
        let mut earliest = u64::MAX;
        let mut supported = false;
        for (i, d) in self.devs.iter().enumerate() {
            if req.device.is_some_and(|k| k != d.acc.kind()) {
                continue;
            }
            let Some(cost) = d.acc.cost_us(&req.op) else { continue };
            supported = true;
            let (fits, finish) = d.admit(now_us, req.deadline_us, cost);
            earliest = earliest.min(d.finish_last(now_us, cost));
            let key = (cost, kind_index(d.acc.kind()));
            if fits && best.is_none_or(|(c, k, _, _)| key < (c, k)) {
                best = Some((cost, key.1, i, finish));
            }
        }
        if !supported {
            self.stats.invalid += 1;
            return Err(AccelError::Unsupported);
        }
        let (cost, dev) = match best {
            Some((cost, _, dev, _)) => (cost, dev),
            None if req.best_effort => {
                // Where it finishes first (at the end of that device's queue
                // order by deadline: it may be late, the admitted jobs not).
                let pick = self
                    .devs
                    .iter()
                    .enumerate()
                    .filter(|(_, d)| req.device.is_none_or(|k| k == d.acc.kind()))
                    .filter_map(|(i, d)| d.acc.cost_us(&req.op).map(|c| (d.finish_last(now_us, c), c, i)))
                    .min();
                match pick {
                    Some((_, c, i)) => (c, i),
                    None => return Err(AccelError::Unsupported),
                }
            }
            None => {
                self.stats.infeasible += 1;
                return Err(AccelError::Infeasible { earliest_us: earliest });
            }
        };
        if !budgets.charge(agent, cost) {
            self.stats.over_budget += 1;
            return Err(AccelError::Budget);
        }
        self.stats.charged_us += cost;
        let id = JobId(self.next);
        self.next += 1;
        // Best-effort jobs that would be late queue behind every admitted one.
        let key = if best.is_some() { (req.deadline_us, id) } else { (u64::MAX, id) };
        let q = Queued { agent, deadline: req.deadline_us, op: req.op, operands: req.operands, cost };
        self.devs[dev].queue.insert(key, q);
        self.stats.admitted += 1;
        Ok(id)
    }

    /// Start queued jobs on every device with a free engine, earliest
    /// deadline first. Returns how many started.
    pub fn dispatch(&mut self, now_us: u64) -> usize {
        let mut started = 0;
        for d in &mut self.devs {
            while d.running.len() < d.acc.slots() {
                let Some(((_, id), q)) = d.queue.pop_first() else { break };
                let deadline = q.deadline;
                match d.acc.start(id, &q.op, &q.operands, now_us) {
                    Ok(()) => {
                        d.running.insert(
                            id,
                            Running { agent: q.agent, deadline, cost: q.cost, started: now_us, orphan: false },
                        );
                        started += 1;
                    }
                    Err(e) => {
                        self.refunds.push((q.agent, q.cost));
                        self.stats.finished += 1;
                        self.finished.insert(
                            id,
                            Finished {
                                job: id,
                                agent: q.agent,
                                device: d.acc.kind(),
                                result: Err(e),
                                deadline_us: deadline,
                                finished_us: now_us,
                            },
                        );
                    }
                }
            }
        }
        started
    }

    /// Collect jobs the devices finished by `now_us`. Returns them as
    /// `(job, agent, lateness)` for auditing (orphans excluded).
    pub fn poll(&mut self, now_us: u64) -> Vec<(JobId, AgentId, u64)> {
        let mut out = Vec::new();
        for d in &mut self.devs {
            while let Some((id, result)) = d.acc.poll(now_us) {
                let Some(r) = d.running.remove(&id) else { continue };
                let used = now_us.saturating_sub(r.started).max(1);
                let refund = if result.is_err() { r.cost } else { r.cost.saturating_sub(used) };
                if refund > 0 {
                    self.refunds.push((r.agent, refund));
                }
                self.stats.finished += 1;
                self.stats.per_kind[kind_index(d.acc.kind())] += 1;
                let f = Finished {
                    job: id,
                    agent: r.agent,
                    device: d.acc.kind(),
                    result,
                    deadline_us: r.deadline,
                    finished_us: now_us,
                };
                if f.lateness_us() == 0 {
                    self.stats.met += 1;
                } else {
                    self.stats.missed += 1;
                }
                if !r.orphan {
                    out.push((id, r.agent, f.lateness_us()));
                    self.finished.insert(id, f);
                }
            }
        }
        out
    }

    /// Apply queued refunds; returns the microseconds refunded.
    pub fn settle(&mut self, budgets: &mut dyn Budgets) -> u64 {
        let mut total = 0;
        for (agent, us) in self.refunds.drain(..) {
            budgets.refund(agent, us);
            total += us;
        }
        self.stats.refunded_us += total;
        total
    }

    /// The finished job `job` of `agent` (removed).
    pub fn take(&mut self, agent: AgentId, job: JobId) -> Result<Finished, AccelError> {
        match self.finished.get(&job) {
            Some(f) if f.agent == agent => self.finished.remove(&job).ok_or(AccelError::NoSuchJob),
            _ => Err(AccelError::NoSuchJob),
        }
    }

    /// Whether `job` of `agent` is still queued or running.
    pub fn pending(&self, agent: AgentId, job: JobId) -> bool {
        self.devs.iter().any(|d| {
            d.running.get(&job).is_some_and(|r| r.agent == agent && !r.orphan)
                || d.queue.iter().any(|(&(_, id), q)| id == job && q.agent == agent)
        })
    }

    /// Drop `agent`'s queued jobs (refunded) and results, orphan its running
    /// ones. Returns how many queued jobs were dropped.
    pub fn cancel_agent(&mut self, agent: AgentId) -> usize {
        let mut dropped = 0;
        for d in &mut self.devs {
            let gone: Vec<(u64, JobId)> = d.queue.iter().filter(|(_, q)| q.agent == agent).map(|(&k, _)| k).collect();
            for k in gone {
                if let Some(q) = d.queue.remove(&k) {
                    self.refunds.push((agent, q.cost));
                    dropped += 1;
                }
            }
            for r in d.running.values_mut().filter(|r| r.agent == agent) {
                r.orphan = true;
            }
        }
        self.finished.retain(|_, f| f.agent != agent);
        self.stats.cancelled += dropped as u64;
        dropped
    }

    /// Earliest deadline of any queued or running job.
    pub fn earliest_deadline(&self) -> Option<u64> {
        self.devs
            .iter()
            .flat_map(|d| d.queue.values().map(|q| q.deadline).chain(d.running.values().map(|r| r.deadline)))
            .min()
    }

    /// When a device next finishes a job, if any is running.
    pub fn next_event(&self) -> Option<u64> {
        self.devs.iter().filter_map(|d| d.acc.next_event()).min()
    }

    /// Jobs queued or running.
    pub fn backlog(&self) -> usize {
        self.devs.iter().map(|d| d.queue.len() + d.running.len()).sum()
    }

    /// Results waiting to be taken.
    pub fn results(&self) -> usize {
        self.finished.len()
    }

    /// Refunds not yet settled.
    pub fn unsettled(&self) -> usize {
        self.refunds.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HeapTensor, SoftDevice, fill, out_i32};
    use popcorn_agent::Budget;
    use popcorn_cap::Rights;

    struct World {
        reg: Registry,
        ai: AgentId,
        game: AgentId,
    }

    fn world(ai_us: u64) -> World {
        let mut reg = Registry::new();
        let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
        let auth = reg.agent(init).unwrap().self_cap();
        let b = |us| Budget::new(0, 0, 0, 0).with(Resource::AccelMicros, us);
        let (ai, _) = reg.spawn(init, auth, "llm", b(ai_us), Rights::READ).unwrap();
        let (game, _) = reg.spawn(init, auth, "game", b(1 << 30), Rights::READ).unwrap();
        World { reg, ai, game }
    }

    fn gemv_req(rows: u32, cols: u32, deadline_us: u64) -> (Request<HeapTensor>, Vec<u8>, Vec<u8>) {
        let w: Vec<u8> = (0..rows * cols).map(|i| (i % 7) as u8).collect();
        let x: Vec<u8> = (0..cols).map(|i| (i % 5) as u8).collect();
        let o = Operands {
            a: Some(HeapTensor::zeroed(w.len())),
            b: Some(HeapTensor::zeroed(x.len())),
            out: Some(HeapTensor::zeroed(rows as usize * 4)),
        };
        fill(o.a.as_ref().unwrap(), &w);
        fill(o.b.as_ref().unwrap(), &x);
        (Request { op: Op::Gemv { rows, cols }, operands: o, deadline_us, best_effort: false, device: None }, w, x)
    }

    /// CPU: 100 MACs/us, 1 engine. NPU: 1000 MACs/us + 10 us, 1 engine.
    fn cpu_npu() -> Unified<HeapTensor> {
        let mut u = Unified::new();
        u.add(Box::new(SoftDevice::new(DeviceKind::Cpu, "cpu", 100, 0, 1, false)));
        u.add(Box::new(SoftDevice::new(DeviceKind::Npu, "npu", 1000, 10, 1, false)));
        u
    }

    fn run_until_idle(u: &mut Unified<HeapTensor>, mut now: u64, budgets: &mut Registry) -> Vec<(JobId, AgentId, u64)> {
        let mut done = Vec::new();
        for _ in 0..1000 {
            // Collect first, so a freed engine takes the next job right away.
            done.extend(u.poll(now));
            u.dispatch(now);
            if u.backlog() == 0 {
                break;
            }
            now = u.next_event().unwrap_or(now + 1).max(now + 1);
        }
        u.settle(budgets);
        done
    }

    #[test]
    fn edf_order_and_npu_placement() {
        let mut w = world(1 << 20);
        let mut u = cpu_npu();
        // 100x100 = 10k MACs: CPU 100 us, NPU 20 us -> NPU.
        let mut ids = Vec::new();
        for dl in [500, 100, 300] {
            ids.push(u.submit(&mut w.reg, w.ai, gemv_req(100, 100, dl).0, 0).unwrap());
        }
        let done = run_until_idle(&mut u, 0, &mut w.reg);
        let order: Vec<JobId> = done.iter().map(|d| d.0).collect();
        assert_eq!(order, [ids[1], ids[2], ids[0]], "earliest deadline first");
        assert!(done.iter().all(|d| d.2 == 0), "all met: {:?}", done);
        for id in ids {
            let f = u.take(w.ai, id).unwrap();
            assert_eq!(f.device, DeviceKind::Npu, "the cheapest feasible device");
        }
        assert_eq!(u.stats().per_kind, [3, 0, 0]);
    }

    #[test]
    fn busy_npu_falls_back_to_the_cpu_then_admission_refuses() {
        let mut w = world(1 << 20);
        let mut u = cpu_npu();
        // Fill the NPU: 5 jobs of 20 us each, all due at 100 (the last ends at 100).
        for _ in 0..5 {
            u.submit(&mut w.reg, w.ai, gemv_req(100, 100, 100).0, 0).unwrap();
        }
        // Due at 90: ahead of them on the NPU it would make the last one late,
        // behind them it ends at 120; the CPU needs 100 us -> infeasible, and
        // the earliest finish offered is the CPU's.
        assert_eq!(
            u.submit(&mut w.reg, w.ai, gemv_req(100, 100, 90).0, 0),
            Err(AccelError::Infeasible { earliest_us: 100 })
        );
        // Due at 110: too late for the NPU (120), fine on the CPU (100).
        let cpu_job = u.submit(&mut w.reg, w.ai, gemv_req(100, 100, 110).0, 0).unwrap();
        // An urgent job that would push admitted ones late is refused even though it fits alone.
        assert!(matches!(
            u.submit(&mut w.reg, w.game, gemv_req(100, 100, 25).0, 0),
            Err(AccelError::Infeasible { .. })
        ));
        // Best effort is accepted and only risks itself.
        let mut late = gemv_req(100, 100, 25).0;
        late.best_effort = true;
        let be = u.submit(&mut w.reg, w.game, late, 0).unwrap();
        let done = run_until_idle(&mut u, 0, &mut w.reg);
        assert_eq!(u.take(w.ai, cpu_job).unwrap().device, DeviceKind::Cpu);
        let lateness: BTreeMap<JobId, u64> = done.iter().map(|d| (d.0, d.2)).collect();
        assert!(lateness[&be] > 0, "the best-effort job is late");
        assert_eq!(lateness.values().filter(|&&l| l > 0).count(), 1, "nobody else is: {:?}", lateness);
        assert_eq!((u.stats().infeasible, u.stats().missed), (2, 1));
    }

    #[test]
    fn budgets_are_charged_up_front_and_refunded() {
        let mut w = world(50);
        let mut u = cpu_npu();
        let a = u.submit(&mut w.reg, w.ai, gemv_req(100, 100, 1000).0, 0).unwrap(); // 20 us on the NPU
        let b = u.submit(&mut w.reg, w.ai, gemv_req(100, 100, 1000).0, 0).unwrap(); // 20 us
        assert_eq!(u.submit(&mut w.reg, w.ai, gemv_req(100, 100, 1000).0, 0), Err(AccelError::Budget));
        let used = |r: &Registry| r.agent(w.ai).unwrap().budget().used(Resource::AccelMicros);
        assert_eq!(used(&w.reg), 40);
        // Cancel the queued one: refunded; the running one's result is dropped.
        u.dispatch(0);
        assert!(u.pending(w.ai, a) && u.pending(w.ai, b));
        assert_eq!(u.cancel_agent(w.ai), 1);
        u.settle(&mut w.reg);
        assert_eq!(used(&w.reg), 20, "queued job refunded");
        run_until_idle(&mut u, 0, &mut w.reg);
        assert_eq!(u.take(w.ai, a), Err(AccelError::NoSuchJob), "orphaned");
        assert_eq!((u.backlog(), u.results(), u.unsettled()), (0, 0, 0));
        // A device failure refunds the whole cost.
        let mut u2: Unified<HeapTensor> = Unified::new();
        let mut npu = SoftDevice::npu();
        npu.fail_next = true;
        u2.add(Box::new(npu));
        let before = used(&w.reg);
        let j = u2.submit(&mut w.reg, w.ai, gemv_req(10, 10, 1000).0, 0).unwrap();
        run_until_idle(&mut u2, 0, &mut w.reg);
        assert_eq!(u2.take(w.ai, j).unwrap().result, Err(AccelError::Device));
        assert_eq!(used(&w.reg), before);
    }

    #[test]
    fn results_are_exact_owned_and_present_needs_a_gpu() {
        let mut w = world(1 << 20);
        let mut u = cpu_npu();
        let (req, wt, x) = gemv_req(9, 13, 10_000);
        let out = req.operands.out.clone().unwrap();
        let j = u.submit(&mut w.reg, w.ai, Request { device: Some(DeviceKind::Cpu), ..req }, 0).unwrap();
        run_until_idle(&mut u, 0, &mut w.reg);
        assert_eq!(u.take(w.game, j), Err(AccelError::NoSuchJob), "not the game's job");
        let f = u.take(w.ai, j).unwrap();
        assert_eq!(f.device, DeviceKind::Cpu);
        let mut sum = 0u64;
        for r in 0..9 {
            let y: i32 = (0..13).map(|c| i32::from(wt[r * 13 + c] as i8) * i32::from(x[c] as i8)).sum();
            assert_eq!(out_i32(&out, r), y);
            sum = sum.wrapping_add(y as u32 as u64);
        }
        assert_eq!(f.result, Ok(sum));
        let present = Request {
            op: Op::Present { fb: 1, rect: (0, 0, 64, 64) },
            operands: Operands::NONE,
            deadline_us: 1000,
            best_effort: false,
            device: None,
        };
        assert_eq!(u.submit(&mut w.reg, w.game, present.clone(), 0), Err(AccelError::Unsupported));
        u.add(Box::new(SoftDevice::new(DeviceKind::Gpu, "gpu", 4096, 5, 1, true)));
        let p = u.submit(&mut w.reg, w.game, present, 0).unwrap();
        run_until_idle(&mut u, 0, &mut w.reg);
        assert_eq!(u.take(w.game, p).unwrap().device, DeviceKind::Gpu);
        let bad = Request {
            op: Op::Gemv { rows: 4, cols: 4 },
            operands: Operands::NONE,
            deadline_us: 1,
            best_effort: true,
            device: None,
        };
        assert_eq!(u.submit(&mut w.reg, w.ai, bad, 0), Err(AccelError::Invalid));
    }
}
