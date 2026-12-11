//! Rings as capability-protected kernel objects.
//!
//! An [`IoRing`] is a submission queue (SQ, [`Sqe`]s: SPSC or MPSC) plus an
//! optional completion queue (CQ, [`Cqe`]s, SPSC) laid out in one
//! [`Backing`]. Agents name it with an `Object::Ring` capability:
//!
//! | role                  | right needed   | endpoint            | exclusive          |
//! |-----------------------|----------------|---------------------|--------------------|
//! | submit to the SQ      | WRITE          | [`Submitter`]       | unless the SQ is MPSC |
//! | reap the CQ           | READ           | [`Reaper`]          | yes                |
//! | serve (SQ in, CQ out) | EXECUTE        | [`Server`]          | yes                |
//! | map into user space   | READ + WRITE   | [`UserClaim`]       | takes submit + reap |
//!
//! Attaching checks the capability through the agent [`Registry`] (and
//! audits success and refusal in the agent's chain). After that the
//! endpoint's operations are lock-free; each one first checks the ring's
//! *epoch*, which [`Rings::revoke`] bumps, so revoking a capability
//! invalidates every endpoint at once and holders must re-attach (which
//! re-checks their capability).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use popcorn_agent::{AgentId, AuditKind, Object, Registry};
use popcorn_cap::{CapId, Rights};

use crate::entry::{Cqe, Sqe};
use crate::queue::{Consumer, Geometry, LINE_WORDS, MpConsumer, Producer, RingView, mp_push};
use crate::{Backing, RingError};

/// Ring identity (never reused).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RingId(u64);

impl RingId {
    /// Numeric value.
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Shape of an [`IoRing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingConfig {
    /// Submission queue.
    pub sq: Geometry,
    /// Completion queue, if any (always single-producer: the server).
    pub cq: Option<Geometry>,
}

impl RingConfig {
    /// SQ of `sq` entries (multi-producer if `multi`), CQ of `cq` entries.
    pub fn new(sq: u32, cq: Option<u32>, multi: bool) -> Result<Self, RingError> {
        let sq = if multi { Geometry::mpsc::<Sqe>(sq)? } else { Geometry::spsc::<Sqe>(sq)? };
        let cq = cq.map(Geometry::spsc::<Cqe>).transpose()?;
        Ok(Self { sq, cq })
    }

    /// Word offset of the SQ in the backing.
    pub fn sq_offset(&self) -> usize {
        0
    }

    /// Word offset of the CQ (cache-line aligned, after the SQ).
    pub fn cq_offset(&self) -> usize {
        self.sq.words().next_multiple_of(LINE_WORDS)
    }

    /// Words the whole ring needs.
    pub fn words(&self) -> usize {
        match self.cq {
            Some(cq) => self.cq_offset() + cq.words(),
            None => self.sq.words(),
        }
    }
}

/// A submission/completion ring pair in shared memory.
pub struct IoRing {
    id: RingId,
    owner: AgentId,
    config: RingConfig,
    backing: Arc<dyn Backing>,
    epoch: AtomicU64,
    submitter: AtomicBool,
    reaper: AtomicBool,
    server: AtomicBool,
}

impl fmt::Debug for IoRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoRing")
            .field("id", &self.id)
            .field("owner", &self.owner)
            .field("config", &self.config)
            .field("epoch", &self.epoch())
            .finish()
    }
}

impl IoRing {
    /// Identity.
    pub fn id(&self) -> RingId {
        self.id
    }

    /// The agent that created it.
    pub fn owner(&self) -> AgentId {
        self.owner
    }

    /// Shape.
    pub fn config(&self) -> RingConfig {
        self.config
    }

    /// The memory it lives in.
    pub fn backing(&self) -> &Arc<dyn Backing> {
        &self.backing
    }

    /// Revocation epoch (bumped by [`Rings::revoke`]).
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// The submission queue.
    pub fn sq(&self) -> Result<RingView<'_>, RingError> {
        RingView::new(self.backing.words().get(self.config.sq_offset()..).ok_or(RingError::TooSmall)?, self.config.sq)
    }

    /// The completion queue.
    pub fn cq(&self) -> Result<RingView<'_>, RingError> {
        let geo = self.config.cq.ok_or(RingError::NoCompletionQueue)?;
        RingView::new(self.backing.words().get(self.config.cq_offset()..).ok_or(RingError::TooSmall)?, geo)
    }

    fn live(&self, epoch: u64) -> Result<(), RingError> {
        if self.epoch() == epoch { Ok(()) } else { Err(RingError::Revoked) }
    }
}

fn claim(flag: &AtomicBool) -> Result<(), RingError> {
    if flag.swap(true, Ordering::AcqRel) { Err(RingError::Busy) } else { Ok(()) }
}

/// All rings of one kernel.
#[derive(Debug, Default)]
pub struct Rings {
    rings: BTreeMap<RingId, Arc<IoRing>>,
    next: u64,
}

/// Role codes in `RingAttached` audit records.
const ROLE_SUBMIT: u64 = 1;
const ROLE_REAP: u64 = 2;
const ROLE_SERVE: u64 = 3;
const ROLE_USER: u64 = 4;

impl Rings {
    /// An empty table.
    pub const fn new() -> Self {
        Self { rings: BTreeMap::new(), next: 1 }
    }

    /// Create a ring in `backing` (reset to empty) for `owner`, who receives
    /// the original capability with every right.
    pub fn create(
        &mut self,
        reg: &mut Registry,
        owner: AgentId,
        config: RingConfig,
        backing: Arc<dyn Backing>,
    ) -> Result<(RingId, CapId), RingError> {
        if backing.words().len() < config.words() {
            return Err(RingError::TooSmall);
        }
        let id = RingId(self.next);
        let cap = reg.grant_original(owner, Object::Ring(id.0), Rights::ALL).map_err(RingError::Denied)?;
        self.next += 1;
        let ring = IoRing {
            id,
            owner,
            config,
            backing,
            epoch: AtomicU64::new(0),
            submitter: AtomicBool::new(false),
            reaper: AtomicBool::new(false),
            server: AtomicBool::new(false),
        };
        ring.sq()?.init();
        if config.cq.is_some() {
            ring.cq()?.init();
        }
        let _ = reg.record(owner, AuditKind::RingCreated, id.0, config.words() as u64);
        self.rings.insert(id, Arc::new(ring));
        Ok((id, cap))
    }

    /// The ring `id`.
    pub fn get(&self, id: RingId) -> Option<&Arc<IoRing>> {
        self.rings.get(&id)
    }

    /// Number of rings.
    pub fn len(&self) -> usize {
        self.rings.len()
    }

    /// Whether there are no rings.
    pub fn is_empty(&self) -> bool {
        self.rings.is_empty()
    }

    /// Check that `agent`'s `cap` names a ring with `needed`; refusals are
    /// audited in the agent's chain.
    pub fn authorize(
        &self,
        reg: &mut Registry,
        agent: AgentId,
        cap: CapId,
        needed: Rights,
    ) -> Result<Arc<IoRing>, RingError> {
        let r = match reg.lookup(agent, cap, needed) {
            Ok(Object::Ring(id)) => self.rings.get(&RingId(id)).cloned().ok_or(RingError::NoSuchRing),
            Ok(_) => Err(RingError::NotARing),
            Err(e) => Err(RingError::Denied(e)),
        };
        if let Err(e) = r {
            let _ = reg.record(agent, AuditKind::RingDenied, 0, e.code());
        }
        r
    }

    fn attached(reg: &mut Registry, agent: AgentId, ring: &IoRing, role: u64) {
        let _ = reg.record(agent, AuditKind::RingAttached, ring.id.0, role);
    }

    /// Attach a submitter (WRITE).
    pub fn submitter(&self, reg: &mut Registry, agent: AgentId, cap: CapId) -> Result<Submitter, RingError> {
        let ring = self.authorize(reg, agent, cap, Rights::WRITE)?;
        let epoch = ring.epoch();
        let tx = if ring.config.sq.is_multi_producer() {
            None
        } else {
            claim(&ring.submitter)?;
            match Producer::attach(&ring.sq()?) {
                Ok(p) => Some(p),
                Err(e) => {
                    ring.submitter.store(false, Ordering::Release);
                    return Err(e);
                }
            }
        };
        Self::attached(reg, agent, &ring, ROLE_SUBMIT);
        Ok(Submitter { ring, epoch, tx })
    }

    /// Attach the reaper of the completion queue (READ).
    pub fn reaper(&self, reg: &mut Registry, agent: AgentId, cap: CapId) -> Result<Reaper, RingError> {
        let ring = self.authorize(reg, agent, cap, Rights::READ)?;
        let epoch = ring.epoch();
        let cq = ring.cq()?;
        claim(&ring.reaper)?;
        let rx = match Consumer::attach(&cq) {
            Ok(c) => c,
            Err(e) => {
                ring.reaper.store(false, Ordering::Release);
                return Err(e);
            }
        };
        Self::attached(reg, agent, &ring, ROLE_REAP);
        Ok(Reaper { ring, epoch, rx })
    }

    /// Attach the server (EXECUTE): consumes the SQ, produces the CQ.
    pub fn server(&self, reg: &mut Registry, agent: AgentId, cap: CapId) -> Result<Server, RingError> {
        let ring = self.authorize(reg, agent, cap, Rights::EXECUTE)?;
        let epoch = ring.epoch();
        claim(&ring.server)?;
        let attach = || -> Result<(SqRx, Option<Producer>), RingError> {
            let sq = ring.sq()?;
            let rx = if ring.config.sq.is_multi_producer() {
                SqRx::Multi(MpConsumer::attach(&sq)?)
            } else {
                SqRx::Single(Consumer::attach(&sq)?)
            };
            let tx = match ring.config.cq {
                Some(_) => Some(Producer::attach(&ring.cq()?)?),
                None => None,
            };
            Ok((rx, tx))
        };
        match attach() {
            Ok((rx, tx)) => {
                Self::attached(reg, agent, &ring, ROLE_SERVE);
                Ok(Server { ring, epoch, rx, tx })
            }
            Err(e) => {
                ring.server.store(false, Ordering::Release);
                Err(e)
            }
        }
    }

    /// Authorise mapping the ring into `agent`'s user address space (READ +
    /// WRITE): takes the submitter and reaper roles on behalf of user code
    /// until the claim is dropped.
    pub fn attach_user(&self, reg: &mut Registry, agent: AgentId, cap: CapId) -> Result<UserClaim, RingError> {
        let ring = self.authorize(reg, agent, cap, Rights::READ | Rights::WRITE)?;
        if ring.config.sq.is_multi_producer() || ring.config.cq.is_none() {
            return Err(RingError::BadGeometry);
        }
        claim(&ring.submitter)?;
        if let Err(e) = claim(&ring.reaper) {
            ring.submitter.store(false, Ordering::Release);
            return Err(e);
        }
        Self::attached(reg, agent, &ring, ROLE_USER);
        let epoch = ring.epoch();
        Ok(UserClaim { ring, epoch })
    }

    /// Revoke everything derived from `agent`'s `cap` (needs REVOKE on a
    /// ring) and invalidate every endpoint of that ring: holders must
    /// re-attach, and only those whose capabilities survived can.
    pub fn revoke(&self, reg: &mut Registry, agent: AgentId, cap: CapId) -> Result<usize, RingError> {
        let ring = self.authorize(reg, agent, cap, Rights::REVOKE)?;
        let n = reg.revoke(agent, cap).map_err(RingError::Denied)?;
        ring.epoch.fetch_add(1, Ordering::AcqRel);
        Ok(n)
    }

    /// Destroy ring `cap` names: only its owner may, with REVOKE. Every
    /// endpoint is invalidated, the owner's capability and everything derived
    /// from it are deleted and the ring leaves the table; its memory is
    /// released when the last endpoint drops. Returns capabilities removed.
    pub fn destroy(&mut self, reg: &mut Registry, agent: AgentId, cap: CapId) -> Result<usize, RingError> {
        let ring = self.authorize(reg, agent, cap, Rights::REVOKE)?;
        if ring.owner != agent {
            let _ = reg.record(agent, AuditKind::RingDenied, ring.id.0, RingError::NotOwner.code());
            return Err(RingError::NotOwner);
        }
        let n = reg.delete(agent, cap).map_err(RingError::Denied)?;
        ring.epoch.fetch_add(1, Ordering::AcqRel);
        self.rings.remove(&ring.id);
        let _ = reg.record(agent, AuditKind::RingDestroyed, ring.id.0, 0);
        Ok(n)
    }
}

/// Submits to a ring's SQ.
#[derive(Debug)]
pub struct Submitter {
    ring: Arc<IoRing>,
    epoch: u64,
    /// `None` on a multi-producer SQ (no exclusive claim).
    tx: Option<Producer>,
}

impl Submitter {
    /// Queue one submission. [`RingError::Full`] is backpressure.
    pub fn submit(&mut self, sqe: &Sqe) -> Result<(), RingError> {
        self.ring.live(self.epoch)?;
        let sq = self.ring.sq()?;
        match &mut self.tx {
            Some(p) => p.push(&sq, sqe),
            None => mp_push(&sq, sqe),
        }
    }

    /// The ring.
    pub fn ring(&self) -> &Arc<IoRing> {
        &self.ring
    }
}

impl Drop for Submitter {
    fn drop(&mut self) {
        if self.tx.is_some() {
            self.ring.submitter.store(false, Ordering::Release);
        }
    }
}

/// Reaps a ring's CQ.
#[derive(Debug)]
pub struct Reaper {
    ring: Arc<IoRing>,
    epoch: u64,
    rx: Consumer,
}

impl Reaper {
    /// Take the next completion, if any.
    pub fn reap(&mut self) -> Result<Option<Cqe>, RingError> {
        self.ring.live(self.epoch)?;
        self.rx.pop(&self.ring.cq()?)
    }

    /// The ring.
    pub fn ring(&self) -> &Arc<IoRing> {
        &self.ring
    }
}

impl Drop for Reaper {
    fn drop(&mut self) {
        self.ring.reaper.store(false, Ordering::Release);
    }
}

#[derive(Debug)]
enum SqRx {
    Single(Consumer),
    Multi(MpConsumer),
}

/// Serves a ring: takes submissions, posts completions.
#[derive(Debug)]
pub struct Server {
    ring: Arc<IoRing>,
    epoch: u64,
    rx: SqRx,
    tx: Option<Producer>,
}

impl Server {
    /// Take the next submission, if any.
    pub fn take(&mut self) -> Result<Option<Sqe>, RingError> {
        self.ring.live(self.epoch)?;
        let sq = self.ring.sq()?;
        match &mut self.rx {
            SqRx::Single(c) => c.pop(&sq),
            SqRx::Multi(c) => c.pop(&sq),
        }
    }

    /// Post a completion. [`RingError::Full`] is backpressure.
    pub fn complete(&mut self, cqe: &Cqe) -> Result<(), RingError> {
        self.ring.live(self.epoch)?;
        let tx = self.tx.as_mut().ok_or(RingError::NoCompletionQueue)?;
        tx.push(&self.ring.cq()?, cqe)
    }

    /// Free CQ slots (`u64::MAX` without a CQ).
    pub fn completion_space(&self) -> Result<u64, RingError> {
        match &self.tx {
            Some(tx) => tx.free(&self.ring.cq()?),
            None => Ok(u64::MAX),
        }
    }

    /// Serve up to `max` submissions with `f`, posting `f`'s result as each
    /// one's completion. Takes a submission only when its completion is
    /// sure to fit (CQ backpressure stops the loop). Returns how many.
    pub fn serve(&mut self, max: usize, mut f: impl FnMut(&Sqe) -> i64) -> Result<usize, RingError> {
        let mut done = 0;
        while done < max {
            if self.completion_space()? == 0 {
                break;
            }
            let Some(sqe) = self.take()? else { break };
            let result = f(&sqe);
            if self.tx.is_some() {
                self.complete(&Cqe { user_data: sqe.user_data, result })?;
            }
            done += 1;
        }
        Ok(done)
    }

    /// The ring.
    pub fn ring(&self) -> &Arc<IoRing> {
        &self.ring
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.ring.server.store(false, Ordering::Release);
    }
}

/// The submit + reap roles held on behalf of user code that has the ring
/// mapped. Drop it after unmapping.
#[derive(Debug)]
pub struct UserClaim {
    ring: Arc<IoRing>,
    epoch: u64,
}

impl UserClaim {
    /// The ring.
    pub fn ring(&self) -> &Arc<IoRing> {
        &self.ring
    }

    /// Whether a revocation invalidated it (the kernel should unmap).
    pub fn is_revoked(&self) -> bool {
        self.ring.live(self.epoch).is_err()
    }
}

impl Drop for UserClaim {
    fn drop(&mut self) {
        self.ring.reaper.store(false, Ordering::Release);
        self.ring.submitter.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zeroed;
    use popcorn_agent::{AgentError, Budget};
    use popcorn_cap::CapError;

    struct World {
        reg: Registry,
        rings: Rings,
        init: AgentId,
        client: AgentId,
        to_client: CapId,
        outsider: AgentId,
    }

    fn world() -> World {
        let mut reg = Registry::new();
        let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
        let auth = reg.agent(init).unwrap().self_cap();
        let (client, to_client) = reg.spawn(init, auth, "client", Budget::ZERO, Rights::READ).unwrap();
        let (outsider, _) = reg.spawn(init, auth, "outsider", Budget::ZERO, Rights::READ).unwrap();
        World { reg, rings: Rings::new(), init, client, to_client, outsider }
    }

    fn make(w: &mut World, multi: bool) -> (RingId, CapId) {
        let cfg = RingConfig::new(8, if multi { None } else { Some(8) }, multi).unwrap();
        let mem: Arc<dyn Backing> = Arc::new(zeroed(cfg.words()));
        w.rings.create(&mut w.reg, w.init, cfg, mem).unwrap()
    }

    #[test]
    fn layout_puts_cq_on_its_own_line() {
        let cfg = RingConfig::new(32, Some(32), false).unwrap();
        assert_eq!(cfg.cq_offset(), 144);
        assert_eq!(cfg.words(), 144 + 16 + 64);
        assert_eq!(cfg.cq_offset() % LINE_WORDS, 0);
    }

    #[test]
    fn submit_serve_reap_round_trip() {
        let mut w = world();
        let (_, cap) = make(&mut w, false);
        let mut s = w.rings.submitter(&mut w.reg, w.init, cap).unwrap();
        let mut srv = w.rings.server(&mut w.reg, w.init, cap).unwrap();
        let mut r = w.rings.reaper(&mut w.reg, w.init, cap).unwrap();
        for i in 0..20u64 {
            match s.submit(&Sqe { opcode: 1, user_data: i, addr: i, arg: 1000, ..Sqe::default() }) {
                Ok(()) => {}
                Err(RingError::Full) => break,
                Err(e) => panic!("{e:?}"),
            }
        }
        assert_eq!(s.submit(&Sqe::default()), Err(RingError::Full), "SQ backpressure at 8");
        let n = srv.serve(usize::MAX, |sqe| (sqe.addr + sqe.arg) as i64).unwrap();
        assert_eq!(n, 8);
        let got: std::vec::Vec<Cqe> = core::iter::from_fn(|| r.reap().unwrap()).collect();
        assert_eq!(got.len(), 8);
        assert!(got.iter().enumerate().all(|(i, c)| c.user_data == i as u64 && c.result == i as i64 + 1000));
        let log = w.reg.agent(w.init).unwrap().audit();
        assert_eq!(log.count(AuditKind::RingCreated), 1);
        assert_eq!(log.count(AuditKind::RingAttached), 3);
    }

    #[test]
    fn completion_backpressure_holds_submissions_back() {
        let mut w = world();
        let cfg = RingConfig::new(8, Some(2), false).unwrap();
        let (_, cap) = w.rings.create(&mut w.reg, w.init, cfg, Arc::new(zeroed(cfg.words()))).unwrap();
        let mut s = w.rings.submitter(&mut w.reg, w.init, cap).unwrap();
        let mut srv = w.rings.server(&mut w.reg, w.init, cap).unwrap();
        let mut r = w.rings.reaper(&mut w.reg, w.init, cap).unwrap();
        for i in 0..5 {
            s.submit(&Sqe { user_data: i, ..Sqe::default() }).unwrap();
        }
        assert_eq!(srv.serve(usize::MAX, |_| 0).unwrap(), 2, "only as many as the CQ can take");
        assert_eq!(srv.serve(usize::MAX, |_| 0).unwrap(), 0);
        r.reap().unwrap().unwrap();
        assert_eq!(srv.serve(usize::MAX, |_| 0).unwrap(), 1);
    }

    #[test]
    fn unauthorized_agents_cannot_attach_and_are_audited() {
        let mut w = world();
        let (_, cap) = make(&mut w, false);
        // The outsider holds no capability to the ring: init's handle is
        // meaningless in its table.
        let e = w.rings.submitter(&mut w.reg, w.outsider, cap).unwrap_err();
        assert_eq!(e, RingError::Denied(AgentError::Cap(CapError::WrongTable)));
        // A reap-only (READ) copy can reap but neither submit nor serve.
        let ro = w.reg.delegate(w.init, cap, w.to_client, Rights::READ).unwrap();
        assert!(matches!(w.rings.submitter(&mut w.reg, w.client, ro), Err(RingError::Denied(_))));
        assert!(matches!(w.rings.server(&mut w.reg, w.client, ro), Err(RingError::Denied(_))));
        assert!(w.rings.reaper(&mut w.reg, w.client, ro).is_ok());
        assert_eq!(w.reg.agent(w.client).unwrap().audit().count(AuditKind::RingDenied), 2);
        assert_eq!(w.reg.agent(w.outsider).unwrap().audit().count(AuditKind::RingDenied), 1);
        // A capability to something else is not a ring.
        let mem = w.reg.grant_original(w.init, Object::Memory { bytes: 1 }, Rights::ALL).unwrap();
        assert_eq!(w.rings.server(&mut w.reg, w.init, mem).unwrap_err(), RingError::NotARing);
    }

    #[test]
    fn single_roles_are_exclusive_multi_producer_is_not() {
        let mut w = world();
        let (_, cap) = make(&mut w, false);
        let s = w.rings.submitter(&mut w.reg, w.init, cap).unwrap();
        assert_eq!(w.rings.submitter(&mut w.reg, w.init, cap).unwrap_err(), RingError::Busy);
        assert_eq!(w.rings.attach_user(&mut w.reg, w.init, cap).unwrap_err(), RingError::Busy);
        drop(s);
        let claim = w.rings.attach_user(&mut w.reg, w.init, cap).unwrap();
        assert_eq!(w.rings.reaper(&mut w.reg, w.init, cap).unwrap_err(), RingError::Busy);
        drop(claim);
        assert!(w.rings.reaper(&mut w.reg, w.init, cap).is_ok());

        let (_, mcap) = make(&mut w, true);
        let mut a = w.rings.submitter(&mut w.reg, w.init, mcap).unwrap();
        let mut b = w.rings.submitter(&mut w.reg, w.init, mcap).unwrap();
        a.submit(&Sqe { user_data: 1, ..Sqe::default() }).unwrap();
        b.submit(&Sqe { user_data: 2, ..Sqe::default() }).unwrap();
        let mut srv = w.rings.server(&mut w.reg, w.init, mcap).unwrap();
        assert_eq!(srv.complete(&Cqe::default()), Err(RingError::NoCompletionQueue));
        let mut seen = std::vec::Vec::new();
        srv.serve(10, |s| {
            seen.push(s.user_data);
            0
        })
        .unwrap();
        assert_eq!(seen, [1, 2]);
    }

    #[test]
    fn revocation_invalidates_endpoints() {
        let mut w = world();
        let (_, cap) = make(&mut w, false);
        let client_cap = w.reg.delegate(w.init, cap, w.to_client, Rights::WRITE | Rights::READ).unwrap();
        let mut s = w.rings.submitter(&mut w.reg, w.client, client_cap).unwrap();
        let mut srv = w.rings.server(&mut w.reg, w.init, cap).unwrap();
        s.submit(&Sqe::default()).unwrap();
        // Only a REVOKE holder can revoke.
        assert!(matches!(w.rings.revoke(&mut w.reg, w.client, client_cap), Err(RingError::Denied(_))));
        assert_eq!(w.rings.revoke(&mut w.reg, w.init, cap), Ok(1));
        assert_eq!(s.submit(&Sqe::default()), Err(RingError::Revoked));
        assert_eq!(srv.take(), Err(RingError::Revoked), "every endpoint, including the owner's");
        drop((s, srv));
        assert!(matches!(
            w.rings.submitter(&mut w.reg, w.client, client_cap),
            Err(RingError::Denied(AgentError::Cap(CapError::Stale)))
        ));
        let mut srv = w.rings.server(&mut w.reg, w.init, cap).unwrap();
        assert_eq!(srv.take().unwrap().map(|s| s.user_data), Some(0), "queued work survives re-attach");
    }

    #[test]
    fn only_the_owner_destroys_and_memory_outlives_endpoints() {
        let mut w = world();
        let cfg = RingConfig::new(8, Some(8), false).unwrap();
        let mem: Arc<dyn Backing> = Arc::new(zeroed(cfg.words()));
        let (id, cap) = w.rings.create(&mut w.reg, w.init, cfg, mem.clone()).unwrap();
        let full = w.reg.delegate(w.init, cap, w.to_client, Rights::ALL).unwrap();
        let mut s = w.rings.submitter(&mut w.reg, w.client, full).unwrap();
        assert_eq!(w.rings.destroy(&mut w.reg, w.client, full), Err(RingError::NotOwner), "REVOKE is not ownership");
        let denied =
            w.reg.agent(w.client).unwrap().audit().iter().filter(|e| e.kind() == AuditKind::RingDenied).count();
        assert_eq!(denied, 1);
        assert_eq!(Arc::strong_count(&mem), 2, "caller + the ring (table and submitter share it)");
        assert_eq!(w.rings.destroy(&mut w.reg, w.init, cap), Ok(2), "owner's cap + the delegation");
        assert!(w.rings.get(id).is_none() && w.rings.is_empty());
        assert_eq!(s.submit(&Sqe::default()), Err(RingError::Revoked));
        assert_eq!(Arc::strong_count(&mem), 2, "the live endpoint still pins the memory");
        drop(s);
        assert_eq!(Arc::strong_count(&mem), 1, "released with the last endpoint");
        assert!(matches!(w.rings.server(&mut w.reg, w.init, cap), Err(RingError::Denied(AgentError::Cap(_)))));
        let log = w.reg.agent(w.init).unwrap().audit();
        assert!(log.iter().any(|e| e.kind() == AuditKind::RingDestroyed && e.args().0 == id.get()));
    }
}
