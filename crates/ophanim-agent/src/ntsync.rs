//! Windows NT synchronization objects (the core behind Linux's `/dev/ntsync`).
//!
//! Semaphores, mutexes (recursive, owned by a caller-chosen non-zero owner
//! id, with *abandonment*) and events (manual- or auto-reset) plus the two
//! wait operations of `NtWaitForMultipleObjects`:
//!
//! * **wait-any**: the first signaled object (in argument order) is acquired
//!   and its index returned;
//! * **wait-all**: *every* object is acquired at once, or none is: the check
//!   and the acquisition happen in one step under the caller's lock, so no
//!   other waiter can observe a partial acquisition. An optional *alert*
//!   event (index = count) ends either wait on its own.
//!
//! Acquiring: a semaphore's count drops by one; a mutex gains one recursion
//! level and the waiter's owner id (if its owner was killed, the waiter
//! learns it: `ownerdead`, Linux's `EOWNERDEAD`); an auto-reset event is
//! reset. Waits that cannot be satisfied now are *queued*; whoever changes
//! an object's state (release, unlock, kill, set, pulse) satisfies queued
//! waiters right away (wait-all waiters first, then wait-any ones in
//! arrival order), acquiring on their behalf, and reports them through
//! [`NtSync::take_woken`]. A woken waiter finds its result with
//! [`NtSync::finish`]: no polling, no spinning; the caller only needs a
//! blocking wait / wake-up (the scheduler's).
//!
//! Objects are reference-counted: descriptors hold references, and so does
//! every queued wait on its objects, so an object outlives its last
//! descriptor while someone still waits on it. Every object belongs to one
//! *device* (an open `/dev/ntsync`); a wait may only name objects of its own
//! device.
//!
//! The semantics follow Linux's `drivers/misc/ntsync.c`; one deliberate
//! difference: a wait that names a mutex must carry a non-zero owner (Linux
//! would let owner 0 take a mutex nobody can ever unlock).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Most objects one wait may name (`NTSYNC_MAX_WAIT_COUNT`).
pub const MAX_WAIT_COUNT: usize = 64;

/// An object's identity (never reused).
pub type ObjId = u64;
/// A queued wait's identity (never reused).
pub type WaitId = u64;

/// The state of one object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncObject {
    /// Counting semaphore (`count <= max`).
    Semaphore {
        /// Current count (signaled while > 0).
        count: u32,
        /// Largest count.
        max: u32,
    },
    /// Recursive mutex.
    Mutex {
        /// Owner id (0: unowned).
        owner: u32,
        /// Recursion count (0 iff unowned).
        count: u32,
        /// The last owner was killed while holding it.
        ownerdead: bool,
    },
    /// Event.
    Event {
        /// Manual-reset (stays signaled until reset).
        manual: bool,
        /// Signaled.
        signaled: bool,
    },
}

impl SyncObject {
    /// Whether a waiter with `owner` could acquire it now.
    fn signaled(&self, owner: u32) -> bool {
        match *self {
            SyncObject::Semaphore { count, .. } => count > 0,
            SyncObject::Mutex { owner: o, count, .. } => (o == 0 || o == owner) && count < u32::MAX,
            SyncObject::Event { signaled, .. } => signaled,
        }
    }

    /// Acquire it for `owner` (it must be signaled); returns whether a
    /// killed owner abandoned it.
    fn acquire(&mut self, owner: u32) -> bool {
        match self {
            SyncObject::Semaphore { count, .. } => {
                *count -= 1;
                false
            }
            SyncObject::Mutex { owner: o, count, ownerdead } => {
                let dead = core::mem::take(ownerdead);
                *count += 1;
                *o = owner;
                dead
            }
            SyncObject::Event { manual, signaled } => {
                if !*manual {
                    *signaled = false;
                }
                false
            }
        }
    }

    fn is_mutex(&self) -> bool {
        matches!(self, SyncObject::Mutex { .. })
    }
}

/// Refusals (Linux errno in brackets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NtError {
    /// Bad arguments, wrong object type, duplicate or foreign objects (EINVAL).
    Invalid,
    /// A semaphore would exceed its maximum (EOVERFLOW).
    Overflow,
    /// The mutex is not owned by this owner (EPERM).
    NotOwner,
    /// No such object (EINVAL for a descriptor that is not one).
    NoObject,
}

/// How a satisfied wait ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Woken {
    /// Index of the object that satisfied it (wait-all: 0; the alert: count).
    pub index: u32,
    /// A mutex it acquired had been abandoned (EOWNERDEAD, still acquired).
    pub ownerdead: bool,
}

/// The outcome of [`NtSync::wait`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitStart {
    /// Satisfied immediately.
    Done(Woken),
    /// Queued: block until [`NtSync::take_woken`] names the waiter (or a
    /// deadline), then [`NtSync::finish`] it.
    Queued(WaitId),
}

struct Obj {
    state: SyncObject,
    device: u64,
    refs: usize,
    /// Wait-any entries: (wait, index), arrival order.
    any: Vec<(WaitId, u32)>,
    /// Wait-all waiters naming this object.
    all: Vec<WaitId>,
}

struct Waiter<W> {
    who: W,
    owner: u32,
    all: bool,
    /// The objects, the alert last.
    objs: Vec<ObjId>,
    count: usize,
    result: Option<Woken>,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NtStats {
    /// Waits satisfied without queueing.
    pub immediate: u64,
    /// Waits queued.
    pub queued: u64,
    /// Queued waits satisfied by another caller's state change.
    pub handoffs: u64,
    /// Queued waits given up (timeout, kill).
    pub abandoned: u64,
}

/// One table of NT synchronization objects; `W` names waiters (e.g. thread
/// ids) for wake-ups.
pub struct NtSync<W> {
    objs: BTreeMap<ObjId, Obj>,
    waits: BTreeMap<WaitId, Waiter<W>>,
    woken: Vec<W>,
    next: u64,
    stats: NtStats,
}

impl<W> Default for NtSync<W> {
    fn default() -> Self {
        Self { objs: BTreeMap::new(), waits: BTreeMap::new(), woken: Vec::new(), next: 1, stats: NtStats::default() }
    }
}

impl<W> core::fmt::Debug for NtSync<W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NtSync({} objects, {} waits)", self.objs.len(), self.waits.len())
    }
}

impl<W: Copy> NtSync<W> {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Live objects.
    pub fn objects(&self) -> usize {
        self.objs.len()
    }

    /// Queued waits.
    pub fn waits(&self) -> usize {
        self.waits.len()
    }

    /// Counters.
    pub fn stats(&self) -> NtStats {
        self.stats
    }

    fn id(&mut self) -> u64 {
        self.next += 1;
        self.next - 1
    }

    /// Create an object on `device` (one reference, the caller's). Refused:
    /// a semaphore with `count > max`, a mutex with an owner but no count
    /// (or a count but no owner), a mutex with `ownerdead` set.
    pub fn create(&mut self, device: u64, state: SyncObject) -> Result<ObjId, NtError> {
        let ok = match state {
            SyncObject::Semaphore { count, max } => count <= max,
            SyncObject::Mutex { owner, count, ownerdead } => (owner == 0) == (count == 0) && !ownerdead,
            SyncObject::Event { .. } => true,
        };
        if !ok {
            return Err(NtError::Invalid);
        }
        let id = self.id();
        self.objs.insert(id, Obj { state, device, refs: 1, any: Vec::new(), all: Vec::new() });
        Ok(id)
    }

    /// Take another reference (a duplicated descriptor).
    pub fn add_ref(&mut self, obj: ObjId) -> Result<(), NtError> {
        self.objs.get_mut(&obj).ok_or(NtError::NoObject)?.refs += 1;
        Ok(())
    }

    /// Drop a reference; returns whether the object is gone.
    pub fn put(&mut self, obj: ObjId) -> bool {
        let Some(o) = self.objs.get_mut(&obj) else { return false };
        o.refs -= 1;
        if o.refs == 0 {
            self.objs.remove(&obj);
            return true;
        }
        false
    }

    /// The device an object belongs to.
    pub fn device_of(&self, obj: ObjId) -> Option<u64> {
        self.objs.get(&obj).map(|o| o.device)
    }

    /// Current state (`*_READ`).
    pub fn read(&self, obj: ObjId) -> Result<SyncObject, NtError> {
        self.objs.get(&obj).map(|o| o.state).ok_or(NtError::NoObject)
    }

    /// Waiters whose waits were satisfied since the last call: wake them.
    pub fn take_woken(&mut self) -> Vec<W> {
        core::mem::take(&mut self.woken)
    }

    fn state_mut(&mut self, obj: ObjId) -> Result<&mut SyncObject, NtError> {
        Ok(&mut self.objs.get_mut(&obj).ok_or(NtError::NoObject)?.state)
    }

    /// `SEM_RELEASE`: add `n`; returns the previous count.
    pub fn sem_release(&mut self, obj: ObjId, n: u32) -> Result<u32, NtError> {
        let SyncObject::Semaphore { count, max } = self.state_mut(obj)? else { return Err(NtError::Invalid) };
        let prev = *count;
        let sum = prev.checked_add(n).filter(|s| s <= max).ok_or(NtError::Overflow)?;
        *count = sum;
        self.changed(obj);
        Ok(prev)
    }

    /// `MUTEX_UNLOCK` by `owner`; returns the previous recursion count.
    pub fn mutex_unlock(&mut self, obj: ObjId, owner: u32) -> Result<u32, NtError> {
        if owner == 0 {
            return Err(NtError::Invalid);
        }
        let SyncObject::Mutex { owner: o, count, .. } = self.state_mut(obj)? else { return Err(NtError::Invalid) };
        if *o != owner {
            return Err(NtError::NotOwner);
        }
        let prev = *count;
        *count -= 1;
        if *count == 0 {
            *o = 0;
        }
        self.changed(obj);
        Ok(prev)
    }

    /// `MUTEX_KILL`: `owner` died holding it; the next acquirer is told.
    pub fn mutex_kill(&mut self, obj: ObjId, owner: u32) -> Result<(), NtError> {
        if owner == 0 {
            return Err(NtError::Invalid);
        }
        let SyncObject::Mutex { owner: o, count, ownerdead } = self.state_mut(obj)? else {
            return Err(NtError::Invalid);
        };
        if *o != owner {
            return Err(NtError::NotOwner);
        }
        (*o, *count, *ownerdead) = (0, 0, true);
        self.changed(obj);
        Ok(())
    }

    /// Abandon every mutex `owner` holds on `device` (its thread is gone);
    /// returns how many.
    pub fn abandon_owner(&mut self, device: u64, owner: u32) -> usize {
        if owner == 0 {
            return 0;
        }
        let held: Vec<ObjId> = self
            .objs
            .iter()
            .filter(|(_, o)| o.device == device && matches!(o.state, SyncObject::Mutex { owner: x, .. } if x == owner))
            .map(|(&id, _)| id)
            .collect();
        for &id in &held {
            let _ = self.mutex_kill(id, owner);
        }
        held.len()
    }

    fn event(&mut self, obj: ObjId, set: bool, pulse: bool) -> Result<bool, NtError> {
        let SyncObject::Event { signaled, .. } = self.state_mut(obj)? else { return Err(NtError::Invalid) };
        let prev = *signaled;
        *signaled = set;
        if set {
            self.changed(obj);
        }
        if pulse && let Ok(SyncObject::Event { signaled, .. }) = self.state_mut(obj) {
            *signaled = false;
        }
        Ok(prev)
    }

    /// `EVENT_SET`; returns whether it was signaled.
    pub fn event_set(&mut self, obj: ObjId) -> Result<bool, NtError> {
        self.event(obj, true, false)
    }

    /// `EVENT_RESET`; returns whether it was signaled.
    pub fn event_reset(&mut self, obj: ObjId) -> Result<bool, NtError> {
        self.event(obj, false, false)
    }

    /// `EVENT_PULSE`: satisfy whoever waits now, then reset.
    pub fn event_pulse(&mut self, obj: ObjId) -> Result<bool, NtError> {
        self.event(obj, true, true)
    }

    /// Start a wait by `who` (owner id `owner`) on `objs` of `device`, with
    /// an optional alert event; `all` selects wait-all.
    pub fn wait(
        &mut self,
        who: W,
        device: u64,
        objs: &[ObjId],
        alert: Option<ObjId>,
        owner: u32,
        all: bool,
    ) -> Result<WaitStart, NtError> {
        if objs.len() > MAX_WAIT_COUNT {
            return Err(NtError::Invalid);
        }
        let list: Vec<ObjId> = objs.iter().copied().chain(alert).collect();
        for (i, id) in list.iter().enumerate() {
            let o = self.objs.get(id).ok_or(NtError::Invalid)?;
            if o.device != device {
                return Err(NtError::Invalid);
            }
            if o.state.is_mutex() && owner == 0 {
                return Err(NtError::Invalid);
            }
            if all && i < objs.len() && list[..i].contains(id) {
                return Err(NtError::Invalid);
            }
        }
        let count = objs.len();
        let total = list.len();
        let id = self.id();
        for &o in &list {
            self.objs.get_mut(&o).expect("checked").refs += 1;
        }
        self.waits.insert(id, Waiter { who, owner, all, objs: list, count, result: None });
        // Satisfied right away? (Normal objects before the alert.)
        if all {
            self.try_all(id, false);
            if alert.is_some() {
                self.try_any_entry(id, count, false);
            }
        } else {
            for i in 0..total {
                self.try_any_entry(id, i, false);
            }
        }
        if let Some(w) = self.waits.get(&id).and_then(|w| w.result) {
            self.release(id);
            self.stats.immediate += 1;
            return Ok(WaitStart::Done(w));
        }
        let w = &self.waits[&id];
        let queue: Vec<(usize, ObjId)> = w.objs.iter().copied().enumerate().collect();
        let all_count = if all { count } else { 0 };
        for (i, o) in queue {
            let obj = self.objs.get_mut(&o).expect("referenced");
            if i < all_count {
                obj.all.push(id);
            } else {
                obj.any.push((id, i as u32));
            }
        }
        self.stats.queued += 1;
        Ok(WaitStart::Queued(id))
    }

    /// The result of queued wait `id`, if it was satisfied (it stays queued).
    pub fn poll(&self, id: WaitId) -> Option<Woken> {
        self.waits.get(&id).and_then(|w| w.result)
    }

    /// End queued wait `id` (woken, timed out or abandoned): unqueue it and
    /// drop its references. Returns its result if it was satisfied (the
    /// objects stay acquired: report it).
    pub fn finish(&mut self, id: WaitId) -> Option<Woken> {
        let w = self.waits.get(&id)?;
        let result = w.result;
        let objs = w.objs.clone();
        for o in objs {
            if let Some(obj) = self.objs.get_mut(&o) {
                obj.any.retain(|e| e.0 != id);
                obj.all.retain(|&e| e != id);
            }
        }
        if result.is_none() {
            self.stats.abandoned += 1;
        }
        self.release(id);
        result
    }

    /// Drop a wait and its object references.
    fn release(&mut self, id: WaitId) {
        if let Some(w) = self.waits.remove(&id) {
            for o in w.objs {
                self.put(o);
            }
        }
    }

    /// Object `obj` changed state: satisfy wait-all waiters naming it, then
    /// wait-any waiters in arrival order.
    fn changed(&mut self, obj: ObjId) {
        let alls = self.objs.get(&obj).map(|o| o.all.clone()).unwrap_or_default();
        for w in alls {
            self.try_all(w, true);
        }
        let anys = self.objs.get(&obj).map(|o| o.any.clone()).unwrap_or_default();
        for (w, i) in anys {
            self.try_any_entry(w, i as usize, true);
        }
    }

    /// Wait-all `id`: acquire every object if each is signaled for its owner.
    fn try_all(&mut self, id: WaitId, notify: bool) {
        let Some(w) = self.waits.get(&id) else { return };
        if w.result.is_some() || !w.all {
            return;
        }
        let (owner, objs) = (w.owner, w.objs[..w.count].to_vec());
        if !objs.iter().all(|o| self.objs.get(o).is_some_and(|x| x.state.signaled(owner))) {
            return;
        }
        let mut dead = false;
        for o in &objs {
            dead |= self.objs.get_mut(o).expect("checked").state.acquire(owner);
        }
        self.satisfy(id, Woken { index: 0, ownerdead: dead }, notify);
    }

    /// Wait-any entry `index` of `id` (or a wait-all's alert).
    fn try_any_entry(&mut self, id: WaitId, index: usize, notify: bool) {
        let Some(w) = self.waits.get(&id) else { return };
        if w.result.is_some() {
            return;
        }
        let (owner, o) = (w.owner, w.objs[index]);
        let Some(obj) = self.objs.get_mut(&o) else { return };
        if !obj.state.signaled(owner) {
            return;
        }
        let dead = obj.state.acquire(owner);
        self.satisfy(id, Woken { index: index as u32, ownerdead: dead }, notify);
    }

    /// Record `id`'s result; `notify`: it sleeps, report it for a wake-up.
    fn satisfy(&mut self, id: WaitId, r: Woken, notify: bool) {
        if let Some(w) = self.waits.get_mut(&id) {
            w.result = Some(r);
            if notify {
                self.woken.push(w.who);
                self.stats.handoffs += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV: u64 = 1;

    fn sem(t: &mut NtSync<u32>, count: u32, max: u32) -> ObjId {
        t.create(DEV, SyncObject::Semaphore { count, max }).unwrap()
    }
    fn mutex(t: &mut NtSync<u32>, owner: u32, count: u32) -> ObjId {
        t.create(DEV, SyncObject::Mutex { owner, count, ownerdead: false }).unwrap()
    }
    fn event(t: &mut NtSync<u32>, manual: bool, signaled: bool) -> ObjId {
        t.create(DEV, SyncObject::Event { manual, signaled }).unwrap()
    }
    fn queued(r: Result<WaitStart, NtError>) -> WaitId {
        match r.unwrap() {
            WaitStart::Queued(id) => id,
            d => panic!("expected to queue, got {d:?}"),
        }
    }
    fn done(r: Result<WaitStart, NtError>) -> Woken {
        match r.unwrap() {
            WaitStart::Done(w) => w,
            q => panic!("expected immediate success, got {q:?}"),
        }
    }

    #[test]
    fn creation_is_validated() {
        let mut t = NtSync::<u32>::new();
        assert_eq!(t.create(DEV, SyncObject::Semaphore { count: 3, max: 2 }), Err(NtError::Invalid));
        assert_eq!(t.create(DEV, SyncObject::Mutex { owner: 1, count: 0, ownerdead: false }), Err(NtError::Invalid));
        assert_eq!(t.create(DEV, SyncObject::Mutex { owner: 0, count: 2, ownerdead: false }), Err(NtError::Invalid));
        assert_eq!(t.objects(), 0);
        let m = mutex(&mut t, 5, 2);
        assert_eq!(t.read(m), Ok(SyncObject::Mutex { owner: 5, count: 2, ownerdead: false }));
    }

    #[test]
    fn semaphores_count_and_overflow() {
        let mut t = NtSync::<u32>::new();
        let s = sem(&mut t, 1, 2);
        assert_eq!(done(t.wait(1, DEV, &[s], None, 0, false)), Woken { index: 0, ownerdead: false });
        let q = queued(t.wait(2, DEV, &[s], None, 0, false));
        assert_eq!(t.sem_release(s, 2), Ok(0));
        assert_eq!(t.take_woken(), [2]);
        assert_eq!(t.finish(q), Some(Woken { index: 0, ownerdead: false }));
        assert_eq!(t.read(s), Ok(SyncObject::Semaphore { count: 1, max: 2 }), "one count went to the waiter");
        assert_eq!(t.sem_release(s, 2), Err(NtError::Overflow));
        assert_eq!(t.sem_release(s, u32::MAX), Err(NtError::Overflow));
        assert_eq!(t.sem_release(s, 1), Ok(1));
        let e = event(&mut t, true, false);
        assert_eq!(t.sem_release(e, 1), Err(NtError::Invalid), "wrong type");
        assert_eq!(t.waits(), 0);
    }

    #[test]
    fn mutexes_are_recursive_owned_and_abandonable() {
        let mut t = NtSync::<u32>::new();
        let m = mutex(&mut t, 0, 0);
        assert_eq!(t.wait(1, DEV, &[m], None, 0, false), Err(NtError::Invalid), "owner 0 cannot take a mutex");
        done(t.wait(1, DEV, &[m], None, 7, false));
        done(t.wait(1, DEV, &[m], None, 7, false));
        assert_eq!(t.read(m), Ok(SyncObject::Mutex { owner: 7, count: 2, ownerdead: false }));
        let q = queued(t.wait(2, DEV, &[m], None, 8, false));
        assert_eq!(t.mutex_unlock(m, 8), Err(NtError::NotOwner));
        assert_eq!(t.mutex_unlock(m, 0), Err(NtError::Invalid));
        assert_eq!(t.mutex_unlock(m, 7), Ok(2));
        assert!(t.take_woken().is_empty(), "still held once");
        // The owner dies holding it: the waiter gets it, told it was abandoned.
        assert_eq!(t.mutex_kill(m, 8), Err(NtError::NotOwner));
        assert_eq!(t.mutex_kill(m, 7), Ok(()));
        assert_eq!(t.take_woken(), [2]);
        assert_eq!(t.finish(q), Some(Woken { index: 0, ownerdead: true }));
        assert_eq!(t.read(m), Ok(SyncObject::Mutex { owner: 8, count: 1, ownerdead: false }));
        // Abandoned with nobody waiting: the next acquirer learns it.
        assert_eq!(t.abandon_owner(DEV, 8), 1);
        assert_eq!(t.read(m), Ok(SyncObject::Mutex { owner: 0, count: 0, ownerdead: true }));
        assert_eq!(done(t.wait(3, DEV, &[m], None, 9, false)), Woken { index: 0, ownerdead: true });
        assert_eq!(t.mutex_unlock(m, 9), Ok(1));
        assert_eq!(t.read(m), Ok(SyncObject::Mutex { owner: 0, count: 0, ownerdead: false }));
    }

    #[test]
    fn events_manual_auto_and_pulse() {
        let mut t = NtSync::<u32>::new();
        let manual = event(&mut t, true, false);
        let auto = event(&mut t, false, false);
        let a = queued(t.wait(1, DEV, &[manual], None, 0, false));
        let b = queued(t.wait(2, DEV, &[manual], None, 0, false));
        assert_eq!(t.event_set(manual), Ok(false));
        assert_eq!(t.take_woken(), [1, 2], "manual-reset wakes everyone");
        assert!(t.finish(a).is_some() && t.finish(b).is_some());
        assert_eq!(t.read(manual), Ok(SyncObject::Event { manual: true, signaled: true }));
        assert_eq!(t.event_reset(manual), Ok(true));
        let c = queued(t.wait(3, DEV, &[auto], None, 0, false));
        let d = queued(t.wait(4, DEV, &[auto], None, 0, false));
        assert_eq!(t.event_set(auto), Ok(false));
        assert_eq!(t.take_woken(), [3], "auto-reset wakes one");
        assert_eq!(t.read(auto), Ok(SyncObject::Event { manual: false, signaled: false }));
        assert_eq!(t.finish(c).map(|w| w.index), Some(0));
        // Pulse: satisfies who waits now, leaves it unsignaled.
        let e = queued(t.wait(5, DEV, &[manual], None, 0, false));
        assert_eq!(t.event_pulse(manual), Ok(false));
        assert_eq!(t.take_woken(), [5]);
        assert_eq!(t.read(manual), Ok(SyncObject::Event { manual: true, signaled: false }));
        assert_eq!(t.event_pulse(auto), Ok(false));
        assert_eq!(t.take_woken(), [4]);
        assert!(t.finish(d).is_some() && t.finish(e).is_some());
        // Nobody waiting: a pulse is lost.
        t.event_pulse(auto).unwrap();
        assert_eq!(t.read(auto), Ok(SyncObject::Event { manual: false, signaled: false }));
    }

    #[test]
    fn wait_any_takes_the_first_signaled_in_order() {
        let mut t = NtSync::<u32>::new();
        let s0 = sem(&mut t, 0, 5);
        let s1 = sem(&mut t, 1, 5);
        let s2 = sem(&mut t, 1, 5);
        assert_eq!(done(t.wait(1, DEV, &[s0, s1, s2], None, 0, false)).index, 1);
        assert_eq!(t.read(s2), Ok(SyncObject::Semaphore { count: 1, max: 5 }), "only one acquired");
        // Duplicates are fine for wait-any.
        assert_eq!(done(t.wait(1, DEV, &[s0, s2, s2], None, 0, false)).index, 1);
        let q = queued(t.wait(1, DEV, &[s0, s1, s2], None, 0, false));
        t.sem_release(s2, 1).unwrap();
        assert_eq!(t.finish(q).map(|w| w.index), Some(2));
    }

    #[test]
    fn wait_all_is_atomic() {
        let mut t = NtSync::<u32>::new();
        let s = sem(&mut t, 1, 1);
        let m = mutex(&mut t, 0, 0);
        let e = event(&mut t, false, false);
        let all = queued(t.wait(1, DEV, &[s, m, e], None, 9, true));
        // Partially satisfiable: nothing is taken.
        assert_eq!(t.read(s), Ok(SyncObject::Semaphore { count: 1, max: 1 }));
        assert_eq!(t.read(m), Ok(SyncObject::Mutex { owner: 0, count: 0, ownerdead: false }));
        // A wait-any on the semaphore is satisfied meanwhile...
        assert_eq!(done(t.wait(2, DEV, &[s], None, 0, false)).index, 0);
        t.event_set(e).unwrap();
        assert!(t.take_woken().is_empty(), "semaphore now taken: still not all");
        // ...and a queued wait-any competes with the wait-all: all-waiters first.
        t.event_reset(e).unwrap();
        let any = queued(t.wait(3, DEV, &[s], None, 0, false));
        t.event_set(e).unwrap();
        t.sem_release(s, 1).unwrap();
        assert_eq!(t.take_woken(), [1]);
        assert_eq!(t.finish(all), Some(Woken { index: 0, ownerdead: false }));
        assert_eq!(t.read(s), Ok(SyncObject::Semaphore { count: 0, max: 1 }));
        assert_eq!(t.read(m), Ok(SyncObject::Mutex { owner: 9, count: 1, ownerdead: false }));
        assert_eq!(t.read(e), Ok(SyncObject::Event { manual: false, signaled: false }));
        assert_eq!(t.poll(any), None);
        assert_eq!(t.finish(any), None, "timed out");
        // Duplicates, foreign objects and too many objects are refused.
        assert_eq!(t.wait(1, DEV, &[s, s], None, 1, true), Err(NtError::Invalid));
        let other = t.create(2, SyncObject::Event { manual: true, signaled: true }).unwrap();
        assert_eq!(t.wait(1, DEV, &[s, other], None, 1, false), Err(NtError::Invalid));
        assert_eq!(t.wait(1, DEV, &[e; 65], None, 1, false), Err(NtError::Invalid));
        assert_eq!(t.wait(1, DEV, &[999], None, 1, false), Err(NtError::Invalid));
    }

    #[test]
    fn alerts_end_waits_after_the_objects() {
        let mut t = NtSync::<u32>::new();
        let s = sem(&mut t, 0, 1);
        let alert = event(&mut t, false, true);
        // Wait-any: objects first, the alert last (index = count).
        assert_eq!(done(t.wait(1, DEV, &[s], Some(alert), 0, false)).index, 1);
        t.sem_release(s, 1).unwrap();
        t.event_set(alert).unwrap();
        assert_eq!(done(t.wait(1, DEV, &[s], Some(alert), 0, false)).index, 0);
        // Wait-all: the alert ends it without acquiring the objects.
        let held = sem(&mut t, 0, 1);
        let free = sem(&mut t, 1, 1);
        assert_eq!(done(t.wait(2, DEV, &[held, free], Some(alert), 1, true)).index, 2, "alert still set");
        assert_eq!(t.read(free), Ok(SyncObject::Semaphore { count: 1, max: 1 }), "nothing acquired");
        let q = queued(t.wait(3, DEV, &[held, free], Some(alert), 1, true));
        t.event_set(alert).unwrap();
        assert_eq!(t.take_woken(), [3]);
        assert_eq!(t.finish(q).map(|w| w.index), Some(2));
        assert_eq!(t.read(free), Ok(SyncObject::Semaphore { count: 1, max: 1 }));
        assert_eq!(t.read(alert), Ok(SyncObject::Event { manual: false, signaled: false }));
    }

    #[test]
    fn waits_keep_objects_alive_and_release_them() {
        let mut t = NtSync::<u32>::new();
        let s = sem(&mut t, 0, 1);
        let q = queued(t.wait(1, DEV, &[s], None, 0, false));
        assert!(!t.put(s), "the wait still references it");
        assert_eq!(t.objects(), 1);
        assert_eq!(t.finish(q), None);
        assert_eq!((t.objects(), t.waits()), (0, 0));
        let st = t.stats();
        assert_eq!((st.queued, st.abandoned), (1, 1));
    }
}
