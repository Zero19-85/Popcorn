//! Sleeping locks for slow paths (disk I/O, device command submission).
//!
//! A [`Mutex`] is held with interrupts **enabled** and its holder may block
//! in the scheduler (waiting for a device, say); contenders sleep in
//! [`sched::block`] instead of spinning with interrupts off. It is built
//! from safe parts only: the protected value lives in an `Option` behind a
//! short IRQ-safe [`SpinLock`], and the guard *takes it out* while the lock
//! is held and puts it back on drop. "Locked" simply means "the value is not
//! in its slot", so no interior mutability (and no `unsafe`) is needed.
//!
//! Rules:
//! * never lock a `Mutex` while holding a [`SpinLock`] (interrupts are off
//!   there, and blocking with interrupts off would stop this CPU's scheduler);
//! * never lock one from interrupt context;
//! * a home context (tid 0, which cannot block) waits by running other work
//!   or halting until an interrupt; the releasing CPU kicks it.
//!
//! The value moves in and out of its slot on every acquisition, so keep `T`
//! small (a handful of words: maps, `Arc`s and `Option`s are fine).
//!
//! The waiter queue holds heap memory only while someone waits: it is
//! freed whenever it empties. Its allocation therefore depends on the
//! lock's state alone, never on whether (or when) the lock was first
//! contended, so a lock that saw contention once does not keep one more
//! heap block than an identical one that did not (the self-tests' zero-leak
//! checks compare heap block counts between runs).

use alloc::collections::VecDeque;
use core::fmt;

use popcorn_frame::smp;
use popcorn_frame::sync::SpinLock;

use crate::sched::{self, Tid};

struct State<T> {
    value: Option<T>,
    /// Who waits: (thread, CPU it waited on; only used for home contexts).
    waiters: VecDeque<(Tid, usize)>,
    acquisitions: u64,
    contended: u64,
}

impl<T> State<T> {
    /// Give the queue's memory back once nobody waits (see the module docs).
    fn trim(&mut self) {
        if self.waiters.is_empty() && self.waiters.capacity() != 0 {
            self.waiters = VecDeque::new();
        }
    }
}

/// A sleeping mutual-exclusion lock (see the module docs).
pub struct Mutex<T> {
    state: SpinLock<State<T>>,
}

/// Counters of one [`Mutex`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MutexStats {
    /// Successful acquisitions.
    pub acquisitions: u64,
    /// Acquisitions that had to wait.
    pub contended: u64,
    /// Contexts waiting right now.
    pub waiting: usize,
    /// Whether it is held right now.
    pub held: bool,
}

impl<T> Mutex<T> {
    /// An unlocked mutex holding `value`.
    pub const fn new(value: T) -> Self {
        Self {
            state: SpinLock::new(State { value: Some(value), waiters: VecDeque::new(), acquisitions: 0, contended: 0 }),
        }
    }

    /// Take the lock, sleeping until it is free.
    pub fn lock(&self) -> MutexGuard<'_, T> {
        let me = (sched::current(), smp::cpu_index());
        let mut waited = false;
        loop {
            {
                let mut s = self.state.lock();
                if let Some(v) = s.value.take() {
                    s.waiters.retain(|w| *w != me);
                    s.trim();
                    s.acquisitions += 1;
                    if waited {
                        s.contended += 1;
                    }
                    return MutexGuard { lock: self, value: Some(v) };
                }
                if !s.waiters.contains(&me) {
                    s.waiters.push_back(me);
                }
            }
            waited = true;
            // A release between the enqueue above and this call is not lost:
            // `sched::wake` on a running thread makes this `block` return at
            // once; a home context is kicked out of its halt.
            sched::block(None);
        }
    }

    /// Take the lock if it is free right now.
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        let mut s = self.state.lock();
        let v = s.value.take()?;
        s.acquisitions += 1;
        Some(MutexGuard { lock: self, value: Some(v) })
    }

    /// Counters.
    pub fn stats(&self) -> MutexStats {
        let s = self.state.lock();
        MutexStats {
            acquisitions: s.acquisitions,
            contended: s.contended,
            waiting: s.waiters.len(),
            held: s.value.is_none(),
        }
    }

    fn release(&self, value: T) {
        let next = {
            let mut s = self.state.lock();
            s.value = Some(value);
            let next = s.waiters.pop_front();
            s.trim();
            next
        };
        match next {
            Some((Tid(0), cpu)) => {
                if cpu != smp::cpu_index() {
                    smp::kick(cpu);
                }
            }
            Some((tid, _)) => sched::wake(tid),
            None => {}
        }
    }
}

impl<T> fmt::Debug for Mutex<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.stats();
        write!(f, "Mutex(held: {}, waiting: {})", st.held, st.waiting)
    }
}

/// Exclusive access to a [`Mutex`]'s value; released on drop.
pub struct MutexGuard<'a, T> {
    lock: &'a Mutex<T>,
    value: Option<T>,
}

impl<T> core::ops::Deref for MutexGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.value.as_ref().expect("present until drop")
    }
}

impl<T> core::ops::DerefMut for MutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.value.as_mut().expect("present until drop")
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    fn drop(&mut self) {
        if let Some(v) = self.value.take() {
            self.lock.release(v);
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for MutexGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncontended_lock_moves_the_value_out_and_back() {
        let m = Mutex::new(alloc::vec![1u32, 2, 3]);
        {
            let mut g = m.try_lock().expect("free");
            g.push(4);
            assert!(m.try_lock().is_none(), "held: a second try fails");
            assert!(m.stats().held);
        }
        assert!(!m.stats().held);
        assert_eq!(*m.try_lock().unwrap(), alloc::vec![1, 2, 3, 4]);
        assert_eq!(m.stats().acquisitions, 2);
        assert_eq!(m.stats().contended, 0);
    }

    #[test]
    fn the_waiter_queue_holds_memory_only_while_someone_waits() {
        let mut s = State { value: Some(()), waiters: VecDeque::new(), acquisitions: 0, contended: 0 };
        s.trim();
        assert_eq!(s.waiters.capacity(), 0, "never contended: nothing allocated");
        s.waiters.push_back((Tid(7), 0));
        s.waiters.push_back((Tid(8), 1));
        assert!(s.waiters.capacity() >= 2);
        s.waiters.pop_front();
        s.trim();
        assert!(s.waiters.capacity() >= 1, "still a waiter: kept");
        s.waiters.pop_front();
        s.trim();
        assert_eq!(s.waiters.capacity(), 0, "empty again: freed, as if never contended");
    }
}
