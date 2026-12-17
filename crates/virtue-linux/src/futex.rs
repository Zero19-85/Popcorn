//! Futex wait queues.
//!
//! One FIFO queue of `(thread, bitset)` waiters per key ([`key`]). A
//! private futex (`FUTEX_PRIVATE_FLAG`), and any futex in private memory, is
//! keyed by `(address space, address)`. A shared futex in shared memory (a
//! `MAP_SHARED` mapping of a memfd, a file cache or anonymous shared memory,
//! a DRM buffer) is keyed by the memory itself, `(SHARED | memory id, offset
//! in it)`, as Linux keys it by the page: every process mapping that memory,
//! at whatever address, meets on the same queue. Memory ids are never reused
//! (the frame's `SharedMemory` counter), and address-space ids never have
//! the [`SHARED`] bit, so the two kinds of key never meet.
//!
//! **No residue once nobody waits.** `BTreeMap` keeps its root node
//! allocated after its last entry is removed, so a table that once held a
//! queue would keep a heap block (a leaf of 1 KiB here) for good, and the
//! first contended futex of a test run would show up as a leak between
//! runs (the snap self-test's third run left one more heap block than the
//! second whenever the subject's threads first met in a futex there). The
//! table is therefore replaced by a fresh, unallocated map whenever its
//! last queue goes, and every path that removes a waiter goes through it.
//! (Safe Rust cannot observe a map's allocation, so the host tests check the
//! queue semantics; the snap self-test's run-to-run heap count is the check
//! that nothing stays.)

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::linux::Id;
use crate::mm::{Mm, UserSpace};

/// A futex queue's key.
pub(crate) type Key = (u64, u64);

/// The first half of a key naming shared memory, not an address space.
pub(crate) const SHARED: u64 = 1 << 63;

/// The key of the futex word at `addr` of address space `space` (`mm`):
/// the shared memory's when the word lies in one and the futex is not
/// private, else the address space's.
pub(crate) fn key<S: UserSpace>(mm: &Mm<S>, space: u64, addr: u64, private: bool) -> Key {
    match mm.shared_word(addr) {
        Some((memory, off)) if !private => (SHARED | memory, off),
        _ => (space, addr),
    }
}

/// Whether `key` names shared memory.
pub(crate) fn is_shared(key: Key) -> bool {
    key.0 & SHARED != 0
}

/// Every futex wait queue.
#[derive(Debug, Default)]
pub(crate) struct FutexTable {
    queues: BTreeMap<Key, VecDeque<(Id, u32)>>,
}

impl FutexTable {
    /// Nobody waits.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.queues.is_empty()
    }

    /// Queues (keys with a waiter).
    pub(crate) fn queues(&self) -> usize {
        self.queues.len()
    }

    /// Waiters queued on `key`, in order.
    #[cfg(test)]
    pub(crate) fn waiters(&self, key: Key) -> Vec<Id> {
        self.queues.get(&key).map_or_else(Vec::new, |q| q.iter().map(|w| w.0).collect())
    }

    /// Queue `tid` on `key` with `bitset`.
    pub(crate) fn enqueue(&mut self, key: Key, tid: Id, bitset: u32) {
        self.queues.entry(key).or_default().push_back((tid, bitset));
    }

    /// Take up to `n` waiters of `key` whose bitset meets `mask`, in order.
    pub(crate) fn wake(&mut self, key: Key, n: u64, mask: u32) -> Vec<Id> {
        let mut woken = Vec::new();
        if let Some(q) = self.queues.get_mut(&key) {
            let mut i = 0;
            while i < q.len() && (woken.len() as u64) < n {
                if q[i].1 & mask != 0 {
                    woken.push(q.remove(i).expect("in range").0);
                } else {
                    i += 1;
                }
            }
            self.drop_if_empty(key);
        }
        woken
    }

    /// Move up to `limit` waiters of `from` (the first ones) to the end of
    /// `to`'s queue; returns them.
    pub(crate) fn requeue(&mut self, from: Key, to: Key, limit: u64) -> Vec<Id> {
        if from == to {
            return Vec::new();
        }
        let mut moved: Vec<(Id, u32)> = Vec::new();
        if let Some(q) = self.queues.get_mut(&from) {
            while (moved.len() as u64) < limit {
                let Some(w) = q.pop_front() else { break };
                moved.push(w);
            }
            self.drop_if_empty(from);
        }
        let ids = moved.iter().map(|w| w.0).collect();
        if !moved.is_empty() {
            self.queues.entry(to).or_default().extend(moved);
        }
        ids
    }

    /// `tid` leaves `key`'s queue (a timeout, a signal, an exit).
    pub(crate) fn leave(&mut self, key: Key, tid: Id) {
        if let Some(q) = self.queues.get_mut(&key) {
            q.retain(|w| w.0 != tid);
            self.drop_if_empty(key);
        }
    }

    /// Forget every queue of address space `mm` (its threads are gone).
    pub(crate) fn forget_space(&mut self, mm: u64) {
        self.queues.retain(|k, _| k.0 != mm);
        self.tidy();
    }

    fn drop_if_empty(&mut self, key: Key) {
        if self.queues.get(&key).is_some_and(VecDeque::is_empty) {
            self.queues.remove(&key);
        }
        self.tidy();
    }

    /// An empty map gives its root node back (see the module docs).
    fn tidy(&mut self) {
        if self.queues.is_empty() {
            self.queues = BTreeMap::new();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queues_wake_in_order_by_bitset_and_leave_nothing_behind() {
        let mut t = FutexTable::default();
        t.enqueue((1, 8), 10, 0b01);
        t.enqueue((1, 8), 11, 0b10);
        t.enqueue((1, 8), 12, u32::MAX);
        assert_eq!(t.wake((1, 8), 5, 0b10), [11, 12]);
        assert_eq!(t.waiters((1, 8)), [10]);
        assert_eq!(t.wake((2, 8), 5, u32::MAX), Vec::<Id>::new(), "another space's word");
        assert_eq!(t.wake((1, 8), 1, u32::MAX), [10]);
        assert!(t.is_empty(), "the last wake-up emptied the table");
    }

    #[test]
    fn leaving_requeueing_and_forgetting_release_the_table() {
        let mut t = FutexTable::default();
        t.enqueue((1, 8), 10, u32::MAX);
        t.enqueue((1, 8), 11, u32::MAX);
        t.enqueue((1, 8), 12, u32::MAX);
        assert_eq!(t.requeue((1, 8), (1, 16), 2), [10, 11]);
        assert_eq!(t.requeue((1, 16), (1, 16), 2), Vec::<Id>::new(), "a queue onto itself");
        assert_eq!((t.waiters((1, 8)), t.waiters((1, 16))), (alloc::vec![12], alloc::vec![10, 11]));
        t.leave((1, 8), 12);
        t.leave((1, 8), 12);
        t.leave((1, 16), 10);
        assert_eq!(t.waiters((1, 16)), [11]);
        t.leave((1, 16), 11);
        assert!(t.is_empty(), "an exit or a timeout emptied it");
        t.enqueue((1, 8), 10, u32::MAX);
        t.enqueue((2, 8), 20, u32::MAX);
        t.forget_space(1);
        assert_eq!(t.waiters((2, 8)), [20]);
        t.forget_space(2);
        assert!(t.is_empty(), "the last space gone");
    }
}
