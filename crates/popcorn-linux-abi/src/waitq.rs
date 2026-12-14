//! Threads waiting on a readiness source, and the source's *edges*.
//!
//! Every object `poll`/`epoll` can watch (pipes, sockets, eventfds,
//! timerfds, terminals, ptys, evdev readers, mesh lanes, bus descriptions)
//! keeps its blocked threads in a [`Waitq`]. A change that can make the
//! object more readable (data, a hang-up) is a *read edge*; one that frees
//! room to write is a *write edge*. Each wake-up names its edge, and the
//! queue counts them: `EPOLLET` reports an entry again only when a counter
//! of a direction it watches has moved since it last reported (as on
//! Linux, every write is a new edge even if the object was readable
//! already, and draining one direction is no edge for the other).

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use crate::linux::Id;

/// Which way a change moved an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Edge {
    /// More to read (data, an end of file, a hang-up, a connection).
    Read,
    /// Room to write.
    Write,
    /// Both (a hang-up or an error seen from either side).
    Both,
    /// Neither: the waiters only re-check (the object is going away).
    None,
}

/// Blocked threads and the edge counters of one readiness source.
#[derive(Debug, Default)]
pub(crate) struct Waitq {
    waiters: BTreeSet<Id>,
    rseq: u64,
    wseq: u64,
}

impl Waitq {
    /// `tid` waits for the next change.
    pub(crate) fn wait(&mut self, tid: Id) {
        self.waiters.insert(tid);
    }

    /// A change: count its edge and hand back the waiters to wake.
    #[must_use = "the waiters must be woken"]
    pub(crate) fn wake(&mut self, edge: Edge) -> Vec<Id> {
        if matches!(edge, Edge::Read | Edge::Both) {
            self.rseq = self.rseq.wrapping_add(1);
        }
        if matches!(edge, Edge::Write | Edge::Both) {
            self.wseq = self.wseq.wrapping_add(1);
        }
        core::mem::take(&mut self.waiters).into_iter().collect()
    }

    /// The waiters of a source that is going away.
    pub(crate) fn into_waiters(self) -> Vec<Id> {
        self.waiters.into_iter().collect()
    }

    /// Read and write edges so far.
    pub(crate) fn seq(&self) -> (u64, u64) {
        (self.rseq, self.wseq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edges_count_per_direction() {
        let mut q = Waitq::default();
        q.wait(3);
        q.wait(4);
        assert_eq!(q.wake(Edge::Read), [3, 4]);
        assert_eq!(q.seq(), (1, 0));
        assert!(q.wake(Edge::Write).is_empty(), "taken by the first wake-up");
        assert_eq!(q.seq(), (1, 1));
        let _ = q.wake(Edge::Both);
        let _ = q.wake(Edge::None);
        assert_eq!(q.seq(), (2, 2));
        q.wait(9);
        assert_eq!(q.into_waiters(), [9]);
    }
}
