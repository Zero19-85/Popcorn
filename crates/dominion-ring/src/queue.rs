//! Lock-free ring protocols over shared 64-bit atomic words.
//!
//! Layout of one ring (word offsets; one word = 8 bytes):
//!
//! | words            | content                                              |
//! |------------------|------------------------------------------------------|
//! | `0`              | tail: producer index (SPSC) / reservation (MPSC)     |
//! | `1..8`           | padding (the tail owns a whole 64-byte cache line)   |
//! | `8`              | head: consumer index                                 |
//! | `9..16`          | padding                                              |
//! | `16..`           | `capacity` slots                                     |
//!
//! An SPSC slot is `entry_words` words. An MPSC slot is one sequence word
//! followed by `entry_words` words (Vyukov's bounded queue). Indices are
//! free-running `u64`s (wrapping arithmetic); slot = index & (capacity - 1).
//!
//! Memory ordering: entries are written with relaxed stores and published
//! by a release store of the index (or the slot's sequence word); the other
//! side reads the index with acquire before touching the entry. No locks,
//! no copying of payloads beyond the fixed-size descriptor itself.
//!
//! **The peer is untrusted.** The other side may be Ring-3 code writing the
//! same memory. Each side therefore keeps its *own* index privately and only
//! publishes it; it never reads it back. The peer's index is validated on
//! every load (`0 <= distance <= capacity`), and a violation is reported as
//! [`RingError::Corrupt`] instead of being acted on. Everything is atomics,
//! so a misbehaving peer can produce garbage entries or stall progress, but
//! never undefined behaviour.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::RingError;
use crate::entry::{Entry, MAX_ENTRY_WORDS};

/// Words per 64-byte cache line.
pub const LINE_WORDS: usize = 8;
/// Word index of the tail (producer side).
pub const TAIL: usize = 0;
/// Word index of the head (consumer side).
pub const HEAD: usize = LINE_WORDS;
/// Header words before the first slot.
pub const HEADER_WORDS: usize = 2 * LINE_WORDS;

/// Shape of a ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    capacity: u32,
    entry_words: u16,
    multi_producer: bool,
}

impl Geometry {
    /// Largest capacity.
    pub const MAX_CAPACITY: u32 = 1 << 16;

    fn new(capacity: u32, entry_words: usize, multi_producer: bool) -> Result<Self, RingError> {
        if !capacity.is_power_of_two() || !(2..=Self::MAX_CAPACITY).contains(&capacity) {
            return Err(RingError::BadGeometry);
        }
        if entry_words == 0 || entry_words > MAX_ENTRY_WORDS {
            return Err(RingError::BadGeometry);
        }
        Ok(Self { capacity, entry_words: entry_words as u16, multi_producer })
    }

    /// Single-producer ring of `capacity` (a power of two) entries of type `E`.
    pub fn spsc<E: Entry>(capacity: u32) -> Result<Self, RingError> {
        Self::new(capacity, E::WORDS, false)
    }

    /// Multi-producer ring of `capacity` entries of type `E`.
    pub fn mpsc<E: Entry>(capacity: u32) -> Result<Self, RingError> {
        Self::new(capacity, E::WORDS, true)
    }

    /// Entries the ring holds.
    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Words per entry.
    pub fn entry_words(&self) -> usize {
        usize::from(self.entry_words)
    }

    /// Several producers may push concurrently.
    pub fn is_multi_producer(&self) -> bool {
        self.multi_producer
    }

    /// Words per slot (an MPSC slot has a sequence word first).
    pub fn slot_words(&self) -> usize {
        self.entry_words() + usize::from(self.multi_producer)
    }

    /// Total words the ring occupies.
    pub fn words(&self) -> usize {
        HEADER_WORDS + self.capacity as usize * self.slot_words()
    }

    fn mask(&self) -> u64 {
        u64::from(self.capacity) - 1
    }
}

/// A ring laid over shared words. Cheap to copy; holds no state of its own.
#[derive(Clone, Copy, Debug)]
pub struct RingView<'a> {
    words: &'a [AtomicU64],
    geo: Geometry,
}

impl<'a> RingView<'a> {
    /// View the first `geo.words()` words of `words` as a ring.
    pub fn new(words: &'a [AtomicU64], geo: Geometry) -> Result<Self, RingError> {
        let words = words.get(..geo.words()).ok_or(RingError::TooSmall)?;
        Ok(Self { words, geo })
    }

    /// The ring's geometry (held privately, never read from shared memory).
    pub fn geometry(&self) -> Geometry {
        self.geo
    }

    /// Reset to empty (both indices 0; MPSC sequence words primed). Only
    /// while nobody uses the ring.
    pub fn init(&self) {
        self.words[TAIL].store(0, Ordering::Relaxed);
        self.words[HEAD].store(0, Ordering::Relaxed);
        if self.geo.multi_producer {
            for i in 0..u64::from(self.geo.capacity) {
                self.slot(i)[0].store(i, Ordering::Relaxed);
            }
        }
        core::sync::atomic::fence(Ordering::Release);
    }

    /// Reset an SPSC ring to empty at an arbitrary starting index (tests of
    /// index wrap-around).
    pub fn init_at(&self, index: u64) {
        self.words[TAIL].store(index, Ordering::Relaxed);
        self.words[HEAD].store(index, Ordering::Release);
    }

    fn tail(&self) -> &'a AtomicU64 {
        &self.words[TAIL]
    }

    fn head(&self) -> &'a AtomicU64 {
        &self.words[HEAD]
    }

    fn slot(&self, index: u64) -> &'a [AtomicU64] {
        let start = HEADER_WORDS + (index & self.geo.mask()) as usize * self.geo.slot_words();
        &self.words[start..start + self.geo.slot_words()]
    }

    /// Entries currently queued as the indices say (a hint: both sides move).
    pub fn len_hint(&self) -> u64 {
        let t = self.tail().load(Ordering::Acquire);
        let h = self.head().load(Ordering::Acquire);
        t.wrapping_sub(h).min(u64::from(self.geo.capacity))
    }

    fn check<E: Entry>(&self) -> Result<(), RingError> {
        if E::WORDS == self.geo.entry_words() { Ok(()) } else { Err(RingError::WrongEntry) }
    }
}

fn store_entry<E: Entry>(slot: &[AtomicU64], e: &E) {
    let mut buf = [0u64; MAX_ENTRY_WORDS];
    e.encode(&mut buf[..E::WORDS]);
    for (w, v) in slot.iter().zip(&buf[..E::WORDS]) {
        w.store(*v, Ordering::Relaxed);
    }
}

fn load_entry<E: Entry>(slot: &[AtomicU64]) -> E {
    let mut buf = [0u64; MAX_ENTRY_WORDS];
    for (v, w) in buf.iter_mut().zip(slot) {
        *v = w.load(Ordering::Relaxed);
    }
    E::decode(&buf[..E::WORDS])
}

// ---------------------------------------------------------------------------
// Single producer, single consumer
// ---------------------------------------------------------------------------

/// The producing side of an SPSC ring: owns the tail.
#[derive(Debug)]
pub struct Producer {
    tail: u64,
}

impl Producer {
    /// Take over the producer side at the ring's current tail.
    pub fn attach(view: &RingView<'_>) -> Result<Self, RingError> {
        if view.geo.multi_producer {
            return Err(RingError::BadGeometry);
        }
        let tail = view.tail().load(Ordering::Acquire);
        let head = view.head().load(Ordering::Acquire);
        if tail.wrapping_sub(head) > u64::from(view.geo.capacity) {
            return Err(RingError::Corrupt);
        }
        Ok(Self { tail })
    }

    /// Free slots (validated against the consumer's published head).
    pub fn free(&self, view: &RingView<'_>) -> Result<u64, RingError> {
        let head = view.head().load(Ordering::Acquire);
        let used = self.tail.wrapping_sub(head);
        let cap = u64::from(view.geo.capacity);
        if used > cap { Err(RingError::Corrupt) } else { Ok(cap - used) }
    }

    /// Write the next entry in place with `fill` (given the slot's words) and
    /// publish it. [`RingError::Full`] is backpressure: retry later.
    pub fn push_with(&mut self, view: &RingView<'_>, fill: impl FnOnce(&[AtomicU64])) -> Result<(), RingError> {
        if self.free(view)? == 0 {
            return Err(RingError::Full);
        }
        fill(view.slot(self.tail));
        self.tail = self.tail.wrapping_add(1);
        view.tail().store(self.tail, Ordering::Release);
        Ok(())
    }

    /// Push one entry.
    pub fn push<E: Entry>(&mut self, view: &RingView<'_>, e: &E) -> Result<(), RingError> {
        view.check::<E>()?;
        self.push_with(view, |slot| store_entry(slot, e))
    }

    /// The producer's index.
    pub fn index(&self) -> u64 {
        self.tail
    }
}

/// The consuming side of an SPSC ring: owns the head.
#[derive(Debug)]
pub struct Consumer {
    head: u64,
}

impl Consumer {
    /// Take over the consumer side at the ring's current head.
    pub fn attach(view: &RingView<'_>) -> Result<Self, RingError> {
        if view.geo.multi_producer {
            return Err(RingError::BadGeometry);
        }
        let head = view.head().load(Ordering::Acquire);
        let tail = view.tail().load(Ordering::Acquire);
        if tail.wrapping_sub(head) > u64::from(view.geo.capacity) {
            return Err(RingError::Corrupt);
        }
        Ok(Self { head })
    }

    /// Entries ready (validated against the producer's published tail).
    pub fn available(&self, view: &RingView<'_>) -> Result<u64, RingError> {
        let tail = view.tail().load(Ordering::Acquire);
        let ready = tail.wrapping_sub(self.head);
        if ready > u64::from(view.geo.capacity) { Err(RingError::Corrupt) } else { Ok(ready) }
    }

    /// Read the next entry in place with `read` (given the slot's words),
    /// then release the slot. `Ok(None)` when empty.
    pub fn pop_with<R>(
        &mut self,
        view: &RingView<'_>,
        read: impl FnOnce(&[AtomicU64]) -> R,
    ) -> Result<Option<R>, RingError> {
        if self.available(view)? == 0 {
            return Ok(None);
        }
        let r = read(view.slot(self.head));
        self.head = self.head.wrapping_add(1);
        view.head().store(self.head, Ordering::Release);
        Ok(Some(r))
    }

    /// Pop one entry.
    pub fn pop<E: Entry>(&mut self, view: &RingView<'_>) -> Result<Option<E>, RingError> {
        view.check::<E>()?;
        self.pop_with(view, load_entry::<E>)
    }

    /// The consumer's index.
    pub fn index(&self) -> u64 {
        self.head
    }
}

// ---------------------------------------------------------------------------
// Multiple producers, single consumer (Vyukov bounded queue)
// ---------------------------------------------------------------------------

/// CAS attempts before a multi-producer push gives up with `Contended`.
const MAX_PUSH_ATTEMPTS: u32 = 1 << 20;

/// Push from any number of producers concurrently (lock-free: a CAS on the
/// reservation counter claims a slot, the slot's sequence word publishes it).
pub fn mp_push<E: Entry>(view: &RingView<'_>, e: &E) -> Result<(), RingError> {
    view.check::<E>()?;
    if !view.geo.multi_producer {
        return Err(RingError::BadGeometry);
    }
    let cap = u64::from(view.geo.capacity);
    for _ in 0..MAX_PUSH_ATTEMPTS {
        let pos = view.tail().load(Ordering::Relaxed);
        let slot = view.slot(pos);
        let seq = slot[0].load(Ordering::Acquire);
        let dif = seq.wrapping_sub(pos) as i64;
        if dif == 0 {
            if view.tail().compare_exchange_weak(pos, pos.wrapping_add(1), Ordering::Relaxed, Ordering::Relaxed).is_ok()
            {
                store_entry(&slot[1..], e);
                slot[0].store(pos.wrapping_add(1), Ordering::Release);
                return Ok(());
            }
        } else if dif < 0 {
            // The slot still holds the entry from one lap ago, unless the
            // sequence word is garbage.
            return Err(if dif >= -(cap as i64) { RingError::Full } else { RingError::Corrupt });
        }
        // dif > 0: another producer claimed `pos`; reload and retry.
        core::hint::spin_loop();
    }
    Err(RingError::Contended)
}

/// The single consumer of an MPSC ring.
#[derive(Debug)]
pub struct MpConsumer {
    head: u64,
}

impl MpConsumer {
    /// Take over the consumer side at the ring's current head.
    pub fn attach(view: &RingView<'_>) -> Result<Self, RingError> {
        if !view.geo.multi_producer {
            return Err(RingError::BadGeometry);
        }
        Ok(Self { head: view.head().load(Ordering::Acquire) })
    }

    /// Pop the next entry if its producer has published it (entries come
    /// out in reservation order; a producer that reserved a slot but has not
    /// published it yet holds up the ones behind it).
    pub fn pop<E: Entry>(&mut self, view: &RingView<'_>) -> Result<Option<E>, RingError> {
        view.check::<E>()?;
        let slot = view.slot(self.head);
        let seq = slot[0].load(Ordering::Acquire);
        let dif = seq.wrapping_sub(self.head.wrapping_add(1)) as i64;
        if dif < 0 {
            return Ok(None);
        }
        if dif > 0 {
            return Err(RingError::Corrupt);
        }
        let e = load_entry::<E>(&slot[1..]);
        slot[0].store(self.head.wrapping_add(u64::from(view.geo.capacity)), Ordering::Release);
        self.head = self.head.wrapping_add(1);
        view.head().store(self.head, Ordering::Release);
        Ok(Some(e))
    }

    /// The consumer's index.
    pub fn index(&self) -> u64 {
        self.head
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{Cqe, Sqe};
    use crate::zeroed;
    use std::sync::Arc;
    use std::vec::Vec;

    #[test]
    fn geometry_validation_and_layout() {
        assert_eq!(Geometry::spsc::<Sqe>(3), Err(RingError::BadGeometry), "not a power of two");
        assert_eq!(Geometry::spsc::<Sqe>(1), Err(RingError::BadGeometry));
        assert_eq!(Geometry::spsc::<Sqe>(1 << 17), Err(RingError::BadGeometry));
        let g = Geometry::spsc::<Sqe>(32).unwrap();
        assert_eq!((g.entry_words(), g.slot_words(), g.words()), (4, 4, 16 + 128));
        let m = Geometry::mpsc::<Cqe>(8).unwrap();
        assert_eq!((m.slot_words(), m.words()), (3, 16 + 24));
        assert_eq!((TAIL, HEAD, HEADER_WORDS), (0, 8, 16), "indices on separate cache lines");
        let small = zeroed(10);
        assert_eq!(RingView::new(&small, g).unwrap_err(), RingError::TooSmall);
    }

    #[test]
    fn spsc_full_and_empty_backpressure() {
        let mem = zeroed(Geometry::spsc::<Cqe>(4).unwrap().words());
        let v = RingView::new(&mem, Geometry::spsc::<Cqe>(4).unwrap()).unwrap();
        v.init();
        let (mut p, mut c) = (Producer::attach(&v).unwrap(), Consumer::attach(&v).unwrap());
        assert_eq!(c.pop::<Cqe>(&v), Ok(None), "empty");
        for i in 0..4 {
            p.push(&v, &Cqe { user_data: i, result: -(i as i64) }).unwrap();
        }
        assert_eq!(p.push(&v, &Cqe::default()), Err(RingError::Full), "full is backpressure");
        assert_eq!(p.free(&v), Ok(0));
        assert_eq!(c.pop::<Cqe>(&v), Ok(Some(Cqe { user_data: 0, result: 0 })));
        p.push(&v, &Cqe { user_data: 4, result: 4 }).unwrap();
        let rest: Vec<u64> = core::iter::from_fn(|| c.pop::<Cqe>(&v).unwrap()).map(|e| e.user_data).collect();
        assert_eq!(rest, [1, 2, 3, 4]);
        assert_eq!(c.pop::<Sqe>(&v), Err(RingError::WrongEntry));
    }

    #[test]
    fn spsc_wraps_slots_and_the_index_space() {
        let g = Geometry::spsc::<u64>(8).unwrap();
        let mem = zeroed(g.words());
        let v = RingView::new(&mem, g).unwrap();
        v.init_at(u64::MAX - 5); // indices cross u64::MAX during the test
        let (mut p, mut c) = (Producer::attach(&v).unwrap(), Consumer::attach(&v).unwrap());
        let mut next = 0u64;
        for round in 0..50u64 {
            for _ in 0..(round % 8) + 1 {
                p.push(&v, &(round * 100 + next)).unwrap();
                next += 1;
            }
            let mut expect = next - (round % 8) - 1;
            while let Some(x) = c.pop::<u64>(&v).unwrap() {
                assert_eq!(x, round * 100 + expect);
                expect += 1;
            }
        }
        assert!(p.index() < 1000, "tail wrapped past u64::MAX");
        assert_eq!(p.index(), c.index());
    }

    #[test]
    fn corrupt_peer_indices_are_detected() {
        let g = Geometry::spsc::<u64>(4).unwrap();
        let mem = zeroed(g.words());
        let v = RingView::new(&mem, g).unwrap();
        v.init();
        let (mut p, mut c) = (Producer::attach(&v).unwrap(), Consumer::attach(&v).unwrap());
        p.push(&v, &7u64).unwrap();
        // A hostile producer claims 1000 entries are ready.
        mem[TAIL].store(1000, Ordering::Release);
        assert_eq!(c.pop::<u64>(&v), Err(RingError::Corrupt));
        // A hostile consumer claims it consumed entries never produced.
        mem[HEAD].store(50, Ordering::Release);
        assert_eq!(p.push(&v, &1u64), Err(RingError::Corrupt));
        assert_eq!(Producer::attach(&v).unwrap_err(), RingError::Corrupt);
    }

    #[test]
    fn in_place_payload_access() {
        let g = Geometry::spsc::<Sqe>(2).unwrap();
        let mem = zeroed(g.words());
        let v = RingView::new(&mem, g).unwrap();
        v.init();
        let (mut p, mut c) = (Producer::attach(&v).unwrap(), Consumer::attach(&v).unwrap());
        p.push_with(&v, |slot| slot.iter().enumerate().for_each(|(i, w)| w.store(i as u64 * 3, Ordering::Relaxed)))
            .unwrap();
        let sum = c.pop_with(&v, |slot| slot.iter().map(|w| w.load(Ordering::Relaxed)).sum::<u64>()).unwrap();
        assert_eq!(sum, Some(3 + 6 + 9));
    }

    #[test]
    fn mpsc_many_threads_preserve_per_producer_order() {
        const PRODUCERS: u64 = 4;
        const EACH: u64 = 20_000;
        let g = Geometry::mpsc::<Cqe>(64).unwrap();
        let mem: Arc<Box<[AtomicU64]>> = Arc::new(zeroed(g.words()));
        RingView::new(&mem, g).unwrap().init();
        let threads: Vec<_> = (0..PRODUCERS)
            .map(|p| {
                let mem = mem.clone();
                std::thread::spawn(move || {
                    let v = RingView::new(&mem, g).unwrap();
                    let mut full = 0u64;
                    for i in 0..EACH {
                        loop {
                            match mp_push(&v, &Cqe { user_data: p, result: i as i64 }) {
                                Ok(()) => break,
                                Err(RingError::Full) => {
                                    full += 1;
                                    std::thread::yield_now();
                                }
                                Err(e) => panic!("{e:?}"),
                            }
                        }
                    }
                    full
                })
            })
            .collect();
        let v = RingView::new(&mem, g).unwrap();
        let mut c = MpConsumer::attach(&v).unwrap();
        let mut next = [0i64; PRODUCERS as usize];
        let mut got = 0;
        while got < PRODUCERS * EACH {
            match c.pop::<Cqe>(&v).unwrap() {
                Some(e) => {
                    assert_eq!(e.result, next[e.user_data as usize], "producer {} reordered", e.user_data);
                    next[e.user_data as usize] += 1;
                    got += 1;
                }
                None => std::thread::yield_now(),
            }
        }
        let _backpressure: u64 = threads.into_iter().map(|t| t.join().unwrap()).sum();
        assert!(next.iter().all(|&n| n == EACH as i64));
        assert_eq!(c.pop::<Cqe>(&v), Ok(None));
    }

    #[test]
    fn mpsc_full_and_corrupt_sequence() {
        let g = Geometry::mpsc::<u64>(2).unwrap();
        let mem = zeroed(g.words());
        let v = RingView::new(&mem, g).unwrap();
        v.init();
        mp_push(&v, &1u64).unwrap();
        mp_push(&v, &2u64).unwrap();
        assert_eq!(mp_push(&v, &3u64), Err(RingError::Full));
        let mut c = MpConsumer::attach(&v).unwrap();
        assert_eq!(c.pop::<u64>(&v), Ok(Some(1)));
        mp_push(&v, &3u64).unwrap();
        // A hostile producer scribbles a sequence word far ahead.
        mem[HEADER_WORDS + 2].store(999, Ordering::Release);
        assert_eq!(c.pop::<u64>(&v), Err(RingError::Corrupt));
        assert_eq!(Producer::attach(&v).unwrap_err(), RingError::BadGeometry, "SPSC side refused on MPSC ring");
    }
}
