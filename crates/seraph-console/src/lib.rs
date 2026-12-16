//! Lock-free crash ring buffer and log pipe.
//!
//! * [`CrashRing`]: a fixed-size multi-producer byte ring. Writers reserve
//!   space with a single `fetch_add` and never block or retry. Each slot stores
//!   `(sequence << 8) | byte`, so readers can tell committed, not-yet-written
//!   and overwritten bytes apart without any lock. The newest `N` bytes are
//!   always retained for post-mortem inspection.
//! * [`LogPipe`]: a ring plus a *non-blocking* drain token. Whoever holds the
//!   token pushes pending bytes to the output [`Sink`]s; everyone else just
//!   appends and leaves. Nobody ever spins waiting for another CPU, which keeps
//!   logging usable from NMI and panic context.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod kmsg;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Multi-producer, lock-free, overwrite-oldest byte ring of capacity `N`.
#[derive(Debug)]
pub struct CrashRing<const N: usize> {
    head: AtomicU64,
    slots: [AtomicU64; N],
}

impl<const N: usize> Default for CrashRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> CrashRing<N> {
    const CAP: u64 = {
        assert!(N.is_power_of_two(), "CrashRing capacity must be a power of two");
        N as u64
    };

    /// An empty ring.
    pub const fn new() -> Self {
        let _ = Self::CAP;
        Self { head: AtomicU64::new(0), slots: [const { AtomicU64::new(0) }; N] }
    }

    /// Capacity in bytes.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Total bytes ever reserved (the next write position).
    pub fn head(&self) -> u64 {
        self.head.load(Ordering::Acquire)
    }

    fn slot(&self, pos: u64) -> &AtomicU64 {
        // `N` is a power of two, so this mask is the modulo.
        &self.slots[(pos & (Self::CAP - 1)) as usize]
    }

    /// Append bytes. Wait-free: one `fetch_add`, then one store per byte.
    pub fn push(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let len = bytes.len() as u64;
        let start = self.head.fetch_add(len, Ordering::AcqRel);
        // Bytes that would be immediately overwritten by this same write are skipped.
        let skip = len.saturating_sub(Self::CAP);
        for (i, &b) in bytes.iter().enumerate().skip(skip as usize) {
            let pos = start + i as u64;
            self.slot(pos).store(((pos + 1) << 8) | u64::from(b), Ordering::Release);
        }
    }

    /// Consume committed bytes starting at `*cursor`, feeding them to `sink`.
    ///
    /// Stops at the first byte that is reserved but not yet written. Returns
    /// `(consumed, dropped)`, where `dropped` counts bytes that were overwritten
    /// before they could be read.
    pub fn drain(&self, cursor: &mut u64, mut sink: impl FnMut(u8)) -> (u64, u64) {
        let head = self.head();
        let mut dropped = 0;
        if head.saturating_sub(*cursor) > Self::CAP {
            dropped = head - Self::CAP - *cursor;
            *cursor = head - Self::CAP;
        }
        let mut consumed = 0;
        while *cursor < head {
            let v = self.slot(*cursor).load(Ordering::Acquire);
            let seq = v >> 8;
            let want = *cursor + 1;
            if seq == want {
                sink(v as u8);
                consumed += 1;
            } else if seq > want {
                dropped += 1; // lapped by a newer writer
            } else {
                break; // reserved but not yet committed
            }
            *cursor += 1;
        }
        (consumed, dropped)
    }

    /// Visit the retained (newest `<= N`) committed bytes, oldest first,
    /// without consuming anything. Intended for crash dumps.
    pub fn for_each_retained(&self, mut f: impl FnMut(u8)) {
        let head = self.head();
        let mut pos = head.saturating_sub(Self::CAP);
        while pos < head {
            let v = self.slot(pos).load(Ordering::Acquire);
            if v >> 8 == pos + 1 {
                f(v as u8);
            }
            pos += 1;
        }
    }
}

/// Destination for drained log bytes.
pub trait Sink {
    /// Emit one byte.
    fn put(&mut self, byte: u8);
    /// `count` bytes were lost because the ring wrapped.
    fn dropped(&mut self, count: u64) {
        let _ = count;
    }
    /// Called with the drain token held, before every drain (even one that
    /// finds nothing to drain): a sink can redraw what it shows here
    /// without racing another drainer.
    fn refresh(&mut self) {}
}

/// A [`CrashRing`] with a non-blocking drain token.
#[derive(Debug)]
pub struct LogPipe<const N: usize> {
    ring: CrashRing<N>,
    draining: AtomicBool,
    cursor: AtomicU64,
}

impl<const N: usize> Default for LogPipe<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> LogPipe<N> {
    /// An empty pipe.
    pub const fn new() -> Self {
        Self { ring: CrashRing::new(), draining: AtomicBool::new(false), cursor: AtomicU64::new(0) }
    }

    /// The underlying ring (for crash dumps).
    pub fn ring(&self) -> &CrashRing<N> {
        &self.ring
    }

    /// Append bytes and try to flush them.
    pub fn write(&self, bytes: &[u8], sink: &mut impl Sink) {
        self.ring.push(bytes);
        self.pump(sink);
    }

    /// Flush pending bytes if no one else is currently flushing. Never blocks:
    /// if the token is held, the holder will pick our bytes up.
    pub fn pump(&self, sink: &mut impl Sink) {
        loop {
            if self.draining.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
                return;
            }
            sink.refresh();
            let progressed = self.drain_once(sink);
            self.draining.store(false, Ordering::Release);
            // Re-check after releasing: a writer that failed to get the token
            // while we held it relies on us to flush its bytes. Only loop while
            // making progress, so we never spin on a writer still mid-commit
            // (that writer will pump its own bytes when it finishes).
            if !progressed || self.ring.head() == self.cursor.load(Ordering::Relaxed) {
                return;
            }
        }
    }

    /// Flush regardless of who holds the token. For panic/crash paths only: a
    /// CPU that died holding the token must not silence the console.
    pub fn force_pump(&self, sink: &mut impl Sink) {
        self.draining.swap(true, Ordering::AcqRel);
        sink.refresh();
        self.drain_once(sink);
        self.draining.store(false, Ordering::Release);
    }

    fn drain_once(&self, sink: &mut impl Sink) -> bool {
        let mut cursor = self.cursor.load(Ordering::Relaxed);
        let (consumed, dropped) = self.ring.drain(&mut cursor, |b| sink.put(b));
        self.cursor.store(cursor, Ordering::Relaxed);
        if dropped > 0 {
            sink.dropped(dropped);
        }
        consumed > 0 || dropped > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::vec::Vec;

    #[derive(Default)]
    struct VecSink {
        out: Vec<u8>,
        dropped: u64,
    }
    impl Sink for VecSink {
        fn put(&mut self, b: u8) {
            self.out.push(b);
        }
        fn dropped(&mut self, n: u64) {
            self.dropped += n;
        }
    }

    #[test]
    fn refresh_runs_under_the_token_even_with_nothing_to_drain() {
        struct Probe<'a> {
            pipe: &'a LogPipe<64>,
            refreshes: u32,
            out: Vec<u8>,
        }
        impl Sink for Probe<'_> {
            fn put(&mut self, b: u8) {
                self.out.push(b);
            }
            fn refresh(&mut self) {
                assert!(self.pipe.draining.load(Ordering::Relaxed), "refresh without the token");
                assert!(self.out.is_empty() || self.refreshes > 0);
                self.refreshes += 1;
            }
        }
        let pipe = LogPipe::<64>::new();
        let mut probe = Probe { pipe: &pipe, refreshes: 0, out: Vec::new() };
        pipe.pump(&mut probe);
        assert_eq!(probe.refreshes, 1, "an empty pump still refreshes");
        pipe.write(b"abc", &mut probe);
        assert_eq!((probe.refreshes, probe.out.as_slice()), (2, &b"abc"[..]), "refresh comes before the drain");
        // Token held elsewhere: no refresh, no drain (the holder does both).
        pipe.draining.store(true, Ordering::Relaxed);
        pipe.write(b"d", &mut probe);
        assert_eq!(probe.refreshes, 2);
        pipe.force_pump(&mut probe);
        assert_eq!((probe.refreshes, probe.out.as_slice()), (3, &b"abcd"[..]));
    }

    #[test]
    fn roundtrip() {
        let pipe = LogPipe::<64>::new();
        let mut s = VecSink::default();
        pipe.write(b"hello ", &mut s);
        pipe.write(b"world", &mut s);
        assert_eq!(s.out, b"hello world");
        assert_eq!(s.dropped, 0);
    }

    #[test]
    fn overwrite_reports_drops_and_keeps_newest() {
        let ring = CrashRing::<8>::new();
        ring.push(b"0123456789AB");
        let mut cursor = 0;
        let mut out = Vec::new();
        let (consumed, dropped) = ring.drain(&mut cursor, |b| out.push(b));
        assert_eq!((consumed, dropped), (8, 4));
        assert_eq!(out, b"456789AB");

        let mut retained = Vec::new();
        ring.for_each_retained(|b| retained.push(b));
        assert_eq!(retained, b"456789AB");
    }

    #[test]
    fn uncommitted_bytes_stop_the_reader() {
        let ring = CrashRing::<16>::new();
        ring.push(b"ab");
        // Simulate a writer that reserved 2 bytes but has not stored them yet.
        ring.head.fetch_add(2, Ordering::AcqRel);
        let mut cursor = 0;
        let mut out = Vec::new();
        assert_eq!(ring.drain(&mut cursor, |b| out.push(b)), (2, 0));
        assert_eq!(cursor, 2);
        assert_eq!(out, b"ab");
    }

    #[test]
    fn concurrent_writers_lose_nothing_when_ring_is_large_enough() {
        const THREADS: usize = 8;
        const MSGS: usize = 500;
        let pipe = Arc::new(LogPipe::<{ 1 << 16 }>::new());
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let pipe = Arc::clone(&pipe);
                std::thread::spawn(move || {
                    for _ in 0..MSGS {
                        pipe.ring().push(&[b'a' + t as u8; 4]);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let mut s = VecSink::default();
        pipe.pump(&mut s);
        assert_eq!(s.out.len(), THREADS * MSGS * 4);
        assert_eq!(s.dropped, 0);
        // Each 4-byte record is contiguous (reserved with one fetch_add).
        for chunk in s.out.chunks(4) {
            assert!(chunk.iter().all(|&b| b == chunk[0]));
        }
    }
}
