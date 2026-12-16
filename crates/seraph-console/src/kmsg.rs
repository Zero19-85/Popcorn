//! The kernel's record log (`/dev/kmsg`, `syslog`): console output cut into
//! lines, each kept as a record with a sequence number, a timestamp and a
//! level, the oldest dropped first.
//!
//! * **One writer at a time.** The console's drain-token holder feeds bytes
//!   in ([`RecordLog::put`]); a writer that finds another one busy (a panic
//!   force-drain racing a normal drain) drops its byte and counts it.
//!   Nobody waits.
//! * **Lock-free readers.** Every word is an atomic. A reader copies a
//!   record, then checks that it was not overwritten meanwhile (the oldest
//!   sequence number moved past it): seqlock-style, with no lock and no
//!   torn record ever handed out.
//! * **Text only.** ANSI escape sequences (the console's colours) and
//!   carriage returns are left out; a line longer than [`LINE_MAX`] bytes is
//!   cut there and goes on as the next record.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};

/// The longest record text.
pub const LINE_MAX: usize = 1000;
const LINE_WORDS: usize = LINE_MAX.div_ceil(8);
/// Header words of a record: sequence number, timestamp, length | level.
const HDR: u64 = 3;

/// What [`RecordLog::read`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    /// Record `seq`: its level, timestamp (microseconds) and text length
    /// (the text is in the caller's buffer, cut to its size).
    Record { seq: u64, level: u8, usec: u64, len: usize },
    /// The record was dropped; the oldest kept one is `first`.
    Gone { first: u64 },
    /// No such record yet.
    End,
}

/// Escape-sequence state of the line being assembled.
const ESC_NONE: u64 = 0;
const ESC_SEEN: u64 = 1;
const ESC_CSI: u64 = 2;

/// A record log of `W` words of text and headers, `K` records at most.
#[derive(Debug)]
pub struct RecordLog<const W: usize, const K: usize> {
    words: [AtomicU64; W],
    /// `pos[seq % K]`: where record `seq` starts (a free-running word index).
    pos: [AtomicU64; K],
    /// Free-running word index of the next record.
    head: AtomicU64,
    /// The oldest record kept.
    first: AtomicU64,
    /// The next record's sequence number.
    next: AtomicU64,
    /// The line being assembled (bytes packed in words).
    line: [AtomicU64; LINE_WORDS],
    line_len: AtomicU64,
    line_usec: AtomicU64,
    line_level: AtomicU64,
    esc: AtomicU64,
    writer: AtomicBool,
    dropped: AtomicU64,
}

impl<const W: usize, const K: usize> Default for RecordLog<W, K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const W: usize, const K: usize> RecordLog<W, K> {
    const ASSERT: () = assert!(W as u64 >= HDR + LINE_WORDS as u64 && K >= 1);

    pub const fn new() -> Self {
        let () = Self::ASSERT;
        Self {
            words: [const { AtomicU64::new(0) }; W],
            pos: [const { AtomicU64::new(0) }; K],
            head: AtomicU64::new(0),
            first: AtomicU64::new(0),
            next: AtomicU64::new(0),
            line: [const { AtomicU64::new(0) }; LINE_WORDS],
            line_len: AtomicU64::new(0),
            line_usec: AtomicU64::new(0),
            line_level: AtomicU64::new(0),
            esc: AtomicU64::new(ESC_NONE),
            writer: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
        }
    }

    /// Text and header bytes the log holds at most.
    pub const fn capacity(&self) -> usize {
        W * 8
    }

    /// `(oldest kept, next)` sequence numbers.
    pub fn bounds(&self) -> (u64, u64) {
        let next = self.next.load(Ordering::Acquire);
        (self.first.load(Ordering::Acquire).min(next), next)
    }

    /// Bytes dropped because another writer was busy.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Feed one console byte. A line's timestamp and level are taken when
    /// its first byte arrives (`now_us`, `level`).
    pub fn put(&self, byte: u8, level: u8, now_us: impl FnOnce() -> u64) {
        if self.writer.swap(true, Ordering::Acquire) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.put_locked(byte, level, now_us);
        self.writer.store(false, Ordering::Release);
    }

    fn put_locked(&self, byte: u8, level: u8, now_us: impl FnOnce() -> u64) {
        // Escape sequences: ESC [ parameters final-byte, or ESC + one byte.
        match self.esc.load(Ordering::Relaxed) {
            ESC_SEEN => {
                self.esc.store(if byte == b'[' { ESC_CSI } else { ESC_NONE }, Ordering::Relaxed);
                return;
            }
            ESC_CSI => {
                if (0x40..=0x7e).contains(&byte) {
                    self.esc.store(ESC_NONE, Ordering::Relaxed);
                }
                return;
            }
            _ => {}
        }
        match byte {
            0x1b => {
                self.esc.store(ESC_SEEN, Ordering::Relaxed);
                return;
            }
            b'\r' => return,
            _ => {}
        }
        let len = self.line_len.load(Ordering::Relaxed) as usize;
        if len == 0 {
            // A line (an empty one too) is stamped by its first byte.
            self.line_usec.store(now_us(), Ordering::Relaxed);
            self.line_level.store(u64::from(level), Ordering::Relaxed);
        }
        if byte == b'\n' {
            self.commit();
            return;
        }
        let w = &self.line[len / 8];
        let mut b = w.load(Ordering::Relaxed).to_le_bytes();
        b[len % 8] = byte;
        w.store(u64::from_le_bytes(b), Ordering::Relaxed);
        self.line_len.store(len as u64 + 1, Ordering::Relaxed);
        if len + 1 == LINE_MAX {
            self.commit();
        }
    }

    /// The assembled line becomes a record (an empty line too).
    fn commit(&self) {
        let len = self.line_len.load(Ordering::Relaxed);
        let usec = self.line_usec.load(Ordering::Relaxed);
        let level = self.line_level.load(Ordering::Relaxed) & 7;
        let size = HDR + len.div_ceil(8);
        let (head, next) = (self.head.load(Ordering::Relaxed), self.next.load(Ordering::Relaxed));
        // Make room: drop the oldest records first.
        let mut first = self.first.load(Ordering::Relaxed);
        while first < next
            && (next - first >= K as u64
                || head + size - self.pos[(first % K as u64) as usize].load(Ordering::Relaxed) > W as u64)
        {
            first += 1;
        }
        // Readers that see any word written below also see the new oldest
        // record (the release fence orders this store before those writes).
        self.first.store(first, Ordering::Relaxed);
        fence(Ordering::Release);
        let at = |i: u64| &self.words[((head + i) % W as u64) as usize];
        at(0).store(next, Ordering::Relaxed);
        at(1).store(usec, Ordering::Relaxed);
        at(2).store(len | (level << 16), Ordering::Relaxed);
        for i in 0..len.div_ceil(8) {
            at(HDR + i).store(self.line[i as usize].load(Ordering::Relaxed), Ordering::Relaxed);
        }
        self.pos[(next % K as u64) as usize].store(head, Ordering::Relaxed);
        self.head.store(head + size, Ordering::Relaxed);
        self.line_len.store(0, Ordering::Relaxed);
        for w in &self.line {
            w.store(0, Ordering::Relaxed);
        }
        self.next.store(next + 1, Ordering::Release);
    }

    /// Copy record `seq` into `text` (cut to its length).
    pub fn read(&self, seq: u64, text: &mut [u8]) -> Read {
        let next = self.next.load(Ordering::Acquire);
        let first = self.first.load(Ordering::Acquire);
        if seq < first {
            return Read::Gone { first: first.min(next) };
        }
        if seq >= next {
            return Read::End;
        }
        let p = self.pos[(seq % K as u64) as usize].load(Ordering::Relaxed);
        let at = |i: u64| self.words[((p + i) % W as u64) as usize].load(Ordering::Relaxed);
        let (s, usec, meta) = (at(0), at(1), at(2));
        let len = ((meta & 0xffff) as usize).min(LINE_MAX);
        let level = ((meta >> 16) & 7) as u8;
        let n = len.min(text.len());
        for (i, chunk) in text[..n].chunks_mut(8).enumerate() {
            let b = at(HDR + i as u64).to_le_bytes();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        // Still there? (Every word read above was written before `first`
        // moved past `seq`, or the check below fails.)
        fence(Ordering::Acquire);
        let first = self.first.load(Ordering::Relaxed);
        if s != seq || first > seq {
            return Read::Gone { first: first.min(self.next.load(Ordering::Acquire)) };
        }
        Read::Record { seq, level, usec, len }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed<const W: usize, const K: usize>(log: &RecordLog<W, K>, s: &str, t: u64) {
        for &b in s.as_bytes() {
            log.put(b, 6, || t);
        }
    }

    fn text<const W: usize, const K: usize>(log: &RecordLog<W, K>, seq: u64) -> Result<(String, u64), Read> {
        let mut b = [0u8; LINE_MAX];
        match log.read(seq, &mut b) {
            Read::Record { len, usec, .. } => Ok((String::from_utf8_lossy(&b[..len]).into_owned(), usec)),
            r => Err(r),
        }
    }

    #[test]
    fn lines_become_records_in_order() {
        let log: RecordLog<1024, 64> = RecordLog::new();
        assert_eq!(log.bounds(), (0, 0));
        assert_eq!(log.read(0, &mut [0; 8]), Read::End);
        feed(&log, "\x1b[92mAetherion\x1b[0m boot\r\nsecond", 5);
        assert_eq!(log.bounds(), (0, 1), "an unfinished line is no record yet");
        feed(&log, " line\n\n", 9);
        assert_eq!(log.bounds(), (0, 3));
        assert_eq!(text(&log, 0), Ok(("Aetherion boot".into(), 5)));
        assert_eq!(text(&log, 1), Ok(("second line".into(), 5)), "stamped by its first byte");
        assert_eq!(text(&log, 2), Ok((String::new(), 9)), "an empty line is stamped too");
        assert_eq!(log.read(3, &mut [0; 8]), Read::End);
        // A short buffer gets the start of the text, and the whole length.
        let mut b = [0u8; 4];
        assert!(matches!(log.read(1, &mut b), Read::Record { len: 11, .. }));
        assert_eq!(&b, b"seco");
    }

    #[test]
    fn the_oldest_records_go_first() {
        let log: RecordLog<160, 8> = RecordLog::new();
        for i in 0..40 {
            feed(&log, &format!("record number {i:03}\n"), i);
        }
        let (first, next) = log.bounds();
        assert_eq!(next, 40);
        assert!(first > 0 && next - first <= 8, "{first}..{next}");
        assert_eq!(log.read(0, &mut [0; 8]), Read::Gone { first });
        for s in first..next {
            assert_eq!(text(&log, s).unwrap().0, format!("record number {s:03}"));
        }
        // At most K records, even short ones.
        for _ in 0..20 {
            feed(&log, "x\n", 0);
        }
        let (first, next) = log.bounds();
        assert_eq!(next - first, 8);
        // ... and at most W words, even with room for more records.
        let wide: RecordLog<160, 64> = RecordLog::new();
        for i in 0..10 {
            feed(&wide, &format!("{}\n", "w".repeat(400 + i)), 0);
        }
        let (first, next) = wide.bounds();
        assert_eq!((next, next - first), (10, 2), "two 53-word records fit in 160 words");
        assert_eq!(text(&wide, 9).unwrap().0.len(), 409);
    }

    #[test]
    fn long_lines_are_cut_and_a_busy_writer_drops() {
        let log: RecordLog<1024, 16> = RecordLog::new();
        let long = "y".repeat(LINE_MAX + 5);
        feed(&log, &long, 1);
        feed(&log, "\n", 1);
        assert_eq!(log.bounds(), (0, 2));
        assert_eq!(text(&log, 0).unwrap().0.len(), LINE_MAX);
        assert_eq!(text(&log, 1).unwrap().0, "yyyyy");
        log.writer.store(true, Ordering::Relaxed);
        log.put(b'z', 6, || 0);
        assert_eq!(log.dropped(), 1);
        log.writer.store(false, Ordering::Relaxed);
    }

    #[test]
    fn readers_never_see_a_torn_record() {
        use std::sync::Arc;
        let log: Arc<RecordLog<256, 32>> = Arc::new(RecordLog::new());
        let w = Arc::clone(&log);
        let writer = std::thread::spawn(move || {
            for i in 0..20_000u64 {
                feed(&*w, &format!("{i}:{}\n", "ab".repeat((i % 40) as usize)), i);
            }
        });
        let mut seen = 0;
        while !writer.is_finished() || seen < 10 {
            let (first, next) = log.bounds();
            for s in first..next {
                if let Ok((t, usec)) = text(&*log, s) {
                    let (n, rest) = t.split_once(':').expect("whole record");
                    let n: u64 = n.parse().unwrap();
                    assert_eq!((n, usec), (s, s));
                    assert_eq!(rest, "ab".repeat((n % 40) as usize));
                    seen += 1;
                }
            }
        }
        writer.join().unwrap();
        assert!(seen > 0);
    }
}
