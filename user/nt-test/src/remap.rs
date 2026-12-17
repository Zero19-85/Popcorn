//! `nt-test mremap`: `mremap` from Ring 3, as Linux answers it for private
//! anonymous memory:
//!
//! * growing in place where the space after a mapping is free, and
//!   `ENOMEM` (without `MREMAP_MAYMOVE`) once something is there;
//! * `MREMAP_MAYMOVE` past an occupied neighbour: the mapping moves with
//!   its pages (contents kept, the grown tail zero, the old range gone from
//!   `/proc/self/maps`);
//! * shrinking in place;
//! * `MREMAP_FIXED` onto a mapping of ours: replaced (its bytes gone), the
//!   moved pages there, the size taken from it;
//! * refusals: `FIXED` without `MAYMOVE`, `MREMAP_DONTUNMAP`, overlapping
//!   ranges (`EINVAL`), nothing mapped (`EFAULT`);
//! * musl's `realloc` of a large block, which is `mremap(MREMAP_MAYMOVE)`:
//!   a `Vec` grown from 256 KiB to 16 MiB keeps every byte.

use std::sync::atomic::Ordering;

use crate::R;
use crate::sys::{AnonMap, MREMAP_DONTUNMAP, MREMAP_FIXED, MREMAP_MAYMOVE};

const EFAULT: i32 = 14;
const ENOMEM: i32 = 12;
const EINVAL: i32 = 22;
const PAGE: u64 = 4096;

pub fn run() -> R {
    grow_shrink_and_move()?;
    fixed()?;
    refusals()?;
    let grown = realloc()?;
    println!(
        "nt-test: mremap: grown in place, ENOMEM next to a neighbour without MREMAP_MAYMOVE, moved with its pages (contents kept, tail zero, old range unmapped), shrunk in place, MREMAP_FIXED onto a mapping (replaced), refusals (FIXED without MAYMOVE, DONTUNMAP, overlap: EINVAL; unmapped: EFAULT); musl realloc of a Vec {grown}"
    );
    Ok(())
}

/// Word `i` of a mapping's pattern `seed`.
fn word(seed: u64, i: usize) -> u64 {
    (seed << 32) ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

fn fill(m: &AnonMap, seed: u64, words: usize) {
    for (i, w) in m.words().iter().take(words).enumerate() {
        w.store(word(seed, i), Ordering::Relaxed);
    }
}

fn holds(m: &AnonMap, seed: u64, words: usize) -> bool {
    m.words().iter().take(words).enumerate().all(|(i, w)| w.load(Ordering::Relaxed) == word(seed, i))
}

fn zero_from(m: &AnonMap, from: usize) -> bool {
    m.words()[from..].iter().all(|w| w.load(Ordering::Relaxed) == 0)
}

/// Whether `/proc/self/maps` has a mapping containing `addr`.
fn mapped(addr: u64) -> bool {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    maps.lines().any(|l| {
        let range = l.split_whitespace().next().unwrap_or("");
        let Some((a, b)) = range.split_once('-') else { return false };
        let (Ok(a), Ok(b)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) else { return false };
        a <= addr && addr < b
    })
}

/// In place, `ENOMEM`, `MREMAP_MAYMOVE`, shrinking.
fn grow_shrink_and_move() -> R {
    // Eight pages, cut to two: six free pages follow it (nothing else in
    // this single-threaded program maps meanwhile).
    let mut m = AnonMap::new(8 * PAGE).map_err(|e| println!("nt-test: FAIL mmap: {e}"))?;
    check!(m.remap(2 * PAGE, 0).is_ok(), "shrink 8 -> 2 pages");
    fill(&m, 1, 1024);
    let at = m.addr();
    check!(m.remap(4 * PAGE, 0).is_ok() && m.addr() == at, "grow 2 -> 4 pages in place");
    check!(holds(&m, 1, 1024) && zero_from(&m, 1024), "in place: contents kept, tail zero");
    // A neighbour right after it.
    let pin = AnonMap::at(at + 4 * PAGE, PAGE).map_err(|e| println!("nt-test: FAIL pin page: {e}"))?;
    check!(m.remap(6 * PAGE, 0) == Err(ENOMEM), "no room and no MREMAP_MAYMOVE: ENOMEM");
    check!(m.addr() == at && holds(&m, 1, 1024), "a refused grow changes nothing");
    fill(&m, 2, 2048);
    check!(m.remap(6 * PAGE, MREMAP_MAYMOVE).is_ok(), "MREMAP_MAYMOVE past the neighbour");
    check!(m.addr() != at, "it moved");
    check!(holds(&m, 2, 2048) && zero_from(&m, 2048), "moved: every page kept, the new tail zero");
    check!(!mapped(at) && mapped(m.addr()) && mapped(pin.addr()), "the old range is gone, the neighbour stays");
    let moved = m.addr();
    check!(m.remap(3 * PAGE, MREMAP_MAYMOVE).is_ok() && m.addr() == moved, "shrinking stays in place");
    check!(holds(&m, 2, 1536) && !mapped(moved + 3 * PAGE), "shrunk: the tail unmapped");
    Ok(())
}

/// `MREMAP_FIXED` onto a mapping of ours.
fn fixed() -> R {
    let mut m = AnonMap::new(2 * PAGE).map_err(|e| println!("nt-test: FAIL mmap: {e}"))?;
    fill(&m, 3, 1024);
    let target = AnonMap::new(3 * PAGE).map_err(|e| println!("nt-test: FAIL mmap: {e}"))?;
    fill(&target, 4, 1536);
    let (from, to) = (m.addr(), target.addr());
    check!(m.remap_onto(target, MREMAP_MAYMOVE).is_ok(), "MREMAP_FIXED onto a mapping");
    check!(m.addr() == to && m.len() == 3 * PAGE, "where asked, its size");
    check!(holds(&m, 3, 1024) && zero_from(&m, 1024), "moved pages there, the target's bytes gone");
    check!(!mapped(from), "the old range is gone");
    Ok(())
}

fn refusals() -> R {
    let mut m = AnonMap::new(3 * PAGE).map_err(|e| println!("nt-test: FAIL mmap: {e}"))?;
    fill(&m, 5, 1024);
    let at = m.addr();
    let target = AnonMap::new(2 * PAGE).map_err(|e| println!("nt-test: FAIL mmap: {e}"))?;
    check!(m.remap_onto(target, 0) == Err(EINVAL), "MREMAP_FIXED without MREMAP_MAYMOVE: EINVAL");
    check!(m.remap(4 * PAGE, MREMAP_MAYMOVE | MREMAP_DONTUNMAP) == Err(EINVAL), "MREMAP_DONTUNMAP: EINVAL");
    check!(m.remap(4 * PAGE, MREMAP_FIXED) == Err(EINVAL), "the wrapper sends no FIXED without a target");
    check!(m.addr() == at && holds(&m, 5, 1024), "refusals change nothing");
    check!(m.remap_overlapping() == Err(EINVAL), "overlapping ranges: EINVAL");
    check!(crate::sys::mremap_low_page() == Err(EFAULT), "nothing mapped (below mmap_min_addr): EFAULT");
    Ok(())
}

/// musl's `realloc` of a block past its mmap threshold is
/// `mremap(MREMAP_MAYMOVE)`: a `Vec` doubled from 256 KiB to 16 MiB keeps
/// every byte.
fn realloc() -> Result<String, ()> {
    let mut v: Vec<u64> = Vec::with_capacity(32 << 10);
    let mut cap = v.capacity();
    let mut grows = 0;
    while v.capacity() < 2 << 20 {
        let n = v.len();
        v.extend((n..v.capacity()).map(|i| word(6, i)));
        v.reserve_exact(v.capacity());
        if v.capacity() != cap {
            grows += 1;
            cap = v.capacity();
        }
        check!(v.iter().enumerate().all(|(i, &w)| w == word(6, i)), "realloc lost bytes at {} words", v.len());
    }
    Ok(format!("256 KiB -> {} MiB in {grows} reallocs, every byte kept", (v.capacity() * 8) >> 20))
}
