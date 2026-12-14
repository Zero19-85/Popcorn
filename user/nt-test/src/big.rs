//! `ntbig big` (the `big` feature build, shipped as `/bin/ntbig`): a program
//! far larger than the old 64 MiB load limit runs, paged in on demand.
//!
//! The binary carries a 128 MiB read-only blob (`NT_BIG_BLOB`, written by
//! xtask): periodic per 64 KiB (AetherionFS stores it as a handful of
//! extents) and ending in [`MARK`]. The test reads the blob's last page and
//! samples across it with ordinary loads (Ring-3 faults), writes a page it
//! never touched to a file with `write(2)` (a kernel copy that must fill
//! the page first), checks that its resident set stayed far below the
//! program's size, forks a child that reads other pages again (fork does not
//! copy clean file pages: the child fills them itself), checks that its own
//! binary cannot be opened for writing while it runs (`ETXTBSY`) and runs
//! itself again (`big-stage2`).

use std::fs::{self, OpenOptions};
use std::process::Command;

use crate::{R, sys};

static BLOB: &[u8] = include_bytes!(env!("NT_BIG_BLOB"));

/// The blob's size.
pub const LEN: usize = 128 << 20;
/// Its period (AetherionFS's extent size).
const PERIOD: usize = 64 << 10;
/// Its last bytes.
pub const MARK: &[u8] = b"aetherion ntbig: the last page of a 128 MiB program";

/// The blob's byte at `i` (xtask writes the same function).
fn expected(i: usize) -> u8 {
    if i >= LEN - MARK.len() { MARK[i - (LEN - MARK.len())] } else { ((i % PERIOD) % 251) as u8 ^ 0xa5 }
}

fn blob() -> &'static [u8] {
    // Opaque to the optimizer: the whole blob stays in the binary.
    std::hint::black_box(BLOB)
}

/// `(VmSize, VmRSS)` in KiB from `/proc/self/status`.
fn vm_kib() -> Option<(u64, u64)> {
    let s = fs::read_to_string("/proc/self/status").ok()?;
    let field = |name: &str| -> Option<u64> {
        let line = s.lines().find(|l| l.starts_with(name))?;
        line[name.len()..].trim().trim_end_matches("kB").trim().parse().ok()
    };
    Some((field("VmSize:")?, field("VmRSS:")?))
}

/// Check `n` bytes at `at` against the pattern.
fn same(at: usize, got: &[u8]) -> bool {
    got.iter().enumerate().all(|(k, &b)| b == expected(at + k))
}

pub fn run() -> R {
    let b = blob();
    check!(b.len() == LEN, "blob of {} bytes", b.len());
    let (vsize, rss0) = vm_kib().ok_or_else(|| println!("nt-test: FAIL /proc/self/status"))?;
    check!(vsize > (LEN as u64) >> 10, "VmSize {vsize} kB does not cover the program");
    // Ring-3 loads: the last page (the marker), then one byte every 8 MiB.
    check!(&b[LEN - MARK.len()..] == MARK, "the marker at the end");
    for k in 0..16 {
        let i = k * (8 << 20) + 12_345;
        check!(b[i] == expected(i), "byte {i:#x}: {:#x}", b[i]);
    }
    // A kernel copy from pages never touched: write(2) of 3 pages from the
    // middle of the blob, read back from the file.
    let at = (100 << 20) + 7;
    let slice = &b[at..at + 3 * 4096];
    fs::write("/tmp/ntbig.out", slice).map_err(|e| println!("nt-test: FAIL write: {e}"))?;
    let back = fs::read("/tmp/ntbig.out").map_err(|e| println!("nt-test: FAIL read: {e}"))?;
    check!(back.len() == slice.len() && same(at, &back), "write(2) from unfilled pages");
    fs::remove_file("/tmp/ntbig.out").map_err(|e| println!("nt-test: FAIL unlink: {e}"))?;
    // Resident: a small fraction of the program.
    let (_, rss) = vm_kib().ok_or_else(|| println!("nt-test: FAIL /proc/self/status"))?;
    check!(rss < 24 << 10, "VmRSS {rss} kB for a {} MiB program", LEN >> 20);
    // fork: the child touches pages again (and new ones) and fills them.
    let child = sys::fork().map_err(|e| println!("nt-test: FAIL fork: {e}"))?;
    if child == 0 {
        let b = blob();
        let ok = &b[LEN - MARK.len()..] == MARK
            && (0..16).all(|k| {
                let i = k * (8 << 20) + 54_321;
                b[i] == expected(i)
            });
        sys::exit_now(if ok { 0 } else { 3 });
    }
    let st = sys::wait_pid(child).map_err(|e| println!("nt-test: FAIL wait4: {e}"))?;
    check!(st == 0, "the forked child read its pages: status {st:#x}");
    // Its own binary cannot be written while it runs.
    let me = std::env::current_exe().map_err(|e| println!("nt-test: FAIL current_exe: {e}"))?;
    match OpenOptions::new().write(true).open(&me) {
        Err(e) if e.raw_os_error() == Some(26) => {}
        other => check!(false, "opening {} for writing: {other:?}, not ETXTBSY", me.display()),
    }
    // And it runs again (exec of the same 128 MiB image).
    let st = Command::new(&me).arg("big-stage2").status().map_err(|e| println!("nt-test: FAIL spawn: {e}"))?;
    check!(st.success(), "big-stage2: {st}");
    println!(
        "nt-test: big: {} MiB program, marker + 16 samples read, write(2) from unfilled pages, VmRSS {} -> {} kB (VmSize {} kB), forked child refilled its pages, ETXTBSY, exec'd again",
        LEN >> 20,
        rss0,
        rss,
        vsize
    );
    Ok(())
}

/// The second image: the marker and a few samples.
pub fn stage2() -> R {
    let b = blob();
    check!(&b[LEN - MARK.len()..] == MARK, "stage2: the marker");
    for k in 0..4 {
        let i = k * (32 << 20) + 999;
        check!(b[i] == expected(i), "stage2: byte {i:#x}");
    }
    Ok(())
}
