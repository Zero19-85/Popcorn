//! `nt-test bigmem` (PUI-43): more than the old 2 GiB of private memory.
//!
//! * 2.5 GiB of anonymous memory (640 Ki pages; the old limit was 512 Ki)
//!   touched page by page, every page checked, `VmRSS` above 2.5 GiB, then
//!   freed (`VmRSS` back down);
//! * `bigmem oom`: a forked child touches memory until none is left: the
//!   kernel's frame reserve refuses its pages and it is killed with SIGKILL
//!   (an OOM kill), while this process and the kernel go on.

use crate::R;
use crate::sys;

const PAGE: usize = 4096;
const BIG: usize = (5 << 30) / 2;
const CHUNK: usize = 64 << 20;

type F<T> = Result<T, String>;

pub fn run(oom: bool) -> R {
    match if oom { exhaust() } else { probe() } {
        Ok(s) => {
            println!("nt-test: bigmem: {s}");
            Ok(())
        }
        Err(e) => {
            println!("nt-test: FAIL bigmem: {e}");
            Err(())
        }
    }
}

/// `VmRSS` in KiB.
fn rss_kib() -> F<u64> {
    let s = std::fs::read_to_string("/proc/self/status").map_err(|e| format!("status: {e}"))?;
    let l = s.lines().find(|l| l.starts_with("VmRSS:")).ok_or("no VmRSS")?;
    l.split_whitespace().nth(1).and_then(|v| v.parse().ok()).ok_or_else(|| format!("VmRSS: {l}"))
}

fn tag(page: usize) -> u8 {
    (page.wrapping_mul(0x9e37_79b9) >> 7) as u8 | 1
}

fn probe() -> F<String> {
    let before = rss_kib()?;
    let mut big: Vec<u8> = Vec::new();
    big.try_reserve_exact(BIG).map_err(|e| format!("reserve 2.5 GiB: {e}"))?;
    big.resize(BIG, 0);
    for p in 0..BIG / PAGE {
        big[p * PAGE + p % PAGE] = tag(p);
    }
    let touched = rss_kib()?;
    let bad = (0..BIG / PAGE).filter(|&p| big[p * PAGE + p % PAGE] != tag(p)).count();
    if bad != 0 {
        return Err(format!("{bad} pages lost their contents"));
    }
    if touched < BIG as u64 >> 10 {
        return Err(format!("VmRSS {touched} KiB after touching 2.5 GiB (from {before} KiB)"));
    }
    drop(big);
    let after = rss_kib()?;
    if after > before + (64 << 10) {
        return Err(format!("VmRSS {after} KiB after freeing (from {before} KiB)"));
    }
    Ok(format!(
        "2.5 GiB of private memory touched and verified (VmRSS {} MiB), freed (VmRSS {} MiB)",
        touched >> 10,
        after >> 10
    ))
}

/// `nt-test bigmem oom`: a forked child touches memory until none is left.
fn exhaust() -> F<String> {
    // An OOM kill, not a kernel in trouble.
    let child = sys::fork().map_err(|e| format!("fork: errno {e}"))?;
    if child == 0 {
        let mut hold: Vec<Vec<u8>> = Vec::new();
        for _ in 0..(64usize << 30) / CHUNK {
            let mut c: Vec<u8> = Vec::new();
            if c.try_reserve_exact(CHUNK).is_err() {
                sys::exit_now(2);
            }
            c.resize(CHUNK, 0);
            for p in (0..CHUNK).step_by(PAGE) {
                c[p] = 1;
            }
            hold.push(c);
        }
        sys::exit_now(1);
    }
    let st = sys::wait_pid(child).map_err(|e| format!("wait4: errno {e}"))?;
    if st & 0x7f != 9 {
        return Err(format!("the exhausting child ended with status {st:#x}, not SIGKILL"));
    }
    Ok("a child exhausting RAM was OOM-killed (SIGKILL)".to_owned())
}
