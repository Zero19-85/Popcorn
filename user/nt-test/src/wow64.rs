//! `nt-test wow64` (PUI-41): what Wine's pure WoW64 needs from the kernel.
//!
//! * `int $0x80` from 64-bit and from 32-bit code (i386 numbers);
//! * `set_thread_area` (entry -1: the slot is written back) and a 32-bit
//!   FS loaded from that TLS slot; `modify_ldt` and a GS loaded from LDT
//!   entry 0; both bases hold while the 32-bit code is preempted again and
//!   again (IRETQ back to compatibility mode);
//! * a far return to 0x23 and back to 0x33;
//! * `ud2` in 32-bit code: SIGILL with `REG_CSGSFS` = 0x23 | 0x2b << 48,
//!   `rt_sigreturn` back into 32-bit code with FS intact;
//! * a compat-mode `SYSCALL` (CSTAR) and `SYSENTER` arrive as signals, never
//!   as system calls;
//! * refusals: code and 16-bit descriptors, TLS slots outside 12..=14;
//! * a forked child (TLS slots and LDT inherited) runs the 32-bit code again;
//! * forged `rt_sigreturn` frames (kernel CS; CS 0x23 with RIP above 4 GiB)
//!   end the process with SIGSEGV.

use crate::R;
use crate::sys::{self, WOW_DATA, Wow64, wow};

const EINVAL: u64 = 22;
const ESRCH: i32 = 3;
const SEG_32BIT: u32 = 1;
const CODE: u32 = 2 << 1;
const USEABLE: u32 = 1 << 6;
const MAGIC_FS: u32 = 0x3436_5754;
const MAGIC_GS: u32 = 0x4c44_5430;
const ITERATIONS: u32 = 1_000_000_000;

type F<T> = Result<T, String>;

fn desc(entry: u32, base: u32, limit: u32, flags: u32) -> [u8; 16] {
    let mut d = [0u8; 16];
    d[0..4].copy_from_slice(&entry.to_le_bytes());
    d[4..8].copy_from_slice(&base.to_le_bytes());
    d[8..12].copy_from_slice(&limit.to_le_bytes());
    d[12..16].copy_from_slice(&flags.to_le_bytes());
    d
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().expect("4 bytes"))
}

pub fn run() -> R {
    match probe() {
        Ok(s) => {
            println!("nt-test: wow64: {s}");
            Ok(())
        }
        Err(e) => {
            println!("nt-test: FAIL wow64: {e}");
            Err(())
        }
    }
}

macro_rules! ensure {
    ($c:expr, $($f:tt)*) => {
        if !$c {
            return Err(format!($($f)*));
        }
    };
}

fn refusals() -> F<()> {
    let int = |e: u64| (e as u32).wrapping_neg() as u64;
    for (what, mut d) in [
        ("a code segment", desc(12, 0x1000, 0xfff, SEG_32BIT | CODE)),
        ("a 16-bit segment", desc(12, 0x1000, 0xfff, 0)),
        ("slot 11", desc(11, 0x1000, 0xfff, SEG_32BIT)),
        ("slot 15", desc(15, 0x1000, 0xfff, SEG_32BIT)),
    ] {
        ensure!(sys::set_thread_area(&mut d) == Err(EINVAL as i32), "set_thread_area accepted {what}");
    }
    for (what, mut d) in [
        ("a code segment", desc(1, 0x1000, 0xfff, SEG_32BIT | CODE)),
        ("a 16-bit segment", desc(1, 0x1000, 0xfff, 0)),
        ("entry 512", desc(512, 0x1000, 0xfff, SEG_32BIT)),
    ] {
        ensure!(sys::modify_ldt(0x11, &mut d) == int(EINVAL), "modify_ldt accepted {what}");
    }
    let mut short = [0u8; 15];
    ensure!(sys::modify_ldt(0x11, &mut short) == int(EINVAL), "modify_ldt took 15 bytes");
    let mut z = [0xffu8; 256];
    ensure!(sys::modify_ldt(2, &mut z) == 128 && z[..128].iter().all(|&b| b == 0), "read_default_ldt");
    Ok(())
}

/// What one run of the 32-bit code left in the data area.
fn results(w: &Wow64, pid: u32, slot: u32) -> F<u32> {
    let g = |o| w.read_u32(o);
    ensure!(g(wow::GETPID) == pid, "32-bit int $0x80 getpid = {}, not {pid}", g(wow::GETPID));
    ensure!(g(wow::SET_TLS_RET) == 0, "32-bit set_thread_area = {:#x}", g(wow::SET_TLS_RET));
    ensure!(g(wow::USER_DESC) == slot, "set_thread_area gave slot {}, not {slot}", g(wow::USER_DESC));
    ensure!(g(wow::FS0) == MAGIC_FS, "fs:[0] = {:#x}", g(wow::FS0));
    ensure!(g(wow::GS0) == MAGIC_GS, "gs:[0] (LDT) = {:#x}", g(wow::GS0));
    ensure!(g(wow::SPIN_OK) == 1, "a base changed while the 32-bit code spun");
    ensure!(g(wow::FS_AFTER_SIGNAL) == MAGIC_FS, "fs after rt_sigreturn = {:#x}", g(wow::FS_AFTER_SIGNAL));
    ensure!(g(wow::AFTER_SYSCALL) == 1 && g(wow::AFTER_SYSENTER) == 1, "did not resume past SYSCALL / SYSENTER");
    ensure!(g(wow::SIGNALS) == 3, "{} signals, not 3", g(wow::SIGNALS));
    ensure!(g(wow::GETPID_AGAIN) == pid, "second getpid = {}", g(wow::GETPID_AGAIN));
    let mut sysenter = 0;
    for i in 0..3u64 {
        let r = wow::RECORDS + 32 * i;
        let (signo, trapno, csgsfs, rip) = (w.read_u64(r), w.read_u64(r + 8), w.read_u64(r + 16), w.read_u64(r + 24));
        ensure!(csgsfs == 0x23 | (0x2b << 48), "signal {i}: REG_CSGSFS {csgsfs:#x}");
        ensure!((sys::WOW_CODE..sys::WOW_CODE + 4096).contains(&rip), "signal {i}: RIP {rip:#x}");
        match i {
            0 | 1 => ensure!(signo == 4 && trapno == 6, "signal {i}: {signo} trap {trapno}, not SIGILL #UD"),
            _ => {
                ensure!(
                    (signo == 4 && trapno == 6) || (signo == 11 && trapno == 13),
                    "SYSENTER: signal {signo} trap {trapno}"
                );
                sysenter = signo as u32;
            }
        }
    }
    Ok(sysenter)
}

fn probe() -> F<String> {
    let pid = std::process::id();
    ensure!(sys::int80_getpid() == i64::from(pid), "64-bit int $0x80 getpid = {}", sys::int80_getpid());
    refusals()?;
    let w = Wow64::new().map_err(|e| format!("map the low pages: errno {e}"))?;
    // TLS: a descriptor the 32-bit code installs itself (entry -1).
    w.write(wow::USER_DESC, &desc(u32::MAX, (WOW_DATA + wow::TLS_MEM) as u32, 0xfff, SEG_32BIT | USEABLE));
    w.write(wow::TLS_MEM, &MAGIC_FS.to_le_bytes());
    // LDT entry 0, set from here.
    let mut d = desc(0, (WOW_DATA + wow::LDT_MEM) as u32, 0xfff, SEG_32BIT);
    ensure!(sys::modify_ldt(0x11, &mut d) == 0, "modify_ldt write");
    let mut ldt = [0u8; 16];
    ensure!(sys::modify_ldt(0, &mut ldt) == 16 && ldt[..8] != [0; 8], "modify_ldt read: {ldt:02x?}");
    w.write(wow::LDT_MEM, &MAGIC_GS.to_le_bytes());
    w.write(wow::ITERATIONS, &ITERATIONS.to_le_bytes());
    w.write(wow::MAGIC_FS, &MAGIC_FS.to_le_bytes());
    w.write(wow::MAGIC_GS, &MAGIC_GS.to_le_bytes());
    w.install_handlers().map_err(|e| format!("sigaction: errno {e}"))?;
    let t = sys::monotonic_ns();
    w.run();
    let ms = (sys::monotonic_ns() - t) / 1_000_000;
    let sysenter = results(&w, pid, 12)?;
    // get_thread_area: the slot as the 32-bit code set it.
    let mut g = desc(12, 0, 0, 0);
    sys::get_thread_area(&mut g).map_err(|e| format!("get_thread_area: errno {e}"))?;
    ensure!(le32(&g[4..]) == (WOW_DATA + wow::TLS_MEM) as u32 && le32(&g[8..]) == 0xfff, "get_thread_area {g:02x?}");
    // Two more slots, then none is free.
    for slot in [13, 14] {
        let mut d = desc(u32::MAX, 0x2000, 0xfff, SEG_32BIT);
        ensure!(sys::set_thread_area(&mut d) == Ok(0) && le32(&d) == slot, "slot {slot}: {d:02x?}");
    }
    let mut d = desc(u32::MAX, 0x2000, 0xfff, SEG_32BIT);
    ensure!(sys::set_thread_area(&mut d) == Err(ESRCH), "a fourth TLS slot");
    // Clear 13 again (an empty descriptor) for the child.
    let mut e = desc(13, 0, 0, (1 << 3) | (1 << 5));
    ensure!(sys::set_thread_area(&mut e) == Ok(0), "clear slot 13");

    // A forked child inherits slots and LDT and runs the 32-bit code again
    // (its set_thread_area takes slot 13).
    let child = sys::fork().map_err(|e| format!("fork: errno {e}"))?;
    if child == 0 {
        w.write(wow::SIGNALS, &0u32.to_le_bytes());
        w.write(wow::SPIN_OK, &0u32.to_le_bytes());
        w.write(wow::USER_DESC, &desc(u32::MAX, (WOW_DATA + wow::TLS_MEM) as u32, 0xfff, SEG_32BIT | USEABLE));
        w.run();
        let code = match results(&w, std::process::id(), 13) {
            Ok(_) => 0,
            Err(e) => {
                println!("nt-test: wow64 child: {e}");
                1
            }
        };
        sys::exit_now(code);
    }
    let st = sys::wait_pid(child).map_err(|e| format!("wait4: errno {e}"))?;
    ensure!(st == 0, "the forked child's 32-bit run: status {st:#x}");

    // Forged frames: the kernel must refuse to resume them.
    for (mode, what) in [(1u8, "kernel CS"), (2, "CS 0x23 above 4 GiB")] {
        let c = sys::fork().map_err(|e| format!("fork: errno {e}"))?;
        if c == 0 {
            let _ = sys::forged_sigreturn(mode);
            sys::exit_now(1);
        }
        let st = sys::wait_pid(c).map_err(|e| format!("wait4: errno {e}"))?;
        ensure!(st & 0x7f == 11, "a forged rt_sigreturn ({what}) left status {st:#x}, not SIGSEGV");
    }
    drop(w);
    Ok(format!(
        "int $0x80 from 64- and 32-bit code, set_thread_area slot 12 -> FS 0x63, LDT entry 0 -> GS 0x07, \
         {ITERATIONS} iterations through preemptions in {ms} ms, ud2 + compat SYSCALL + SYSENTER caught \
         (SIGILL, SIGILL, {}; REG_CSGSFS 0x23/0x2b) and resumed in 32-bit code through rt_sigreturn, \
         refusals EINVAL/ESRCH, a forked child ran it again (slot 13, inherited LDT), forged rt_sigreturn \
         CS 0x08 and 0x23 above 4 GiB killed by SIGSEGV",
        if sysenter == 4 { "SIGILL" } else { "SIGSEGV" }
    ))
}
