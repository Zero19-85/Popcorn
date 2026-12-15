//! `/bin/musl-dyn`: the real-musl dynamic loading test.
//!
//! A std program linked against musl's `libc.so` (`DT_NEEDED libc.so`,
//! `PT_INTERP /lib/ld-musl-x86_64.so.1`), so the kernel maps the program and
//! ld-musl, and ld-musl relocates both before `main`. Without arguments it
//! checks, from Ring 3:
//!
//! * where it was loaded (`/proc/self/maps`): the program at the PIE base,
//!   the interpreter at the interpreter base, as the kernel placed them;
//! * thread-local storage set up by ld-musl, in the main thread and eight
//!   others (each starts from the initialiser and counts on its own);
//! * a panic caught by `catch_unwind` (LLVM libunwind finds the unwind
//!   tables through `dl_iterate_phdr`, which ld-musl answers);
//! * file I/O under `/tmp`;
//! * spawning itself (`child`), a dynamic program started by a dynamic one;
//! * **ld-musl run as the program** (`/lib/ld-musl-x86_64.so.1
//!   /bin/musl-dyn child`): the kernel maps only the loader, which opens the
//!   program and maps its segments itself (`mmap` of a file, `PROT_EXEC`
//!   pieces, `MAP_FIXED`), the way it loads every shared library.
//!
//! Prints one `musl-dyn: ...` line per check and exits 0 when all pass.

#![forbid(unsafe_code)]

use std::cell::Cell;
use std::process::{Command, ExitCode};
use std::{env, fs, panic, thread};

/// Where the kernel puts a PIE and its interpreter (`virtue-linux`'s
/// `DYN_BASE` / `INTERP_BASE`).
const DYN_BASE: u64 = 0x5555_5555_0000;
const INTERP_BASE: u64 = 0x7f00_0000_0000;
const LOADER: &str = "/lib/ld-musl-x86_64.so.1";

thread_local! {
    static COUNT: Cell<u64> = const { Cell::new(7) };
    // Initialised lazily on purpose: the other path through TLS set-up.
    #[allow(clippy::missing_const_for_thread_local)]
    static NAME: Cell<u64> = Cell::new(0);
}

type Outcome = Result<String, String>;
/// A named check.
type Test = (&'static str, fn() -> Outcome);

/// Start addresses of the mappings in `/proc/self/maps`.
fn map_starts() -> Result<Vec<u64>, String> {
    let maps = fs::read_to_string("/proc/self/maps").map_err(|e| format!("/proc/self/maps: {e}"))?;
    Ok(maps.lines().filter_map(|l| u64::from_str_radix(l.split('-').next()?, 16).ok()).collect())
}

fn t_loaded() -> Outcome {
    let starts = map_starts()?;
    if !starts.contains(&DYN_BASE) {
        return Err(format!("no mapping at the PIE base {DYN_BASE:#x}: {starts:x?}"));
    }
    if !starts.contains(&INTERP_BASE) {
        return Err(format!("no mapping at the interpreter base {INTERP_BASE:#x}: {starts:x?}"));
    }
    Ok(format!("program at {DYN_BASE:#x}, ld-musl at {INTERP_BASE:#x} ({} mappings)", starts.len()))
}

fn t_tls() -> Outcome {
    COUNT.with(|c| c.set(c.get() + 1000));
    NAME.with(|n| n.set(u64::MAX));
    let threads: Vec<_> = (0..8u64)
        .map(|i| {
            thread::spawn(move || {
                let start = (COUNT.with(Cell::get), NAME.with(Cell::get));
                NAME.with(|n| n.set(i));
                for _ in 0..1000 {
                    COUNT.with(|c| c.set(c.get() + 1));
                    thread::yield_now();
                }
                (start, COUNT.with(Cell::get), NAME.with(Cell::get))
            })
        })
        .collect();
    for (i, t) in threads.into_iter().enumerate() {
        let (start, count, name) = t.join().map_err(|_| format!("thread {i} panicked"))?;
        if start != (7, 0) || count != 1007 || name != i as u64 {
            return Err(format!("thread {i}: started {start:?}, counted to {count}, named {name}"));
        }
    }
    let main = (COUNT.with(Cell::get), NAME.with(Cell::get));
    if main != (1007, u64::MAX) {
        return Err(format!("main thread's TLS changed: {main:?}"));
    }
    Ok("main + 8 threads, each from the initialiser on its own".into())
}

fn t_unwind() -> Outcome {
    let hook = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let r = panic::catch_unwind(|| {
        let v: Vec<u32> = (0..4).collect();
        if v.len() == 4 {
            panic!("unwound through {} frames", v.len());
        }
        v.len()
    });
    panic::set_hook(hook);
    match r {
        Err(e) => match e.downcast_ref::<String>() {
            Some(m) if m == "unwound through 4 frames" => {
                Ok("panic caught by catch_unwind (libunwind via dl_iterate_phdr)".into())
            }
            other => Err(format!("unexpected payload {other:?}")),
        },
        Ok(n) => Err(format!("no panic ({n})")),
    }
}

fn t_files() -> Outcome {
    let path = "/tmp/musl-dyn.txt";
    let text = "written by a dynamically linked program\n".repeat(100);
    fs::write(path, &text).map_err(|e| format!("write {path}: {e}"))?;
    let back = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    fs::remove_file(path).map_err(|e| format!("remove {path}: {e}"))?;
    if back != text {
        return Err("read back different bytes".into());
    }
    Ok(format!("{} bytes written, read back and removed", text.len()))
}

/// Run `cmd`, expect `child: ok CODE INTERP` and exit 0; returns where the
/// child's code was and whether the kernel had mapped an interpreter.
fn run_child(what: &str, cmd: &mut Command) -> Result<(u64, bool), String> {
    let out = cmd.output().map_err(|e| format!("{what}: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let bad =
        || format!("{what}: {:?}, stdout {text:?}, stderr {:?}", out.status, String::from_utf8_lossy(&out.stderr));
    let mut words = text.split_whitespace();
    if !out.status.success() || words.next() != Some("child:") || words.next() != Some("ok") {
        return Err(bad());
    }
    let code = words.next().and_then(|w| u64::from_str_radix(w.trim_start_matches("0x"), 16).ok()).ok_or_else(bad)?;
    let interp = match words.next() {
        Some("interp") => true,
        Some("no-interp") => false,
        _ => return Err(bad()),
    };
    Ok((code, interp))
}

/// A code address inside the image the kernel loaded at the PIE base.
fn in_pie(code: u64) -> bool {
    (DYN_BASE..DYN_BASE + (64 << 20)).contains(&code)
}

fn t_spawn() -> Outcome {
    let (code, interp) = run_child("spawn /bin/musl-dyn child", Command::new("/bin/musl-dyn").arg("child"))?;
    if !in_pie(code) || !interp {
        return Err(format!(
            "the kernel did not load the child at the PIE base with ld-musl: code {code:#x}, interp {interp}"
        ));
    }
    Ok(format!("/bin/musl-dyn child exit 0 (TLS + unwinding; code at {code:#x}, through ld-musl)"))
}

fn t_loader() -> Outcome {
    let (code, interp) = run_child("ld-musl as the program", Command::new(LOADER).args(["/bin/musl-dyn", "child"]))?;
    // The kernel mapped only the loader (at the PIE base, no interpreter);
    // the program's code is wherever ld-musl's own mmap put it.
    if in_pie(code) || interp {
        return Err(format!("not mapped by ld-musl: code {code:#x}, kernel interpreter {interp}"));
    }
    Ok(format!("{LOADER} /bin/musl-dyn child exit 0 (TLS + unwinding; ld-musl mapped the program at {code:#x})"))
}

/// `child`: TLS and a caught panic in a fresh process; report where this
/// code runs and whether the kernel mapped an interpreter (a mapping at the
/// interpreter base).
fn child() -> ExitCode {
    let code = child as fn() -> ExitCode as usize;
    let interp = map_starts().is_ok_and(|s| s.contains(&INTERP_BASE));
    match (t_tls(), t_unwind()) {
        (Ok(_), Ok(_)) => {
            println!("child: ok {code:#x} {}", if interp { "interp" } else { "no-interp" });
            ExitCode::SUCCESS
        }
        (a, b) => {
            println!("child: FAILED {a:?} {b:?}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    if env::args().nth(1).as_deref() == Some("child") {
        return child();
    }
    let tests: &[Test] = &[
        ("loaded", t_loaded),
        ("tls", t_tls),
        ("unwind", t_unwind),
        ("files", t_files),
        ("spawn", t_spawn),
        ("ld-musl", t_loader),
    ];
    let mut failed = 0;
    for (name, t) in tests {
        match t() {
            Ok(detail) => println!("musl-dyn: {name:<7} ok   {detail}"),
            Err(e) => {
                failed += 1;
                println!("musl-dyn: {name:<7} FAILED: {e}");
            }
        }
    }
    if failed == 0 {
        println!("musl-dyn: all {} checks passed", tests.len());
        ExitCode::SUCCESS
    } else {
        println!("musl-dyn: {failed} of {} checks FAILED", tests.len());
        ExitCode::FAILURE
    }
}
