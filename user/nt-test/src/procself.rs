//! `nt-test procself` (PUI-49): `/proc/self`, `/proc/self/exe` and
//! `/proc/self/cwd` are symbolic links to `lstat` (as `readdir` lists them)
//! and lead to their targets for everything that follows them. musl's
//! `realpath` (`std::fs::canonicalize`) of `/proc/self/exe` gives the
//! program, and a program started by bare name through `PATH` (as Wine's
//! `wine` is) finds itself the same way.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::R;

type F<T> = Result<T, String>;

pub fn run(args: &[String]) -> R {
    if args.first().map(String::as_str) == Some("child") {
        // Started by bare name: say where /proc/self/exe leads.
        return match fs::canonicalize("/proc/self/exe") {
            Ok(p) => {
                println!("{}", p.display());
                Ok(())
            }
            Err(e) => {
                println!("nt-test: FAIL procself child: realpath(/proc/self/exe): {e}");
                Err(())
            }
        };
    }
    match probe() {
        Ok(exe) => {
            println!(
                "nt-test: procself: lstat /proc/self, /proc/self/exe and /proc/self/cwd are symbolic links, stat follows them; realpath(/proc/self/exe) = {}, realpath(/proc/self/cwd) = the working directory; started by bare name through PATH it finds itself the same way",
                exe.display()
            );
            Ok(())
        }
        Err(e) => {
            println!("nt-test: FAIL procself: {e}");
            Err(())
        }
    }
}

fn is_link(path: &str) -> F<()> {
    let m = fs::symlink_metadata(path).map_err(|e| format!("lstat {path}: {e}"))?;
    if !m.file_type().is_symlink() {
        return Err(format!("lstat {path}: mode {:o}, not S_IFLNK", m.mode()));
    }
    Ok(())
}

fn probe() -> F<PathBuf> {
    for p in ["/proc/self", "/proc/self/exe", "/proc/self/cwd"] {
        is_link(p)?;
    }
    // readlink gives the program; realpath (musl: readlink per component)
    // gives the same, and stat of the link is the program file.
    let exe = fs::read_link("/proc/self/exe").map_err(|e| format!("readlink /proc/self/exe: {e}"))?;
    let real = fs::canonicalize("/proc/self/exe").map_err(|e| format!("realpath(/proc/self/exe): {e}"))?;
    if real != exe {
        return Err(format!("realpath(/proc/self/exe) = {}, readlink = {}", real.display(), exe.display()));
    }
    let (via, direct) = (fs::metadata("/proc/self/exe"), fs::metadata(&exe));
    match (via, direct) {
        (Ok(a), Ok(b)) if a.is_file() && (a.dev(), a.ino()) == (b.dev(), b.ino()) => {}
        (a, b) => return Err(format!("stat /proc/self/exe {a:?} vs stat {} {b:?}", exe.display())),
    }
    if !fs::metadata("/proc/self").map_err(|e| format!("stat /proc/self: {e}"))?.is_dir() {
        return Err("stat /proc/self is no directory".into());
    }
    let cwd = std::env::current_dir().map_err(|e| format!("getcwd: {e}"))?;
    let real_cwd = fs::canonicalize("/proc/self/cwd").map_err(|e| format!("realpath(/proc/self/cwd): {e}"))?;
    if real_cwd != cwd {
        return Err(format!("realpath(/proc/self/cwd) = {}, getcwd = {}", real_cwd.display(), cwd.display()));
    }
    // A bare-name launch through PATH.
    let dir = exe.parent().unwrap_or(Path::new("/"));
    let name = exe.file_name().unwrap_or(OsStr::new("nt-test"));
    let out = Command::new(name)
        .args(["procself", "child"])
        .env_clear()
        .env("PATH", dir)
        .output()
        .map_err(|e| format!("spawn {} by bare name through PATH={}: {e}", name.to_string_lossy(), dir.display()))?;
    let said = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() || said.trim() != exe.to_string_lossy() {
        return Err(format!("bare-name child: {}, said {:?}", out.status, said.trim()));
    }
    Ok(exe)
}
