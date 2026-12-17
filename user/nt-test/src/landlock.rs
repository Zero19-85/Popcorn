//! `nt-test landlock`: Landlock ABI 3 and directory-scoped volume
//! capabilities from Ring 3, in a forked child so the test program itself
//! stays unrestricted:
//!
//! * the ABI version, and the refusals (`ENOMSG`, ABI 4 network rules
//!   `E2BIG`, unhandled rights `EINVAL`, a non-ruleset descriptor `EBADFD`);
//! * restricted to `/tmp/ll/in` + `/tmp/ll/other` (read-write) and `/bin`
//!   (read-only): writes inside, `EACCES` outside and on `/bin`, a link out
//!   of the scope leads nowhere, `rename` across scopes `EXDEV`, `stat`
//!   anywhere, `/proc` unaffected;
//! * `PR_AETHERION_CAPS` `LIST` shows the scopes, `SCOPE_PATH` names them;
//! * a program it runs (`landlock-child`) is restricted too (execve keeps
//!   the scopes and needs READ on the program);
//! * a second layer only narrows, `RESTRICT_DIRS` narrows again;
//! * `PR_SET_NO_NEW_PRIVS` first, as every Landlock user does (issue #39):
//!   Linux's argument checks (`EINVAL`), set in the child before its first
//!   `landlock_restrict_self`, read back (and in `/proc/self/status`), never
//!   cleared, kept by the program it runs, never set in the parent.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::symlink;
use std::process::Command;

use crate::R;
use crate::sys;

const ROOT: &str = "/tmp/ll";
const EXDEV: i32 = 18;
const EBADFD: i32 = 77;
const ENOMSG: i32 = 42;
const E2BIG: i32 = 7;
const EINVAL: i32 = 22;
/// `LANDLOCK_ACCESS_FS_*` of ABI 3.
const ALL: u64 = (1 << 15) - 1;
const READ_ONLY: u64 = 1 | (1 << 2) | (1 << 3);
const WRITE_FILE: u64 = 1 << 1;
const SCOPED: u32 = 1 << 8;

fn fail<E: std::fmt::Debug>(what: &str) -> impl Fn(E) {
    move |e| println!("nt-test: FAIL {what}: {e:?}")
}

fn dir(p: &str) -> Result<fs::File, ()> {
    fs::File::open(p).map_err(fail(p))
}

fn denied<T: std::fmt::Debug>(what: &str, r: std::io::Result<T>) -> R {
    match r {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => Ok(()),
        other => {
            println!("nt-test: FAIL {what}: {other:?}, not EACCES");
            Err(())
        }
    }
}

pub fn run() -> R {
    let _ = fs::remove_dir_all(ROOT);
    for d in ["in", "other"] {
        fs::create_dir_all(format!("{ROOT}/{d}")).map_err(fail("mkdir"))?;
    }
    fs::write(format!("{ROOT}/secret"), b"outside").map_err(fail("write secret"))?;
    symlink("..", format!("{ROOT}/in/up")).map_err(fail("symlink"))?;
    check!(sys::landlock_abi() == Ok(3), "ABI {:?}", sys::landlock_abi());
    check!(sys::landlock_ruleset(0, 0, 8).err() == Some(ENOMSG), "an empty ruleset");
    check!(sys::landlock_ruleset(ALL, 1, 16).err() == Some(E2BIG), "network rules (ABI 4)");
    let rs = sys::landlock_ruleset(READ_ONLY, 0, 8).map_err(fail("ruleset"))?;
    let bin = dir("/bin")?;
    check!(sys::landlock_add_rule(&rs, WRITE_FILE, &bin).err() == Some(EINVAL), "an unhandled right");
    check!(sys::landlock_add_rule(&bin, READ_ONLY, &bin).err() == Some(EBADFD), "a directory as the ruleset");
    drop(rs);
    check!(nnp() == Ok(0), "no_new_privs at start: {:?}", nnp());
    for bad in [[0, 0, 0, 0], [2, 0, 0, 0], [1, 1, 0, 0], [1, 0, 1, 0], [1, 0, 0, 1]] {
        check!(sys::no_new_privs_set(bad).err() == Some(EINVAL), "PR_SET_NO_NEW_PRIVS {bad:?}");
    }
    for bad in [[1, 0, 0, 0], [0, 1, 0, 0], [0, 0, 1, 0], [0, 0, 0, 1]] {
        check!(sys::no_new_privs_get(bad).err() == Some(EINVAL), "PR_GET_NO_NEW_PRIVS {bad:?}");
    }
    check!(nnp() == Ok(0), "nothing set by a refused call");
    let pid = sys::fork().map_err(fail("fork"))?;
    if pid == 0 {
        sys::exit_now(if restricted().is_ok() { 0 } else { 1 });
    }
    let status = sys::wait_pid(pid).map_err(fail("wait4"))?;
    check!(status == 0, "the restricted child: status {status:#x}");
    check!(nnp() == Ok(0), "the parent never set no_new_privs");
    check!(status_nnp().as_deref() == Ok("0"), "the parent's /proc/self/status: {:?}", status_nnp());
    // The parent was never restricted.
    check!(fs::read(format!("{ROOT}/secret")).is_ok(), "the parent reads outside");
    check!(fs::read(format!("{ROOT}/in/child")).is_ok_and(|b| b == b"g"), "the grandchild's file");
    fs::remove_dir_all(ROOT).map_err(fail("remove_dir_all"))?;
    println!(
        "nt-test: landlock: ABI 3, refusals (ENOMSG, E2BIG, EINVAL, EBADFD); PR_SET_NO_NEW_PRIVS (EINVAL on bad arguments) set, read back (NoNewPrivs: 1), never cleared and kept across execve before landlock_restrict_self; restricted to two read-write directories + /bin read-only: writes inside, EACCES outside, on /bin and through a link out, rename across scopes EXDEV, stat anywhere, /proc kept; LIST + SCOPE_PATH name 3 scopes; a program it runs is restricted; a second layer and RESTRICT_DIRS only narrow"
    );
    Ok(())
}

/// `PR_GET_NO_NEW_PRIVS`.
fn nnp() -> Result<u64, i32> {
    sys::no_new_privs_get([0; 4])
}

/// The `NoNewPrivs:` value of `/proc/self/status`.
fn status_nnp() -> Result<String, String> {
    let s = fs::read_to_string("/proc/self/status").map_err(|e| format!("{e:?}"))?;
    s.lines()
        .find_map(|l| l.strip_prefix("NoNewPrivs:").map(|v| v.trim().to_string()))
        .ok_or_else(|| String::from("no NoNewPrivs line"))
}

/// The forked child: restricts itself and checks what it may still do.
fn restricted() -> R {
    // What every Landlock user does first (Linux refuses the restriction
    // without it, unless the caller has CAP_SYS_ADMIN).
    check!(nnp() == Ok(0), "the child before: {:?}", nnp());
    sys::no_new_privs_set([1, 0, 0, 0]).map_err(fail("PR_SET_NO_NEW_PRIVS"))?;
    check!(nnp() == Ok(1), "read back: {:?}", nnp());
    check!(sys::no_new_privs_set([0, 0, 0, 0]).err() == Some(EINVAL), "cleared");
    check!(sys::no_new_privs_set([1, 0, 0, 0]) == Ok(0), "set again");
    check!(nnp() == Ok(1), "still set: {:?}", nnp());
    check!(status_nnp().as_deref() == Ok("1"), "/proc/self/status: {:?}", status_nnp());
    let rs = sys::landlock_ruleset(ALL, 0, 8).map_err(fail("ruleset"))?;
    let (inn, other, bin) = (dir(&format!("{ROOT}/in"))?, dir(&format!("{ROOT}/other"))?, dir("/bin")?);
    for (d, a) in [(&inn, ALL), (&other, ALL), (&bin, READ_ONLY)] {
        sys::landlock_add_rule(&rs, a, d).map_err(fail("add_rule"))?;
    }
    sys::landlock_restrict_self(&rs).map_err(fail("restrict_self"))?;
    drop(rs);
    fs::write(format!("{ROOT}/in/a"), b"in").map_err(fail("write inside"))?;
    fs::create_dir(format!("{ROOT}/in/d")).map_err(fail("mkdir inside"))?;
    denied("read outside", fs::read(format!("{ROOT}/secret")))?;
    denied("create outside", fs::write(format!("{ROOT}/new"), b"x"))?;
    denied("write /bin", fs::write("/bin/new", b"x"))?;
    denied("a link out of the scope", fs::read(format!("{ROOT}/in/up/secret")))?;
    let e = fs::rename(format!("{ROOT}/in/a"), format!("{ROOT}/other/a")).err().and_then(|e| e.raw_os_error());
    check!(e == Some(EXDEV), "rename across scopes: {e:?}");
    check!(fs::metadata(format!("{ROOT}/secret")).is_ok_and(|m| m.len() == 7), "stat outside");
    check!(fs::read_to_string("/proc/self/status").is_ok(), "/proc");
    // The scopes, as the process sees them.
    let mut buf = [0u8; 16 * 32];
    let n = sys::caps_list(&mut buf).map_err(fail("LIST"))?;
    let mut names = Vec::new();
    for e in buf[..n.min(32) * 16].chunks(16) {
        let (kind, rights) =
            (u32::from_le_bytes(e[..4].try_into().unwrap()), u32::from_le_bytes(e[4..8].try_into().unwrap()));
        if kind == 1 && rights & SCOPED != 0 {
            let h = u64::from_le_bytes(e[8..].try_into().unwrap());
            names.push((sys::caps_scope_path(h).map_err(fail("SCOPE_PATH"))?, rights & 7));
        }
    }
    names.sort();
    let want = [("/bin", 1), ("/tmp/ll/in", 3), ("/tmp/ll/other", 3)].map(|(p, r)| (String::from(p), r));
    check!(names == want, "scopes {names:?}");
    // A program it runs inherits the restriction.
    let st = Command::new("/bin/nt-test").arg("landlock-child").status().map_err(fail("spawn landlock-child"))?;
    check!(st.success(), "landlock-child: {st:?}");
    // A second layer: /tmp/ll/in read-only, /bin kept read-only.
    let rs = sys::landlock_ruleset(ALL, 0, 8).map_err(fail("ruleset 2"))?;
    sys::landlock_add_rule(&rs, READ_ONLY, &inn).map_err(fail("add_rule 2"))?;
    sys::landlock_add_rule(&rs, ALL, &bin).map_err(fail("add_rule 2"))?;
    sys::landlock_restrict_self(&rs).map_err(fail("restrict_self 2"))?;
    denied("write after the second layer", fs::write(format!("{ROOT}/in/b"), b"x"))?;
    denied("write /bin after the second layer", fs::write("/bin/new", b"x"))?;
    check!(fs::read(format!("{ROOT}/in/a")).is_ok(), "read inside");
    // RESTRICT_DIRS: only /tmp/ll/in, read-only.
    sys::caps_restrict_dirs(&[(&inn, 1)]).map_err(fail("RESTRICT_DIRS"))?;
    denied("/bin after RESTRICT_DIRS", fs::read("/bin/nt-test"))?;
    check!(fs::read(format!("{ROOT}/in/a")).is_ok(), "read inside after RESTRICT_DIRS");
    Ok(())
}

/// Run by the restricted child: it is restricted the same way, and keeps
/// `no_new_privs` across `execve`.
pub fn child() -> R {
    check!(nnp() == Ok(1), "landlock-child: no_new_privs {:?}", nnp());
    check!(status_nnp().as_deref() == Ok("1"), "landlock-child: /proc/self/status {:?}", status_nnp());
    denied("the child reads outside", fs::read(format!("{ROOT}/secret")))?;
    fs::write(format!("{ROOT}/in/child"), b"g").map_err(fail("the child writes inside"))?;
    Ok(())
}
