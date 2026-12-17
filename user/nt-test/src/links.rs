//! `nt-test links`: AetherionFS symbolic links from Ring 3, as `ln -s`,
//! an installer and musl use them (std's `symlink`, `read_link`,
//! `symlink_metadata`):
//!
//! * a versioned install linked from a `bin` directory (the layout the
//!   `claude` installer makes), read and run through the link, then the
//!   link moved to a new version with `rename` over it;
//! * `..` after a directory link resolves physically, `getcwd` after a
//!   `chdir` through one is canonical;
//! * a dangling link stats as a link, a loop answers `ELOOP`, `O_NOFOLLOW`
//!   on a link `ELOOP`, `readlink` of a file `EINVAL`;
//! * `/lib/libc.musl-x86_64.so.1` is a link to musl's loader, and the
//!   loader runs `/bin/musl-dyn` through it;
//! * hard links: std's `hard_link` (`linkat`) and a raw `link` give a file
//!   more names (one inode, `st_nlink` counted, written through one name
//!   and read through another, kept until the last name goes),
//!   `AT_SYMLINK_FOLLOW` links a link's target and its absence the link,
//!   `AT_EMPTY_PATH` links an open file, a program runs through its second
//!   name; `EEXIST`, `EPERM` for a directory, `EXDEV` from `/proc`.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, symlink};
use std::process::Command;

use crate::R;
use crate::sys;

const ELOOP: i32 = 40;
const EINVAL: i32 = 22;
const EPERM: i32 = 1;
const EXDEV: i32 = 18;
const AT_SYMLINK_FOLLOW: u64 = 0x400;
const AT_EMPTY_PATH: u64 = 0x1000;
const O_NOFOLLOW: i32 = 0o400000;
const ROOT: &str = "/tmp/links";

fn fail<E: std::fmt::Debug>(what: &str) -> impl Fn(E) {
    move |e| println!("nt-test: FAIL {what}: {e:?}")
}

pub fn run() -> R {
    let _ = fs::remove_dir_all(ROOT);
    install()?;
    walks()?;
    refusals()?;
    hard()?;
    musl()?;
    fs::remove_dir_all(ROOT).map_err(fail("remove_dir_all"))?;
    println!(
        "nt-test: links: ln -s + readlink, a versioned install run through its link and moved by rename, `..` after a link physical, dangling link lstat, ELOOP (loop, O_NOFOLLOW), readlink EINVAL, /lib/libc.musl-x86_64.so.1 -> ld-musl-x86_64.so.1 runs /bin/musl-dyn; hard links: hard_link + link + linkat (AT_SYMLINK_FOLLOW, AT_EMPTY_PATH) one inode with st_nlink 5, kept until the last name, a program run through its second name, EEXIST, EPERM (directory), EXDEV (/proc)"
    );
    Ok(())
}

/// The child run through a link: its `/proc/self/exe` is the link's
/// target, `want`.
pub fn child(want: &str) -> R {
    let exe = fs::read_link("/proc/self/exe").map_err(fail("readlink /proc/self/exe"))?;
    check!(exe.to_str() == Some(want), "exe {exe:?}, not {want}");
    Ok(())
}

fn install() -> R {
    for v in ["1.0", "2.0"] {
        let d = format!("{ROOT}/versions/{v}");
        fs::create_dir_all(&d).map_err(fail("mkdir -p"))?;
        fs::copy("/bin/nt-test", format!("{d}/nt")).map_err(fail("copy /bin/nt-test"))?;
    }
    fs::create_dir_all(format!("{ROOT}/bin")).map_err(fail("mkdir bin"))?;
    let link = format!("{ROOT}/bin/nt");
    symlink("../versions/1.0/nt", &link).map_err(fail("symlink"))?;
    let t = fs::read_link(&link).map_err(fail("read_link"))?;
    check!(t.to_str() == Some("../versions/1.0/nt"), "target {t:?}");
    let lm = fs::symlink_metadata(&link).map_err(fail("lstat"))?;
    check!(lm.file_type().is_symlink() && lm.len() == 18, "lstat {:?} {}", lm.file_type(), lm.len());
    let m = fs::metadata(&link).map_err(fail("stat"))?;
    check!(m.is_file() && m.len() == fs::metadata("/bin/nt-test").map_err(fail("stat"))?.len(), "stat follows");
    let st = Command::new("/tmp/links/bin/nt")
        .args(["links-child", "/tmp/links/versions/1.0/nt"])
        .status()
        .map_err(fail("spawn through link"))?;
    check!(st.success(), "run through the link: {st:?}");
    // An update: a new link renamed over the old one (atomically).
    symlink("../versions/2.0/nt", format!("{ROOT}/bin/.nt.new")).map_err(fail("symlink new"))?;
    fs::rename(format!("{ROOT}/bin/.nt.new"), &link).map_err(fail("rename over"))?;
    let t = fs::read_link(&link).map_err(fail("read_link"))?;
    check!(t.to_str() == Some("../versions/2.0/nt"), "moved to {t:?}");
    let kinds: Vec<_> = fs::read_dir(format!("{ROOT}/bin"))
        .map_err(fail("read_dir"))?
        .map(|e| e.map(|e| (e.file_name(), e.file_type().map(|t| t.is_symlink()).unwrap_or(false))))
        .collect::<Result<_, _>>()
        .map_err(fail("dirent"))?;
    check!(kinds.len() == 1 && kinds[0].1, "DT_LNK: {kinds:?}");
    // A link to /bin/nt-test itself: run, exe = the target.
    symlink("/bin/nt-test", format!("{ROOT}/bin/abs")).map_err(fail("symlink abs"))?;
    let st =
        Command::new("/tmp/links/bin/abs").args(["links-child", "/bin/nt-test"]).status().map_err(fail("spawn abs"))?;
    check!(st.success(), "child through an absolute link: {st:?}");
    Ok(())
}

fn walks() -> R {
    symlink("versions/2.0", format!("{ROOT}/cur")).map_err(fail("dir link"))?;
    fs::write(format!("{ROOT}/versions/marker"), b"v").map_err(fail("marker"))?;
    let m = fs::read(format!("{ROOT}/cur/../marker")).map_err(fail("cur/../marker"))?;
    check!(m == b"v", "physical ..: {m:?}");
    check!(fs::metadata(format!("{ROOT}/marker")).is_err(), "not lexical");
    let before = std::env::current_dir().map_err(fail("getcwd"))?;
    std::env::set_current_dir(format!("{ROOT}/cur")).map_err(fail("chdir"))?;
    let cwd = std::env::current_dir().map_err(fail("getcwd"))?;
    std::env::set_current_dir(before).map_err(fail("chdir back"))?;
    check!(cwd.to_str() == Some("/tmp/links/versions/2.0"), "cwd {cwd:?}");
    Ok(())
}

fn refusals() -> R {
    let dangling = format!("{ROOT}/dangling");
    symlink("/tmp/links/nowhere", &dangling).map_err(fail("dangling"))?;
    check!(fs::symlink_metadata(&dangling).is_ok_and(|m| m.file_type().is_symlink()), "dangling lstat");
    check!(fs::metadata(&dangling).is_err_and(|e| e.kind() == ErrorKind::NotFound), "dangling stat");
    symlink("loop-b", format!("{ROOT}/loop-a")).map_err(fail("loop a"))?;
    symlink("loop-a", format!("{ROOT}/loop-b")).map_err(fail("loop b"))?;
    let e = fs::File::open(format!("{ROOT}/loop-a")).err().and_then(|e| e.raw_os_error());
    check!(e == Some(ELOOP), "loop: {e:?}");
    let e = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(format!("{ROOT}/bin/nt"))
        .err()
        .and_then(|e| e.raw_os_error());
    check!(e == Some(ELOOP), "O_NOFOLLOW: {e:?}");
    let e = fs::read_link(format!("{ROOT}/versions/marker")).err().and_then(|e| e.raw_os_error());
    check!(e == Some(EINVAL), "readlink of a file: {e:?}");
    check!(symlink("x", format!("{ROOT}/cur")).is_err_and(|e| e.kind() == ErrorKind::AlreadyExists), "EEXIST");
    // unlink removes the link, never its target.
    fs::remove_file(format!("{ROOT}/cur")).map_err(fail("unlink link"))?;
    check!(fs::metadata(format!("{ROOT}/versions/2.0")).is_ok_and(|m| m.is_dir()), "target kept");
    Ok(())
}

fn hard() -> R {
    let d = format!("{ROOT}/h");
    fs::create_dir_all(&d).map_err(fail("mkdir h"))?;
    let (a, b, c) = (format!("{d}/a"), format!("{d}/b"), format!("{d}/c"));
    fs::write(&a, b"one file").map_err(fail("write a"))?;
    fs::hard_link(&a, &b).map_err(fail("hard_link"))?;
    sys::link(&cstr(&a), &cstr(&c)).map_err(fail("link(2)"))?;
    let (ma, mc) = (fs::metadata(&a).map_err(fail("stat a"))?, fs::metadata(&c).map_err(fail("stat c"))?);
    check!(ma.ino() == mc.ino() && ma.nlink() == 3, "one inode: {} {} nlink {}", ma.ino(), mc.ino(), ma.nlink());
    fs::write(&c, b"ONE FILE").map_err(fail("write c"))?;
    check!(fs::read(&b).map_err(fail("read b"))? == b"ONE FILE", "written through c, read through b");
    // A link's target with AT_SYMLINK_FOLLOW, the link itself without.
    symlink("b", format!("{d}/sl")).map_err(fail("symlink"))?;
    sys::linkat(
        None::<&fs::File>,
        &cstr(&format!("{d}/sl")),
        None::<&fs::File>,
        &cstr(&format!("{d}/t")),
        AT_SYMLINK_FOLLOW,
    )
    .map_err(fail("linkat follow"))?;
    check!(fs::symlink_metadata(format!("{d}/t")).is_ok_and(|m| m.ino() == ma.ino()), "followed to the target");
    sys::linkat(None::<&fs::File>, &cstr(&format!("{d}/sl")), None::<&fs::File>, &cstr(&format!("{d}/sl2")), 0)
        .map_err(fail("linkat"))?;
    let l = fs::symlink_metadata(format!("{d}/sl2")).map_err(fail("lstat sl2"))?;
    check!(l.file_type().is_symlink() && l.nlink() == 2, "the link itself: {:?} {}", l.file_type(), l.nlink());
    // AT_EMPTY_PATH: the file a descriptor is open on.
    let f = fs::File::open(&b).map_err(fail("open b"))?;
    sys::linkat(Some(&f), c"", None::<&fs::File>, &cstr(&format!("{d}/e")), AT_EMPTY_PATH)
        .map_err(fail("linkat AT_EMPTY_PATH"))?;
    let n = fs::metadata(format!("{d}/e")).map_err(fail("stat e"))?.nlink();
    check!(n == 5, "five names: {n}");
    // Names go one by one; the file stays until the last.
    for name in [&a, &c, &format!("{d}/t")] {
        fs::remove_file(name).map_err(fail("unlink a name"))?;
    }
    let m = f.metadata().map_err(fail("fstat"))?;
    check!(m.nlink() == 2 && fs::read(&b).map_err(fail("read b"))? == b"ONE FILE", "two names left: {}", m.nlink());
    // A program run through its second name: exe is that name.
    let nt = format!("{d}/nt-hard");
    fs::hard_link(format!("{ROOT}/versions/2.0/nt"), &nt).map_err(fail("hard_link program"))?;
    let st = Command::new(&nt).args(["links-child", nt.as_str()]).status().map_err(fail("spawn hard link"))?;
    check!(st.success(), "run through a hard link: {st:?}");
    // Refusals.
    let e = fs::hard_link(&b, format!("{d}/e")).err().map(|e| e.kind());
    check!(e == Some(ErrorKind::AlreadyExists), "EEXIST: {e:?}");
    let e = fs::hard_link(&d, format!("{ROOT}/h2")).err().and_then(|e| e.raw_os_error());
    check!(e == Some(EPERM), "a directory: {e:?}");
    let e = fs::hard_link("/proc/self/status", format!("{d}/st")).err().and_then(|e| e.raw_os_error());
    check!(e == Some(EXDEV), "/proc: {e:?}");
    Ok(())
}

fn cstr(s: &str) -> std::ffi::CString {
    std::ffi::CString::new(s).expect("no NUL")
}

fn musl() -> R {
    let alias = "/lib/libc.musl-x86_64.so.1";
    let t = fs::read_link(alias).map_err(fail("read_link libc.musl"))?;
    check!(t.to_str() == Some("ld-musl-x86_64.so.1"), "alias -> {t:?}");
    let a = fs::metadata(alias).map_err(fail("stat alias"))?;
    let l = fs::metadata("/lib/ld-musl-x86_64.so.1").map_err(fail("stat loader"))?;
    check!(a.ino() == l.ino(), "one file: {} vs {}", a.ino(), l.ino());
    let st = Command::new(alias).args(["/bin/musl-dyn", "child"]).status().map_err(fail("spawn the loader"))?;
    check!(st.success(), "ld-musl through its link: {st:?}");
    Ok(())
}
