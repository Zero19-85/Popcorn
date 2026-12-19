//! `/proc/self`, `/proc/<pid>/exe` and `/proc/<pid>/cwd` are symbolic links
//! (PUI-49): `lstat` says so, as `readdir` and `readlink` do, and every
//! path walk that follows them (`stat`, `open`, `chdir`, a component in the
//! middle) reaches their targets. musl's `realpath` asks `readlink` of
//! every component: anything else under `/proc` answers `EINVAL`.

use super::*;

const S_IFMT: u32 = 0o170000;
const S_IFLNK: u32 = 0o120000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const DT_LNK: u8 = 10;

impl World {
    /// (`st_mode` type bits, `st_ino`) by `stat` or `lstat`.
    fn proc_kind_ino(&mut self, pid: Id, path: &str, follow: bool) -> Result<(u32, u64), i64> {
        let (p, st) = (self.cstr(pid, path), self.scratch(pid, 4096));
        match self.call(pid, if follow { nr::STAT } else { nr::LSTAT }, &[p, st]) {
            0 => {
                let b = self.peek(pid, st, 32);
                Ok((g32(&b, 24) & S_IFMT, g64(&b, 8)))
            }
            e => Err(e),
        }
    }

    fn proc_readlink(&mut self, pid: Id, path: &str) -> Result<String, i64> {
        let (p, buf) = (self.cstr(pid, path), self.scratch(pid, 4096));
        match self.call(pid, nr::READLINK, &[p, buf, 4096]) {
            n if n >= 0 => Ok(String::from_utf8(self.peek(pid, buf, n as usize)).unwrap()),
            e => Err(e),
        }
    }

    fn proc_dir_kinds(&mut self, pid: Id, path: &str) -> Vec<(String, u8)> {
        let fd = self.open(pid, path, 0o200000) as u64;
        let buf = self.scratch(pid, 8192);
        let n = self.call(pid, nr::GETDENTS64, &[fd, buf, 8192]);
        assert!(n > 0, "getdents {path}: {n}");
        let raw = self.peek(pid, buf, n as usize);
        assert_eq!(self.call(pid, nr::CLOSE, &[fd]), 0);
        dirents(&raw)
    }
}

#[test]
fn proc_self_exe_and_cwd_are_links_that_walks_follow() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let me = pid.to_string();
    let prog = w.proc_kind_ino(pid, "/bin/prog", true).unwrap();
    assert_eq!(prog.0, S_IFREG);
    let etc = w.proc_kind_ino(pid, "/etc", true).unwrap();
    let etc_path = w.cstr(pid, "/etc");
    assert_eq!(w.call(pid, nr::CHDIR, &[etc_path]), 0);
    // lstat: links. stat: their targets.
    for (path, target) in [
        ("/proc/self", None),
        ("/proc/self/exe", Some(prog)),
        ("/proc/self/cwd", Some(etc)),
        (&*format!("/proc/{me}/exe"), Some(prog)),
    ] {
        assert_eq!(w.proc_kind_ino(pid, path, false).unwrap().0, S_IFLNK, "lstat {path}");
        let followed = w.proc_kind_ino(pid, path, true).unwrap();
        match target {
            Some(t) => assert_eq!(followed, t, "stat {path}"),
            None => assert_eq!(followed.0, S_IFDIR, "stat {path}"),
        }
    }
    // readdir agrees.
    let top = w.proc_dir_kinds(pid, "/proc");
    assert!(top.contains(&("self".into(), DT_LNK)), "{top:?}");
    let mine = w.proc_dir_kinds(pid, "/proc/self");
    for name in ["exe", "cwd"] {
        assert!(mine.contains(&(name.into(), DT_LNK)), "{name}: {mine:?}");
    }
    // readlink, component by component as musl's realpath asks it.
    assert_eq!(w.proc_readlink(pid, "/proc"), Err(-EINVAL), "/proc is no link");
    assert_eq!(w.proc_readlink(pid, "/proc/self").unwrap(), me);
    assert_eq!(w.proc_readlink(pid, &format!("/proc/{me}")), Err(-EINVAL));
    assert_eq!(w.proc_readlink(pid, "/proc/self/exe").unwrap(), "/bin/prog");
    assert_eq!(w.proc_readlink(pid, "/proc/self/cwd").unwrap(), "/etc");
    assert_eq!(w.proc_readlink(pid, "/proc/self/status"), Err(-EINVAL));
    assert_eq!(w.proc_readlink(pid, "/proc/self/fd"), Err(-EINVAL));
    assert_eq!(w.proc_readlink(pid, "/proc/no-such"), Err(-ENOENT));
    assert_eq!(w.proc_readlink(pid, "/proc/self/no-such"), Err(-ENOENT));
    // Walks through them: open the program, a file under the cwd, chdir.
    assert_eq!(w.slurp(pid, "/proc/self/exe"), w.slurp(pid, "/bin/prog"));
    assert_eq!(w.slurp(pid, "/proc/self/cwd/motd"), b"hello aetherion\n");
    assert_eq!(
        w.proc_kind_ino(pid, "/proc/self/cwd/motd", false).unwrap().0,
        S_IFREG,
        "a link in the middle is followed"
    );
    let link = w.cstr(pid, "/proc/self/cwd");
    assert_eq!(w.call(pid, nr::CHDIR, &[link]), 0);
    let buf = w.scratch(pid, 4096);
    let n = w.call(pid, nr::GETCWD, &[buf, 64]);
    assert_eq!(w.peek(pid, buf, n as usize - 1), b"/etc", "the real directory, not the link");
    // Another process's links point at its own files.
    let other = w.start("/bin/prog", &["other"], rw());
    assert_eq!(w.proc_readlink(pid, &format!("/proc/{other}/cwd")).unwrap(), "/");
    assert_eq!(w.proc_kind_ino(pid, &format!("/proc/{other}/cwd"), true).unwrap().0, S_IFDIR);
    for p in [pid, other] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}
