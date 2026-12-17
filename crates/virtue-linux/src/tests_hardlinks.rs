//! Hard links on AetherionFS: `link` (86) and `linkat` (265) with
//! `AT_SYMLINK_FOLLOW` and `AT_EMPTY_PATH`, `st_nlink`, removing names,
//! refusals, and what readers may not do.

use super::*;

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_DIRECTORY: u64 = 0o200000;
const AT_FDCWD: u64 = (-100i64) as u64;
const AT_SYMLINK_FOLLOW: u64 = 0x400;
const AT_EMPTY_PATH: u64 = 0x1000;
const S_IFMT: u32 = 0o170000;
const S_IFLNK: u32 = 0o120000;

impl World {
    pub(super) fn hl_link(&mut self, pid: Id, from: &str, to: &str) -> i64 {
        let (a, b) = (self.cstr(pid, from), self.cstr(pid, to));
        self.call(pid, nr::LINK, &[a, b])
    }

    fn hl_linkat(&mut self, pid: Id, olddir: u64, from: &str, newdir: u64, to: &str, flags: u64) -> i64 {
        let (a, b) = (self.cstr(pid, from), self.cstr(pid, to));
        self.call(pid, nr::LINKAT, &[olddir, a, newdir, b, flags])
    }

    /// `(st_ino, st_nlink, st_mode)` by `stat` (`follow`) or `lstat`.
    pub(super) fn hl_stat(&mut self, pid: Id, path: &str, follow: bool) -> Result<(u64, u64, u32), i64> {
        let p = self.cstr(pid, path);
        let buf = self.scratch(pid, 4096);
        match self.call(pid, if follow { nr::STAT } else { nr::LSTAT }, &[p, buf]) {
            0 => {
                let b = self.peek(pid, buf, 144);
                Ok((g64(&b, 8), g64(&b, 16), g32(&b, 24)))
            }
            e => Err(e),
        }
    }

    fn hl_put(&mut self, pid: Id, path: &str, data: &[u8]) {
        let fd = self.open(pid, path, O_CREAT | O_WRONLY | O_TRUNC);
        assert!(fd >= 0, "create {path}: {fd}");
        assert_eq!(self.write_str(pid, fd, data), data.len() as i64);
        assert_eq!(self.call(pid, nr::CLOSE, &[fd as u64]), 0);
    }

    fn hl_unlink(&mut self, pid: Id, path: &str) -> i64 {
        let p = self.cstr(pid, path);
        self.call(pid, nr::UNLINK, &[p])
    }
}

#[test]
fn link_and_linkat_give_a_file_more_names() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    w.hl_put(pid, "/tmp/a", b"one object");
    let (ino, n, _) = w.hl_stat(pid, "/tmp/a", true).unwrap();
    assert_eq!(n, 1);
    assert_eq!(w.hl_link(pid, "/tmp/a", "/tmp/b"), 0);
    assert_eq!(w.hl_stat(pid, "/tmp/b", true).unwrap().0, ino, "the same inode");
    assert_eq!(w.hl_stat(pid, "/tmp/a", true).unwrap().1, 2, "st_nlink");
    assert_eq!(w.slurp(pid, "/tmp/b"), b"one object");
    // A write through one name is read through the other.
    let fd = w.open(pid, "/tmp/b", O_RDWR);
    assert_eq!(w.write_str(pid, fd, b"ONE"), 3);
    // fstat of an open description counts the names too.
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::FSTAT, &[fd as u64, buf]), 0);
    assert_eq!(g64(&w.peek(pid, buf, 144), 16), 2);
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    assert_eq!(w.slurp(pid, "/tmp/a"), b"ONE object");
    // linkat relative to directory descriptors.
    let dir = w.open(pid, "/tmp", O_RDONLY | O_DIRECTORY) as u64;
    assert_eq!(w.hl_linkat(pid, dir, "a", dir, "c", 0), 0);
    assert_eq!(w.hl_stat(pid, "/tmp/c", true).unwrap(), (ino, 3, w.hl_stat(pid, "/tmp/a", true).unwrap().2));
    // Removing names: the file stays until the last one goes.
    assert_eq!(w.hl_unlink(pid, "/tmp/a"), 0);
    assert_eq!(w.hl_stat(pid, "/tmp/c", true).unwrap().1, 2);
    assert_eq!(w.slurp(pid, "/tmp/c"), b"ONE object");
    // rename over another name of the same file changes nothing.
    let (b, c) = (w.cstr(pid, "/tmp/b"), w.cstr(pid, "/tmp/c"));
    assert_eq!(w.call(pid, nr::RENAME, &[b, c]), 0);
    assert_eq!((w.hl_stat(pid, "/tmp/b", true).unwrap().1, w.hl_stat(pid, "/tmp/c", true).unwrap().1), (2, 2));

    // Refusals, as Linux answers them.
    w.hl_put(pid, "/tmp/other", b"x");
    for (from, to, want, what) in [
        ("/tmp/b", "/tmp/other", -EEXIST, "an existing name"),
        ("/tmp", "/tmp/dir2", -EPERM, "a directory"),
        ("/tmp/missing", "/tmp/m2", -ENOENT, "no source"),
        ("/tmp/b", "/tmp/nodir/x", -ENOENT, "no target directory"),
        ("/tmp/b", "/tmp/other/x", -ENOTDIR, "a file as a directory"),
        ("/proc/self/status", "/tmp/st", -EXDEV, "/proc is another file system"),
        ("/tmp/b", "/dev/b", -EXDEV, "/dev too"),
        ("/tmp/b", "/sys/b", -EXDEV, "and /sys"),
    ] {
        assert_eq!(w.hl_link(pid, from, to), want, "{what}");
    }
    assert_eq!(w.hl_linkat(pid, AT_FDCWD, "/tmp/b", AT_FDCWD, "/tmp/z", 0x100), -EINVAL, "an unknown flag");

    // A symbolic link: linked itself, or its target with AT_SYMLINK_FOLLOW.
    let (t, l) = (w.cstr(pid, "b"), w.cstr(pid, "/tmp/sl"));
    assert_eq!(w.call(pid, nr::SYMLINK, &[t, l]), 0);
    assert_eq!(w.hl_link(pid, "/tmp/sl", "/tmp/sl2"), 0);
    let (sl, n, m) = w.hl_stat(pid, "/tmp/sl2", false).unwrap();
    assert_eq!((m & S_IFMT, n, sl), (S_IFLNK, 2, w.hl_stat(pid, "/tmp/sl", false).unwrap().0));
    assert_eq!(w.hl_linkat(pid, AT_FDCWD, "/tmp/sl", AT_FDCWD, "/tmp/followed", AT_SYMLINK_FOLLOW), 0);
    assert_eq!(w.hl_stat(pid, "/tmp/followed", false).unwrap().0, ino, "the target's inode");
    assert_eq!(w.hl_stat(pid, "/tmp/b", true).unwrap().1, 3);

    // AT_EMPTY_PATH: the file a descriptor is open on, by its current path.
    let fd = w.open(pid, "/tmp/b", O_RDONLY) as u64;
    assert_eq!(w.hl_linkat(pid, fd, "", AT_FDCWD, "/tmp/e", AT_EMPTY_PATH), 0);
    assert_eq!(w.hl_stat(pid, "/tmp/e", true).unwrap().0, ino);
    let (b, b2) = (w.cstr(pid, "/tmp/b"), w.cstr(pid, "/tmp/b2"));
    assert_eq!(w.call(pid, nr::RENAME, &[b, b2]), 0);
    assert_eq!(w.hl_linkat(pid, fd, "", AT_FDCWD, "/tmp/f", AT_EMPTY_PATH), 0, "it follows the rename");
    assert_eq!(w.hl_stat(pid, "/tmp/f", true).unwrap(), w.hl_stat(pid, "/tmp/b2", true).unwrap());
    assert_eq!(w.hl_linkat(pid, fd, "", AT_FDCWD, "/tmp/g", 0), -ENOENT, "an empty path without the flag");
    assert_eq!(w.hl_linkat(pid, dir, "", AT_FDCWD, "/tmp/g", AT_EMPTY_PATH), -EPERM, "a directory");
    assert_eq!(w.hl_linkat(pid, AT_FDCWD, "", AT_FDCWD, "/tmp/g", AT_EMPTY_PATH), -EPERM, "the working directory");
    let fds = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::PIPE2, &[fds, 0]), 0);
    let pr = u64::from(g32(&w.peek(pid, fds, 4), 0));
    assert_eq!(w.hl_linkat(pid, pr, "", AT_FDCWD, "/tmp/g", AT_EMPTY_PATH), -EXDEV, "a pipe");
    // Its path now names another file: refused, never the wrong one.
    for name in ["/tmp/b2", "/tmp/c", "/tmp/e", "/tmp/f", "/tmp/followed"] {
        assert_eq!(w.hl_unlink(pid, name), 0);
    }
    w.hl_put(pid, "/tmp/b2", b"impostor");
    assert_eq!(w.hl_linkat(pid, fd, "", AT_FDCWD, "/tmp/g", AT_EMPTY_PATH), -ENOENT);
    assert_eq!(w.hl_stat(pid, "/tmp/g", true), Err(-ENOENT));
    assert!(!w.h.logs.iter().any(|l| l.contains("not implemented")), "{:?}", w.h.logs);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn a_reader_cannot_link() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    w.hl_put(pid, "/tmp/mine", b"x");
    w.exit(pid, 0);
    w.l.reap(pid);
    let pid = w.start("/bin/prog", &["prog"], Rights::READ);
    assert_eq!(w.hl_link(pid, "/tmp/mine", "/tmp/theirs"), -EACCES);
    assert_eq!(w.hl_stat(pid, "/tmp/theirs", true), Err(-ENOENT));
    assert_eq!(w.hl_stat(pid, "/tmp/mine", true).unwrap().1, 1);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
