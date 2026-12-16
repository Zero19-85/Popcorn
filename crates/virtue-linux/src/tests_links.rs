//! Symbolic links on AetherionFS: `symlink(at)`, `readlink(at)`, `lstat` /
//! `AT_SYMLINK_NOFOLLOW`, `O_NOFOLLOW`, following in every path walk
//! (`..` physically), `ELOOP` after 40 links, `unlink` / `rename` of the
//! link itself, mount points reached through a link, and a directory
//! snapshot rolled back with a link in it.

use super::*;

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_TRUNC: u64 = 0o1000;
const O_DIRECTORY: u64 = 0o200000;
const O_NOFOLLOW: u64 = 0o400000;
const AT_FDCWD: u64 = (-100i64) as u64;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const S_IFMT: u32 = 0o170000;
const S_IFLNK: u32 = 0o120000;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;

impl World {
    fn ln_s(&mut self, pid: Id, target: &str, path: &str) -> i64 {
        let t = self.cstr(pid, target);
        let p = self.cstr(pid, path);
        self.call(pid, nr::SYMLINK, &[t, p])
    }

    fn rdlink(&mut self, pid: Id, path: &str) -> Result<String, i64> {
        let p = self.cstr(pid, path);
        let buf = self.scratch(pid, 4096);
        match self.call(pid, nr::READLINK, &[p, buf, 4096]) {
            n if n >= 0 => Ok(String::from_utf8(self.peek(pid, buf, n as usize)).unwrap()),
            e => Err(e),
        }
    }

    /// `(st_mode, st_ino, st_size)` by `stat` or `lstat`.
    fn lk_stat(&mut self, pid: Id, path: &str, follow: bool) -> Result<(u32, u64, u64), i64> {
        let p = self.cstr(pid, path);
        let buf = self.scratch(pid, 4096);
        match self.call(pid, if follow { nr::STAT } else { nr::LSTAT }, &[p, buf]) {
            0 => {
                let b = self.peek(pid, buf, 144);
                Ok((g32(&b, 24), g64(&b, 8), g64(&b, 48)))
            }
            e => Err(e),
        }
    }

    fn lk_put(&mut self, pid: Id, path: &str, data: &[u8]) {
        let fd = self.open(pid, path, O_CREAT | O_WRONLY | O_TRUNC);
        assert!(fd >= 0, "create {path}: {fd}");
        assert_eq!(self.write_str(pid, fd, data), data.len() as i64);
        assert_eq!(self.call(pid, nr::CLOSE, &[fd as u64]), 0);
    }
}

#[test]
fn symlinks_resolve_like_linux() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let mkdir = |w: &mut World, p: &str| {
        let c = w.cstr(pid, p);
        assert_eq!(w.call(pid, nr::MKDIR, &[c, 0o755]), 0, "mkdir {p}");
    };
    mkdir(&mut w, "/tmp/v");
    mkdir(&mut w, "/tmp/v/1.0");
    w.lk_put(pid, "/tmp/v/1.0/claude", b"#!binary");
    mkdir(&mut w, "/tmp/bin");
    // `ln -s`: a relative target, stored verbatim.
    assert_eq!(w.ln_s(pid, "../v/1.0/claude", "/tmp/bin/claude"), 0);
    assert_eq!(w.rdlink(pid, "/tmp/bin/claude"), Ok("../v/1.0/claude".into()));
    let (m, ino, size) = w.lk_stat(pid, "/tmp/bin/claude", false).unwrap();
    assert_eq!((m & S_IFMT, m & 0o777, size), (S_IFLNK, 0o777, 15));
    let (m, tino, size) = w.lk_stat(pid, "/tmp/bin/claude", true).unwrap();
    assert_eq!((m & S_IFMT, size), (S_IFREG, 8));
    assert_ne!(ino, tino);
    assert_eq!(w.slurp(pid, "/tmp/bin/claude"), b"#!binary", "open follows");
    // symlinkat with a directory descriptor; readlinkat.
    let tmp = w.cstr(pid, "/tmp");
    let dir = w.call(pid, nr::OPENAT, &[AT_FDCWD, tmp, O_RDONLY | O_DIRECTORY, 0]);
    let (t, rel) = (w.cstr(pid, "v/1.0"), w.cstr(pid, "cur"));
    assert_eq!(w.call(pid, nr::SYMLINKAT, &[t, dir as u64, rel]), 0);
    let buf = w.scratch(pid, 64);
    assert_eq!(w.call(pid, nr::READLINKAT, &[dir as u64, rel, buf, 64]), 5);
    assert_eq!(w.peek(pid, buf, 5), b"v/1.0");
    assert_eq!(w.call(pid, nr::READLINKAT, &[dir as u64, rel, buf, 2]), 2, "truncated, no NUL");
    // fstatat with and without AT_SYMLINK_NOFOLLOW.
    assert_eq!(w.call(pid, nr::NEWFSTATAT, &[dir as u64, rel, buf, AT_SYMLINK_NOFOLLOW]), 0);
    assert_eq!(g32(&w.peek(pid, buf, 144), 24) & S_IFMT, S_IFLNK);
    assert_eq!(w.call(pid, nr::NEWFSTATAT, &[dir as u64, rel, buf, 0]), 0);
    assert_eq!(g32(&w.peek(pid, buf, 144), 24) & S_IFMT, S_IFDIR);
    // Through a directory link, and `..` after it is physical: the
    // parent of the target (/tmp/v), not of the link (/tmp).
    assert_eq!(w.slurp(pid, "/tmp/cur/claude"), b"#!binary");
    w.lk_put(pid, "/tmp/v/marker", b"v");
    assert_eq!(w.slurp(pid, "/tmp/cur/../marker"), b"v");
    assert!(w.lk_stat(pid, "/tmp/marker", true).is_err());
    // chdir through a link: getcwd is the canonical path.
    let c = w.cstr(pid, "/tmp/cur");
    assert_eq!(w.call(pid, nr::CHDIR, &[c]), 0);
    let cwd = w.scratch(pid, 256);
    assert!(w.call(pid, nr::GETCWD, &[cwd, 256]) > 0);
    assert_eq!(&w.peek(pid, cwd, 11), b"/tmp/v/1.0\0");
    let root = w.cstr(pid, "/");
    assert_eq!(w.call(pid, nr::CHDIR, &[root]), 0);
    // readlink of a non-link: EINVAL; of nothing: ENOENT.
    assert_eq!(w.rdlink(pid, "/tmp/v/marker"), Err(-EINVAL));
    assert_eq!(w.rdlink(pid, "/tmp/none"), Err(-ENOENT));
    // A dangling link stats as a link; following it is ENOENT; O_CREAT
    // through it creates its target.
    assert_eq!(w.ln_s(pid, "/tmp/made", "/tmp/dangling"), 0);
    assert_eq!(w.lk_stat(pid, "/tmp/dangling", false).unwrap().0 & S_IFMT, S_IFLNK);
    assert_eq!(w.lk_stat(pid, "/tmp/dangling", true), Err(-ENOENT));
    assert_eq!(w.open(pid, "/tmp/dangling", O_RDONLY), -ENOENT);
    let fd = w.open(pid, "/tmp/dangling", O_CREAT | O_WRONLY);
    assert!(fd >= 0);
    w.call(pid, nr::CLOSE, &[fd as u64]);
    assert_eq!(w.lk_stat(pid, "/tmp/made", false).unwrap().0 & S_IFMT, S_IFREG);
    // O_NOFOLLOW on a link: ELOOP; O_CREAT|O_EXCL on a link: EEXIST.
    assert_eq!(w.open(pid, "/tmp/bin/claude", O_RDONLY | O_NOFOLLOW), -ELOOP);
    assert_eq!(w.open(pid, "/tmp/dangling", O_CREAT | O_EXCL | O_WRONLY), -EEXIST);
    assert!(w.open(pid, "/tmp/v/marker", O_RDONLY | O_NOFOLLOW) >= 0, "a file opens");
    // A loop: ELOOP after 40 links.
    assert_eq!(w.ln_s(pid, "loop-b", "/tmp/loop-a"), 0);
    assert_eq!(w.ln_s(pid, "loop-a", "/tmp/loop-b"), 0);
    assert_eq!(w.open(pid, "/tmp/loop-a", O_RDONLY), -ELOOP);
    assert_eq!(w.lk_stat(pid, "/tmp/loop-a", true), Err(-ELOOP));
    assert_eq!(w.lk_stat(pid, "/tmp/loop-a", false).unwrap().0 & S_IFMT, S_IFLNK);
    // Errors of symlink itself.
    assert_eq!(w.ln_s(pid, "x", "/tmp/bin/claude"), -EEXIST);
    assert_eq!(w.ln_s(pid, "", "/tmp/empty"), -ENOENT);
    assert_eq!(w.ln_s(pid, "x", "/tmp/none/l"), -ENOENT);
    assert_eq!(w.ln_s(pid, "x", "/proc/l"), -EPERM);
    assert_eq!(w.ln_s(pid, "x", "/dev/null"), -EEXIST);
    // A link into /proc (and /dev) leaves the volume at the mount point.
    assert_eq!(w.ln_s(pid, "/dev/null", "/tmp/devnull"), 0);
    let (m, _, _) = w.lk_stat(pid, "/tmp/devnull", true).unwrap();
    assert_eq!(m & S_IFMT, 0o020000, "the character device");
    assert_eq!(w.ln_s(pid, "/proc/self", "/tmp/me"), 0);
    assert!(w.lk_stat(pid, "/tmp/me/stat", true).is_ok());
    // getdents reports DT_LNK.
    let names = w.dir_kinds(pid, "/tmp/bin");
    assert_eq!(names, alloc::vec![("claude".into(), 10)]);
    // rename moves the link, unlink removes it (the target stays), mkdir
    // over a link: EEXIST, rmdir of a link to a directory: ENOTDIR.
    let (a, b) = (w.cstr(pid, "/tmp/bin/claude"), w.cstr(pid, "/tmp/bin/claude.new"));
    assert_eq!(w.call(pid, nr::RENAME, &[a, b]), 0);
    assert_eq!(w.rdlink(pid, "/tmp/bin/claude.new"), Ok("../v/1.0/claude".into()));
    assert_eq!(w.call(pid, nr::RENAME, &[b, a]), 0);
    let c = w.cstr(pid, "/tmp/cur");
    assert_eq!(w.call(pid, nr::MKDIR, &[c, 0o755]), -EEXIST);
    assert_eq!(w.call(pid, nr::RMDIR, &[c]), -ENOTDIR);
    assert_eq!(w.call(pid, nr::UNLINK, &[c]), 0);
    assert_eq!(w.lk_stat(pid, "/tmp/v/1.0", true).unwrap().0 & S_IFMT, S_IFDIR);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

impl World {
    /// `(name, d_type)` of every entry of `path` but `.` and `..`.
    fn dir_kinds(&mut self, pid: Id, path: &str) -> Vec<(String, u8)> {
        let fd = self.open(pid, path, O_RDONLY | O_DIRECTORY);
        assert!(fd >= 0);
        let buf = self.scratch(pid, 4096);
        let n = self.call(pid, nr::GETDENTS64, &[fd as u64, buf, 4096]);
        assert!(n > 0);
        let b = self.peek(pid, buf, n as usize);
        self.call(pid, nr::CLOSE, &[fd as u64]);
        let mut out = Vec::new();
        let mut o = 0;
        while o < b.len() {
            let reclen = usize::from(u16::from_le_bytes([b[o + 16], b[o + 17]]));
            let name = &b[o + 19..o + reclen];
            let name = String::from_utf8(name[..name.iter().position(|&c| c == 0).unwrap()].to_vec()).unwrap();
            if name != "." && name != ".." {
                out.push((name, b[o + 18]));
            }
            o += reclen;
        }
        out
    }
}

#[test]
fn directory_snapshots_bring_links_back() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let d = w.cstr(pid, "/tmp/scope");
    assert_eq!(w.call(pid, nr::MKDIR, &[d, 0o755]), 0);
    w.lk_put(pid, "/tmp/scope/f", b"data");
    assert_eq!(w.ln_s(pid, "f", "/tmp/scope/l"), 0);
    let dir = w.open(pid, "/tmp/scope", O_RDONLY | O_DIRECTORY);
    let (r, out) = w.ioctl_raw(pid, dir, crate::dirsnap::SNAP_CREATE, &[0; 40]);
    assert_eq!(r, 0);
    let id = g64(&out, 0);
    let l = w.cstr(pid, "/tmp/scope/l");
    assert_eq!(w.call(pid, nr::UNLINK, &[l]), 0);
    assert_eq!(w.ln_s(pid, "elsewhere", "/tmp/scope/l2"), 0);
    assert_eq!(w.ioctl_raw(pid, dir, crate::dirsnap::SNAP_ROLLBACK, &id.to_le_bytes()).0, 0);
    assert_eq!(w.rdlink(pid, "/tmp/scope/l"), Ok("f".into()));
    assert_eq!(w.rdlink(pid, "/tmp/scope/l2"), Err(-ENOENT));
    assert_eq!(w.slurp(pid, "/tmp/scope/l"), b"data");
    assert_eq!(w.ioctl_raw(pid, dir, crate::dirsnap::SNAP_DROP, &id.to_le_bytes()).0, 0);
    w.call(pid, nr::CLOSE, &[dir as u64]);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
