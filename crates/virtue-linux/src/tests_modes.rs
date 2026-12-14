//! File modes and ownership: `chmod` / `fchmod` / `fchmodat(2)`, the
//! `chown` family, `umask` with `open` / `mkdir`, and the sequence Rust's
//! `std::fs::copy` issues.

use super::*;

const O_RDONLY: u64 = 0;
const O_TRUNC: u64 = 0o1000;
const AT_FDCWD: u64 = (-100i64) as u64;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_EMPTY_PATH: u64 = 0x1000;

impl World {
    /// `st_mode` of `path` (or `Err(-errno)`).
    fn mode_of(&mut self, pid: Id, path: &str) -> Result<u32, i64> {
        let p = self.cstr(pid, path);
        let buf = self.scratch(pid, 4096);
        match self.call(pid, nr::STAT, &[p, buf]) {
            0 => Ok(g32(&self.peek(pid, buf, 144), 24)),
            e => Err(e),
        }
    }

    fn fmode_of(&mut self, pid: Id, fd: i64) -> u32 {
        let buf = self.scratch(pid, 4096);
        assert_eq!(self.call(pid, nr::FSTAT, &[fd as u64, buf]), 0);
        g32(&self.peek(pid, buf, 144), 24)
    }

    fn open_mode(&mut self, pid: Id, path: &str, flags: u64, mode: u64) -> i64 {
        let p = self.cstr(pid, path);
        self.call(pid, nr::OPENAT, &[AT_FDCWD, p, flags, mode])
    }
}

#[test]
fn chmod_family_stores_reports_and_refuses() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // Images written before modes existed report the defaults.
    assert_eq!(w.mode_of(pid, "/etc/motd"), Ok(0o100_755));
    assert_eq!(w.mode_of(pid, "/tmp"), Ok(0o040_755));
    // O_CREAT honours `mode & ~umask` (umask 022 by default).
    let fd = w.open_mode(pid, "/tmp/a", O_CREAT | O_RDWR, 0o666);
    assert!(fd >= 0);
    assert_eq!(w.fmode_of(pid, fd), 0o100_644);
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    assert_eq!(w.call(pid, nr::UMASK, &[0o077]), 0o022);
    let fd = w.open_mode(pid, "/tmp/b", O_CREAT | O_WRONLY, 0o666);
    assert_eq!(w.fmode_of(pid, fd), 0o100_600);
    // Opening an existing file with O_CREAT leaves its mode alone.
    let fd2 = w.open_mode(pid, "/tmp/a", O_CREAT | O_RDWR, 0o600);
    assert_eq!(w.fmode_of(pid, fd2), 0o100_644);
    w.call(pid, nr::CLOSE, &[fd2 as u64]);
    w.call(pid, nr::CLOSE, &[fd as u64]);
    // mkdir / mkdirat too.
    let d = w.cstr(pid, "/tmp/d");
    assert_eq!(w.call(pid, nr::MKDIR, &[d, 0o777]), 0);
    assert_eq!(w.mode_of(pid, "/tmp/d"), Ok(0o040_700));
    assert_eq!(w.call(pid, nr::UMASK, &[0o022]), 0o077);
    // A file created with 0o600 under umask 022 reports 0o600.
    let fd = w.open_mode(pid, "/tmp/secret", O_CREAT | O_WRONLY, 0o600);
    assert_eq!(w.fmode_of(pid, fd), 0o100_600);
    w.call(pid, nr::CLOSE, &[fd as u64]);

    // chmod: only the permission bits; stat shows them; durable (committed).
    let a = w.cstr(pid, "/tmp/a");
    assert_eq!(w.call(pid, nr::CHMOD, &[a, 0o170_4751]), 0);
    assert_eq!(w.mode_of(pid, "/tmp/a"), Ok(0o104_751));
    let rel = w.cstr(pid, "a");
    let tmp = w.cstr(pid, "/tmp");
    let dirfd = w.call(pid, nr::OPENAT, &[AT_FDCWD, tmp, O_RDONLY | 0o200000, 0]);
    assert!(dirfd >= 0);
    assert_eq!(w.call(pid, nr::FCHMODAT, &[dirfd as u64, rel, 0o640]), 0);
    assert_eq!(w.mode_of(pid, "/tmp/a"), Ok(0o100_640));
    assert_eq!(w.call(pid, nr::FCHMODAT2, &[dirfd as u64, rel, 0o604, AT_SYMLINK_NOFOLLOW]), 0);
    assert_eq!(w.mode_of(pid, "/tmp/a"), Ok(0o100_604));
    assert_eq!(w.call(pid, nr::FCHMODAT2, &[dirfd as u64, rel, 0o604, 0x8]), -EINVAL);
    // AT_EMPTY_PATH names the descriptor itself (a directory here).
    let empty = w.cstr(pid, "");
    assert_eq!(w.call(pid, nr::FCHMODAT2, &[dirfd as u64, empty, 0o711, AT_EMPTY_PATH]), 0);
    assert_eq!(w.mode_of(pid, "/tmp"), Ok(0o040_711));
    assert_eq!(w.call(pid, nr::FCHMODAT2, &[dirfd as u64, empty, 0o711, 0]), -ENOENT);
    w.call(pid, nr::CLOSE, &[dirfd as u64]);
    // fchmod works through a read-only descriptor (the volume authority decides).
    let fd = w.open(pid, "/tmp/a", O_RDONLY);
    assert_eq!(w.call(pid, nr::FCHMOD, &[fd as u64, 0o444]), 0);
    assert_eq!(w.fmode_of(pid, fd), 0o100_444);
    w.call(pid, nr::CLOSE, &[fd as u64]);
    // Missing paths.
    let missing = w.cstr(pid, "/tmp/nope");
    assert_eq!(w.call(pid, nr::CHMOD, &[missing, 0o644]), -ENOENT);
    assert_eq!(w.call(pid, nr::FCHMODAT, &[AT_FDCWD, missing, 0o644]), -ENOENT);
    assert_eq!(w.call(pid, nr::FCHMOD, &[99, 0o644]), -EBADF);
    // /proc refuses; devices and pipes accept without effect.
    let p = w.cstr(pid, "/proc/self/status");
    assert_eq!(w.call(pid, nr::CHMOD, &[p, 0o600]), -EPERM);
    let null = w.cstr(pid, "/dev/null");
    assert_eq!(w.call(pid, nr::CHMOD, &[null, 0o600]), 0);
    assert_eq!(w.mode_of(pid, "/dev/null"), Ok(0o020_666));
    let fds = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::PIPE2, &[fds, 0]), 0);
    let r = g32(&w.peek(pid, fds, 8), 0);
    assert_eq!(w.call(pid, nr::FCHMOD, &[u64::from(r), 0o600]), 0);

    // Ownership is single-user: to root or unchanged succeeds, else EPERM.
    assert_eq!(w.call(pid, nr::CHOWN, &[a, 0, 0]), 0);
    assert_eq!(w.call(pid, nr::LCHOWN, &[a, u64::from(u32::MAX), 0]), 0);
    assert_eq!(w.call(pid, nr::CHOWN, &[a, 1000, 0]), -EPERM);
    assert_eq!(w.call(pid, nr::FCHOWNAT, &[AT_FDCWD, a, 0, 1000, 0]), -EPERM);
    assert_eq!(w.call(pid, nr::FCHOWNAT, &[AT_FDCWD, a, 0, 0, 0x2]), -EINVAL);
    assert_eq!(w.call(pid, nr::CHOWN, &[missing, 0, 0]), -ENOENT);
    assert_eq!(w.call(pid, nr::FCHOWN, &[u64::from(r), 0, u64::from(u32::MAX)]), 0);
    assert_eq!(w.call(pid, nr::FCHOWN, &[99, 0, 0]), -EBADF);
    assert_eq!(w.mode_of(pid, "/tmp/a"), Ok(0o100_444), "chown changed nothing");
    w.exit(pid, 0);
    w.l.reap(pid);

    // Without WRITE on the volume, modes cannot change.
    let pid = w.start("/bin/prog", &["prog"], Rights::READ);
    let a = w.cstr(pid, "/tmp/a");
    assert_eq!(w.call(pid, nr::CHMOD, &[a, 0o777]), -EACCES);
    let fd = w.open(pid, "/tmp/a", O_RDONLY);
    assert_eq!(w.call(pid, nr::FCHMOD, &[fd as u64, 0o777]), -EACCES);
    w.call(pid, nr::CLOSE, &[fd as u64]);
    assert_eq!(w.mode_of(pid, "/tmp/a"), Ok(0o100_444));
    // Quiet ENOSYS for what std falls back from (no log line).
    let logs = w.h.logs.len();
    for n in [nr::STATX, nr::COPY_FILE_RANGE, nr::SENDFILE] {
        assert_eq!(w.call(pid, n, &[]), -ENOSYS);
    }
    assert_eq!(w.h.logs.len(), logs);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

/// What `std::fs::copy` does on Linux once `copy_file_range` and
/// `sendfile` are refused: open the source, `fstat` it, open the
/// destination with the source's mode, `fchmod` it, then read/write.
#[test]
fn std_fs_copy_sequence_succeeds() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open_mode(pid, "/tmp/src", O_CREAT | O_WRONLY, 0o640);
    assert_eq!(w.write_str(pid, fd, b"copy me"), 7);
    w.call(pid, nr::CLOSE, &[fd as u64]);
    let src = w.open(pid, "/tmp/src", O_RDONLY | O_CLOEXEC);
    let perm = w.fmode_of(pid, src) & 0o7777;
    assert_eq!(perm, 0o640);
    let dst = w.open_mode(pid, "/tmp/dst", O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, u64::from(perm));
    assert!(dst >= 0);
    assert_eq!(w.fmode_of(pid, dst) & 0o170_000, 0o100_000);
    assert_eq!(w.call(pid, nr::FCHMOD, &[dst as u64, u64::from(perm)]), 0);
    assert_eq!(w.call(pid, nr::COPY_FILE_RANGE, &[src as u64, 0, dst as u64, 0, 1 << 30, 0]), -ENOSYS);
    assert_eq!(w.call(pid, nr::SENDFILE, &[dst as u64, src as u64, 0, 1 << 30]), -ENOSYS);
    let buf = w.scratch(pid, 4096);
    let n = w.call(pid, nr::READ, &[src as u64, buf, 4096]);
    assert_eq!(n, 7);
    assert_eq!(w.call(pid, nr::WRITE, &[dst as u64, buf, n as u64]), 7);
    w.call(pid, nr::CLOSE, &[src as u64]);
    w.call(pid, nr::CLOSE, &[dst as u64]);
    assert_eq!(w.slurp(pid, "/tmp/dst"), b"copy me");
    assert_eq!(w.mode_of(pid, "/tmp/dst"), Ok(0o100_640));
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
