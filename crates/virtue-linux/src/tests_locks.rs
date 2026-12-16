//! POSIX record locks (issue #38): SQLite's WAL-index probe (`F_GETLK` ->
//! `F_UNLCK`), read/write locks and unlocks, conflicts between processes
//! (`EAGAIN`, the holder's pid), `F_SETLKW` woken by an unlock, `EDEADLK`,
//! OFD locks, and release on close and at exit.

use super::*;
use crate::locks::{F_GETLK, F_OFD_GETLK, F_OFD_SETLK, F_RDLCK, F_SETLK, F_SETLKW, F_UNLCK, F_WRLCK};

const O_RDONLY: u64 = 0;
const O_CREAT: u64 = 0o100;

/// A `struct flock` (`SEEK_SET`).
fn flock(ty: i16, start: i64, len: i64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..2].copy_from_slice(&ty.to_le_bytes());
    b[8..16].copy_from_slice(&start.to_le_bytes());
    b[16..24].copy_from_slice(&len.to_le_bytes());
    b
}

impl World {
    /// `fcntl(fd, cmd, &flock)` -> (result, the flock as written back).
    fn lk(&mut self, pid: Id, fd: i64, cmd: u32, f: [u8; 32]) -> (i64, [u8; 32]) {
        let a = self.scratch(pid, 4096);
        self.poke(pid, a, &f);
        let r = self.call(pid, nr::FCNTL, &[fd as u64, u64::from(cmd), a]);
        let out = self.peek(pid, a, 32).try_into().unwrap();
        self.call(pid, nr::MUNMAP, &[a, 4096]);
        (r, out)
    }

    /// `F_GETLK` answer: (l_type, l_start, l_len, l_pid).
    fn getlk(&mut self, pid: Id, fd: i64, cmd: u32, ty: i16, start: i64, len: i64) -> (i16, i64, i64, i32) {
        let (r, o) = self.lk(pid, fd, cmd, flock(ty, start, len));
        assert_eq!(r, 0);
        (
            i16::from_le_bytes([o[0], o[1]]),
            i64::from_le_bytes(o[8..16].try_into().unwrap()),
            i64::from_le_bytes(o[16..24].try_into().unwrap()),
            i32::from_le_bytes(o[24..28].try_into().unwrap()),
        )
    }

    fn setlk(&mut self, pid: Id, fd: i64, cmd: u32, ty: i16, start: i64, len: i64) -> i64 {
        self.lk(pid, fd, cmd, flock(ty, start, len)).0
    }
}

#[test]
fn sqlite_wal_index_probe_and_conflicts_between_processes() {
    let mut w = world();
    let a = w.start("/bin/prog", &["prog"], rw());
    let b = w.start("/bin/prog", &["prog"], rw());
    let fa = w.open(a, "/tmp/db-shm", O_CREAT | O_RDWR);
    let fb = w.open(b, "/tmp/db-shm", O_RDWR);
    assert!(fa >= 0 && fb >= 0);
    // unixLockSharedMemory: F_GETLK for a write lock on the DMS byte
    // (offset 128 of the -shm file): nobody holds it -> F_UNLCK, and only
    // l_type is written back.
    let (r, o) = w.lk(a, fa, F_GETLK, flock(F_WRLCK, 128, 1));
    assert_eq!(r, 0);
    assert_eq!(o, {
        let mut f = flock(F_WRLCK, 128, 1);
        f[0..2].copy_from_slice(&F_UNLCK.to_le_bytes());
        f
    });
    // Then a write lock, a downgrade to read, an unlock.
    assert_eq!(w.setlk(a, fa, F_SETLK, F_WRLCK, 128, 1), 0);
    assert_eq!(w.getlk(a, fa, F_GETLK, F_WRLCK, 128, 1).0, F_UNLCK, "a process never conflicts with itself");
    assert_eq!(w.getlk(b, fb, F_GETLK, F_RDLCK, 0, 0), (F_WRLCK, 128, 1, a), "the holder, by pid");
    assert_eq!(w.setlk(b, fb, F_SETLK, F_RDLCK, 128, 1), -EAGAIN);
    assert_eq!(w.setlk(a, fa, F_SETLK, F_RDLCK, 128, 1), 0);
    assert_eq!(w.setlk(b, fb, F_SETLK, F_RDLCK, 128, 1), 0, "readers share");
    assert_eq!(w.getlk(b, fb, F_GETLK, F_WRLCK, 120, 16), (F_RDLCK, 128, 1, a));
    assert_eq!(w.setlk(b, fb, F_SETLK, F_UNLCK, 0, 0), 0);
    assert_eq!(w.setlk(a, fa, F_SETLK, F_UNLCK, 128, 1), 0);
    assert_eq!(w.l.lock_residue(), (0, 0));
    // Ranges split and merge: [0,10) then unlock [3,5) leaves two pieces.
    assert_eq!(w.setlk(a, fa, F_SETLK, F_WRLCK, 0, 10), 0);
    assert_eq!(w.setlk(a, fa, F_SETLK, F_UNLCK, 3, 2), 0);
    assert_eq!(w.getlk(b, fb, F_GETLK, F_RDLCK, 3, 2).0, F_UNLCK);
    assert_eq!(w.getlk(b, fb, F_GETLK, F_RDLCK, 4, 6), (F_WRLCK, 5, 5, a));
    assert_eq!(w.setlk(a, fa, F_SETLK, F_WRLCK, 3, 2), 0);
    assert_eq!(w.l.lock_residue(), (1, 0), "merged back into one range");
    // F_SETLKW blocks until the holder closes *a* descriptor of the file
    // (POSIX: any close releases every lock the process has on it).
    assert_eq!(w.lk_raw_blocked(b, fb, F_SETLKW, flock(F_WRLCK, 0, 1)), Out::Blocked(None));
    assert_eq!(w.l.lock_residue(), (1, 1));
    let other = w.open(a, "/tmp/db-shm", O_RDONLY);
    assert_eq!(w.call(a, nr::CLOSE, &[other as u64]), 0);
    assert!(w.take_woken(b), "the unlock wakes the waiter");
    assert_eq!(w.resume(b), Out::Val(0));
    assert_eq!(w.getlk(a, fa, F_GETLK, F_RDLCK, 0, 0), (F_WRLCK, 0, 1, b));
    // Locks of a read-only or write-only descriptor: EBADF.
    let ro = w.open(a, "/tmp/db-shm", O_RDONLY);
    assert_eq!(w.setlk(a, ro, F_SETLK, F_WRLCK, 50, 1), -EBADF);
    assert_eq!(w.setlk(a, ro, F_SETLK, F_RDLCK, 50, 1), 0);
    // Bad requests.
    assert_eq!(w.lk(a, fa, F_GETLK, flock(F_UNLCK, 0, 1)).0, -EINVAL);
    assert_eq!(w.lk(a, fa, F_SETLK, flock(7, 0, 1)).0, -EINVAL);
    assert_eq!(w.lk(a, fa, F_SETLK, flock(F_RDLCK, -1, 1)).0, -EINVAL);
    // Exit releases.
    w.exit(b, 0);
    w.l.reap(b);
    assert_eq!(w.getlk(a, fa, F_GETLK, F_WRLCK, 0, 0).0, F_UNLCK, "b's lock went; a's own never conflicts");
    assert_eq!(w.l.lock_residue(), (1, 0), "a's read lock at 50");
    w.exit(a, 0);
    w.l.reap(a);
    assert_eq!(w.l.lock_residue(), (0, 0));
    w.assert_no_leaks();
}

impl World {
    fn lk_raw_blocked(&mut self, pid: Id, fd: i64, cmd: u32, f: [u8; 32]) -> Out {
        let a = self.scratch(pid, 4096);
        self.poke(pid, a, &f);
        self.sys(pid, nr::FCNTL, &[fd as u64, u64::from(cmd), a])
    }
}

#[test]
fn deadlocks_ofd_locks_and_last_close() {
    let mut w = world();
    let a = w.start("/bin/prog", &["prog"], rw());
    let b = w.start("/bin/prog", &["prog"], rw());
    let fa = w.open(a, "/tmp/lk", O_CREAT | O_RDWR);
    let fb = w.open(b, "/tmp/lk", O_RDWR);
    assert_eq!(w.setlk(a, fa, F_SETLK, F_WRLCK, 0, 1), 0);
    assert_eq!(w.setlk(b, fb, F_SETLK, F_WRLCK, 1, 1), 0);
    assert_eq!(w.lk_raw_blocked(a, fa, F_SETLKW, flock(F_WRLCK, 1, 1)), Out::Blocked(None));
    assert_eq!(w.lk(b, fb, F_SETLKW, flock(F_WRLCK, 0, 1)).0, -EDEADLK, "a waits for b: a cycle");
    // b gives up its byte: a gets it.
    assert_eq!(w.setlk(b, fb, F_SETLK, F_UNLCK, 1, 1), 0);
    assert!(w.take_woken(a));
    assert_eq!(w.resume(a), Out::Val(0));
    assert_eq!(w.setlk(a, fa, F_SETLK, F_UNLCK, 0, 0), 0);
    // OFD locks: owned by the description, l_pid -1, conflict with the
    // same process's POSIX locks, survive closing another descriptor,
    // go with the description's last close; l_pid must be 0 on input.
    assert_eq!(w.setlk(a, fa, F_OFD_SETLK, F_WRLCK, 0, 0), 0);
    assert_eq!(w.getlk(b, fb, F_OFD_GETLK, F_RDLCK, 10, 1), (F_WRLCK, 0, 0, -1));
    assert_eq!(w.getlk(a, fa, F_GETLK, F_RDLCK, 10, 1), (F_WRLCK, 0, 0, -1), "POSIX vs OFD of one process");
    let mut bad = flock(F_RDLCK, 0, 1);
    bad[24..28].copy_from_slice(&5i32.to_le_bytes());
    assert_eq!(w.lk(b, fb, F_OFD_SETLK, bad).0, -EINVAL);
    let dup = w.call(a, nr::DUP, &[fa as u64]);
    let other = w.open(a, "/tmp/lk", O_RDONLY);
    assert_eq!(w.call(a, nr::CLOSE, &[other as u64]), 0);
    assert_eq!(w.call(a, nr::CLOSE, &[fa as u64]), 0);
    assert_eq!(w.getlk(b, fb, F_GETLK, F_RDLCK, 0, 0).0, F_WRLCK, "the dup keeps the description");
    assert_eq!(w.call(a, nr::CLOSE, &[dup as u64]), 0);
    assert_eq!(w.getlk(b, fb, F_GETLK, F_RDLCK, 0, 0).0, F_UNLCK);
    assert_eq!(w.l.lock_residue(), (0, 0));
    w.exit(a, 0);
    w.l.reap(a);
    w.exit(b, 0);
    w.l.reap(b);
    w.assert_no_leaks();
}
