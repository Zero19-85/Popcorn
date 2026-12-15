//! `/dev/aetherion-logs`: record files written in place, never resized or
//! created, behind the process's `Object::Logs` capability.

use super::*;

const O_RDONLY: u64 = 0;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;
const O_EXCL: u64 = 0o200;
const O_DIRECTORY: u64 = 0o200000;
const AT_FDCWD: u64 = (-100i64) as u64;

/// A world whose kernel serves two record files.
fn logs_world() -> World {
    let mut w = world();
    let cap =
        w.h.reg
            .grant_original(w.me, Object::Logs(1), Rights::READ | Rights::WRITE | Rights::GRANT | Rights::REVOKE)
            .unwrap();
    w.caps0 += 1;
    w.l.cfg.logs = Some(cap);
    w.h.log_disk = vec![("RECORD00.LOG".into(), vec![0u8; 4096]), ("Boot Record.log".into(), vec![0xAA; 1024])];
    w.l.set_log_files(w.h.log_disk.iter().map(|(n, d)| (n.clone(), d.len() as u64)).collect());
    w
}

impl World {
    fn pwrite(&mut self, pid: Id, fd: i64, data: &[u8], off: u64) -> i64 {
        let b = self.scratch(pid, data.len().max(1) as u64);
        self.poke(pid, b, data);
        self.call(pid, nr::PWRITE64, &[fd as u64, b, data.len() as u64, off])
    }

    fn pread(&mut self, pid: Id, fd: i64, len: usize, off: u64) -> Result<Vec<u8>, i64> {
        let b = self.scratch(pid, len.max(1) as u64);
        match self.call(pid, nr::PREAD64, &[fd as u64, b, len as u64, off]) {
            n if n >= 0 => Ok(self.peek(pid, b, n as usize)),
            e => Err(e),
        }
    }

    fn stat_size(&mut self, pid: Id, path: &str) -> Result<(u32, u64), i64> {
        let p = self.cstr(pid, path);
        let buf = self.scratch(pid, 4096);
        match self.call(pid, nr::STAT, &[p, buf]) {
            0 => {
                let st = self.peek(pid, buf, 144);
                Ok((g32(&st, 24), g64(&st, 48)))
            }
            e => Err(e),
        }
    }

    fn names(&mut self, pid: Id, dir: &str) -> Vec<String> {
        let fd = self.open(pid, dir, O_DIRECTORY);
        assert!(fd >= 0, "{dir}: {fd}");
        let buf = self.scratch(pid, 4096);
        let n = self.call(pid, nr::GETDENTS64, &[fd as u64, buf, 4096]);
        assert!(n > 0);
        let raw = self.peek(pid, buf, n as usize);
        self.call(pid, nr::CLOSE, &[fd as u64]);
        let mut out = Vec::new();
        let mut at = 0;
        while at < raw.len() {
            let reclen = u16::from_le_bytes([raw[at + 16], raw[at + 17]]) as usize;
            let name = &raw[at + 19..at + reclen];
            let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
            let name = String::from_utf8_lossy(&name[..end]).into_owned();
            if name != "." && name != ".." {
                out.push(name);
            }
            at += reclen;
        }
        out
    }
}

#[test]
fn record_files_are_written_in_place() {
    let mut w = logs_world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert!(w.names(pid, "/dev").contains(&"aetherion-logs".into()));
    assert_eq!(w.names(pid, "/dev/aetherion-logs"), ["RECORD00.LOG", "Boot Record.log"]);
    assert_eq!(w.stat_size(pid, "/dev/aetherion-logs/RECORD00.LOG"), Ok((0o100_644, 4096)));
    assert_eq!(w.stat_size(pid, "/dev/aetherion-logs/Boot Record.log"), Ok((0o100_644, 1024)));
    assert_eq!(w.stat_size(pid, "/dev/aetherion-logs/missing"), Err(-ENOENT));

    let fd = w.open(pid, "/dev/aetherion-logs/RECORD00.LOG", O_RDWR);
    assert!(fd >= 0, "{fd}");
    // In place, anywhere inside; a record crossing the end is cut short.
    assert_eq!(w.pwrite(pid, fd, b"record one\n", 0), 11);
    assert_eq!(w.pwrite(pid, fd, b"unaligned", 1000), 9);
    assert_eq!(w.pwrite(pid, fd, b"0123456789", 4090), 6, "short at the end");
    assert_eq!(w.pwrite(pid, fd, b"x", 4096), -ENOSPC, "past the end");
    assert_eq!(w.pwrite(pid, fd, b"", 4096), 0);
    assert_eq!(w.pread(pid, fd, 11, 0), Ok(b"record one\n".to_vec()));
    assert_eq!(w.pread(pid, fd, 100, 4090), Ok(b"012345".to_vec()), "short read at the end");
    assert_eq!(w.pread(pid, fd, 10, 4096), Ok(Vec::new()), "EOF");
    // Sequential writes advance the offset; lseek knows the size.
    assert_eq!(w.call(pid, nr::LSEEK, &[fd as u64, 100, 0]), 100);
    assert_eq!(w.write_str(pid, fd, b"seq"), 3);
    assert_eq!(w.call(pid, nr::LSEEK, &[fd as u64, 0, 1]), 103);
    assert_eq!(w.call(pid, nr::LSEEK, &[fd as u64, 0, 2]), 4096);
    // fstat: a regular file of fixed size.
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::FSTAT, &[fd as u64, buf]), 0);
    let st = w.peek(pid, buf, 144);
    assert_eq!((g32(&st, 24), g64(&st, 48)), (0o100_644, 4096));
    // The size never changes; fsync has nothing left to do.
    assert_eq!(w.call(pid, nr::FTRUNCATE, &[fd as u64, 0]), -EPERM);
    let p = w.cstr(pid, "/dev/aetherion-logs/RECORD00.LOG");
    assert_eq!(w.call(pid, nr::TRUNCATE, &[p, 0]), -EPERM);
    assert_eq!(w.call(pid, nr::FSYNC, &[fd as u64]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    let disk = &w.h.log_disk[0].1;
    assert_eq!(&disk[..11], b"record one\n");
    assert_eq!(&disk[100..103], b"seq");
    assert_eq!(&disk[1000..1009], b"unaligned");
    assert_eq!(&disk[4090..], b"012345");
    assert!(disk[11..100].iter().all(|&b| b == 0));
    assert_eq!(w.h.log_disk[1].1, vec![0xAA; 1024], "the other file untouched");

    // O_APPEND writes at the end: there is no room.
    let fd = w.open(pid, "/dev/aetherion-logs/Boot Record.log", O_WRONLY | O_APPEND);
    assert!(fd >= 0);
    assert_eq!(w.write_str(pid, fd, b"more"), -ENOSPC);
    w.call(pid, nr::CLOSE, &[fd as u64]);

    // Never created, never truncated, never a directory.
    assert_eq!(w.open(pid, "/dev/aetherion-logs/NEW.LOG", O_CREAT | O_RDWR), -EROFS);
    assert_eq!(w.open(pid, "/dev/aetherion-logs/NEW.LOG", O_RDWR), -ENOENT);
    assert_eq!(w.open(pid, "/dev/aetherion-logs/RECORD00.LOG", O_CREAT | O_EXCL | O_RDWR), -EEXIST);
    assert_eq!(w.open(pid, "/dev/aetherion-logs/RECORD00.LOG", O_TRUNC | O_RDWR), -EPERM);
    assert_eq!(w.open(pid, "/dev/aetherion-logs/RECORD00.LOG", O_DIRECTORY), -ENOTDIR);
    assert_eq!(w.open(pid, "/dev/aetherion-logs", O_RDWR), -EISDIR);
    let d = w.cstr(pid, "/dev/aetherion-logs/sub");
    assert!(w.call(pid, nr::MKDIR, &[d, 0o755]) < 0);
    let f = w.cstr(pid, "/dev/aetherion-logs/RECORD00.LOG");
    assert!(w.call(pid, nr::UNLINK, &[f]) < 0);
    assert_eq!(w.h.log_disk[0].1.len(), 4096);

    // /proc/<pid>/fd names it.
    let fd = w.open(pid, "/dev/aetherion-logs/RECORD00.LOG", O_RDONLY);
    let link = alloc::format!("/proc/{pid}/fd/{fd}");
    let p = w.cstr(pid, &link);
    let buf = w.scratch(pid, 256);
    let n = w.call(pid, nr::READLINKAT, &[AT_FDCWD, p, buf, 256]);
    assert_eq!(w.peek(pid, buf, n as usize), b"/dev/aetherion-logs/RECORD00.LOG");
    // Read-only descriptors do not write.
    assert_eq!(w.pwrite(pid, fd, b"no", 0), -EBADF);
    w.call(pid, nr::CLOSE, &[fd as u64]);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn the_capability_decides() {
    let mut w = logs_world();
    // A reader may read, not write.
    let ro = w.start("/bin/prog", &["prog"], Rights::READ);
    let fd = w.open(ro, "/dev/aetherion-logs/RECORD00.LOG", O_RDONLY);
    assert!(fd >= 0);
    assert_eq!(w.pread(ro, fd, 4, 0), Ok(vec![0; 4]));
    assert_eq!(w.open(ro, "/dev/aetherion-logs/RECORD00.LOG", O_RDWR), -EACCES);
    assert_eq!(w.open(ro, "/dev/aetherion-logs/RECORD00.LOG", O_WRONLY), -EACCES);
    w.call(ro, nr::CLOSE, &[fd as u64]);

    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/dev/aetherion-logs/RECORD00.LOG", O_RDWR);
    assert!(fd >= 0);
    // Revoking the personality's capability stops the open description at
    // its next access: the job re-checks.
    let cap = w.l.cfg.logs.unwrap();
    let jobs = w.h.log_jobs;
    w.h.reg.revoke(w.me, cap).unwrap();
    assert_eq!(w.pwrite(pid, fd, b"late", 0), -EACCES);
    assert_eq!(w.pread(pid, fd, 4, 0), Err(-EACCES));
    assert_eq!(w.h.log_jobs, jobs, "nothing reached the disk");
    assert_eq!(w.h.log_disk[0].1[..4], [0; 4]);
    assert_eq!(w.open(pid, "/dev/aetherion-logs/RECORD00.LOG", O_RDONLY), -EACCES);
    w.call(pid, nr::CLOSE, &[fd as u64]);
    for p in [ro, pid] {
        w.exit(p, 0);
        w.l.reap(p);
    }
}

#[test]
fn no_log_partition_no_directory() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert!(!w.names(pid, "/dev").contains(&"aetherion-logs".into()));
    assert_eq!(w.open(pid, "/dev/aetherion-logs", O_DIRECTORY), -ENOENT);
    assert_eq!(w.open(pid, "/dev/aetherion-logs/RECORD00.LOG", O_RDWR), -ENOENT);
    assert_eq!(w.open(pid, "/dev/aetherion-logs/RECORD00.LOG", O_CREAT | O_RDWR), -EROFS);
    assert_eq!(w.stat_size(pid, "/dev/aetherion-logs"), Err(-ENOENT));
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
