//! `statfs` / `fstatfs` (PUI-47): the volumes report their real size and
//! free blocks, so a program choosing where to put a large tree (a Wine
//! prefix) can tell `/data` from the root; the virtual trees report Linux's
//! magic and 0 blocks.

use super::*;

const AETH: u64 = 0x4854_4541;

/// The fields of a `struct statfs`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
struct Fs {
    magic: u64,
    bsize: u64,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    fsid: u64,
}

fn decode(b: &[u8]) -> Fs {
    let f = Fs {
        magic: g64(b, 0),
        bsize: g64(b, 8),
        blocks: g64(b, 16),
        bfree: g64(b, 24),
        bavail: g64(b, 32),
        fsid: g64(b, 56),
    };
    assert_eq!((g64(b, 64), g64(b, 72)), (255, f.bsize), "f_namelen, f_frsize");
    f
}

impl World {
    fn statfs(&mut self, pid: Id, path: &str) -> Result<Fs, i64> {
        let (p, buf) = (self.cstr(pid, path), self.scratch(pid, 4096));
        match self.call(pid, nr::STATFS, &[p, buf]) {
            0 => Ok(decode(&self.peek(pid, buf, 120))),
            e => Err(e),
        }
    }

    fn fstatfs(&mut self, pid: Id, fd: u64) -> Result<Fs, i64> {
        let buf = self.scratch(pid, 4096);
        match self.call(pid, nr::FSTATFS, &[fd, buf]) {
            0 => Ok(decode(&self.peek(pid, buf, 120))),
            e => Err(e),
        }
    }
}

#[test]
fn statfs_reports_each_volumes_blocks_and_linux_magic_elsewhere() {
    let mut w = world();
    w.mount_data();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let root = w.statfs(pid, "/").unwrap();
    assert_eq!((root.magic, root.bsize), (AETH, cherub_fs::BLOCK_SIZE as u64));
    assert!(root.blocks > 0 && root.bfree > 0 && root.bfree < root.blocks, "{root:?}");
    assert_eq!(root.bavail, root.bfree);
    assert_eq!(w.statfs(pid, "/etc/motd").unwrap(), root, "any path of the volume");
    // Writing a file uses blocks.
    let fd = w.open(pid, "/tmp/big", O_RDWR | O_CREAT) as u64;
    let buf = w.scratch(pid, 256 * 1024);
    let bytes: Vec<u8> = (0..256 * 1024u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    w.poke(pid, buf, &bytes);
    assert_eq!(w.call(pid, nr::WRITE, &[fd, buf, bytes.len() as u64]), bytes.len() as i64);
    assert_eq!(w.call(pid, nr::FSYNC, &[fd]), 0);
    let after = w.fstatfs(pid, fd).unwrap();
    assert_eq!(after.blocks, root.blocks);
    assert!(after.bfree + 64 <= root.bfree, "{} -> {} free blocks", root.bfree, after.bfree);
    // /data is a volume of its own.
    let data = w.statfs(pid, "/data").unwrap();
    assert_eq!(w.statfs(pid, "/data/keep").unwrap(), data);
    assert_eq!(data.magic, AETH);
    assert_eq!(data.blocks, 1024, "the data volume's size");
    assert!(data.bfree > 0 && data.bfree < data.blocks);
    assert_ne!(data.fsid, root.fsid, "f_fsid tells the volumes apart");
    assert_ne!(data.blocks, root.blocks);
    // A read-only process may ask too.
    let ro = w.start("/bin/prog", &["ro"], Rights::READ);
    assert_eq!(w.statfs(ro, "/data").unwrap().blocks, 1024);
    // The virtual trees: Linux's magic, no blocks.
    for (path, magic) in
        [("/proc", 0x9fa0), ("/proc/self/status", 0x9fa0), ("/sys", 0x6265_6572), ("/dev", 0x0102_1994)]
    {
        let f = w.statfs(pid, path).unwrap();
        assert_eq!((f.magic, f.blocks, f.bfree), (magic, 0, 0), "{path}");
    }
    let fds = w.scratch(pid, 8);
    assert_eq!(w.call(pid, nr::PIPE2, &[fds, 0]), 0);
    let p = u64::from(g32(&w.peek(pid, fds, 4), 0));
    assert_eq!(w.fstatfs(pid, p).unwrap().magic, 0x5049_5045, "pipefs");
    // Errors: as stat's.
    assert_eq!(w.statfs(pid, "/no/such"), Err(-ENOENT));
    assert_eq!(w.fstatfs(pid, 999), Err(-EBADF));
    assert_eq!(w.call(pid, nr::STATFS, &[0, buf]), -EFAULT);
    for p in [pid, ro] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}
