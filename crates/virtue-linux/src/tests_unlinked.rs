//! Open, unlinked files (PUI-48): `wineserver` opens a section file,
//! unlinks it and maps it `MAP_SHARED` (also `MAP_FIXED` at `0x7ffe0000`
//! over a reservation), then passes the descriptor to its clients over a
//! Unix socket. The file lives until its last descriptor and mapping go;
//! a file created at its old path is another file.

use super::*;

const PROT_NONE: u64 = 0;
const PROT_READ: u64 = 1;
const PROT_RW: u64 = 3;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
/// Where Wine maps `KUSER_SHARED_DATA`.
const KUSD: u64 = 0x7ffe_0000;

impl World {
    fn unlink(&mut self, pid: Id, path: &str) {
        let p = self.cstr(pid, path);
        assert_eq!(self.call(pid, nr::UNLINK, &[p]), 0, "unlink {path}");
    }

    /// `st_nlink` and `st_size` of descriptor `fd`.
    fn nlink_size(&mut self, pid: Id, fd: u64) -> (u64, u64) {
        let st = self.scratch(pid, 4096);
        assert_eq!(self.call(pid, nr::FSTAT, &[fd, st]), 0);
        let b = self.peek(pid, st, 64);
        (g64(&b, 16), g64(&b, 48))
    }

    /// Objects the root volume keeps for open, unlinked files.
    fn orphans(&mut self) -> usize {
        self.h.vol.as_mut().unwrap().fs().orphans().len()
    }
}

#[test]
fn an_unlinked_file_maps_shared_and_lives_until_its_last_user() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/tmp/section", O_RDWR | O_CREAT) as u64;
    assert_eq!(w.write_str(pid, fd as i64, b"wine section"), 12);
    w.unlink(pid, "/tmp/section");
    assert_eq!(w.open(pid, "/tmp/section", 0), -ENOENT, "the name is gone");
    assert_eq!(w.nlink_size(pid, fd), (0, 12), "st_nlink 0, contents kept");
    assert_eq!(w.orphans(), 1);
    // Plain I/O through the descriptor still works.
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::PREAD64, &[fd, buf, 64, 0]), 12);
    assert_eq!(w.peek(pid, buf, 12), b"wine section");
    assert_eq!(w.call(pid, nr::FTRUNCATE, &[fd, 0x10000]), 0, "wineserver sizes its sections");
    // A plain shared mapping, coherent with the descriptor.
    let a = w.call(pid, nr::MMAP, &[0, 0x10000, PROT_RW, MAP_SHARED, fd, 0]);
    assert!(a > 0, "mmap(MAP_SHARED) of an unlinked file: {a}");
    let a = a as u64;
    assert_eq!(w.peek(pid, a, 12), b"wine section");
    w.poke(pid, a + 0x8000, b"stored");
    assert_eq!(w.call(pid, nr::PREAD64, &[fd, buf, 6, 0x8000]), 6);
    assert_eq!(w.peek(pid, buf, 6), b"stored");
    // MAP_FIXED at KUSER_SHARED_DATA over nothing, an anonymous rw mapping
    // and a PROT_NONE reservation: each time the file's pages.
    let anon = MAP_PRIVATE | MAP_ANONYMOUS;
    for (what, prep) in [("nothing", None), ("anonymous rw", Some(PROT_RW)), ("PROT_NONE", Some(PROT_NONE))] {
        if let Some(prot) = prep {
            assert_eq!(w.call(pid, nr::MMAP, &[KUSD, 0x10000, prot, anon | MAP_FIXED, u64::MAX, 0]), KUSD as i64);
        }
        let k = w.call(pid, nr::MMAP, &[KUSD, 0x1000, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0x8000]);
        assert_eq!(k, KUSD as i64, "MAP_FIXED over {what}");
        assert_eq!(w.peek(pid, KUSD, 6), b"stored", "over {what}");
        assert_eq!(w.call(pid, nr::MUNMAP, &[KUSD, 0x10000]), 0);
    }
    // A private mapping of it is a copy of the same object.
    let p = w.call(pid, nr::MMAP, &[0, 0x1000, PROT_READ, MAP_PRIVATE, fd, 0]) as u64;
    assert_eq!(w.peek(pid, p, 12), b"wine section");
    // Closing the descriptor keeps it for the mappings; the last unmap
    // removes it (and writes nothing anywhere: it has no name).
    assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    assert_eq!(w.peek(pid, a + 0x8000, 6), b"stored");
    assert_eq!(w.orphans(), 1);
    assert_eq!(w.call(pid, nr::MUNMAP, &[p, 0x1000]), 0);
    assert_eq!(w.call(pid, nr::MUNMAP, &[a, 0x10000]), 0);
    w.l.shm_note();
    w.l.shm_sweep();
    w.pump();
    assert_eq!(w.orphans(), 0, "released with its last user");
    assert_eq!(w.open(pid, "/tmp/section", 0), -ENOENT, "and never written back under its old name");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn a_file_created_at_an_unlinked_files_path_is_another_file() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let old = w.open(pid, "/tmp/sec", O_RDWR | O_CREAT) as u64;
    assert_eq!(w.write_str(pid, old as i64, b"old object"), 10);
    w.unlink(pid, "/tmp/sec");
    let new = w.open(pid, "/tmp/sec", O_RDWR | O_CREAT) as u64;
    assert_eq!(w.write_str(pid, new as i64, b"NEW OBJECT"), 10);
    // Both shared and private mappings follow the descriptor, not the path.
    let a = w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, old, 0]) as u64;
    let b = w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, new, 0]) as u64;
    let pa = w.call(pid, nr::MMAP, &[0, 4096, PROT_READ, MAP_PRIVATE, old, 0]) as u64;
    assert_eq!(w.peek(pid, a, 10), b"old object");
    assert_eq!(w.peek(pid, b, 10), b"NEW OBJECT");
    assert_eq!(w.peek(pid, pa, 10), b"old object");
    w.poke(pid, a, b"OLD");
    assert_eq!(w.peek(pid, b, 10), b"NEW OBJECT", "no aliasing");
    // Mapped first, then the path is taken over: the same.
    let c = w.open(pid, "/tmp/other", O_RDWR | O_CREAT) as u64;
    assert_eq!(w.write_str(pid, c as i64, b"third"), 5);
    let m = w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, c, 0]) as u64;
    w.unlink(pid, "/tmp/other");
    let d = w.open(pid, "/tmp/other", O_RDWR | O_CREAT) as u64;
    assert_eq!(w.write_str(pid, d as i64, b"fourth"), 6);
    let m2 = w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, d, 0]) as u64;
    assert_eq!(w.peek(pid, m, 5), b"third");
    assert_eq!(w.peek(pid, m2, 6), b"fourth");
    for (addr, fd) in [(a, old), (b, new), (pa, old), (m, c), (m2, d)] {
        let _ = w.call(pid, nr::MUNMAP, &[addr, 4096]);
        let _ = w.call(pid, nr::CLOSE, &[fd]);
    }
    w.l.shm_note();
    w.l.shm_sweep();
    w.pump();
    // The named files were written back; the unlinked ones went.
    assert_eq!(w.slurp(pid, "/tmp/sec"), b"NEW OBJECT");
    assert_eq!(w.slurp(pid, "/tmp/other"), b"fourth");
    assert_eq!(w.orphans(), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn an_unlinked_file_passed_over_a_unix_socket_maps_the_same_pages() {
    const SOCK_STREAM: u64 = 1;
    let mut w = world();
    // wineserver: a section file, unlinked, mapped and passed to a client.
    let server = w.start("/bin/prog", &["wineserver"], rw());
    let (s, c) = w.socketpair(server, SOCK_STREAM);
    let client = w.call(server, nr::FORK, &[]) as Id;
    let fd = w.open(server, "/tmp/.wine-section", O_RDWR | O_CREAT) as u64;
    assert_eq!(w.call(server, nr::FTRUNCATE, &[fd, 8192]), 0);
    w.unlink(server, "/tmp/.wine-section");
    let mine = w.call(server, nr::MMAP, &[0, 8192, PROT_RW, MAP_SHARED, fd, 0]) as u64;
    w.poke(server, mine, b"from the server");
    assert_eq!(w.send_fds(server, s, &[fd]), 1);
    // The server lets go of its descriptor before the client maps it.
    assert_eq!(w.call(server, nr::CLOSE, &[fd]), 0);
    let got = w.recv_fd(client, c);
    let theirs = w.call(client, nr::MMAP, &[0, 8192, PROT_RW, MAP_SHARED, got, 0]);
    assert!(theirs > 0, "client mmap: {theirs}");
    let theirs = theirs as u64;
    assert_eq!(w.peek(client, theirs, 15), b"from the server", "the same pages");
    w.poke(client, theirs + 4096, b"from the client");
    assert_eq!(w.peek(server, mine + 4096, 15), b"from the client", "and back");
    // At KUSER_SHARED_DATA over a reservation in the client too.
    let k = w.call(client, nr::MMAP, &[KUSD, 0x10000, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, u64::MAX, 0]);
    assert_eq!(k, KUSD as i64);
    let k = w.call(client, nr::MMAP, &[KUSD, 4096, PROT_READ, MAP_SHARED | MAP_FIXED, got, 0]);
    assert_eq!(k, KUSD as i64);
    w.poke(server, mine + 20, b"live");
    assert_eq!(w.peek(client, KUSD + 20, 4), b"live");
    // A second unlinked file is a second object, never these pages.
    let other = w.open(server, "/tmp/.wine-section", O_RDWR | O_CREAT) as u64;
    w.unlink(server, "/tmp/.wine-section");
    assert_eq!(w.call(server, nr::FTRUNCATE, &[other, 4096]), 0);
    assert_eq!(w.send_fds(server, s, &[other]), 1);
    let got2 = w.recv_fd(client, c);
    let o = w.call(client, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, got2, 0]) as u64;
    assert_eq!(w.peek(client, o, 4), [0; 4]);
    assert_eq!(w.orphans(), 2);
    // Everyone leaves: both go.
    w.exit(client, 0);
    w.exit(server, 0);
    w.l.reap(client);
    w.l.reap(server);
    w.pump();
    assert_eq!(w.orphans(), 0);
    w.assert_no_leaks();
}
