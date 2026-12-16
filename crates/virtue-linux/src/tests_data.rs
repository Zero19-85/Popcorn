//! The persistent `/data` volume: capability kind 14, routing by path,
//! `EXDEV` across volumes, links across the mount point, object numbers
//! kept apart, attenuation and Landlock scopes on it.

use super::*;
use crate::caps::{PR_AETHERION_CAPS, SCOPED, kind, op};
use crate::landlock::{access, call};

const O_DIRECTORY: u64 = 0o200000;
const O_TRUNC: u64 = 0o1000;

impl World {
    /// Serve a formatted `/data` volume (volume 2) holding `/keep` and
    /// `/sub`, and hand the personality its capability, as the kernel does
    /// before the personality starts.
    fn mount_data(&mut self) {
        let mut disk = MemDisk::new(1024);
        AetherionFs::format(&mut disk, [2; 16]).unwrap();
        let fs = AetherionFs::mount(disk, [9; 32]).unwrap();
        let mut vol = Volume::new(2, fs);
        let reg = &mut self.h.reg;
        let cap = vol.grant(reg, self.me, Rights::ALL).unwrap();
        vol.mkdir(reg, self.me, cap, "/sub").unwrap();
        put_file(&mut vol, reg, self.me, cap, "/keep", b"kept on data\n");
        vol.sync(reg, self.me, cap).unwrap();
        self.h.data = Some(vol);
        self.l.cfg.data = Some(cap);
        self.caps0 += 1;
    }

    fn dt_put(&mut self, pid: Id, path: &str, data: &[u8]) -> i64 {
        let fd = self.open(pid, path, O_CREAT | O_WRONLY | O_TRUNC);
        if fd < 0 {
            return fd;
        }
        assert_eq!(self.write_str(pid, fd, data), data.len() as i64);
        assert_eq!(self.call(pid, nr::CLOSE, &[fd as u64]), 0);
        0
    }

    /// `(st_dev, st_ino)` of `path`.
    fn dt_stat(&mut self, pid: Id, path: &str) -> Result<(u64, u64), i64> {
        let p = self.cstr(pid, path);
        let buf = self.scratch(pid, 4096);
        match self.call(pid, nr::STAT, &[p, buf]) {
            0 => {
                let b = self.peek(pid, buf, 144);
                Ok((g64(&b, 0), g64(&b, 8)))
            }
            e => Err(e),
        }
    }

    fn dt_rename(&mut self, pid: Id, from: &str, to: &str) -> i64 {
        let (a, b) = (self.cstr(pid, from), self.cstr(pid, to));
        self.call(pid, nr::RENAME, &[a, b])
    }

    fn dt_ln(&mut self, pid: Id, target: &str, path: &str) -> i64 {
        let (t, p) = (self.cstr(pid, target), self.cstr(pid, path));
        self.call(pid, nr::SYMLINK, &[t, p])
    }

    /// `PR_AETHERION_CAPS` `LIST`: (kind, rights word).
    fn dt_list(&mut self, pid: Id) -> Vec<(u32, u32)> {
        let buf = self.scratch(pid, 4096);
        let n = self.call(pid, nr::PRCTL, &[PR_AETHERION_CAPS, op::LIST, buf, 64]);
        assert!(n >= 0);
        let b = self.peek(pid, buf, n as usize * 16);
        b.chunks(16).map(|c| (g32(c, 0), g32(c, 4))).collect()
    }

    /// Landlock: handle every file-system access, allow `rules`.
    fn dt_landlock(&mut self, pid: Id, rules: &[(&str, u64)]) {
        let a = self.scratch(pid, 4096);
        self.poke(pid, a, &access::ALL.to_le_bytes());
        let rs = self.call(pid, call::CREATE_RULESET, &[a, 8, 0]);
        assert!(rs >= 0);
        for &(path, allowed) in rules {
            let fd = self.open(pid, path, O_DIRECTORY);
            assert!(fd >= 0, "open {path}: {fd}");
            let mut b = allowed.to_le_bytes().to_vec();
            b.extend_from_slice(&(fd as i32).to_le_bytes());
            self.poke(pid, a, &b);
            assert_eq!(self.call(pid, call::ADD_RULE, &[rs as u64, 1, a, 0]), 0, "rule {path}");
            assert_eq!(self.call(pid, nr::CLOSE, &[fd as u64]), 0);
        }
        assert_eq!(self.call(pid, call::RESTRICT_SELF, &[rs as u64, 0]), 0);
        assert_eq!(self.call(pid, nr::CLOSE, &[rs as u64]), 0);
    }
}

const MOTD: &[u8] = b"hello aetherion\n";

#[test]
fn data_is_a_volume_of_its_own_behind_one_mount_point() {
    let mut w = world();
    w.mount_data();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // Reads and writes land on the `/data` volume, never the root's.
    assert_eq!(w.slurp(pid, "/data/keep"), b"kept on data\n");
    assert_eq!(w.dt_put(pid, "/data/sub/new", b"fresh"), 0);
    assert_eq!(w.slurp(pid, "/data/sub/new"), b"fresh");
    assert!(w.h.data.as_mut().unwrap().fs().lookup("/sub/new").is_ok());
    assert!(w.h.vol.as_mut().unwrap().fs().lookup("/sub").is_err());
    // A device of its own; inode numbers of its own (the two roots share
    // the number, not the device).
    let (droot, rroot) = (w.dt_stat(pid, "/data").unwrap(), w.dt_stat(pid, "/").unwrap());
    assert_eq!((droot.0, rroot.0), (0x0802, 0x0801));
    assert_eq!(droot.1, rroot.1);
    // `EXDEV` across the volumes, either way; a rename inside works.
    assert_eq!(w.dt_rename(pid, "/etc/motd", "/data/motd"), -EXDEV);
    assert_eq!(w.dt_rename(pid, "/data/keep", "/tmp/keep"), -EXDEV);
    assert_eq!(w.dt_rename(pid, "/data/sub/new", "/data/new"), 0);
    assert_eq!(w.slurp(pid, "/data/new"), b"fresh");
    // `ls /` shows the mount point; `ls /data` the volume, by `stat`'s numbers.
    assert_eq!(w.ls(pid, "/").iter().filter(|n| *n == "data").count(), 1);
    let mut names = w.ls(pid, "/data");
    names.sort();
    assert_eq!(names, ["keep", "new", "sub"]);
    // Links across the mount point: an absolute target and `..` at the
    // root leave `/data`; a link on the root leads into it.
    assert_eq!(w.dt_ln(pid, "/etc/motd", "/data/motd"), 0);
    assert_eq!(w.slurp(pid, "/data/motd"), MOTD);
    assert_eq!(w.slurp(pid, "/data/../etc/motd"), MOTD);
    assert_eq!(w.slurp(pid, "/data/sub/../../etc/./motd"), MOTD);
    assert_eq!(w.dt_ln(pid, "/data/new", "/tmp/tonew"), 0);
    assert_eq!(w.slurp(pid, "/tmp/tonew"), b"fresh");
    assert_eq!(w.dt_ln(pid, "../new", "/data/sub/up"), 0);
    assert_eq!(w.slurp(pid, "/data/sub/up"), b"fresh");
    assert_eq!(w.dt_ln(pid, "/tmp", "/data/tmp"), 0);
    assert_eq!(w.dt_put(pid, "/data/tmp/through", b"on the root"), 0);
    assert_eq!(w.slurp(pid, "/tmp/through"), b"on the root");
    assert!(w.h.vol.as_mut().unwrap().fs().lookup("/tmp/through").is_ok());
    // A working directory on `/data`: relative paths stay there.
    let sub = w.cstr(pid, "/data/sub");
    assert_eq!(w.call(pid, nr::CHDIR, &[sub]), 0);
    assert_eq!(w.slurp(pid, "../keep"), b"kept on data\n");
    assert_eq!(w.slurp(pid, "../../etc/motd"), MOTD);
    // A program on `/data` runs.
    let prog = w.slurp(pid, "/bin/prog");
    assert_eq!(w.dt_put(pid, "/data/prog", &prog), 0);
    let child = w.start("/data/prog", &["prog"], rw());
    w.exit(child, 0);
    w.pump();
    // `sync` commits both volumes; `/proc/mounts` lists it.
    assert_eq!(w.call(pid, nr::SYNC, &[]), 0);
    let mounts = w.slurp(pid, "/proc/mounts");
    assert!(mounts.starts_with(b"aetherionfs / aetherionfs rw 0 0\naetherionfs /data aetherionfs rw 0 0\n"));
    w.exit(pid, 0);
    w.pump();
    w.assert_no_leaks();
}

#[test]
fn objects_of_the_two_volumes_never_mix() {
    let mut w = world();
    w.mount_data();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // A `/data` file with the inode number of `/etc/motd`.
    let motd = w.dt_stat(pid, "/etc/motd").unwrap();
    let mut twin = None;
    for i in 0..64 {
        let p = alloc::format!("/data/f{i}");
        assert_eq!(w.dt_put(pid, &p, b"DATA DATA DATA D"), 0);
        if w.dt_stat(pid, &p).unwrap().1 == motd.1 {
            twin = Some(p);
            break;
        }
    }
    let twin = twin.expect("a /data object numbered as /etc/motd");
    // Both mapped shared at once: two caches, never one.
    let map = |w: &mut World, path: &str| {
        let fd = w.open(pid, path, 2);
        assert!(fd >= 0);
        let a = w.call(pid, nr::MMAP, &[0, 4096, 3, 1, fd as u64, 0]);
        assert!(a > 0, "mmap {path}: {a}");
        assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
        a as u64
    };
    let (a, b) = (map(&mut w, "/etc/motd"), map(&mut w, &twin));
    assert_eq!(w.peek(pid, a, 5), b"hello");
    assert_eq!(w.peek(pid, b, 5), b"DATA ");
    w.poke(pid, b, b"twin!");
    assert_eq!(w.peek(pid, a, 5), b"hello");
    assert_eq!(w.call(pid, nr::MSYNC, &[b, 4096, 4]), 0);
    assert_eq!(w.slurp(pid, "/etc/motd"), MOTD);
    assert_eq!(&w.slurp(pid, &twin)[..5], b"twin!");
    for va in [a, b] {
        assert_eq!(w.call(pid, nr::MUNMAP, &[va, 4096]), 0);
    }
    w.exit(pid, 0);
    w.pump();
    w.assert_no_leaks();
}

#[test]
fn the_data_capability_is_kind_14_and_attenuates() {
    let mut w = world();
    w.mount_data();
    // A reader holds it READ only.
    let reader = w.start("/bin/prog", &["prog"], Rights::READ);
    assert!(w.dt_list(reader).contains(&(kind::DATA_VOLUME, 1)));
    assert_eq!(w.slurp(reader, "/data/keep"), b"kept on data\n");
    assert_eq!(w.dt_put(reader, "/data/x", b"no"), -EACCES);
    w.exit(reader, 0);
    // A writer that restricts `/data` to READ keeps writing the root.
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert!(w.dt_list(pid).iter().any(|&(k, r)| k == kind::DATA_VOLUME && r & 3 == 3));
    let restrict = [PR_AETHERION_CAPS, op::RESTRICT, u64::from(kind::DATA_VOLUME), 1];
    assert_eq!(w.call(pid, nr::PRCTL, &restrict), 0);
    assert_eq!(w.dt_put(pid, "/data/x", b"no"), -EACCES);
    assert_eq!(w.dt_put(pid, "/tmp/x", b"yes"), 0);
    assert_eq!(w.slurp(pid, "/data/keep"), b"kept on data\n");
    // Without its capability the volume is out of reach.
    let restrict = [PR_AETHERION_CAPS, op::RESTRICT, u64::from(kind::DATA_VOLUME), 0];
    assert_eq!(w.call(pid, nr::PRCTL, &restrict), 0);
    assert_eq!(w.open(pid, "/data/keep", 0), -EACCES);
    w.exit(pid, 0);
    w.pump();
    w.assert_no_leaks();
}

#[test]
fn landlock_scopes_reach_into_data() {
    let mut w = world();
    w.mount_data();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let ro = access::EXECUTE | access::READ_FILE | access::READ_DIR;
    w.dt_landlock(pid, &[("/etc", ro), ("/data/sub", access::ALL)]);
    assert_eq!(w.slurp(pid, "/etc/motd"), MOTD);
    assert_eq!(w.dt_put(pid, "/data/sub/in", b"scoped"), 0);
    assert_eq!(w.slurp(pid, "/data/sub/in"), b"scoped");
    assert!(w.h.data.as_mut().unwrap().fs().lookup("/sub/in").is_ok());
    assert_eq!(w.open(pid, "/data/keep", 0), -EACCES, "outside its /data scope");
    assert_eq!(w.dt_put(pid, "/data/x", b"no"), -EACCES);
    assert_eq!(w.dt_put(pid, "/tmp/x", b"no"), -EACCES);
    // Its scopes are listed by volume, marked.
    let list = w.dt_list(pid);
    assert!(list.contains(&(kind::DATA_VOLUME, 3 | SCOPED)), "{list:?}");
    assert!(list.iter().any(|&(k, r)| k == kind::VOLUME && r & SCOPED != 0));
    assert!(!list.iter().any(|&(k, r)| k == kind::DATA_VOLUME && r & SCOPED == 0), "no whole-volume capability left");
    w.exit(pid, 0);
    // A layer that handles writes only leaves `/data` readable.
    let pid = w.start("/bin/prog", &["prog"], rw());
    let a = w.scratch(pid, 4096);
    w.poke(pid, a, &access::WRITE_FILE.to_le_bytes());
    let rs = w.call(pid, call::CREATE_RULESET, &[a, 8, 0]);
    assert_eq!(w.call(pid, call::RESTRICT_SELF, &[rs as u64, 0]), 0);
    assert_eq!(w.slurp(pid, "/data/keep"), b"kept on data\n");
    assert_eq!(w.dt_put(pid, "/data/keep", b"no"), -EACCES);
    assert_eq!(w.call(pid, nr::CLOSE, &[rs as u64]), 0);
    w.exit(pid, 0);
    w.pump();
    w.assert_no_leaks();
}
