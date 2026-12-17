//! Landlock ABI 1-3 and directory-scoped volume capabilities
//! ([`crate::landlock`], `PR_AETHERION_CAPS` `RESTRICT_DIRS` / `SCOPE_PATH`).

use super::*;
use crate::landlock::{DirScope, Entry, access, call, contains, fold, intersect, layer, pick};

const O_DIRECTORY: u64 = 0o200000;
const ALL_FS: u64 = access::ALL;
const RO: u64 = access::EXECUTE | access::READ_FILE | access::READ_DIR;

fn e(path: &str, rights: Rights) -> Entry {
    Entry { path: path.into(), obj: path.len() as u64, rights }
}

fn paths(set: &[Entry]) -> Vec<(String, Rights)> {
    set.iter().map(|e| (e.path.clone(), e.rights)).collect()
}

#[test]
fn access_bits_fold_into_volume_rights_narrowly() {
    // Whole classes grant; a partial grant inside a handled class does not.
    assert_eq!(fold(ALL_FS, ALL_FS, true), rw());
    assert_eq!(fold(ALL_FS, RO, true), Rights::READ);
    assert_eq!(fold(ALL_FS, access::READ_FILE, true), Rights::NONE, "no READ_DIR on a directory");
    assert_eq!(fold(ALL_FS, access::READ_FILE, false), Rights::READ, "a file needs READ_FILE only");
    assert_eq!(fold(ALL_FS, access::READ_FILE | access::WRITE_FILE | access::TRUNCATE, false), rw());
    assert_eq!(fold(ALL_FS, RO | access::MAKE_REG, true), Rights::READ, "creating alone is not WRITE");
    // Executing follows reading; it decides only when nothing else of the
    // class is handled.
    assert_eq!(fold(access::READ_FILE | access::READ_DIR, access::READ_FILE | access::READ_DIR, true), Rights::READ);
    assert_eq!(fold(access::EXECUTE, access::EXECUTE, false), Rights::READ);
    // Unhandled classes are given everywhere by the layer, not by the rule.
    let rs = crate::landlock::Ruleset { handled: access::WRITE_FILE, rules: vec![e("/tmp", Rights::WRITE)] };
    assert_eq!(paths(&layer(&rs)), vec![("/".into(), Rights::READ), ("/tmp".into(), rw())]);
}

#[test]
fn layers_close_over_ancestors_and_only_narrow() {
    assert!(contains("/", "/a") && contains("/a", "/a") && contains("/a", "/a/b"));
    assert!(!contains("/a", "/ab") && !contains("/a/b", "/a"));
    // A rule inherits what its ancestors give; one that adds nothing goes.
    let rs = crate::landlock::Ruleset {
        handled: ALL_FS,
        rules: vec![e("/usr", Rights::READ), e("/usr/lib", Rights::READ), e("/home/me", rw())],
    };
    let l = layer(&rs);
    assert_eq!(paths(&l), vec![("/home/me".into(), rw()), ("/usr".into(), Rights::READ)]);
    // Stacking: the intersection, path by path.
    let unscoped = vec![e("/", rw())];
    assert_eq!(intersect(&unscoped, &l), l);
    let second = vec![e("/home", Rights::READ), e("/usr", Rights::READ)];
    let both = intersect(&l, &second);
    assert_eq!(paths(&both), vec![("/home/me".into(), Rights::READ), ("/usr".into(), Rights::READ)]);
    // Nothing left at all: the root with no rights (path lookups only).
    let none = intersect(&both, &[e("/srv", rw())]);
    assert_eq!(paths(&none), vec![("/".into(), Rights::NONE)]);
    // The deepest scope containing a path is presented.
    let mut space = cherub_cap::CapSpace::<u8>::new();
    let table = space.create_table();
    let (c1, c2) = (space.insert_original(&table, 1, rw()).unwrap(), space.insert_original(&table, 2, rw()).unwrap());
    let cap = |h: u64| if h == 1 { c1 } else { c2 };
    let scopes = [
        DirScope { path: "/".into(), obj: 1, cap: cap(1), rights: Rights::READ },
        DirScope { path: "/tmp".into(), obj: 2, cap: cap(2), rights: rw() },
    ];
    assert_eq!(pick(&scopes, "/tmp/x", Rights::WRITE), Some(cap(2)));
    assert_eq!(pick(&scopes, "/etc/x", Rights::READ), Some(cap(1)));
    assert_eq!(pick(&scopes, "/etc/x", Rights::WRITE), None);
    assert_eq!(pick(&scopes, "/tmpx", Rights::WRITE), None);
}

impl World {
    fn ll_ruleset(&mut self, tid: Id, handled: u64) -> i64 {
        let a = self.scratch(tid, 4096);
        self.poke(tid, a, &handled.to_le_bytes());
        self.call(tid, call::CREATE_RULESET, &[a, 8, 0])
    }

    fn ll_rule(&mut self, tid: Id, rs: i64, path: &str, allowed: u64) -> i64 {
        let fd = self.open(tid, path, if path.ends_with("prog") { 0 } else { O_DIRECTORY });
        assert!(fd >= 0, "open {path}: {fd}");
        let a = self.scratch(tid, 4096);
        let mut b = allowed.to_le_bytes().to_vec();
        b.extend_from_slice(&(fd as i32).to_le_bytes());
        self.poke(tid, a, &b);
        let r = self.call(tid, call::ADD_RULE, &[rs as u64, 1, a, 0]);
        assert_eq!(self.call(tid, nr::CLOSE, &[fd as u64]), 0);
        r
    }

    fn ll_restrict(&mut self, tid: Id, rules: &[(&str, u64)]) {
        let rs = self.ll_ruleset(tid, ALL_FS);
        assert!(rs >= 0);
        for &(p, allowed) in rules {
            assert_eq!(self.ll_rule(tid, rs, p, allowed), 0, "rule {p}");
        }
        assert_eq!(self.call(tid, call::RESTRICT_SELF, &[rs as u64, 0]), 0);
        assert_eq!(self.call(tid, nr::CLOSE, &[rs as u64]), 0);
    }

    fn ll_mkdir(&mut self, tid: Id, path: &str) -> i64 {
        let p = self.cstr(tid, path);
        self.call(tid, nr::MKDIR, &[p, 0o755])
    }

    fn ll_rename(&mut self, tid: Id, from: &str, to: &str) -> i64 {
        let (a, b) = (self.cstr(tid, from), self.cstr(tid, to));
        self.call(tid, nr::RENAME, &[a, b])
    }

    fn ll_create(&mut self, tid: Id, path: &str) -> i64 {
        let fd = self.open(tid, path, O_WRONLY | O_CREAT);
        if fd >= 0 {
            assert_eq!(self.call(tid, nr::CLOSE, &[fd as u64]), 0);
            0
        } else {
            fd
        }
    }

    /// `PR_AETHERION_CAPS` `LIST`: (kind, rights word, handle).
    fn ll_list(&mut self, tid: Id) -> Vec<(u32, u32, u64)> {
        let buf = self.scratch(tid, 4096);
        let n = self.call(tid, nr::PRCTL, &[crate::caps::PR_AETHERION_CAPS, crate::caps::op::LIST, buf, 64]);
        assert!(n >= 0);
        let b = self.peek(tid, buf, n as usize * 16);
        b.chunks(16).map(|c| (g32(c, 0), g32(c, 4), g64(c, 8))).collect()
    }
}

#[test]
fn landlock_confines_the_volume_to_its_rules_and_is_inherited() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    for d in ["/tmp/ll", "/tmp/other"] {
        assert_eq!(w.ll_mkdir(pid, d), 0);
    }
    // The ABI and the refusals.
    assert_eq!(w.call(pid, call::CREATE_RULESET, &[0, 0, 1]), 3, "ABI version 3");
    assert_eq!(w.ll_ruleset(pid, 0), -ENOMSG);
    assert_eq!(w.ll_ruleset(pid, 1 << 15), -EINVAL, "ABI 4+ bits");
    let big = w.scratch(pid, 4096);
    w.poke(pid, big, &[ALL_FS.to_le_bytes(), 1u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, call::CREATE_RULESET, &[big, 16, 0]), -E2BIG, "network rules (ABI 4)");
    let rs = w.ll_ruleset(pid, access::READ_FILE | access::READ_DIR);
    assert!(rs >= 0);
    assert_eq!(w.ll_rule(pid, rs, "/tmp", access::WRITE_FILE), -EINVAL, "not handled");
    assert_eq!(w.ll_rule(pid, rs, "/bin/prog", access::READ_DIR), -EINVAL, "a directory right on a file");
    assert_eq!(w.ll_rule(pid, 0, "/tmp", access::READ_FILE), -EBADFD, "stdin is no ruleset");
    assert_eq!(w.call(pid, call::RESTRICT_SELF, &[rs as u64, 1]), -EINVAL);
    assert_eq!(w.call(pid, nr::CLOSE, &[rs as u64]), 0);
    // Restrict: /tmp/ll and /tmp/other read-write, /bin read-only.
    w.ll_restrict(pid, &[("/tmp/ll", ALL_FS), ("/tmp/other", ALL_FS), ("/bin", RO)]);
    assert_eq!(w.ll_create(pid, "/tmp/ll/a"), 0);
    assert_eq!(w.ll_mkdir(pid, "/tmp/ll/d"), 0);
    assert_eq!(w.ll_rename(pid, "/tmp/ll/a", "/tmp/ll/d/a"), 0, "within one scope");
    assert_eq!(w.ll_rename(pid, "/tmp/ll/d/a", "/tmp/other/a"), -EXDEV, "across scopes");
    assert_eq!(w.ll_rename(pid, "/tmp/ll", "/tmp/ll2"), -EACCES, "the scope itself");
    assert_eq!(w.open(pid, "/etc/motd", 0), -EACCES);
    assert_eq!(w.ll_create(pid, "/tmp/x"), -EACCES);
    assert_eq!(w.ll_mkdir(pid, "/etc/d"), -EACCES);
    assert_eq!(w.ll_create(pid, "/bin/new"), -EACCES, "read-only scope");
    assert_eq!(w.slurp(pid, "/bin/script")[..2], *b"#!");
    // Path lookups and stat stay possible everywhere.
    let st = w.scratch(pid, 4096);
    let motd = w.cstr(pid, "/etc/motd");
    assert_eq!(w.call(pid, nr::STAT, &[motd, st]), 0);
    // /proc keeps its own capability.
    assert!(!w.slurp(pid, "/proc/self/status").is_empty());
    // LIST: the scopes, marked; SCOPE_PATH names them.
    let scopes: Vec<_> = w.ll_list(pid).into_iter().filter(|&(k, r, _)| k == 1 && r & 0x100 != 0).collect();
    assert_eq!(scopes.len(), 3);
    let buf = w.scratch(pid, 4096);
    let mut names = Vec::new();
    for &(_, r, h) in &scopes {
        let n = w.call(pid, nr::PRCTL, &[crate::caps::PR_AETHERION_CAPS, crate::caps::op::SCOPE_PATH, h, buf, 64]);
        names.push((String::from_utf8(w.peek(pid, buf, n as usize)).unwrap(), r & 7));
    }
    names.sort();
    assert_eq!(names, vec![("/bin".into(), 1), ("/tmp/ll".into(), 3), ("/tmp/other".into(), 3)]);
    // A child inherits the scopes and can be narrowed further.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    w.pump();
    assert_eq!(w.open(child, "/etc/motd", 0), -EACCES, "inherited");
    assert_eq!(w.ll_create(child, "/tmp/ll/c"), 0);
    w.ll_restrict(child, &[("/tmp/ll", RO), ("/bin", RO)]);
    assert_eq!(w.ll_create(child, "/tmp/ll/c2"), -EACCES, "the second layer narrows");
    assert_eq!(w.slurp(child, "/tmp/ll/c"), b"");
    // It survives execve, which itself needs READ in scope.
    let prog = w.cstr(child, "/bin/prog");
    assert_eq!(w.sys(child, nr::EXECVE, &[prog, 0, 0]), Out::Val(0));
    assert_eq!(w.ll_create(child, "/tmp/ll/c3"), -EACCES);
    w.ll_restrict(child, &[("/tmp/ll", RO)]);
    let prog = w.cstr(child, "/bin/prog");
    assert_eq!(w.call(child, nr::EXECVE, &[prog, 0, 0]), -EACCES, "/bin is out of scope now");
    // RESTRICT_DIRS through PR_AETHERION_CAPS, then RESTRICT(VOLUME).
    let fd = w.open(pid, "/tmp/ll", O_DIRECTORY);
    let ent = w.scratch(pid, 4096);
    w.poke(pid, ent, &[(fd as i32).to_le_bytes(), 3u32.to_le_bytes()].concat());
    let caps = crate::caps::PR_AETHERION_CAPS;
    assert_eq!(w.call(pid, nr::PRCTL, &[caps, crate::caps::op::RESTRICT_DIRS, ent, 1]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    assert_eq!(w.open(pid, "/bin/prog", 0), -EACCES);
    assert_eq!(w.ll_create(pid, "/tmp/ll/b"), 0);
    assert_eq!(w.call(pid, nr::PRCTL, &[caps, crate::caps::op::RESTRICT, 1, 1]), 0);
    assert_eq!(w.ll_create(pid, "/tmp/ll/b2"), -EACCES, "read-only now");
    assert_eq!(w.slurp(pid, "/tmp/ll/b"), b"");
    // Not checkpointable; everything goes at exit.
    w.exit(child, 0);
    w.l.reap(child);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.pump();
    w.assert_no_leaks();
}

#[test]
fn a_scope_is_checked_by_object_after_links() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.ll_mkdir(pid, "/tmp/box"), 0);
    // A link inside the scope pointing out of it leads nowhere.
    let (t, l) = (w.cstr(pid, "/etc"), w.cstr(pid, "/tmp/box/out"));
    assert_eq!(w.call(pid, nr::SYMLINK, &[t, l]), 0);
    w.ll_restrict(pid, &[("/tmp/box", ALL_FS)]);
    assert_eq!(w.open(pid, "/tmp/box/out/motd", 0), -EACCES);
    assert_eq!(w.ll_create(pid, "/tmp/box/out/new"), -EACCES);
    assert_eq!(w.open(pid, "/tmp/box/../../etc/motd", 0), -EACCES);
    assert_eq!(w.ll_create(pid, "/tmp/box/in"), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.pump();
    w.assert_no_leaks();
}

/// `prctl(PR_SET_NO_NEW_PRIVS)` / `PR_GET_NO_NEW_PRIVS` (issue #39), as a
/// Landlock user calls them before `landlock_restrict_self`.
#[test]
fn no_new_privs_is_sticky_inherited_and_precedes_landlock() {
    const SET: u64 = 38;
    const GET: u64 = 39;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let status = |w: &mut World, pid: Id| {
        let s = String::from_utf8(w.slurp(pid, &format!("/proc/{pid}/status"))).unwrap();
        s.lines().find_map(|l| l.strip_prefix("NoNewPrivs:\t").map(String::from)).expect("NoNewPrivs line")
    };
    // Off at start; Linux's argument checks.
    assert_eq!(w.call(pid, nr::PRCTL, &[GET, 0, 0, 0, 0]), 0);
    assert_eq!(status(&mut w, pid), "0");
    for bad in [[GET, 1, 0, 0, 0], [GET, 0, 1, 0, 0], [GET, 0, 0, 1, 0], [GET, 0, 0, 0, 1]] {
        assert_eq!(w.call(pid, nr::PRCTL, &bad), -EINVAL, "GET {bad:?}");
    }
    for bad in [[SET, 0, 0, 0, 0], [SET, 2, 0, 0, 0], [SET, 1, 1, 0, 0], [SET, 1, 0, 1, 0], [SET, 1, 0, 0, 1]] {
        assert_eq!(w.call(pid, nr::PRCTL, &bad), -EINVAL, "SET {bad:?}");
    }
    assert_eq!(w.call(pid, nr::PRCTL, &[GET, 0, 0, 0, 0]), 0, "nothing set by a refused call");
    // A forked child before the flag does not get it later.
    let early = w.call(pid, nr::FORK, &[]) as Id;
    // Set, read back, set again; it cannot be cleared.
    assert_eq!(w.call(pid, nr::PRCTL, &[SET, 1, 0, 0, 0]), 0);
    assert_eq!(w.call(pid, nr::PRCTL, &[GET, 0, 0, 0, 0]), 1);
    assert_eq!(w.call(pid, nr::PRCTL, &[SET, 1, 0, 0, 0]), 0, "setting it again");
    assert_eq!(w.call(pid, nr::PRCTL, &[SET, 0, 0, 0, 0]), -EINVAL, "never cleared");
    assert_eq!(w.call(pid, nr::PRCTL, &[GET, 0, 0, 0, 0]), 1);
    assert_eq!(status(&mut w, pid), "1");
    assert_eq!(w.call(early, nr::PRCTL, &[GET, 0, 0, 0, 0]), 0, "forked before");
    assert_eq!(w.sys(early, nr::EXIT_GROUP, &[0]), Out::Exit);
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::WAIT4, &[early as u64, st, 0, 0]), i64::from(early));
    // A thread shares it (one per process).
    let stack = w.scratch(pid, 4 * 4096) + 4 * 4096;
    let t = w.call(pid, nr::CLONE, &[0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000 | 0x80000, stack, 0, 0, 0]);
    assert!(t > 0, "clone: {t}");
    assert_eq!(w.call(t as Id, nr::PRCTL, &[GET, 0, 0, 0, 0]), 1, "a thread");
    // fork inherits it, execve keeps it.
    for d in ["/tmp/nnp", "/tmp/nnp-out"] {
        assert_eq!(w.ll_mkdir(pid, d), 0);
    }
    let child = w.call(pid, nr::FORK, &[]) as Id;
    w.pump();
    assert_eq!(w.call(child, nr::PRCTL, &[GET, 0, 0, 0, 0]), 1, "inherited by fork");
    let prog = w.cstr(child, "/bin/prog");
    assert_eq!(w.sys(child, nr::EXECVE, &[prog, 0, 0]), Out::Val(0));
    assert_eq!(w.call(child, nr::PRCTL, &[GET, 0, 0, 0, 0]), 1, "kept by execve");
    assert_eq!(status(&mut w, child), "1");
    // What a Landlock user does next: confine itself beneath one directory.
    w.ll_restrict(child, &[("/tmp/nnp", ALL_FS), ("/bin", RO)]);
    assert_eq!(w.ll_create(child, "/tmp/nnp/inside"), 0);
    assert_eq!(w.ll_create(child, "/tmp/nnp-out/x"), -EACCES);
    assert_eq!(w.open(child, "/etc/motd", 0), -EACCES);
    assert_eq!(w.call(child, nr::PRCTL, &[GET, 0, 0, 0, 0]), 1, "still set once restricted");
    assert_eq!(w.sys(child, nr::EXIT_GROUP, &[0]), Out::Exit);
    assert_eq!(w.call(pid, nr::WAIT4, &[child as u64, st, 0, 0]), i64::from(child));
    // As for root on Linux (CAP_SYS_ADMIN), the restriction does not need
    // the flag: a process that never set it may restrict itself too.
    let other = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.call(other, nr::PRCTL, &[GET, 0, 0, 0, 0]), 0, "per process");
    w.ll_restrict(other, &[("/tmp/nnp", ALL_FS)]);
    assert_eq!(w.ll_create(other, "/tmp/x"), -EACCES);
    for p in [other, pid] {
        let rest: Vec<Id> = w.l.procs[&p].threads.iter().copied().filter(|&x| x != p).collect();
        w.exit(p, 0);
        for o in rest {
            assert_eq!(w.resume(o), Out::Exit);
        }
        w.l.reap(p);
    }
    w.assert_no_leaks();
}

#[test]
fn hard_links_stay_inside_one_scope() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    for d in ["/tmp/ll", "/tmp/other"] {
        assert_eq!(w.ll_mkdir(pid, d), 0);
    }
    assert_eq!(w.ll_create(pid, "/tmp/outside"), 0);
    w.ll_restrict(pid, &[("/tmp/ll", ALL_FS), ("/tmp/other", ALL_FS), ("/bin", RO)]);
    assert_eq!(w.ll_create(pid, "/tmp/ll/a"), 0);
    assert_eq!(w.hl_link(pid, "/tmp/ll/a", "/tmp/ll/b"), 0, "within one scope");
    assert_eq!(w.hl_stat(pid, "/tmp/ll/b", true).unwrap().1, 2);
    assert_eq!(w.hl_link(pid, "/tmp/ll/a", "/tmp/other/a"), -EXDEV, "across scopes");
    assert_eq!(w.hl_link(pid, "/tmp/outside", "/tmp/ll/in"), -EACCES, "a file from outside, into a scope");
    assert_eq!(w.hl_link(pid, "/tmp/ll/a", "/tmp/out2"), -EACCES, "out of every scope");
    assert_eq!(w.hl_link(pid, "/bin/prog", "/bin/prog2"), -EACCES, "a read-only scope");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
