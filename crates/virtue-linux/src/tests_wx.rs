//! The W^X compatibility opt-in (PUI-42): `prctl(PR_AETHERION_WX)`, the
//! capability (kind 15), what stays refused, fork, exec, checkpoints.

use super::*;
use crate::caps::{self, kind};
use crate::mm::PAGE;
use crate::wx::{PR_AETHERION_WX, op};

const RWX: u64 = 7;
const PRIVATE_ANON: u64 = 0x22;

impl World {
    fn wx(&mut self, tid: Id, o: u64) -> i64 {
        self.call(tid, nr::PRCTL, &[PR_AETHERION_WX, o, 0, 0, 0])
    }

    fn rwx_anon(&mut self, tid: Id) -> i64 {
        self.call(tid, nr::MMAP, &[0, PAGE, RWX, PRIVATE_ANON, u64::MAX, 0])
    }

    fn maps(&mut self, tid: Id) -> String {
        String::from_utf8(self.slurp(tid, "/proc/self/maps")).unwrap()
    }

    fn reap_child(&mut self, parent: Id, child: Id) {
        assert_eq!(self.sys(child, nr::EXIT_GROUP, &[0]), Out::Exit);
        let st = self.scratch(parent, PAGE);
        assert_eq!(self.call(parent, nr::WAIT4, &[child as u64, st, 0, 0]), i64::from(child));
    }
}

#[test]
fn w_x_is_refused_until_the_process_opts_in() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // Default: W^X, as ever.
    assert_eq!(w.wx(pid, op::GET), 0);
    assert_eq!(w.rwx_anon(pid), -EACCES);
    let a = w.call(pid, nr::MMAP, &[0, PAGE, 3, PRIVATE_ANON, u64::MAX, 0]) as u64;
    assert_eq!(w.call(pid, nr::MPROTECT, &[a, PAGE, RWX]), -EACCES);
    assert_eq!(w.call(pid, nr::PRCTL, &[PR_AETHERION_WX, op::ENABLE, 1, 0, 0]), -EINVAL);
    assert_eq!(w.wx(pid, 9), -EINVAL);
    // Opted in: private W+X memory, written and mapped rwx.
    assert_eq!(w.wx(pid, op::ENABLE), 0);
    assert_eq!(w.wx(pid, op::ENABLE), 0, "idempotent");
    assert_eq!(w.wx(pid, op::GET), 1);
    assert_eq!(w.l.stats.wx_enabled, 1);
    let x = w.rwx_anon(pid) as u64;
    w.poke(pid, x, &[0xb8, 42, 0, 0, 0, 0xc3]);
    assert_eq!(w.peek(pid, x, 6), [0xb8, 42, 0, 0, 0, 0xc3]);
    assert!(w.maps(pid).contains(&format!("{x:x}-{:x} rwxp", x + PAGE)), "{}", w.maps(pid));
    // An existing rw- page with contents becomes rwx, then r-x.
    w.poke(pid, a, b"code");
    assert_eq!(w.call(pid, nr::MPROTECT, &[a, PAGE, RWX]), 0);
    assert_eq!(w.peek(pid, a, 4), b"code");
    assert_eq!(w.call(pid, nr::MPROTECT, &[a, PAGE, 5]), 0);
    // Shared memory stays never executable.
    let sh = w.call(pid, nr::MMAP, &[0, PAGE, RWX, 0x21, u64::MAX, 0]);
    assert_eq!(sh, -EACCES, "MAP_SHARED | MAP_ANONYMOUS W+X");
    let name = w.cstr(pid, "m");
    let fd = w.call(pid, nr::MEMFD_CREATE, &[name, 0]);
    assert_eq!(w.call(pid, nr::FTRUNCATE, &[fd as u64, PAGE]), 0);
    assert_eq!(w.call(pid, nr::MMAP, &[0, PAGE, RWX, 1, fd as u64, 0]), -EACCES, "memfd W+X");
    assert_eq!(w.call(pid, nr::MMAP, &[0, PAGE, RWX, 2, fd as u64, 0]), -EACCES, "private memfd W+X");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn the_opt_in_needs_the_capability() {
    let mut w = world();
    // A reader holds no kind-15 capability.
    let r = w.start("/bin/prog", &["prog"], Rights::READ);
    assert_eq!(w.call(r, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::GET_CHILD_SCOPE, 15, 0]), 0);
    assert_eq!(w.wx(r, op::ENABLE), -EPERM);
    assert_eq!(w.rwx_anon(r), -EACCES);
    w.exit(r, 0);
    w.l.reap(r);
    // A writer holds EXECUTE; its children do not unless its scope says so.
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert!(w.l.procs[&pid].wx.is_some_and(|c| c.rights() == Rights::EXECUTE));
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::GET_CHILD_SCOPE, 15, 0]), 0);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert!(w.l.procs[&child].wx.is_none());
    assert_eq!(w.wx(child, op::ENABLE), -EPERM);
    w.reap_child(pid, child);
    // `SET_CHILD_SCOPE(0, ..)` leaves kind 15 alone; naming it passes it on.
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::SET_CHILD_SCOPE, 0, 7]), 0);
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::GET_CHILD_SCOPE, 15, 0]), 0);
    let scope15 = u64::from(kind::WX_COMPAT);
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::SET_CHILD_SCOPE, scope15, 4]), 0);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert!(w.l.procs[&child].wx.is_some());
    assert_eq!(w.wx(child, op::GET), 0, "the capability, not the opt-in");
    assert_eq!(w.wx(child, op::ENABLE), 0);
    w.reap_child(pid, child);
    // RESTRICT(15, 0): gone for good.
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::RESTRICT, scope15, 0]), 0);
    assert_eq!(w.wx(pid, op::ENABLE), -EPERM);
    w.exit(pid, 0);
    w.l.reap(pid);
    // MDWE keeps a process that asked for strictness strict.
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.call(pid, nr::PRCTL, &[crate::syscalls::mdwe::PR_SET_MDWE, 1, 0, 0, 0]), 0);
    assert_eq!(w.wx(pid, op::ENABLE), -EPERM);
    w.exit(pid, 0);
    w.l.reap(pid);
    // Gone from the registry (revoked above it): refused at once.
    let pid = w.start("/bin/prog", &["prog"], rw());
    let (agent, wx) = (w.l.procs[&pid].agent, w.l.procs[&pid].wx.unwrap());
    w.h.reg.delete(agent, wx).unwrap();
    assert_eq!(w.wx(pid, op::ENABLE), -EPERM);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn fork_exec_and_mdwe_after_the_opt_in() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.wx(pid, op::ENABLE), 0);
    let x = w.rwx_anon(pid) as u64;
    w.poke(pid, x, &[0x90, 0xc3]);
    // A child without the capability: its copy of the area is rw-.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.wx(child, op::GET), 0);
    assert!(w.maps(child).contains(&format!("{x:x}-{:x} rw-p", x + PAGE)), "{}", w.maps(child));
    assert_eq!(w.peek(child, x, 2), [0x90, 0xc3]);
    assert_eq!(w.call(child, nr::MPROTECT, &[x, PAGE, RWX]), -EACCES);
    w.reap_child(pid, child);
    // With it: rwx stays.
    let scope15 = u64::from(kind::WX_COMPAT);
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::SET_CHILD_SCOPE, scope15, 4]), 0);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.wx(child, op::GET), 1);
    assert!(w.maps(child).contains(&format!("{x:x}-{:x} rwxp", x + PAGE)));
    assert_eq!(w.peek(child, x, 2), [0x90, 0xc3]);
    // MDWE set after the opt-in still refuses W+X from then on.
    assert_eq!(w.call(child, nr::PRCTL, &[crate::syscalls::mdwe::PR_SET_MDWE, 1, 0, 0, 0]), 0);
    assert_eq!(w.rwx_anon(child), -EACCES);
    assert_eq!(w.call(child, nr::MPROTECT, &[x, PAGE, 3]), 0);
    assert_eq!(w.call(child, nr::MPROTECT, &[x, PAGE, RWX]), -EACCES);
    w.reap_child(pid, child);
    // execve: a new memory, W^X again.
    let path = w.cstr(pid, "/bin/prog");
    assert_eq!(w.sys(pid, nr::EXECVE, &[path, 0, 0]), Out::Val(0));
    assert_eq!(w.wx(pid, op::GET), 0);
    assert_eq!(w.rwx_anon(pid), -EACCES);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn an_opted_in_process_is_not_checkpointed() {
    use super::checkpoints::park_all;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.wx(pid, op::ENABLE), 0);
    park_all(&mut w, pid, &[]);
    assert_eq!(w.l.capture(pid, 1).unwrap_err(), EOPNOTSUPP);
    w.l.thaw(pid);
    w.pump();
    let _ = w.l.resume_parked(&mut w.h, pid);
    w.exit(pid, 0);
    w.l.reap(pid);
    assert_eq!(w.l.checkpoint_holds(), 0);
    w.assert_no_leaks();
}
