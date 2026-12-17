//! Shared futexes ([`crate::futex::key`]) and `MAP_SHARED | MAP_ANONYMOUS`.

use super::*;

const WAIT: u64 = 0;
const WAKE: u64 = 1;
const CMP_REQUEUE: u64 = 4;
const PRIVATE: u64 = 128;

/// A one-page memfd mapped `MAP_SHARED` rw- by `tid`: (fd, address).
fn memfd_page(w: &mut World, tid: Id) -> (u64, u64) {
    let name = w.cstr(tid, "futex");
    let m = w.call(tid, nr::MEMFD_CREATE, &[name, 0]) as u64;
    assert_eq!(w.call(tid, nr::FTRUNCATE, &[m, 4096]), 0);
    (m, w.call(tid, nr::MMAP, &[0, 4096, 3, 1, m, 0]) as u64)
}

#[test]
fn shared_futexes_meet_across_processes_at_any_address() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let (m, a) = memfd_page(&mut w, pid);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    // The child maps the same memfd again: another address, the same page.
    let b = w.call(child, nr::MMAP, &[0, 4096, 3, 1, m, 0]) as u64;
    assert_ne!(a, b);
    // A second thread of the child makes the child's own calls while its
    // first one sleeps.
    let stack = w.scratch(child, 2 * 4096) + 2 * 4096;
    let ct = w.call(child, nr::CLONE, &[THREAD_FLAGS & !0x200000, stack, stack - 8, 0, 0]) as Id;
    let waits = w.l.stats.shared_futex_waits;

    // A wait through the child's second view, woken through the parent's.
    assert_eq!(w.sys(child, nr::FUTEX, &[b + 8, WAIT, 0, 0]), Out::Blocked(None));
    assert_eq!(w.l.stats.shared_futex_waits, waits + 1);
    assert_eq!(w.call(pid, nr::FUTEX, &[a + 16, WAKE, 1]), 0, "another word of the page");
    assert_eq!(w.call(pid, nr::FUTEX, &[a + 8, WAKE | PRIVATE, 1]), 0, "a private wake stays in its space");
    assert_eq!(w.resume(child), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::FUTEX, &[a + 8, WAKE, 1]), 1);
    assert!(w.take_woken(child));
    assert_eq!(w.resume(child), Out::Val(0));

    // The value check reads the shared page: the parent's store is seen.
    w.poke(pid, a + 8, &7u32.to_le_bytes());
    assert_eq!(w.call(child, nr::FUTEX, &[b + 8, WAIT, 0, 0]), -EAGAIN);
    assert_eq!(w.sys(child, nr::FUTEX, &[a + 8, WAIT, 7, 0]), Out::Blocked(None), "the inherited view");
    assert_eq!(w.call(pid, nr::FUTEX, &[a + 8, WAKE, 1]), 1);
    assert_eq!(w.resume(child), Out::Val(0));

    // A private wait in shared memory is the waiter's own: only its space
    // wakes it, and only privately.
    assert_eq!(w.sys(child, nr::FUTEX, &[b + 8, WAIT | PRIVATE, 7, 0]), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::FUTEX, &[a + 8, WAKE, 1]), 0);
    assert_eq!(w.call(pid, nr::FUTEX, &[a + 8, WAKE | PRIVATE, 1]), 0);
    assert_eq!(w.call(ct, nr::FUTEX, &[b + 8, WAKE, 1]), 0, "a shared wake misses a private waiter");
    assert_eq!(w.call(ct, nr::FUTEX, &[b + 8, WAKE | PRIVATE, 1]), 1);
    assert_eq!(w.resume(child), Out::Val(0));

    // CMP_REQUEUE moves the child to another shared word; the child's own
    // view of that word wakes it.
    assert_eq!(w.sys(child, nr::FUTEX, &[b + 8, WAIT, 7, 0]), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::FUTEX, &[a + 8, CMP_REQUEUE, 0, 1, a + 64, 7]), 1);
    assert_eq!(w.call(pid, nr::FUTEX, &[a + 8, WAKE, 1]), 0, "moved away");
    assert_eq!(w.call(ct, nr::FUTEX, &[b + 64, WAKE, 1]), 1);
    assert_eq!(w.resume(child), Out::Val(0));

    // CLONE_CHILD_CLEARTID in shared memory: the exiting thread's wake is
    // a shared one, so a waiter in another process sees it (as on Linux).
    let stack2 = w.scratch(child, 2 * 4096) + 2 * 4096;
    let t2 = w.call(child, nr::CLONE, &[THREAD_FLAGS, stack2, stack2 - 8, b + 128, 0]) as Id;
    w.poke(child, b + 128, &(t2 as u32).to_le_bytes());
    assert_eq!(w.sys(pid, nr::FUTEX, &[a + 128, WAIT, t2 as u64, 0]), Out::Blocked(None));
    assert_eq!(w.sys(t2, nr::EXIT, &[0]), Out::Exit);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(0));
    assert_eq!(w.peek(pid, a + 128, 4), [0; 4], "cleared");

    // A waiter that dies leaves its shared queue.
    assert_eq!(w.sys(child, nr::FUTEX, &[b + 8, WAIT, 7, 0]), Out::Blocked(None));
    assert_eq!(w.sys(ct, nr::EXIT_GROUP, &[0]), Out::Exit);
    assert!(w.take_woken(child), "exit_group ends the sleeper");
    assert_eq!(w.resume(child), Out::Exit);
    assert!(w.l.futexes.is_empty());
    assert_eq!(w.call(pid, nr::FUTEX, &[a + 8, WAKE, 1]), 0);
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::WAIT4, &[u64::MAX, st, 0, 0]), i64::from(child));
    assert_eq!(w.call(pid, nr::MUNMAP, &[a, 4096]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[m]), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn two_shared_objects_never_share_a_queue() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let (m1, a1) = memfd_page(&mut w, pid);
    let (m2, a2) = memfd_page(&mut w, pid);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    // The same offset in two objects: two queues.
    assert_eq!(w.sys(child, nr::FUTEX, &[a1, WAIT, 0, 0]), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::FUTEX, &[a2, WAKE, 1]), 0);
    // Nor does a private word at the same offset of a private page.
    let p = w.call(pid, nr::MMAP, &[0, 4096, 3, 0x22, u64::MAX, 0]) as u64;
    assert_eq!(w.call(pid, nr::FUTEX, &[p, WAKE, 1]), 0);
    assert_eq!(w.call(pid, nr::FUTEX, &[a1, WAKE, 1]), 1);
    assert_eq!(w.resume(child), Out::Val(0));
    assert_eq!(w.sys(child, nr::EXIT_GROUP, &[0]), Out::Exit);
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::WAIT4, &[u64::MAX, st, 0, 0]), i64::from(child));
    for (m, a) in [(m1, a1), (m2, a2)] {
        assert_eq!(w.call(pid, nr::MUNMAP, &[a, 4096]), 0);
        assert_eq!(w.call(pid, nr::CLOSE, &[m]), 0);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn map_shared_anonymous_memory_is_shared_with_children() {
    const SHARED_ANON: u64 = 0x21;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let s = w.call(pid, nr::MMAP, &[0, 3 * 4096, 3, SHARED_ANON, u64::MAX, 0]) as u64;
    assert!(s > 0);
    assert_eq!(w.peek(pid, s + 4096, 8), [0; 8], "zero-filled");
    let child = w.call(pid, nr::FORK, &[]) as Id;
    // Stores go both ways after the fork (a private mapping would be copied).
    w.poke(pid, s + 4096, b"parent!!");
    assert_eq!(w.peek(child, s + 4096, 8), b"parent!!");
    w.poke(child, s + 2 * 4096, b"child!!!");
    assert_eq!(w.peek(pid, s + 2 * 4096, 8), b"child!!!");
    // A futex in it: the parent waits, the child wakes.
    assert_eq!(w.sys(pid, nr::FUTEX, &[s, WAIT, 0, 0]), Out::Blocked(None));
    assert_eq!(w.call(child, nr::FUTEX, &[s, WAKE, 1]), 1);
    assert_eq!(w.resume(pid), Out::Val(0));
    // The parent unmaps; the child's copy keeps the memory alive.
    assert_eq!(w.call(pid, nr::MUNMAP, &[s, 3 * 4096]), 0);
    assert_eq!(w.l.shm_residue().0, 1);
    assert_eq!(w.peek(child, s + 4096, 8), b"parent!!");
    assert_eq!(w.sys(child, nr::EXIT_GROUP, &[0]), Out::Exit);
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::WAIT4, &[u64::MAX, st, 0, 0]), i64::from(child));
    w.l.shm_note();
    w.l.shm_sweep();
    assert_eq!(w.l.shm_residue(), (0, 0), "gone with its last mapping");

    // Refusals and the cases that stay private.
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, 7, SHARED_ANON, u64::MAX, 0]), -EACCES, "never executable");
    assert_eq!(w.call(pid, nr::MMAP, &[0, (64 << 20) + 4096, 3, SHARED_ANON, u64::MAX, 0]), -ENOMEM);
    let none = w.call(pid, nr::MMAP, &[0, 4096, 0, SHARED_ANON, u64::MAX, 0]) as u64;
    assert_eq!(w.l.shm_residue(), (0, 0), "a PROT_NONE reservation holds no shared memory");
    assert_eq!(w.call(pid, nr::MMAP, &[none, 4096, 3, SHARED_ANON | 0x10_0000, u64::MAX, 0]), -EEXIST);
    let fixed = w.call(pid, nr::MMAP, &[none, 4096, 3, SHARED_ANON | 0x10, u64::MAX, 0]) as u64;
    assert_eq!(fixed, none, "MAP_FIXED replaces the reservation");
    assert_eq!(w.call(pid, nr::MUNMAP, &[fixed, 4096]), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
