//! 32-bit segment state (PUI-41): `int $0x80` numbers, `set_thread_area`,
//! `get_thread_area`, `modify_ldt`, fork, exec, checkpoints.

use super::*;
use crate::i386::{self as x, call};
use seraph_frame::seg::UserDesc;
use seraph_frame::user::SyscallAbi;

/// `user_desc` flags.
const SEG_32BIT: u32 = 1;
const CODE: u32 = 2 << 1;
const LIMIT_IN_PAGES: u32 = 1 << 4;
const USEABLE: u32 = 1 << 6;

impl World {
    /// An `int $0x80` call: i386 number in EAX, arguments in EBX, ECX,
    /// EDX, ESI, EDI, EBP.
    fn sys80(&mut self, tid: Id, n: u64, a: &[u64]) -> Out {
        let c = self.ctx.get_mut(&tid).expect("no such thread");
        let r = &mut c.regs;
        r.rax = n;
        let mut args = [0u64; 6];
        args[..a.len()].copy_from_slice(a);
        [r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp] = args;
        c.set_syscall_abi(SyscallAbi::Int80);
        let out = self.resume(tid);
        if let Some(c) = self.ctx.get_mut(&tid) {
            c.set_syscall_abi(SyscallAbi::Syscall64);
        }
        out
    }

    fn call80(&mut self, tid: Id, n: u64, a: &[u64]) -> i64 {
        match self.sys80(tid, n, a) {
            Out::Val(v) => v,
            other => panic!("i386 call {n} on {tid}: {other:?}"),
        }
    }

    /// A page below 4 GiB (`int $0x80` pointers are 32-bit).
    fn low(&mut self, tid: Id, at: u64) -> u64 {
        let a = self.call(tid, nr::MMAP, &[at, 4096, 3, 0x32, u64::MAX, 0]);
        assert_eq!(a as u64, at, "MAP_FIXED low page");
        at
    }

    fn desc(&mut self, tid: Id, d: UserDesc) -> u64 {
        let a = self.scratch(tid, 4096);
        self.poke(tid, a, &d.to_bytes());
        a
    }
}

fn data(entry: u32, base: u32) -> UserDesc {
    UserDesc { entry_number: entry, base_addr: base, limit: 0xfffff, flags: SEG_32BIT | LIMIT_IN_PAGES | USEABLE }
}

#[test]
fn i386_numbers_map_to_the_64_bit_calls() {
    assert_eq!(x::native(20), nr::GETPID);
    assert_eq!(x::native(243), call::SET_THREAD_AREA);
    assert_eq!(x::native(5), x::TAG | 5, "i386 open has no counterpart here");
    let mut c = UserContext::default();
    assert_eq!(x::restart_nr(&c, nr::READ), nr::READ, "64-bit: unchanged");
    c.set_syscall_abi(SyscallAbi::Int80);
    assert_eq!(x::restart_nr(&c, nr::READ), 3, "int $0x80: the i386 number");
    assert_eq!(x::restart_nr(&c, x::TAG | 5), 5);
}

#[test]
fn int80_reaches_the_personality() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.call80(pid, 20, &[]), i64::from(pid), "getpid");
    assert_eq!(w.call80(pid, 224, &[]), i64::from(pid), "gettid");
    assert_eq!(w.call80(pid, 5, &[]), -ENOSYS, "i386 open");
    assert!(w.l.stats.unknown.contains_key(&(x::TAG | 5)));
    // Pointers are 32-bit: a 64-bit address loses its high half.
    let high = w.desc(pid, data(u32::MAX, 0x1000));
    assert!(high > u64::from(u32::MAX));
    assert_eq!(w.call80(pid, 243, &[high]), -EFAULT);
    assert_eq!(w.call80(pid, 243, &[(0xdead_0000_0000 | high) & !0xffff_ffff | 0x10_0000]), -EFAULT);
    assert_eq!(w.call(pid, nr::GETPID, &[]), i64::from(pid), "64-bit calls unaffected");
    assert_eq!(w.sys80(pid, 252, &[7]), Out::Exit, "exit_group");
}

#[test]
fn set_thread_area_follows_linux() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // Entry -1: the first free slot, written back before it is installed.
    let a = w.low(pid, 0x1000_0000);
    w.poke(pid, a, &data(u32::MAX, 0x1234_0000).to_bytes());
    assert_eq!(w.call80(pid, 243, &[a | 0xffff_ffff_0000_0000]), 0, "the high half is ignored");
    assert_eq!(&w.peek(pid, a, 4), &12u32.to_le_bytes());
    assert_eq!(w.ctx[&pid].tls(12).unwrap().base_addr, 0x1234_0000);
    // get_thread_area reads it back (the 64-bit call, the same slot).
    let g = w.desc(pid, UserDesc { entry_number: 12, ..UserDesc::default() });
    assert_eq!(w.call(pid, call::GET_THREAD_AREA, &[g]), 0);
    let back = UserDesc::from_bytes(&w.peek(pid, g, 16).try_into().unwrap());
    assert_eq!((back.base_addr, back.limit, back.flags), (0x1234_0000, 0xfffff, SEG_32BIT | LIMIT_IN_PAGES | USEABLE));
    // Fill the other two, then nothing is free.
    for want in [13u32, 14] {
        let a = w.desc(pid, data(u32::MAX, 0x2000));
        assert_eq!(w.call(pid, call::SET_THREAD_AREA, &[a]), 0);
        assert_eq!(&w.peek(pid, a, 4), &want.to_le_bytes());
    }
    let a = w.desc(pid, data(u32::MAX, 0x3000));
    assert_eq!(w.call(pid, call::SET_THREAD_AREA, &[a]), -ESRCH);
    // Refusals: code, 16-bit, outside 12..=14, not present.
    for d in [
        UserDesc { flags: SEG_32BIT | CODE, ..data(13, 0) },
        UserDesc { flags: LIMIT_IN_PAGES, ..data(13, 0x1000) },
        data(11, 0x1000),
        data(15, 0x1000),
        UserDesc { flags: SEG_32BIT | (1 << 5), ..data(13, 0x1000) },
    ] {
        let a = w.desc(pid, d);
        assert_eq!(w.call(pid, call::SET_THREAD_AREA, &[a]), -EINVAL, "{d:?}");
    }
    assert_eq!(w.call(pid, call::SET_THREAD_AREA, &[8]), -EFAULT);
    let g = w.desc(pid, UserDesc { entry_number: 3, ..UserDesc::default() });
    assert_eq!(w.call(pid, call::GET_THREAD_AREA, &[g]), -EINVAL);
    // An empty descriptor clears a slot.
    let a = w.desc(pid, UserDesc { entry_number: 13, flags: 1 << 3 | 1 << 5, ..UserDesc::default() });
    assert_eq!(w.call(pid, call::SET_THREAD_AREA, &[a]), 0);
    assert_eq!(w.ctx[&pid].tls(13).unwrap().base_addr, 0);
    // A forked child keeps its parent's slots; exec clears them.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.ctx[&child].tls(12).unwrap().base_addr, 0x1234_0000);
    w.exit(child, 0);
    w.exit(pid, 0);
}

#[test]
fn modify_ldt_holds_32_bit_data_only() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let buf = w.scratch(pid, 8192);
    // No LDT: read answers 0; read_default 128 zero bytes at most.
    assert_eq!(w.call(pid, call::MODIFY_LDT, &[0, buf, 4096]), 0);
    w.poke(pid, buf, &[0xAA; 256]);
    assert_eq!(w.call(pid, call::MODIFY_LDT, &[2, buf, 4096]), 128);
    assert_eq!(w.peek(pid, buf, 129), [&[0u8; 128][..], &[0xAA]].concat());
    // Write entry 1 (0x11), read the table back as raw descriptors.
    let a = w.desc(pid, data(1, 0x5000_0000));
    assert_eq!(w.call(pid, call::MODIFY_LDT, &[0x11, a, 16]), 0);
    assert_eq!(w.call(pid, call::MODIFY_LDT, &[0, buf, 8192]), 4096, "clamped to 512 entries");
    let raw = w.u64_at(pid, buf + 8);
    let d = seraph_frame::seg::Descriptor::ldt(&data(1, 0x5000_0000), false).unwrap();
    assert_eq!(raw, d.raw());
    assert_eq!(w.u64_at(pid, buf), 0, "entry 0 empty");
    assert_eq!(w.call(pid, call::MODIFY_LDT, &[0, buf, 12]), 12);
    // Errors come back as an unsigned int, as Linux's.
    let int = |e: i64| i64::from((-e) as u32);
    assert_eq!(w.call(pid, call::MODIFY_LDT, &[0x11, a, 15]), int(EINVAL), "bytecount must be 16");
    for d in [
        UserDesc { flags: SEG_32BIT | CODE, ..data(2, 0) },
        UserDesc { flags: LIMIT_IN_PAGES, ..data(2, 0x1000) },
        data(512, 0x1000),
    ] {
        let a = w.desc(pid, d);
        assert_eq!(w.call(pid, call::MODIFY_LDT, &[0x11, a, 16]), int(EINVAL), "{d:?}");
    }
    assert_eq!(w.call(pid, call::MODIFY_LDT, &[0x11, 8, 16]), int(EFAULT));
    assert_eq!(w.call(pid, call::MODIFY_LDT, &[7, buf, 16]), int(ENOSYS));
    // The i386 number reaches it too.
    let lb = w.low(pid, 0x2000_0000);
    assert_eq!(w.call80(pid, 123, &[0, lb, 16]), 16);
    assert_eq!(w.u64_at(pid, lb + 8), d.raw());
    // fork copies the LDT; exec (a new space) has none.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    let cb = w.scratch(child, 4096);
    assert_eq!(w.call(child, call::MODIFY_LDT, &[0, cb, 16]), 16);
    assert_eq!(w.u64_at(child, cb + 8), d.raw());
    // Old mode (function 1) with base 0 and limit 0 clears an entry.
    let z = w.desc(child, UserDesc { entry_number: 1, ..UserDesc::default() });
    assert_eq!(w.call(child, call::MODIFY_LDT, &[1, z, 16]), 0);
    assert_eq!(w.call(child, call::MODIFY_LDT, &[0, cb, 16]), 0, "the child's LDT is gone, not its parent's");
    assert_eq!(w.call(pid, call::MODIFY_LDT, &[0, buf, 16]), 16);
    w.exit(child, 0);
    w.exit(pid, 0);
}

#[test]
fn segment_state_is_not_checkpointed() {
    use super::checkpoints::park_all;
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // A TLS slot: refused.
    let a = w.desc(pid, data(u32::MAX, 0x1000));
    assert_eq!(w.call(pid, call::SET_THREAD_AREA, &[a]), 0);
    park_all(&mut w, pid, &[]);
    assert_eq!(w.l.capture(pid, 1).unwrap_err(), EOPNOTSUPP);
    w.l.thaw(pid);
    w.pump();
    let _ = w.l.resume_parked(&mut w.h, pid);
    let c = w.ctx.get_mut(&pid).unwrap();
    c.reset_segments();
    // An LDT: refused too.
    let a = w.desc(pid, data(0, 0x1000));
    assert_eq!(w.call(pid, call::MODIFY_LDT, &[0x11, a, 16]), 0);
    park_all(&mut w, pid, &[]);
    assert_eq!(w.l.capture(pid, 1).unwrap_err(), EOPNOTSUPP);
    assert_eq!(w.l.checkpoint_holds(), 0);
    w.l.thaw(pid);
    w.pump();
    let _ = w.l.resume_parked(&mut w.h, pid);
    w.exit(pid, 0);
}
