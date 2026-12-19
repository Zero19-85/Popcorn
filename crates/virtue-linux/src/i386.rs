//! 32-bit segment state for WoW64 (PUI-41): `int $0x80`, `set_thread_area`,
//! `get_thread_area` and `modify_ldt`.
//!
//! The frame runs 32-bit user code on the Linux selectors (0x23 code, 0x2b
//! data; 64-bit code 0x33) and owns every descriptor: three per-thread TLS
//! slots (GDT 12..=14, in the `UserContext`) and a per-address-space LDT of
//! at most 512 **32-bit data** entries (no code, no 16-bit segments, so no
//! espfix). This module only decodes the calls and answers as Linux does.
//!
//! `int $0x80` (gate DPL 3) reaches the dispatcher as an i386 system call:
//! [`native`] maps the small set Wine's WoW64 layer and the tests use to the
//! x86-64 numbers; every other i386 number is `ENOSYS` (Aetherion has no
//! i386 personality: 32-bit code calls the 64-bit side, as pure WoW64 does).
//! A restarted call (`SA_RESTART`) gets its i386 number back ([`restart_nr`]).
//!
//! Deviations from Linux, all refusals: LDT code segments and 16-bit
//! segments are `EINVAL` (`modify_ldt` and `set_thread_area` alike); other
//! threads of the process see an LDT change at their next kernel entry
//! rather than by IPI; compat-mode `SYSCALL` (CSTAR) and `SYSENTER` arrive as
//! `SIGILL` (`#UD`; Intel raises it for both, so programs cannot rely on
//! them) / `SIGSEGV`; checkpoints of a thread with segment state or a process
//! with an LDT are `EOPNOTSUPP`.

use seraph_frame::seg::{DescError, Descriptor, LDT_ENTRIES, UserDesc};
use seraph_frame::user::{SyscallAbi, UserContext};

use crate::errno::{EINVAL, ENOSYS, ESRCH, Errno};
use crate::fill::EMMWAIT;
use crate::linux::{Id, Linux, Ret, SysResult};
use crate::mm::UserSpace;
use crate::syscalls::nr;

/// x86-64 numbers of the segment calls.
pub mod call {
    pub const MODIFY_LDT: u64 = 154;
    pub const SET_THREAD_AREA: u64 = 205;
    pub const GET_THREAD_AREA: u64 = 211;
}

/// Marks an i386 call with no x86-64 counterpart here (`ENOSYS`).
pub const TAG: u64 = 1 << 40;

/// (i386, x86-64) system call numbers served through `int $0x80`.
const TABLE: [(u64, u64); 10] = [
    (1, nr::EXIT),
    (3, nr::READ),
    (4, nr::WRITE),
    (20, nr::GETPID),
    (123, call::MODIFY_LDT),
    (158, nr::SCHED_YIELD),
    (224, nr::GETTID),
    (243, call::SET_THREAD_AREA),
    (244, call::GET_THREAD_AREA),
    (252, nr::EXIT_GROUP),
];

/// The x86-64 number of i386 call `n` (`TAG | n` when there is none).
pub fn native(n: u64) -> u64 {
    TABLE.iter().find(|&&(i, _)| i == n).map_or(TAG | n, |&(_, x)| x)
}

/// The number a restarted call puts back in RAX: its i386 number when it
/// was made through `int $0x80`.
pub fn restart_nr(ctx: &UserContext, n: u64) -> u64 {
    if ctx.syscall_abi() != SyscallAbi::Int80 {
        return n;
    }
    if n & TAG != 0 {
        return n & !TAG;
    }
    TABLE.iter().find(|&&(_, x)| x == n).map_or(n, |&(i, _)| i)
}

fn desc_errno(e: DescError) -> Errno {
    match e {
        DescError::Invalid => EINVAL,
        DescError::NoFreeSlot => ESRCH,
    }
}

/// Linux returns `modify_ldt`'s result as an `unsigned int`: a 64-bit
/// caller sees an error as `0xffff_ffxx`, never sign-extended.
pub(crate) fn as_int(r: SysResult) -> SysResult {
    match r {
        Err(e) if e == EMMWAIT || e == crate::mm::EFILL => Err(e),
        Err(e) => Ok(Ret::Val(i64::from((-e) as u32))),
        ok => ok,
    }
}

impl<S: UserSpace> Linux<S> {
    fn user_desc(&mut self, tid: Id, addr: u64) -> Result<UserDesc, Errno> {
        let mut b = [0u8; 16];
        self.mm(tid)?.copy_in(addr, &mut b)?;
        Ok(UserDesc::from_bytes(&b))
    }

    /// `set_thread_area(u_info)`: a TLS slot of the calling thread.
    pub(crate) fn set_thread_area(&mut self, tid: Id, ctx: &mut UserContext, addr: u64) -> SysResult {
        let d = self.user_desc(tid, addr)?;
        Descriptor::tls(&d).map_err(desc_errno)?;
        let mut probe = ctx.clone();
        let index = probe.set_tls(&d).map_err(desc_errno)?;
        if d.entry_number == u32::MAX {
            // Linux reports the slot before it installs it.
            self.mm(tid)?.copy_out(addr, &index.to_le_bytes())?;
        }
        ctx.set_tls(&UserDesc { entry_number: index, ..d }).map_err(desc_errno)?;
        Ok(Ret::Val(0))
    }

    /// `get_thread_area(u_info)`: the TLS slot `u_info->entry_number`.
    pub(crate) fn get_thread_area(&mut self, tid: Id, ctx: &UserContext, addr: u64) -> SysResult {
        let mut b = [0u8; 4];
        self.mm(tid)?.copy_in(addr, &mut b)?;
        let d = ctx.tls(u32::from_le_bytes(b)).ok_or(EINVAL)?;
        self.mm(tid)?.copy_out(addr, &d.to_bytes())?;
        Ok(Ret::Val(0))
    }

    /// `modify_ldt(func, ptr, bytecount)` (functions 0, 1, 2 and 0x11).
    pub(crate) fn modify_ldt(&mut self, tid: Id, func: u64, ptr: u64, bytecount: u64) -> SysResult {
        match func {
            0 => {
                let mut raw = alloc::vec![0u64; LDT_ENTRIES];
                let n = self.mm(tid)?.space().ldt(&mut raw);
                if n == 0 {
                    return Ok(Ret::Val(0));
                }
                let count = bytecount.min((LDT_ENTRIES * 8) as u64) as usize;
                let mut bytes = alloc::vec![0u8; count];
                for (chunk, e) in bytes.chunks_mut(8).zip(&raw[..n]) {
                    chunk.copy_from_slice(&e.to_le_bytes()[..chunk.len()]);
                }
                self.mm(tid)?.copy_out(ptr, &bytes)?;
                Ok(Ret::Val(count as i64))
            }
            2 => {
                // x86-64 Linux: up to 128 zero bytes.
                let count = bytecount.min(128) as usize;
                self.mm(tid)?.copy_out(ptr, &alloc::vec![0u8; count])?;
                Ok(Ret::Val(count as i64))
            }
            1 | 0x11 => {
                if bytecount != 16 {
                    return Err(EINVAL);
                }
                let d = self.user_desc(tid, ptr)?;
                let desc = Descriptor::ldt(&d, func == 1).map_err(desc_errno)?;
                self.mm(tid)?.space().set_ldt(d.entry_number as usize, desc)?;
                Ok(Ret::Val(0))
            }
            _ => Err(ENOSYS),
        }
    }
}
