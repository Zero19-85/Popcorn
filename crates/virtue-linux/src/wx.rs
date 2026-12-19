//! The Ring-3 W^X compatibility opt-in: `prctl(PR_AETHERION_WX, op)`
//! (PUI-42; `docs/abi/aetherion-compat.md` section 2 is the ABI).
//!
//! Aetherion's user memory is W^X: no mapping is ever writable and
//! executable. Wine's pure WoW64 (and other JIT-style compatibility layers)
//! needs a few writable code pages, so a process may opt out, per process
//! and on purpose:
//!
//! * `ENABLE` needs **EXECUTE on the process's capability kind 15**
//!   (`Object::WxCompat`, [`crate::caps::kind::WX_COMPAT`]): kernel-started
//!   writers hold it; a forked child only when its parent's child scope keeps
//!   it (`SET_CHILD_SCOPE(15, EXECUTE)`; the default child scope does not, and
//!   `SET_CHILD_SCOPE(0, ..)` leaves kind 15 alone). Without it: `EPERM`. With
//!   MDWE's `REFUSE_EXEC_GAIN` set: `EPERM` too (a process that asked for
//!   strictness keeps it).
//! * From then on `mmap` and `mprotect` accept `PROT_WRITE | PROT_EXEC` for
//!   **private** memory (anonymous, or a private copy of a file). Shared
//!   memory (`MAP_SHARED`, memfds, DRM buffers, lanes, device memory) stays
//!   never executable, the ELF loader stays strict, and Ring-0 W^X is not
//!   touched (the frame encodes such a page as a USER leaf, so SMEP keeps the
//!   kernel from ever running it).
//! * It is one way and belongs to the memory: every thread sees it, a
//!   `fork` child keeps it only when it receives the capability (otherwise
//!   its copies of W+X areas are rw-), and `execve` (a new memory) ends it.
//!   `GET` answers 1 or 0. An opted-in process is not checkpointable
//!   (`EOPNOTSUPP`).

use cherub_cap::Rights;
use ophanim_agent::Object;

use crate::errno::*;
use crate::linux::{Host, Id, Linux, Ret, SysResult};
use crate::mm::UserSpace;

/// The `prctl` option.
pub const PR_AETHERION_WX: u64 = 0x5043_0002;

/// `PR_AETHERION_WX` operations (`arg2`; `arg3..arg5` must be 0).
pub mod op {
    /// Allow W+X private mappings from now on (one way).
    pub const ENABLE: u64 = 1;
    /// 1 when enabled, else 0.
    pub const GET: u64 = 2;
}

impl<S: UserSpace> Linux<S> {
    /// Whether `pid` holds EXECUTE on a live W^X compatibility capability.
    pub(crate) fn may_wx<H: Host<Space = S>>(&self, host: &mut H, pid: Id) -> bool {
        let Some(p) = self.procs.get(&pid) else { return false };
        let (agent, Some(cap)) = (p.agent, p.wx) else { return false };
        host.registry(|r| matches!(r.lookup(agent, cap, Rights::EXECUTE), Ok(Object::WxCompat(_))))
    }

    /// `prctl(PR_AETHERION_WX, op, 0, 0, 0)`.
    pub(crate) fn wx_prctl<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id, pid: Id, a: [u64; 6]) -> SysResult {
        if a[2] | a[3] | a[4] != 0 {
            return Err(EINVAL);
        }
        match a[1] {
            op::GET => Ok(Ret::Val(i64::from(self.mm(tid)?.wx()))),
            op::ENABLE => {
                if self.mm(tid)?.wx() {
                    return Ok(Ret::Val(0));
                }
                let mdwe = self.procs.get(&pid).ok_or(ESRCH)?.mdwe;
                if mdwe & crate::syscalls::mdwe::REFUSE_EXEC_GAIN != 0 || !self.may_wx(host, pid) {
                    host.log(format_args!("linux: pid {pid}: PR_AETHERION_WX refused (no W^X capability)"));
                    return Err(EPERM);
                }
                self.mm(tid)?.enable_wx()?;
                self.stats.wx_enabled += 1;
                host.log(format_args!("linux: pid {pid}: W^X compatibility enabled (private W+X mappings allowed)"));
                Ok(Ret::Val(0))
            }
            _ => Err(EINVAL),
        }
    }
}
