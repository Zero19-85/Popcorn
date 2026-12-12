//! `reboot(2)`: restart, halt or power off the machine.
//!
//! The call is authorised twice: Linux's magic numbers must match, and the
//! process must hold **EXECUTE** on its `Object::Power` capability (minted
//! by the kernel and handed only to processes that may also write the
//! volume). Anything else is `EPERM`. The work itself is a job
//! ([`crate::jobs`]): the kernel commits the volume, then resets the machine
//! through the frame's reset path (ACPI reset register, port `0xCF9`, the
//! keyboard controller, a triple fault), halts every CPU, or enters ACPI
//! S5. `LINUX_REBOOT_CMD_CAD_ON`/`OFF` are accepted and change nothing;
//! other commands (kexec, software suspend) are `EINVAL`.

use popcorn_agent::Object;
use popcorn_cap::Rights;

use crate::errno::*;
use crate::linux::{Host, Id, Linux, Ret, SysResult};
use crate::mm::UserSpace;

/// What `reboot` asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerCmd {
    /// Reset the machine (`LINUX_REBOOT_CMD_RESTART`).
    Restart,
    /// Stop every CPU (`LINUX_REBOOT_CMD_HALT`).
    Halt,
    /// Power off (`LINUX_REBOOT_CMD_POWER_OFF`, ACPI S5).
    PowerOff,
}

/// `LINUX_REBOOT_MAGIC1`.
pub const MAGIC1: u64 = 0xfee1_dead;
/// The `LINUX_REBOOT_MAGIC2*` values.
pub const MAGIC2: [u64; 4] = [672_274_793, 85_072_278, 369_367_448, 537_993_216];
/// `LINUX_REBOOT_CMD_*`.
#[allow(missing_docs)]
pub mod cmd {
    pub const RESTART: u32 = 0x0123_4567;
    pub const HALT: u32 = 0xcdef_0123;
    pub const CAD_ON: u32 = 0x89ab_cdef;
    pub const CAD_OFF: u32 = 0;
    pub const POWER_OFF: u32 = 0x4321_fedc;
    pub const RESTART2: u32 = 0xa1b2_c3d4;
}

impl<S: UserSpace> Linux<S> {
    /// `reboot(magic1, magic2, cmd, arg)`.
    pub(crate) fn sys_reboot<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, a: [u64; 6]) -> SysResult {
        if a[0] as u32 as u64 != MAGIC1 || !MAGIC2.contains(&(a[1] as u32 as u64)) {
            return Err(EINVAL);
        }
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, cap) = (p.agent, p.power.ok_or(EPERM)?);
        let allowed = host.registry(|r| matches!(r.lookup(agent, cap, Rights::EXECUTE), Ok(Object::Power(_))));
        if !allowed {
            return Err(EPERM);
        }
        let what = match a[2] as u32 {
            cmd::CAD_ON | cmd::CAD_OFF => return Ok(Ret::Val(0)),
            cmd::RESTART | cmd::RESTART2 => PowerCmd::Restart,
            cmd::HALT => PowerCmd::Halt,
            cmd::POWER_OFF => PowerCmd::PowerOff,
            _ => return Err(EINVAL),
        };
        let comm = self.procs.get(&pid).map(|p| p.comm.clone()).unwrap_or_default();
        if !self.replaying(self.caller) {
            host.log(format_args!("linux: pid {pid} ({comm}): reboot {what:?}"));
        }
        self.host_job(crate::jobs::HostJob::Power(what))?;
        Ok(Ret::Val(0))
    }
}
