//! `/dev/aetherion-data`: unlocking the encrypted `/data` volume.
//!
//! When the boot disk's `SOVDATA` partition holds an encrypted AetherionFS
//! volume (format version 3, `cherub_fs::crypt`), the kernel serves it
//! *locked*: `/data` does not exist (`ENOENT`, `ls /` does not list it)
//! until a process gives the passphrase here. The device (misc 10:245) is a
//! command/response file, so safe Ring-3 code needs no `ioctl`:
//!
//! * `open` needs **EXECUTE** on the process's `/data` capability (kind 14,
//!   `DataVolume`). Only processes the kernel starts hold it: a forked
//!   child's kind-14 capability never carries EXECUTE
//!   ([`crate::caps`]'s child limits). Without a data partition: `ENODEV`.
//! * `read` (at least [`STATUS_LEN`] bytes, else `EINVAL`) returns the
//!   status: `u32` state ([`state`]), `u32` wrong passphrases since the last
//!   unlock, `u64` milliseconds before the next attempt is taken (all
//!   little-endian). The offset is ignored.
//! * `write` is one command: `u32` command ([`CMD_UNLOCK`]), `u32` length
//!   n, then n bytes (1..=[`MAX_PASSPHRASE`]): the passphrase. Anything
//!   else is `EINVAL`. The capability is re-checked, then the kernel runs
//!   Argon2id and mounts the volume in a job (the personality lock is not
//!   held). Errors: `EKEYREJECTED` wrong passphrase (audited, and the next
//!   attempt waits 1 s, 2 s, 4 s, ...), `EAGAIN` during that wait,
//!   `EALREADY` unlocked already, `ENODEV` no encrypted volume (none, or a
//!   plain one), `ENOMEM`
//!   no memory for the key derivation, `EINVAL` a lock header beyond the
//!   kernel's caps, `EIO` a volume that does not mount. Success returns the
//!   whole length; `/data` is then mounted for every process.
//!
//! The passphrase is wiped wherever the personality copies it (the gathered
//! write, the job request). The ABI is `docs/abi/aetherion-data.md`.

use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use cherub_crypto::secret::Wipe;
use ophanim_agent::{AgentId, AuditKind, Object};

use crate::errno::*;
use crate::jobs::{EDEFER, HostJob, HostVal};
use crate::linux::{Host, Id, Linux};
use crate::mm::UserSpace;

/// Bytes of the status a `read` returns.
pub const STATUS_LEN: usize = 16;
/// The unlock command.
pub const CMD_UNLOCK: u32 = 1;
/// Longest passphrase.
pub const MAX_PASSPHRASE: usize = 1024;

/// The status's state word.
pub mod state {
    /// No data partition is served.
    pub const NONE: u32 = 0;
    /// An encrypted volume waits for its passphrase.
    pub const LOCKED: u32 = 1;
    /// An encrypted volume is unlocked and mounted.
    pub const UNLOCKED: u32 = 2;
    /// A plain (unencrypted) volume is mounted.
    pub const PLAIN: u32 = 3;
}

/// A passphrase on its way to the kernel: wiped when dropped, never shown.
#[derive(Clone)]
pub(crate) struct Passphrase(Vec<u8>);

impl Passphrase {
    fn new(b: &[u8]) -> Self {
        let mut v = Vec::with_capacity(b.len());
        v.extend_from_slice(b);
        Self(v)
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Passphrase {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl PartialEq for Passphrase {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && cherub_crypto::ct_eq(&self.0, &other.0)
    }
}

impl Eq for Passphrase {}

impl core::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Passphrase({} bytes)", self.0.len())
    }
}

impl<S: UserSpace> Linux<S> {
    /// Tell the personality whether the `/data` volume waits for its
    /// passphrase (the kernel, at start).
    pub fn set_data_locked(&mut self, locked: bool) {
        self.data_locked = locked;
    }

    /// Whether `/data` exists for listings.
    pub(crate) fn data_visible(&self) -> bool {
        self.cfg.data.is_some() && !self.data_locked
    }

    /// Process `pid`'s `/data` capability, checked for `needed`.
    fn authorize_data<H: Host<Space = S>>(
        &self,
        host: &mut H,
        pid: Id,
        needed: Rights,
    ) -> Result<(AgentId, CapId), Errno> {
        let id = host.data_volume().ok_or(ENODEV)?;
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, cap) = (p.agent, p.data.ok_or(EACCES)?);
        match host.registry(|r| r.lookup(agent, cap, needed)) {
            Ok(Object::Volume(v)) if v == id => Ok((agent, cap)),
            _ => Err(EACCES),
        }
    }

    /// `open("/dev/aetherion-data")`.
    pub(crate) fn open_data_dev<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) -> Result<(), Errno> {
        if self.cfg.data.is_none() {
            return Err(ENODEV);
        }
        self.authorize_data(host, pid, Rights::EXECUTE).map(|_| ())
    }

    /// `read`: the status.
    pub(crate) fn data_dev_read<H: Host<Space = S>>(&self, host: &mut H, len: usize) -> Result<Vec<u8>, Errno> {
        if len < STATUS_LEN {
            return Err(EINVAL);
        }
        let (st, failures, wait_ms) = host.data_status();
        let mut out = Vec::with_capacity(STATUS_LEN);
        out.extend_from_slice(&st.to_le_bytes());
        out.extend_from_slice(&failures.to_le_bytes());
        out.extend_from_slice(&wait_ms.to_le_bytes());
        Ok(out)
    }

    /// Audit an unlock attempt in the caller's chain and the personality's
    /// (which outlives processes).
    fn audit_unlock<H: Host<Space = S>>(&self, host: &mut H, agent: AgentId, pid: Id, r: Result<(), Errno>) {
        let me = self.cfg.agent;
        let vol = host.data_volume().unwrap_or(0);
        let (kind, b) = match r {
            Ok(()) => (AuditKind::DataUnlocked, pid as u64),
            Err(e) => (AuditKind::DataUnlockDenied, e as u64 | (pid as u64) << 16),
        };
        host.registry(|reg| {
            let _ = reg.record(agent, kind, vol, b);
            let _ = reg.record(me, kind, vol, b);
        });
    }

    /// `write`: one command (see the module docs).
    pub(crate) fn data_dev_write<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        cmd: &[u8],
    ) -> Result<usize, Errno> {
        if cmd.len() < 8 {
            return Err(EINVAL);
        }
        let op = u32::from_le_bytes(cmd[..4].try_into().expect("4 bytes"));
        let n = u32::from_le_bytes(cmd[4..8].try_into().expect("4 bytes")) as usize;
        if op != CMD_UNLOCK || n == 0 || n > MAX_PASSPHRASE || cmd.len() != 8 + n {
            return Err(EINVAL);
        }
        let (agent, cap) = self.authorize_data(host, pid, Rights::EXECUTE)?;
        // Quick answers without a job (the kernel decides again in it). Not
        // on the replay that serves the job: the attempt changed the status.
        if !self.replaying(self.caller) {
            let quick = match host.data_status() {
                (state::LOCKED, _, 0) => None,
                (state::LOCKED, _, _) => Some(EAGAIN),
                (state::UNLOCKED, ..) => Some(EALREADY),
                _ => Some(ENODEV),
            };
            if let Some(e) = quick {
                self.audit_unlock(host, agent, pid, Err(e));
                return Err(e);
            }
        }
        // The result is served once, on the replay that completes the call.
        let r = self.host_job(HostJob::DataUnlock { agent, cap, pass: Passphrase::new(&cmd[8..]) });
        if matches!(r, Err(EDEFER)) {
            return Err(EDEFER);
        }
        let comm = self.procs.get(&pid).map(|p| p.comm.clone()).unwrap_or_default();
        self.audit_unlock(host, agent, pid, r.as_ref().map(|_| ()).map_err(|e| *e));
        match r {
            Ok(HostVal::Unit) => {
                self.data_locked = false;
                host.log(format_args!("linux: pid {pid} ({comm}): /data unlocked"));
                Ok(cmd.len())
            }
            Ok(_) => Err(EIO),
            Err(e) => {
                host.log(format_args!("linux: pid {pid} ({comm}): /data unlock refused (errno {e})"));
                Err(e)
            }
        }
    }
}
