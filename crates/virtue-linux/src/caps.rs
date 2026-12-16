//! Process capability scopes: `prctl(PR_AETHERION_CAPS, op, ...)`.
//!
//! Every process is an agent holding attenuated copies of the personality's
//! capabilities (volume, GPU, NT sync, block lane, attestation, input,
//! power, mesh, mesh policy, the `app` intent namespace, log record files,
//! the network-provider seat)
//! plus EXECUTE on
//! intents. Through this `prctl` a process can
//!
//! * `LIST` them: kind, rights (READ 1, WRITE 2, EXECUTE 4) and the
//!   capability handle (the value an intent field such as `net.status`'s
//!   `net` takes);
//! * `RESTRICT` one, irreversibly: the personality derives a copy with the
//!   rights kept from its own capability and deletes the old one (`EBUSY`
//!   while anything derived from the old one is live). Rights are checked
//!   when a descriptor is opened, so descriptors opened before keep theirs;
//! * set the **child scope**: a per-kind rights mask applied to every
//!   process it forks from then on, on top of its own current rights (a
//!   child never holds more than its parent). `execve` keeps the process's
//!   capabilities and scope.
//!
//! Child capabilities are derived from the personality's, so revoking the
//! personality's capability (or anything above it) reaches parent and
//! children alike. A process whose capabilities were narrowed cannot be
//! checkpointed (a restore would hand it the default set again).
//! `docs/abi/aetherion-bus.md` is the ABI.

use cherub_cap::{CapId, Rights};

use crate::errno::*;
use crate::linux::{Host, Id, Linux, Proc, Ret, SysResult};
use crate::mm::UserSpace;

/// The `prctl` option.
pub const PR_AETHERION_CAPS: u64 = 0x5043_0001;

/// `PR_AETHERION_CAPS` operations (`arg2`).
pub mod op {
    /// `LIST(buf, capacity)`: entries of [`super::ENTRY`] bytes; returns
    /// how many capabilities the process holds.
    pub const LIST: u64 = 1;
    /// `RESTRICT(kind, rights)`: keep only `rights` of that capability.
    pub const RESTRICT: u64 = 2;
    /// `SET_CHILD_SCOPE(kind or 0 = every kind, rights)`.
    pub const SET_CHILD_SCOPE: u64 = 3;
    /// `GET_CHILD_SCOPE(kind)`: returns the mask.
    pub const GET_CHILD_SCOPE: u64 = 4;
}

/// Capability kinds.
pub mod kind {
    /// The AetherionFS volume.
    pub const VOLUME: u32 = 1;
    /// The GPU (`/dev/dri`).
    pub const GPU: u32 = 2;
    /// NT synchronization (`/dev/ntsync`).
    pub const NTSYNC: u32 = 3;
    /// The NVMe bypass lane (`/dev/nvme-lane`).
    pub const BLOCK_LANE: u32 = 4;
    /// Attestation (`/dev/aetherion-attest`).
    pub const ATTEST: u32 = 5;
    /// Input devices (`/dev/input/event*`).
    pub const INPUT: u32 = 6;
    /// Machine power (`reboot`).
    pub const POWER: u32 = 7;
    /// The streaming mesh (`/dev/aetherion-net`).
    pub const NET: u32 = 8;
    /// The mesh blackhole policy.
    pub const NET_POLICY: u32 = 9;
    /// The `app` intent namespace (WRITE registers intents).
    pub const APP_NAMESPACE: u32 = 10;
    /// The boot disk's log record files (`/dev/aetherion-logs`).
    pub const LOGS: u32 = 11;
    /// The Ring-3 network provider seat (`/dev/aetherion-inet`).
    pub const INET_PROVIDER: u32 = 12;
    /// The kernel's record log (`/dev/kmsg`, `syslog`).
    pub const KERNEL_LOG: u32 = 13;
    /// The last capability kind (kinds are `VOLUME..=LAST`).
    pub const LAST: u32 = KERNEL_LOG;
    /// An intent (EXECUTE invokes it).
    pub const INTENT: u32 = 16;
}

/// Bytes of a `LIST` entry: `u32 kind; u32 rights; u64 handle`.
pub const ENTRY: usize = 16;
/// The rights the ABI names.
const MASK: u8 = 0b111;

/// Per-kind rights masks (index = kind; 0 and 13..=15 unused).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope(pub [Rights; 17]);

impl Default for Scope {
    fn default() -> Self {
        Self([Rights::ALL; 17])
    }
}

impl Scope {
    /// The mask for `kind`.
    pub fn get(&self, kind: u32) -> Rights {
        self.0.get(kind as usize).copied().unwrap_or(Rights::NONE)
    }
}

fn valid(kind: u32) -> bool {
    (kind::VOLUME..=kind::LAST).contains(&kind)
}

fn abi_rights(bits: u64) -> Result<Rights, Errno> {
    if bits & !u64::from(MASK) != 0 {
        return Err(EINVAL);
    }
    Ok(Rights::from_bits(bits as u8))
}

impl Proc {
    /// The capability of `kind` (1..=12).
    pub(crate) fn cap_of(&self, kind: u32) -> Option<CapId> {
        match kind {
            kind::VOLUME => self.vol,
            kind::GPU => self.gpu,
            kind::NTSYNC => self.ntsync,
            kind::BLOCK_LANE => self.blk,
            kind::ATTEST => self.attest,
            kind::INPUT => self.input,
            kind::POWER => self.power,
            kind::NET => self.net,
            kind::NET_POLICY => self.netpolicy,
            kind::APP_NAMESPACE => self.app,
            kind::LOGS => self.logs,
            kind::INET_PROVIDER => self.inet,
            kind::KERNEL_LOG => self.klog,
            _ => None,
        }
    }

    fn cap_slot(&mut self, kind: u32) -> Option<&mut Option<CapId>> {
        Some(match kind {
            kind::VOLUME => &mut self.vol,
            kind::GPU => &mut self.gpu,
            kind::NTSYNC => &mut self.ntsync,
            kind::BLOCK_LANE => &mut self.blk,
            kind::ATTEST => &mut self.attest,
            kind::INPUT => &mut self.input,
            kind::POWER => &mut self.power,
            kind::NET => &mut self.net,
            kind::NET_POLICY => &mut self.netpolicy,
            kind::APP_NAMESPACE => &mut self.app,
            kind::LOGS => &mut self.logs,
            kind::INET_PROVIDER => &mut self.inet,
            kind::KERNEL_LOG => &mut self.klog,
            _ => return None,
        })
    }

    /// The most a child of this process may hold, per kind: its own
    /// current rights masked by its child scope.
    pub(crate) fn child_limits(&self) -> Scope {
        let mut s = Scope([Rights::NONE; 17]);
        for k in kind::VOLUME..=kind::LAST {
            s.0[k as usize] = self.cap_of(k).map_or(Rights::NONE, |c| c.rights()) & self.scope.get(k);
        }
        let intents = if self.intents.is_empty() { Rights::NONE } else { Rights::EXECUTE };
        s.0[kind::INTENT as usize] = intents & self.scope.get(kind::INTENT);
        s
    }
}

impl<S: UserSpace> Linux<S> {
    /// `prctl(PR_AETHERION_CAPS, op, a, b)`.
    pub(crate) fn caps_prctl<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id, pid: Id, a: [u64; 6]) -> SysResult {
        match a[1] {
            op::LIST => self.caps_list(host, tid, pid, a[2], a[3]),
            op::RESTRICT => {
                let k = u32::try_from(a[2]).map_err(|_| EINVAL)?;
                let keep = abi_rights(a[3])?;
                self.caps_restrict(host, pid, k, keep).map(|()| Ret::Val(0))
            }
            op::SET_CHILD_SCOPE => {
                let k = u32::try_from(a[2]).map_err(|_| EINVAL)?;
                let mask = abi_rights(a[3])?;
                let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
                if k == 0 {
                    p.scope = Scope([mask; 17]);
                } else if valid(k) || k == kind::INTENT {
                    p.scope.0[k as usize] = mask;
                } else {
                    return Err(EINVAL);
                }
                Ok(Ret::Val(0))
            }
            op::GET_CHILD_SCOPE => {
                let k = u32::try_from(a[2]).map_err(|_| EINVAL)?;
                if !valid(k) && k != kind::INTENT {
                    return Err(EINVAL);
                }
                let p = self.procs.get(&pid).ok_or(ESRCH)?;
                Ok(Ret::Val(i64::from(p.scope.get(k).bits() & MASK)))
            }
            _ => Err(EINVAL),
        }
    }

    fn caps_list<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id, pid: Id, buf: u64, capacity: u64) -> SysResult {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let agent = p.agent;
        let mut held: alloc::vec::Vec<(u32, CapId)> =
            (kind::VOLUME..=kind::LAST).filter_map(|k| p.cap_of(k).map(|c| (k, c))).collect();
        held.extend(p.intents.iter().map(|&c| (kind::INTENT, c)));
        // Only live capabilities (an intent its handler retired is gone).
        let live: alloc::vec::Vec<(u32, CapId)> =
            host.registry(|r| held.into_iter().filter(|&(_, c)| r.lookup(agent, c, Rights::NONE).is_ok()).collect());
        if capacity > 4096 {
            return Err(EINVAL);
        }
        let mut out = alloc::vec::Vec::with_capacity(live.len().min(capacity as usize) * ENTRY);
        for &(k, c) in live.iter().take(capacity as usize) {
            out.extend_from_slice(&k.to_le_bytes());
            out.extend_from_slice(&u32::from(c.rights().bits() & MASK).to_le_bytes());
            out.extend_from_slice(&c.handle().to_le_bytes());
        }
        if !out.is_empty() {
            self.mm(tid)?.copy_out(buf, &out)?;
        }
        Ok(Ret::Val(live.len() as i64))
    }

    fn caps_restrict<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, k: u32, keep: Rights) -> Result<(), Errno> {
        if !valid(k) {
            return Err(EINVAL);
        }
        let cfg = self.cfg;
        let parent = match k {
            kind::VOLUME => cfg.vol,
            kind::GPU => cfg.gpu,
            kind::NTSYNC => cfg.ntsync,
            kind::BLOCK_LANE => cfg.blk,
            kind::ATTEST => cfg.attest,
            kind::INPUT => cfg.input,
            kind::POWER => cfg.power,
            kind::NET => cfg.net,
            kind::NET_POLICY => cfg.netpolicy,
            kind::LOGS => cfg.logs,
            kind::INET_PROVIDER => cfg.inet,
            kind::KERNEL_LOG => cfg.klog,
            _ => cfg.app,
        };
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, to) = (p.agent, p.to_agent);
        let old = p.cap_of(k).ok_or(ENOENT)?;
        let rights = old.rights() & keep;
        if rights == old.rights() {
            return Ok(());
        }
        let new = host.registry(|r| {
            let table = r.agent(agent).ok_or(ESRCH)?.caps();
            if r.caps().descendants(table, old).map_err(|_| ENOENT)? > 0 {
                return Err(EBUSY);
            }
            let new = match rights {
                Rights::NONE => None,
                _ => Some(r.delegate(cfg.agent, parent.ok_or(ENOENT)?, to, rights).map_err(|_| ENOENT)?),
            };
            let _ = r.delete(agent, old);
            Ok(new)
        })?;
        let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
        *p.cap_slot(k).expect("valid kind") = new;
        if k == kind::VOLUME {
            p.rights = p.rights & rights;
        }
        p.narrowed = true;
        Ok(())
    }
}
