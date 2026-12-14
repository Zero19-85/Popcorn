//! `/dev/aetherion-attest` and sealed game enclaves.
//!
//! * Opening the device needs READ on the process's `Object::Attest`
//!   capability (re-checked on every command). Like `/dev/tpm0`, it is a
//!   command/response file (so safe programs need no `ioctl`): each
//!   `write` is one command ([`cmd`]: a little-endian `u32` code and its
//!   arguments) and fails with the command's errno; its reply is then read
//!   with `read` (consumed; a new command replaces an unread reply):
//!   - `INFO`: the kernel's ML-DSA attestation key, the caller's session key
//!     (if sealed) and the security flags;
//!   - `SEAL` (EXECUTE): seal the calling process into a game enclave: a
//!     session with its own ML-DSA key, and its address space becomes
//!     untouchable by every other process;
//!   - `QUOTE`: a quote for a 32-byte verifier nonce, naming the caller's
//!     session if sealed; with a verifier ML-KEM-768 key, the KEM secret is
//!     in the reply (sealed callers only);
//!   - `VERIFY`: succeeds, or `EBADMSG` (forged / tampered), `ESTALE`
//!     (another nonce), `EKEYREJECTED` (another kernel);
//!   - `HID_BATCH`: the next signed batch of hardware input for the
//!     caller's session (`EAGAIN` when none is waiting);
//!   - `HID_INJECT`: there is no way to inject input as hardware: always
//!     `EPERM`, audited;
//!   - `LOG`: the measurement log, for verifiers to replay.
//!
//!   Key generation and signing are jobs (no personality lock).
//! * **Sealed address spaces.** Sealing marks the process's address space;
//!   copies made by `fork` stay sealed, `execve` leaves the seal (and ends
//!   the session) with the old image. Another process can then neither read
//!   nor write it (`process_vm_readv` / `process_vm_writev`), debug it
//!   (`ptrace`) nor look inside it (`/proc/<pid>/mem`, `maps`, `environ`):
//!   `EPERM` / `EACCES`, audited as `EnclaveDenied` in the caller's audit
//!   chain and the personality's own (which outlives the caller).

use alloc::vec::Vec;

use cherub_cap::Rights;
use cherub_crypto::mldsa::SIG_BYTES;
use cherub_crypto::mlkem::{EK_BYTES, EncapsKey};
use ophanim_agent::{AuditKind, Object};
use ophanim_attest::hid::EVENT_BYTES;

use crate::errno::*;
use crate::linux::{Host, Id, Linux, Obj, Ret, SysResult};
use crate::mm::UserSpace;

/// Command codes (the first little-endian `u32` of a `write`).
pub mod cmd {
    /// Reply: `u64 flags, u64 session (0: not sealed), AK (1952 bytes)`,
    /// then the session's ML-DSA key (1952 bytes) if sealed.
    pub const INFO: u32 = 1;
    /// Seal the caller (EXECUTE). Reply: `u64 session`.
    pub const SEAL: u32 = 2;
    /// `nonce[32]` (+ a verifier ML-KEM-768 key, 1184 bytes: sealed
    /// callers only). Reply: `u32 quote_len, u32 sig_len, u32 secret_len`,
    /// quote, signature, KEM secret.
    pub const QUOTE: u32 = 3;
    /// `nonce[32], u32 quote_len`, quote, signature. No reply; the write
    /// fails with `EBADMSG`, `ESTALE` or `EKEYREJECTED`.
    pub const VERIFY: u32 = 4;
    /// `u32 max`. Reply: `u32 events, u32 batch_len, u32 sig_len`, batch,
    /// signature (`EAGAIN`: no input waiting).
    pub const HID_BATCH: u32 = 5;
    /// Inject input as hardware: never possible (`EPERM`, audited).
    pub const HID_INJECT: u32 = 6;
    /// Reply: the measurement log (`PCL1`).
    pub const LOG: u32 = 7;
}

/// What a blocked enclave access tried (audit code).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum EnclaveOp {
    /// `process_vm_readv`.
    ReadMemory = 1,
    /// `process_vm_writev`.
    WriteMemory = 2,
    /// `ptrace`.
    Debug = 3,
    /// `/proc/<pid>/mem`, `maps` or `environ`.
    Introspect = 4,
}

/// Attestation work (a job: under the attestation lock, no personality lock).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AttestJob {
    Info { owner: u64, session: Option<u64> },
    Seal { owner: u64, pid: u64, exe_digest: [u8; 32] },
    Quote { owner: u64, session: Option<u64>, nonce: [u8; 32], ek: Option<Vec<u8>> },
    Verify { nonce: [u8; 32], quote: Vec<u8>, sig: Vec<u8> },
    HidBatch { owner: u64, session: u64, max: u32 },
    Log,
}

/// What attestation work produced.
#[derive(Clone, Debug)]
pub(crate) enum AttestVal {
    Info { ak: Vec<u8>, session: Option<Vec<u8>>, flags: u64 },
    Sealed { session: u64 },
    Quote { quote: Vec<u8>, sig: Vec<u8>, secret: Option<[u8; 32]> },
    Verified(Result<(), i64>),
    Batch { bytes: Vec<u8>, sig: Vec<u8>, count: u32 },
    Log(Vec<u8>),
}

/// Run attestation work (no personality lock held).
pub(crate) fn run<H: Host>(host: &mut H, j: AttestJob) -> Result<AttestVal, Errno> {
    let (tsc, now) = (host.tsc(), host.now_ns());
    host.attest(|a| match j {
        AttestJob::Info { owner, session } => Ok(AttestVal::Info {
            ak: a.ak_public().as_bytes().to_vec(),
            session: session.and_then(|s| a.session_key(s, owner)).map(|k| k.as_bytes().to_vec()),
            flags: a.security().flags,
        }),
        AttestJob::Seal { owner, pid, exe_digest } => match a.seal(owner, pid, exe_digest) {
            Ok((session, _)) => Ok(AttestVal::Sealed { session }),
            Err(e) => Err(e.errno() as Errno),
        },
        AttestJob::Quote { owner, session, nonce, ek } => {
            let ek = match ek {
                Some(b) => Some(EncapsKey::from_bytes(&b).ok_or(EINVAL)?),
                None => None,
            };
            let q = a.quote(&nonce, 0, owner, session, ek.as_ref(), tsc, now).map_err(|e| e.errno() as Errno)?;
            Ok(AttestVal::Quote { quote: q.quote, sig: q.sig.to_vec(), secret: q.secret })
        }
        AttestJob::Verify { nonce, quote, sig } => {
            Ok(AttestVal::Verified(a.verify(&quote, &sig, &nonce).map(|_| ()).map_err(|e| e.errno())))
        }
        AttestJob::HidBatch { owner, session, max } => match a.hid_batch(session, owner, max as usize) {
            Ok((bytes, sig)) => {
                let count = ((bytes.len() - ophanim_attest::hid::HEADER_BYTES) / EVENT_BYTES) as u32;
                Ok(AttestVal::Batch { bytes, sig: sig.to_vec(), count })
            }
            Err(e) => Err(e.errno() as Errno),
        },
        AttestJob::Log => Ok(AttestVal::Log(a.log().encode(a.log().len()))),
    })
    .unwrap_or(Err(ENODEV))
}

impl<S: UserSpace> Linux<S> {
    /// Check process `pid`'s attestation capability for `needed`.
    fn authorize_attest<H: Host<Space = S>>(&self, host: &mut H, pid: Id, needed: Rights) -> Result<(), Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, cap) = (p.agent, p.attest.ok_or(EACCES)?);
        match host.registry(|r| r.lookup(agent, cap, needed)) {
            Ok(Object::Attest(_)) => Ok(()),
            _ => Err(EACCES),
        }
    }

    /// Open `/dev/aetherion-attest`.
    pub(crate) fn open_attest<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) -> Result<Obj, Errno> {
        self.authorize_attest(host, pid, Rights::READ)?;
        Ok(Obj::AttestDev { reply: Vec::new() })
    }

    /// Whether `target`'s address space is sealed against `caller` (another
    /// address space).
    pub(crate) fn sealed_against(&self, caller: Id, target: Id) -> bool {
        let (Some(c), Some(t)) = (self.procs.get(&caller), self.procs.get(&target)) else { return false };
        c.mm != t.mm && self.mms.get(&t.mm).is_some_and(|m| m.sealed.is_some())
    }

    /// Refuse and audit an access by `caller` to sealed `target`.
    pub(crate) fn enclave_denied<H: Host<Space = S>>(&mut self, host: &mut H, caller: Id, target: Id, op: EnclaveOp) {
        self.stats.enclave_denied += 1;
        let agent = self.procs.get(&caller).map(|p| p.agent);
        let me = self.cfg.agent;
        host.registry(|r| {
            if let Some(a) = agent {
                let _ = r.record(a, AuditKind::EnclaveDenied, target as u64, op as u64);
            }
            let _ = r.record(me, AuditKind::EnclaveDenied, target as u64, op as u64 | ((caller as u64) << 8));
        });
        let comm = self.procs.get(&caller).map(|p| p.comm.clone()).unwrap_or_default();
        host.log(format_args!("attest: pid {caller} ({comm}): {op:?} of sealed enclave pid {target} blocked"));
    }

    /// Refuse and audit an attempt to inject input as hardware.
    pub(crate) fn hid_spoof_denied<H: Host<Space = S>>(&mut self, host: &mut H, caller: Id) -> Errno {
        self.stats.hid_spoof_denied += 1;
        let agent = self.procs.get(&caller).map(|p| p.agent);
        let me = self.cfg.agent;
        // The session the forgery would have targeted: the focused one is
        // not the caller's business; record 0.
        host.registry(|r| {
            if let Some(a) = agent {
                let _ = r.record(a, AuditKind::HidSpoofDenied, 0, EPERM as u64);
            }
            let _ = r.record(me, AuditKind::HidSpoofDenied, caller as u64, EPERM as u64);
        });
        EPERM
    }

    /// A command written to `/dev/aetherion-attest` (open description `id`):
    /// run it, keep its reply for the next `read`s. Returns the bytes taken.
    pub(crate) fn attest_command<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        id: u64,
        data: &[u8],
    ) -> Result<usize, Errno> {
        let op = data.get(..4).map(|b| u32::from_le_bytes(b.try_into().expect("4"))).ok_or(EINVAL)?;
        let arg = &data[4..];
        if op == cmd::HID_INJECT {
            return Err(self.hid_spoof_denied(host, pid));
        }
        let needed = if op == cmd::SEAL { Rights::EXECUTE } else { Rights::READ };
        self.authorize_attest(host, pid, needed)?;
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, session, exe_digest, mm) = (p.agent, p.session, p.exe_digest, p.mm);
        let owner = agent.get();
        let u32_at = |b: &[u8], at: usize| b.get(at..at + 4).map(|x| u32::from_le_bytes(x.try_into().expect("4")));
        let mut reply = Vec::new();
        match op {
            cmd::INFO if arg.is_empty() => {
                let AttestVal::Info { ak, session: skey, flags } =
                    self.attest_job(AttestJob::Info { owner, session })?
                else {
                    return Err(EIO);
                };
                reply.extend_from_slice(&flags.to_le_bytes());
                reply.extend_from_slice(&session.unwrap_or(0).to_le_bytes());
                reply.extend_from_slice(&ak);
                reply.extend_from_slice(skey.as_deref().unwrap_or(&[]));
            }
            cmd::SEAL if arg.is_empty() => {
                if session.is_some() || self.mms.get(&mm).is_some_and(|m| m.sealed.is_some()) {
                    return Err(EEXIST);
                }
                let AttestVal::Sealed { session } =
                    self.attest_job(AttestJob::Seal { owner, pid: pid as u64, exe_digest })?
                else {
                    return Err(EIO);
                };
                // Commit (after the last job): the process holds the session,
                // its address space is sealed.
                self.procs.get_mut(&pid).ok_or(ESRCH)?.session = Some(session);
                if let Some(slot) = self.mms.get_mut(&mm) {
                    slot.sealed = Some(session);
                }
                self.stats.enclaves_sealed += 1;
                let me = self.cfg.agent;
                host.registry(|r| {
                    let _ = r.record(agent, AuditKind::EnclaveSealed, session, pid as u64);
                    let _ = r.record(me, AuditKind::EnclaveSealed, session, pid as u64);
                });
                reply.extend_from_slice(&session.to_le_bytes());
            }
            cmd::QUOTE if arg.len() == 32 || arg.len() == 32 + EK_BYTES => {
                let nonce: [u8; 32] = arg[..32].try_into().expect("32");
                let ek = (arg.len() > 32).then(|| arg[32..].to_vec());
                // The KEM secret is for the enclave only.
                if ek.is_some() && session.is_none() {
                    return Err(EPERM);
                }
                let AttestVal::Quote { quote, sig, secret } =
                    self.attest_job(AttestJob::Quote { owner, session, nonce, ek })?
                else {
                    return Err(EIO);
                };
                let secret = secret.as_ref().map_or(&[][..], |s| &s[..]);
                for n in [quote.len(), sig.len(), secret.len()] {
                    reply.extend_from_slice(&(n as u32).to_le_bytes());
                }
                reply.extend_from_slice(&quote);
                reply.extend_from_slice(&sig);
                reply.extend_from_slice(secret);
            }
            cmd::VERIFY => {
                let qlen = u32_at(arg, 32).ok_or(EINVAL)? as usize;
                if qlen > ophanim_attest::quote::MAX_QUOTE_BYTES || arg.len() < 36 + qlen {
                    return Err(EBADMSG);
                }
                let nonce: [u8; 32] = arg[..32].try_into().expect("32");
                let (quote, sig) = (arg[36..36 + qlen].to_vec(), arg[36 + qlen..].to_vec());
                if sig.len() > SIG_BYTES {
                    return Err(EBADMSG);
                }
                let AttestVal::Verified(r) = self.attest_job(AttestJob::Verify { nonce, quote, sig })? else {
                    return Err(EIO);
                };
                r.map_err(|e| e as Errno)?;
            }
            cmd::HID_BATCH if arg.len() == 4 => {
                let session = session.ok_or(ESRCH)?;
                let max = u32_at(arg, 0).expect("4");
                if max == 0 {
                    return Err(EINVAL);
                }
                let AttestVal::Batch { bytes, sig, count } =
                    self.attest_job(AttestJob::HidBatch { owner, session, max })?
                else {
                    return Err(EIO);
                };
                for n in [count as usize, bytes.len(), sig.len()] {
                    reply.extend_from_slice(&(n as u32).to_le_bytes());
                }
                reply.extend_from_slice(&bytes);
                reply.extend_from_slice(&sig);
            }
            cmd::LOG if arg.is_empty() => {
                let AttestVal::Log(log) = self.attest_job(AttestJob::Log)? else { return Err(EIO) };
                reply = log;
            }
            _ => return Err(EINVAL),
        }
        if let Some(Obj::AttestDev { reply: r }) = self.files.get_mut(&id).map(|f| &mut f.obj) {
            *r = reply;
        }
        Ok(data.len())
    }

    /// Read the reply to the last command (consumed as it is read; 0 when
    /// none is left).
    pub(crate) fn attest_reply(&mut self, id: u64, len: usize) -> Vec<u8> {
        match self.files.get_mut(&id).map(|f| &mut f.obj) {
            Some(Obj::AttestDev { reply }) => {
                let n = len.min(reply.len());
                reply.drain(..n).collect()
            }
            _ => Vec::new(),
        }
    }

    /// `process_vm_readv` / `process_vm_writev`: copy between the caller's
    /// and `target`'s memory (at most 1 MiB), refused for a sealed target.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn process_vm<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        target: Id,
        local: (u64, u64),
        remote: (u64, u64),
        flags: u64,
        write: bool,
    ) -> SysResult {
        const MAX: usize = 1 << 20;
        if flags != 0 || local.1 > 1024 || remote.1 > 1024 {
            return Err(EINVAL);
        }
        if !self.procs.get(&target).is_some_and(|p| p.zombie.is_none() && p.mm != 0) {
            return Err(ESRCH);
        }
        if self.sealed_against(pid, target) {
            let op = if write { EnclaveOp::WriteMemory } else { EnclaveOp::ReadMemory };
            self.enclave_denied(host, pid, target, op);
            return Err(EPERM);
        }
        let iov = |l: &mut Self, (ptr, n): (u64, u64)| -> Result<Vec<(u64, usize)>, Errno> {
            let mut v = Vec::new();
            for i in 0..n {
                let base = l.mm(tid)?.read_u64(ptr + i * 16)?;
                let len = l.mm(tid)?.read_u64(ptr + i * 16 + 8)? as usize;
                if len > 0 {
                    v.push((base, len));
                }
            }
            Ok(v)
        };
        let (lv, rv) = (iov(self, local)?, iov(self, remote)?);
        let total = lv.iter().map(|s| s.1).sum::<usize>().min(rv.iter().map(|s| s.1).sum::<usize>()).min(MAX);
        let target_mm = self.procs[&target].mm;
        // Gather the source bytes, then scatter them.
        let (src, dst_is_local) = if write { (&lv, false) } else { (&rv, true) };
        let mut data = alloc::vec![0u8; total];
        let mut got = 0;
        for &(base, len) in src {
            let n = len.min(total - got);
            if n == 0 {
                break;
            }
            let r = if write {
                self.mm(tid)?.copy_in(base, &mut data[got..got + n])
            } else {
                let m = self.mms.get_mut(&target_mm).and_then(|m| m.mm.as_mut()).ok_or(EAGAIN)?;
                m.copy_in(base, &mut data[got..got + n])
            };
            if r.is_err() {
                break;
            }
            got += n;
        }
        let dst = if dst_is_local { &lv } else { &rv };
        let mut put = 0;
        for &(base, len) in dst {
            let n = len.min(got - put);
            if n == 0 {
                break;
            }
            let r = if dst_is_local {
                self.mm(tid)?.copy_out(base, &data[put..put + n])
            } else {
                let m = self.mms.get_mut(&target_mm).and_then(|m| m.mm.as_mut()).ok_or(EAGAIN)?;
                m.copy_out(base, &data[put..put + n])
            };
            if r.is_err() {
                break;
            }
            put += n;
        }
        if put == 0 && total > 0 {
            return Err(EFAULT);
        }
        Ok(Ret::Val(put as i64))
    }

    /// `ptrace`: the personality has no debugger interface (`EPERM`); an
    /// attempt on a sealed enclave is audited as such.
    pub(crate) fn ptrace<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, request: u64, target: Id) -> SysResult {
        const TRACEME: u64 = 0;
        if request != TRACEME && self.procs.contains_key(&target) && self.sealed_against(pid, target) {
            self.enclave_denied(host, pid, target, EnclaveOp::Debug);
        } else if request != TRACEME && !self.procs.contains_key(&target) {
            return Err(ESRCH);
        }
        Err(EPERM)
    }
}
