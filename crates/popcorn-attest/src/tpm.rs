//! TPM 2.0 driver (safe): command marshalling and the two PC-client MMIO
//! interfaces, CRB (Command Response Buffer) and FIFO (TIS), over
//! [`TpmRegs`], which the kernel implements with the frame's MMIO region
//! for locality 0 (`popcorn_frame::tpm`) and the tests with [`sim`].
//!
//! Only what Popcorn needs: `Startup`, `GetRandom`, `PCR_Extend` /
//! `PCR_Read` on the SHA-256 bank, and `NV_ReadPublic` / `NV_DefineSpace` /
//! `NV_Write` / `NV_Read` for the machine seed (owner hierarchy, empty
//! password session). Every response is length-checked; a TPM that stops
//! answering times out instead of hanging the kernel.

use alloc::vec::Vec;

use popcorn_crypto::rand::{EntropyPool, Source};

/// Locality-0 register window (bytes).
pub const WINDOW: u64 = 0x1000;

/// Register access to locality 0 of a TPM (offsets from its base).
pub trait TpmRegs {
    /// 8-bit read.
    fn read8(&mut self, off: u64) -> u8;
    /// 8-bit write.
    fn write8(&mut self, off: u64, v: u8);
    /// 32-bit read.
    fn read32(&mut self, off: u64) -> u32;
    /// 32-bit write.
    fn write32(&mut self, off: u64, v: u32);
    /// Wait a little (~10 µs) between polls.
    fn pause(&mut self);
}

/// Which MMIO interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interface {
    /// Command Response Buffer.
    Crb,
    /// FIFO / TIS.
    Fifo,
}

/// Driver failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TpmError {
    /// The TPM did not respond in time.
    Timeout,
    /// Locality 0 was not granted.
    Locality,
    /// The command buffer lies outside the mapped window or is too small.
    Buffer,
    /// Malformed response.
    Protocol,
    /// The TPM returned this response code.
    Rc(u32),
}

const POLLS: u32 = 200_000;

// ---- CRB -----------------------------------------------------------------------

mod crb {
    pub const LOC_CTRL: u64 = 0x08;
    pub const LOC_STS: u64 = 0x0C;
    pub const CTRL_REQ: u64 = 0x40;
    pub const CTRL_STS: u64 = 0x44;
    pub const CTRL_START: u64 = 0x4C;
    pub const CMD_SIZE: u64 = 0x58;
    pub const CMD_LADDR: u64 = 0x5C;
    pub const CMD_HADDR: u64 = 0x60;
    pub const RSP_SIZE: u64 = 0x64;
    pub const RSP_ADDR: u64 = 0x68;
    pub const REQ_CMD_READY: u32 = 1;
    pub const REQ_GO_IDLE: u32 = 2;
    pub const STS_FATAL: u32 = 1;
}

// ---- FIFO ----------------------------------------------------------------------

mod fifo {
    pub const ACCESS: u64 = 0x00;
    pub const STS: u64 = 0x18;
    pub const DATA: u64 = 0x24;
    pub const ACCESS_VALID: u8 = 0x80;
    pub const ACCESS_ACTIVE: u8 = 0x20;
    pub const ACCESS_REQUEST: u8 = 0x02;
    pub const STS_VALID: u32 = 0x80;
    pub const STS_READY: u32 = 0x40;
    pub const STS_GO: u32 = 0x20;
    pub const STS_DATA: u32 = 0x10;
    pub const STS_EXPECT: u32 = 0x08;
}

/// Interface id register (both interfaces, PTP).
pub const INTF_ID: u64 = 0x30;

/// Classify a locality-0 window by its interface id: `InterfaceType` 1 is
/// CRB, 0 (FIFO) and 0xF (TIS 1.3) are FIFO.
pub fn classify<R: TpmRegs>(regs: &mut R) -> Option<Interface> {
    let id = regs.read32(INTF_ID);
    if id == 0xffff_ffff {
        return None;
    }
    match id & 0xf {
        1 => Some(Interface::Crb),
        0 | 0xf => Some(Interface::Fifo),
        _ => None,
    }
}

/// A TPM behind `R`.
#[derive(Debug)]
pub struct Tpm<R: TpmRegs> {
    regs: R,
    iface: Interface,
    /// Commands sent.
    pub commands: u64,
}

const TAG_NO_SESSIONS: u16 = 0x8001;
const TAG_SESSIONS: u16 = 0x8002;
const RS_PW: u32 = 0x4000_0009;
const RH_OWNER: u32 = 0x4000_0001;
const ALG_SHA256: u16 = 0x000B;
/// `TPM_RC_INITIALIZE`: `Startup` after the firmware already started it.
const RC_INITIALIZE: u32 = 0x100;
/// `TPM_RC_NV_DEFINED`.
pub const RC_NV_DEFINED: u32 = 0x14C;
/// `TPM_RC_HANDLE` with the parameter-1 bit (index not defined).
pub const RC_HANDLE_1: u32 = 0x18B;

mod cc {
    pub const NV_DEFINE_SPACE: u32 = 0x12A;
    pub const NV_WRITE: u32 = 0x137;
    pub const STARTUP: u32 = 0x144;
    pub const NV_READ: u32 = 0x14E;
    pub const NV_READ_PUBLIC: u32 = 0x169;
    pub const GET_RANDOM: u32 = 0x17B;
    pub const PCR_READ: u32 = 0x17E;
    pub const PCR_EXTEND: u32 = 0x182;
}

/// Big-endian command builder.
struct Cmd(Vec<u8>);

impl Cmd {
    fn new(tag: u16, code: u32) -> Self {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&tag.to_be_bytes());
        v.extend_from_slice(&[0; 4]);
        v.extend_from_slice(&code.to_be_bytes());
        Self(v)
    }
    fn u8(mut self, x: u8) -> Self {
        self.0.push(x);
        self
    }
    fn u16(mut self, x: u16) -> Self {
        self.0.extend_from_slice(&x.to_be_bytes());
        self
    }
    fn u32(mut self, x: u32) -> Self {
        self.0.extend_from_slice(&x.to_be_bytes());
        self
    }
    fn bytes(mut self, b: &[u8]) -> Self {
        self.0.extend_from_slice(b);
        self
    }
    /// Empty password authorization (TPM_RS_PW).
    fn pw_auth(self) -> Self {
        self.u32(9).u32(RS_PW).u16(0).u8(0).u16(0)
    }
    fn finish(mut self) -> Vec<u8> {
        let n = self.0.len() as u32;
        self.0[2..6].copy_from_slice(&n.to_be_bytes());
        self.0
    }
}

/// Big-endian response reader.
struct Rsp<'a>(&'a [u8]);

impl<'a> Rsp<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TpmError> {
        if self.0.len() < n {
            return Err(TpmError::Protocol);
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Ok(h)
    }
    fn u16(&mut self) -> Result<u16, TpmError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }
    fn u32(&mut self) -> Result<u32, TpmError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn tpm2b(&mut self) -> Result<&'a [u8], TpmError> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }
}

impl<R: TpmRegs> Tpm<R> {
    /// Drive `regs` with interface `iface`.
    pub fn new(regs: R, iface: Interface) -> Self {
        Self { regs, iface, commands: 0 }
    }

    /// The interface.
    pub fn interface(&self) -> Interface {
        self.iface
    }

    fn poll(&mut self, mut done: impl FnMut(&mut R) -> bool) -> Result<(), TpmError> {
        for _ in 0..POLLS {
            if done(&mut self.regs) {
                return Ok(());
            }
            self.regs.pause();
        }
        Err(TpmError::Timeout)
    }

    /// Send one command; the response body after the 10-byte header, or the
    /// TPM's response code.
    pub fn transact(&mut self, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
        self.commands += 1;
        let rsp = match self.iface {
            Interface::Crb => self.crb(cmd)?,
            Interface::Fifo => self.fifo(cmd)?,
        };
        if rsp.len() < 10 {
            return Err(TpmError::Protocol);
        }
        let size = u32::from_be_bytes(rsp[2..6].try_into().expect("4")) as usize;
        let rc = u32::from_be_bytes(rsp[6..10].try_into().expect("4"));
        if size != rsp.len() {
            return Err(TpmError::Protocol);
        }
        if rc != 0 {
            return Err(TpmError::Rc(rc));
        }
        Ok(rsp[10..].to_vec())
    }

    fn crb(&mut self, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
        use crb::*;
        // Locality 0.
        self.regs.write32(LOC_CTRL, 1);
        self.poll(|r| r.read32(LOC_STS) & 1 != 0).map_err(|_| TpmError::Locality)?;
        // Buffers must lie inside the mapped window.
        let base = self.base_from_regs();
        let csize = u64::from(self.regs.read32(CMD_SIZE));
        let caddr = u64::from(self.regs.read32(CMD_LADDR)) | (u64::from(self.regs.read32(CMD_HADDR)) << 32);
        let rsize = u64::from(self.regs.read32(RSP_SIZE));
        let raddr = u64::from(self.regs.read32(RSP_ADDR)) | (u64::from(self.regs.read32(RSP_ADDR + 4)) << 32);
        let inside = |a: u64, n: u64| a >= base + 0x80 && a.checked_add(n).is_some_and(|e| e <= base + WINDOW);
        if !inside(caddr, csize) || !inside(raddr, rsize) || (cmd.len() as u64) > csize || rsize < 10 {
            return Err(TpmError::Buffer);
        }
        let (coff, roff) = (caddr - base, raddr - base);
        // Ready.
        self.regs.write32(CTRL_REQ, REQ_CMD_READY);
        self.poll(|r| r.read32(CTRL_REQ) & REQ_CMD_READY == 0)?;
        if self.regs.read32(CTRL_STS) & STS_FATAL != 0 {
            return Err(TpmError::Protocol);
        }
        for (i, &b) in cmd.iter().enumerate() {
            self.regs.write8(coff + i as u64, b);
        }
        self.regs.write32(CTRL_START, 1);
        self.poll(|r| r.read32(CTRL_START) & 1 == 0)?;
        let mut hdr = [0u8; 10];
        for (i, b) in hdr.iter_mut().enumerate() {
            *b = self.regs.read8(roff + i as u64);
        }
        let size = u32::from_be_bytes(hdr[2..6].try_into().expect("4")) as u64;
        if !(10..=rsize).contains(&size) {
            return Err(TpmError::Protocol);
        }
        let mut out = hdr.to_vec();
        for i in 10..size {
            out.push(self.regs.read8(roff + i));
        }
        self.regs.write32(CTRL_REQ, REQ_GO_IDLE);
        Ok(out)
    }

    /// The window's physical base as the CRB reports it (its own command
    /// buffer address minus the PTP default offset); 0 when the buffer
    /// addresses are window offsets (the simulator).
    fn base_from_regs(&mut self) -> u64 {
        let caddr = u64::from(self.regs.read32(crb::CMD_LADDR)) | (u64::from(self.regs.read32(crb::CMD_HADDR)) << 32);
        caddr & !(WINDOW - 1)
    }

    fn fifo(&mut self, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
        use fifo::*;
        self.regs.write8(ACCESS, ACCESS_REQUEST);
        self.poll(|r| {
            let a = r.read8(ACCESS);
            a & ACCESS_VALID != 0 && a & ACCESS_ACTIVE != 0
        })
        .map_err(|_| TpmError::Locality)?;
        self.regs.write32(STS, STS_READY);
        self.poll(|r| r.read32(STS) & STS_READY != 0)?;
        let mut sent = 0;
        while sent < cmd.len() {
            let mut burst = 0;
            self.poll(|r| {
                burst = ((r.read32(STS) >> 8) & 0xffff) as usize;
                burst > 0
            })?;
            for _ in 0..burst.min(cmd.len() - sent) {
                self.regs.write8(DATA, cmd[sent]);
                sent += 1;
            }
        }
        self.poll(|r| r.read32(STS) & STS_VALID != 0)?;
        if self.regs.read32(STS) & STS_EXPECT != 0 {
            return Err(TpmError::Protocol);
        }
        self.regs.write32(STS, STS_GO);
        self.poll(|r| {
            let s = r.read32(STS);
            s & (STS_VALID | STS_DATA) == STS_VALID | STS_DATA
        })?;
        let mut out = Vec::with_capacity(64);
        let mut want = 10usize;
        while out.len() < want {
            if self.regs.read32(STS) & STS_DATA == 0 {
                return Err(TpmError::Protocol);
            }
            out.push(self.regs.read8(DATA));
            if out.len() == 10 {
                want = u32::from_be_bytes(out[2..6].try_into().expect("4")) as usize;
                if !(10..=4096).contains(&want) {
                    return Err(TpmError::Protocol);
                }
            }
        }
        self.regs.write32(STS, STS_READY);
        Ok(out)
    }

    // ---- commands ---------------------------------------------------------------

    /// `TPM2_Startup(SU_CLEAR)`; already started by firmware is fine.
    pub fn startup(&mut self) -> Result<(), TpmError> {
        match self.transact(&Cmd::new(TAG_NO_SESSIONS, cc::STARTUP).u16(0).finish()) {
            Ok(_) | Err(TpmError::Rc(RC_INITIALIZE)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// `TPM2_GetRandom`: up to 32 bytes per call.
    pub fn get_random(&mut self, out: &mut [u8]) -> Result<(), TpmError> {
        let mut filled = 0;
        while filled < out.len() {
            let want = (out.len() - filled).min(32) as u16;
            let rsp = self.transact(&Cmd::new(TAG_NO_SESSIONS, cc::GET_RANDOM).u16(want).finish())?;
            let mut r = Rsp(&rsp);
            let got = r.tpm2b()?;
            if got.is_empty() || got.len() > usize::from(want) {
                return Err(TpmError::Protocol);
            }
            out[filled..filled + got.len()].copy_from_slice(got);
            filled += got.len();
        }
        Ok(())
    }

    /// Mix `bytes` of TPM randomness into `pool`.
    pub fn stir(&mut self, pool: &mut EntropyPool, bytes: usize) -> Result<(), TpmError> {
        let mut b = alloc::vec![0u8; bytes];
        self.get_random(&mut b)?;
        pool.add(Source::Tpm, &b);
        Ok(())
    }

    /// `TPM2_PCR_Extend` of SHA-256 register `pcr`.
    pub fn pcr_extend(&mut self, pcr: u8, digest: &[u8; 32]) -> Result<(), TpmError> {
        let c =
            Cmd::new(TAG_SESSIONS, cc::PCR_EXTEND).u32(u32::from(pcr)).pw_auth().u32(1).u16(ALG_SHA256).bytes(digest);
        self.transact(&c.finish()).map(|_| ())
    }

    /// `TPM2_PCR_Read` of SHA-256 register `pcr`.
    pub fn pcr_read(&mut self, pcr: u8) -> Result<[u8; 32], TpmError> {
        let mut sel = [0u8; 3];
        sel[usize::from(pcr / 8)] = 1 << (pcr % 8);
        let c = Cmd::new(TAG_NO_SESSIONS, cc::PCR_READ).u32(1).u16(ALG_SHA256).u8(3).bytes(&sel);
        let rsp = self.transact(&c.finish())?;
        let mut r = Rsp(&rsp);
        r.u32()?; // update counter
        let n = r.u32()?;
        for _ in 0..n {
            r.u16()?;
            let s = r.take(1)?[0];
            r.take(usize::from(s))?;
        }
        if r.u32()? != 1 {
            return Err(TpmError::Protocol);
        }
        r.tpm2b()?.try_into().map_err(|_| TpmError::Protocol)
    }

    /// Whether NV index `index` is defined.
    pub fn nv_defined(&mut self, index: u32) -> Result<bool, TpmError> {
        match self.transact(&Cmd::new(TAG_NO_SESSIONS, cc::NV_READ_PUBLIC).u32(index).finish()) {
            Ok(_) => Ok(true),
            Err(TpmError::Rc(RC_HANDLE_1)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Define owner-read/write NV index `index` of `size` bytes (no
    /// dictionary-attack lockout, empty auth).
    pub fn nv_define(&mut self, index: u32, size: u16) -> Result<(), TpmError> {
        const OWNERWRITE: u32 = 1 << 1;
        const OWNERREAD: u32 = 1 << 17;
        const NO_DA: u32 = 1 << 25;
        let public = Cmd(Vec::new()).u32(index).u16(ALG_SHA256).u32(OWNERWRITE | OWNERREAD | NO_DA).u16(0).u16(size).0;
        let c = Cmd::new(TAG_SESSIONS, cc::NV_DEFINE_SPACE)
            .u32(RH_OWNER)
            .pw_auth()
            .u16(0)
            .u16(public.len() as u16)
            .bytes(&public);
        self.transact(&c.finish()).map(|_| ())
    }

    /// `TPM2_NV_Write` at offset 0 (≤ 64 bytes).
    pub fn nv_write(&mut self, index: u32, data: &[u8]) -> Result<(), TpmError> {
        let c = Cmd::new(TAG_SESSIONS, cc::NV_WRITE)
            .u32(RH_OWNER)
            .u32(index)
            .pw_auth()
            .u16(data.len() as u16)
            .bytes(data)
            .u16(0);
        self.transact(&c.finish()).map(|_| ())
    }

    /// `TPM2_NV_Read` of `size` bytes at offset 0.
    pub fn nv_read(&mut self, index: u32, size: u16) -> Result<Vec<u8>, TpmError> {
        let c = Cmd::new(TAG_SESSIONS, cc::NV_READ).u32(RH_OWNER).u32(index).pw_auth().u16(size).u16(0);
        let rsp = self.transact(&c.finish())?;
        let mut r = Rsp(&rsp);
        r.u32()?; // parameterSize
        let d = r.tpm2b()?;
        if d.len() != usize::from(size) {
            return Err(TpmError::Protocol);
        }
        Ok(d.to_vec())
    }

    /// The 32-byte machine seed in NV index `index`: read it, or create it
    /// from `fresh` the first time. `Ok((seed, created))`.
    pub fn machine_seed(&mut self, index: u32, fresh: &[u8; 32]) -> Result<([u8; 32], bool), TpmError> {
        if self.nv_defined(index)? {
            let s = self.nv_read(index, 32)?;
            return Ok((s.try_into().map_err(|_| TpmError::Protocol)?, false));
        }
        self.nv_define(index, 32)?;
        self.nv_write(index, fresh)?;
        Ok((*fresh, true))
    }
}

/// A PCR bank device the attestor mirrors its extends into.
pub trait PcrDevice: Send {
    /// Extend SHA-256 register `pcr`.
    fn extend(&mut self, pcr: u8, digest: &[u8; 32]) -> Result<(), TpmError>;
    /// Read SHA-256 register `pcr`.
    fn read(&mut self, pcr: u8) -> Result<[u8; 32], TpmError>;
}

impl<R: TpmRegs + Send> PcrDevice for Tpm<R> {
    fn extend(&mut self, pcr: u8, digest: &[u8; 32]) -> Result<(), TpmError> {
        self.pcr_extend(pcr, digest)
    }
    fn read(&mut self, pcr: u8) -> Result<[u8; 32], TpmError> {
        self.pcr_read(pcr)
    }
}

/// A simulated TPM 2.0 (both interfaces) for host tests: SHA-256 PCRs, a
/// deterministic `GetRandom`, owner NV indices.
pub mod sim {
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;

    use super::{Interface, TpmRegs, WINDOW};
    use crate::pcr::PcrBank;
    use popcorn_crypto::sha3::shake256;

    /// The simulated device.
    #[derive(Debug)]
    pub struct SimTpm {
        iface: Interface,
        mem: Vec<u8>,
        /// SHA-256 bank.
        pub pcrs: PcrBank,
        /// NV indices.
        pub nv: BTreeMap<u32, Vec<u8>>,
        started: bool,
        random: u64,
        fifo_in: Vec<u8>,
        fifo_out: Vec<u8>,
        fifo_ready: bool,
        /// Commands executed.
        pub executed: u64,
    }

    const CMD_OFF: usize = 0x80;
    const BUF: usize = 0xF80;

    impl SimTpm {
        /// A fresh TPM with interface `iface`.
        pub fn new(iface: Interface) -> Self {
            let mut s = Self {
                iface,
                mem: alloc::vec![0; WINDOW as usize],
                pcrs: PcrBank::new(),
                nv: BTreeMap::new(),
                started: false,
                random: 0,
                fifo_in: Vec::new(),
                fifo_out: Vec::new(),
                fifo_ready: false,
                executed: 0,
            };
            let id: u32 = if iface == Interface::Crb { 1 } else { 0 };
            s.put32(0x30, id);
            if iface == Interface::Crb {
                // Buffers as window offsets (base 0).
                s.put32(0x58, BUF as u32);
                s.put32(0x5C, CMD_OFF as u32);
                s.put32(0x64, BUF as u32);
                s.put32(0x68, CMD_OFF as u32);
            }
            s
        }

        fn put32(&mut self, off: usize, v: u32) {
            self.mem[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }

        fn get32(&self, off: usize) -> u32 {
            u32::from_le_bytes(self.mem[off..off + 4].try_into().unwrap())
        }

        fn reply(rc: u32, body: &[u8]) -> Vec<u8> {
            let mut v = alloc::vec![0x80, 0x01, 0, 0, 0, 0];
            v.extend_from_slice(&rc.to_be_bytes());
            v.extend_from_slice(body);
            let n = v.len() as u32;
            v[2..6].copy_from_slice(&n.to_be_bytes());
            v
        }

        /// Execute one marshalled command.
        pub fn execute(&mut self, c: &[u8]) -> Vec<u8> {
            self.executed += 1;
            if c.len() < 10 {
                return Self::reply(0x101, &[]);
            }
            let be32 = |o: usize| u32::from_be_bytes(c[o..o + 4].try_into().unwrap());
            let be16 = |o: usize| u16::from_be_bytes(c[o..o + 2].try_into().unwrap());
            let code = be32(6);
            if code != 0x144 && !self.started {
                return Self::reply(0x100, &[]); // TPM_RC_INITIALIZE
            }
            match code {
                0x144 => {
                    if self.started {
                        return Self::reply(0x100, &[]);
                    }
                    self.started = true;
                    Self::reply(0, &[])
                }
                0x17B => {
                    let n = usize::from(be16(10)).min(32);
                    self.random += 1;
                    let r: [u8; 32] = shake256(&[b"sim tpm", &self.random.to_le_bytes()]);
                    let mut body = (n as u16).to_be_bytes().to_vec();
                    body.extend_from_slice(&r[..n]);
                    Self::reply(0, &body)
                }
                0x182 => {
                    // handle(4) authSize(4) auth(9) count(4) alg(2) digest(32)
                    let pcr = be32(10) as u8;
                    let d: [u8; 32] = c[10 + 4 + 4 + 9 + 4 + 2..][..32].try_into().unwrap();
                    self.pcrs.extend(pcr, &d);
                    Self::reply(0, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                }
                0x17E => {
                    let sel = &c[10 + 4 + 2 + 1..][..3];
                    let pcr = (0..24u8).find(|i| sel[usize::from(i / 8)] & (1 << (i % 8)) != 0).unwrap();
                    let mut body = alloc::vec![0, 0, 0, 1];
                    body.extend_from_slice(&[0, 0, 0, 1, 0, 0x0B, 3]);
                    body.extend_from_slice(sel);
                    body.extend_from_slice(&[0, 0, 0, 1, 0, 32]);
                    body.extend_from_slice(&self.pcrs.read(pcr));
                    Self::reply(0, &body)
                }
                0x169 => {
                    if self.nv.contains_key(&be32(10)) {
                        Self::reply(0, &[0, 0])
                    } else {
                        Self::reply(super::RC_HANDLE_1, &[])
                    }
                }
                0x12A => {
                    // owner(4) authSize(4) auth(9) auth2b(2) size(2) index(4) alg(2) attrs(4) policy(2) dataSize(2)
                    let p = 10 + 4 + 4 + 9 + 2 + 2;
                    let index = be32(p);
                    let size = usize::from(be16(p + 4 + 2 + 4 + 2));
                    if self.nv.contains_key(&index) {
                        return Self::reply(super::RC_NV_DEFINED, &[]);
                    }
                    self.nv.insert(index, alloc::vec![0xff; size]);
                    Self::reply(0, &[])
                }
                0x137 => {
                    let index = be32(14);
                    let p = 10 + 8 + 4 + 9;
                    let n = usize::from(be16(p));
                    let data = c[p + 2..p + 2 + n].to_vec();
                    match self.nv.get_mut(&index) {
                        Some(v) if n <= v.len() => {
                            v[..n].copy_from_slice(&data);
                            Self::reply(0, &[])
                        }
                        _ => Self::reply(super::RC_HANDLE_1, &[]),
                    }
                }
                0x14E => {
                    let index = be32(14);
                    let p = 10 + 8 + 4 + 9;
                    let n = usize::from(be16(p));
                    match self.nv.get(&index) {
                        Some(v) if n <= v.len() => {
                            let mut body = ((n + 2) as u32).to_be_bytes().to_vec();
                            body.extend_from_slice(&(n as u16).to_be_bytes());
                            body.extend_from_slice(&v[..n]);
                            Self::reply(0, &body)
                        }
                        _ => Self::reply(super::RC_HANDLE_1, &[]),
                    }
                }
                _ => Self::reply(0x143, &[]), // TPM_RC_COMMAND_CODE
            }
        }

        fn fifo_status(&self) -> u32 {
            let mut s = 0x80; // valid
            if self.fifo_ready {
                s |= 0x40;
            }
            if !self.fifo_out.is_empty() {
                s |= 0x10;
            }
            let want = if self.fifo_in.len() >= 6 {
                u32::from_be_bytes(self.fifo_in[2..6].try_into().unwrap()) as usize
            } else {
                usize::MAX
            };
            if self.fifo_ready && self.fifo_in.len() < want && !self.fifo_in.is_empty() {
                s |= 0x08; // expect
            }
            s | (64 << 8) // burst count
        }
    }

    impl TpmRegs for SimTpm {
        fn read8(&mut self, off: u64) -> u8 {
            let off = off as usize;
            match self.iface {
                Interface::Fifo if off == 0x00 => 0x80 | 0x20,
                Interface::Fifo if off == 0x24 => {
                    if self.fifo_out.is_empty() {
                        0xff
                    } else {
                        self.fifo_out.remove(0)
                    }
                }
                _ => self.mem[off],
            }
        }

        fn write8(&mut self, off: u64, v: u8) {
            let off = off as usize;
            match self.iface {
                Interface::Fifo if off == 0x24 => self.fifo_in.push(v),
                Interface::Fifo if off == 0x00 => {}
                _ => self.mem[off] = v,
            }
        }

        fn read32(&mut self, off: u64) -> u32 {
            let off = off as usize;
            match (self.iface, off) {
                (Interface::Fifo, 0x18) => self.fifo_status(),
                (Interface::Crb, 0x0C) => 1, // locality granted
                _ => self.get32(off),
            }
        }

        fn write32(&mut self, off: u64, v: u32) {
            let off = off as usize;
            match (self.iface, off) {
                (Interface::Crb, 0x40) => self.put32(0x40, 0), // ready / idle at once
                (Interface::Crb, 0x4C) if v & 1 != 0 => {
                    let size = u32::from_be_bytes(self.mem[CMD_OFF + 2..CMD_OFF + 6].try_into().unwrap()) as usize;
                    let cmd = self.mem[CMD_OFF..CMD_OFF + size.min(BUF)].to_vec();
                    let rsp = self.execute(&cmd);
                    self.mem[CMD_OFF..CMD_OFF + rsp.len()].copy_from_slice(&rsp);
                    self.put32(0x4C, 0);
                }
                (Interface::Fifo, 0x18) if v & 0x40 != 0 => {
                    self.fifo_ready = true;
                    self.fifo_in.clear();
                    self.fifo_out.clear();
                }
                (Interface::Fifo, 0x18) if v & 0x20 != 0 => {
                    let cmd = core::mem::take(&mut self.fifo_in);
                    self.fifo_out = self.execute(&cmd);
                    self.fifo_ready = false;
                }
                _ => self.put32(off, v),
            }
        }

        fn pause(&mut self) {}
    }
}

#[cfg(test)]
mod tests {
    use super::sim::SimTpm;
    use super::*;
    use crate::pcr::PcrBank;

    fn exercise(iface: Interface) {
        let mut t = Tpm::new(SimTpm::new(iface), iface);
        assert_eq!(classify(&mut SimTpm::new(iface)), Some(iface));
        // Before Startup, the TPM answers TPM_RC_INITIALIZE.
        assert_eq!(t.get_random(&mut [0; 4]), Err(TpmError::Rc(0x100)));
        t.startup().unwrap();
        t.startup().unwrap(); // firmware already started it: fine
        let mut r = [0u8; 40];
        t.get_random(&mut r).unwrap();
        assert!(r.iter().any(|&b| b != 0));
        let mut pool = EntropyPool::new();
        t.stir(&mut pool, 32).unwrap();
        assert_eq!(pool.contributed(Source::Tpm), 32);
        // PCR extend/read agree with the software bank.
        let mut soft = PcrBank::new();
        for i in 0..3u8 {
            let d = [i + 1; 32];
            t.pcr_extend(10, &d).unwrap();
            soft.extend(10, &d);
        }
        assert_eq!(t.pcr_read(10).unwrap(), soft.read(10));
        assert_eq!(t.pcr_read(9).unwrap(), [0; 32]);
        // Machine seed: created once, then read back.
        assert!(!t.nv_defined(0x01C2_0F00).unwrap());
        let (s1, created) = t.machine_seed(0x01C2_0F00, &[0x5a; 32]).unwrap();
        assert!(created);
        let (s2, created) = t.machine_seed(0x01C2_0F00, &[0x11; 32]).unwrap();
        assert_eq!((s1, s2, created), ([0x5a; 32], [0x5a; 32], false));
        assert_eq!(t.nv_define(0x01C2_0F00, 32), Err(TpmError::Rc(RC_NV_DEFINED)));
    }

    #[test]
    fn crb_commands() {
        exercise(Interface::Crb);
    }

    #[test]
    fn fifo_commands() {
        exercise(Interface::Fifo);
    }

    #[test]
    fn crb_refuses_buffers_outside_the_window() {
        let mut s = SimTpm::new(Interface::Crb);
        s.write32(0x58, 0x2000); // command buffer larger than the window
        let mut t = Tpm::new(s, Interface::Crb);
        assert_eq!(t.startup(), Err(TpmError::Buffer));
        let mut dead = SimTpm::new(Interface::Crb);
        dead.write32(0x30, 0xffff_ffff);
        assert_eq!(classify(&mut dead), None);
    }
}
