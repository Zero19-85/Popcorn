//! A deterministic interpreter for a 32-bit protected-mode subset of x86
//! (flat segments, paging off): data movement, integer ALU, stack, branches,
//! port I/O, `CPUID`, `HLT`, `CLI` / `STI` and the hypercall instructions.
//!
//! [`decode`] reads one instruction at `EIP` (fetches need an executable
//! region) and resolves its memory operand; [`execute`] runs it
//! **transactionally**: every check happens before the one memory write an
//! instruction may make, and the registers are committed last, so an
//! instruction that exits (port I/O or MMIO the [`Bus`] does not serve,
//! `CPUID`, `HLT`, a hypercall, a fault) leaves the vCPU exactly at that
//! instruction. That is what both the emulated backend and the VM-exit
//! handler rely on.

use crate::Backing;
use crate::exit::RawExit;
use crate::mem::{GuestMemory, Kind};

/// Register numbers.
pub const EAX: usize = 0;
/// ECX.
pub const ECX: usize = 1;
/// EDX.
pub const EDX: usize = 2;
/// EBX.
pub const EBX: usize = 3;
/// ESP.
pub const ESP: usize = 4;
/// EBP.
pub const EBP: usize = 5;
/// ESI.
pub const ESI: usize = 6;
/// EDI.
pub const EDI: usize = 7;

/// EFLAGS bits.
pub mod flags {
    /// Carry.
    pub const CF: u32 = 1 << 0;
    /// Reserved, always 1.
    pub const FIXED: u32 = 1 << 1;
    /// Parity.
    pub const PF: u32 = 1 << 2;
    /// Adjust.
    pub const AF: u32 = 1 << 4;
    /// Zero.
    pub const ZF: u32 = 1 << 6;
    /// Sign.
    pub const SF: u32 = 1 << 7;
    /// Interrupt enable.
    pub const IF: u32 = 1 << 9;
    /// Direction.
    pub const DF: u32 = 1 << 10;
    /// Overflow.
    pub const OF: u32 = 1 << 11;
    /// The arithmetic flags.
    pub const ARITH: u32 = CF | PF | AF | ZF | SF | OF;
}

/// A guest's architectural registers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    /// EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI.
    pub gpr: [u32; 8],
    /// Instruction pointer.
    pub eip: u32,
    /// Flags.
    pub eflags: u32,
}

impl Regs {
    /// A fresh vCPU at `eip` with stack `esp`, interrupts off.
    pub fn new(eip: u32, esp: u32) -> Self {
        let mut gpr = [0; 8];
        gpr[ESP] = esp;
        Self { gpr, eip, eflags: flags::FIXED }
    }

    fn reg8(&self, r: u8) -> u32 {
        let r = usize::from(r);
        if r < 4 { self.gpr[r] & 0xFF } else { (self.gpr[r - 4] >> 8) & 0xFF }
    }

    fn set_reg8(&mut self, r: u8, v: u32) {
        let r = usize::from(r);
        if r < 4 {
            self.gpr[r] = (self.gpr[r] & !0xFF) | (v & 0xFF);
        } else {
            self.gpr[r - 4] = (self.gpr[r - 4] & !0xFF00) | ((v & 0xFF) << 8);
        }
    }
}

/// What the guest's port I/O and MMIO reach. Returning `None` / `false`
/// makes the instruction exit instead (nothing committed).
pub trait Bus {
    /// `IN` of `size` bytes.
    fn port_in(&mut self, port: u16, size: u8) -> Option<u32>;
    /// `OUT`.
    fn port_out(&mut self, port: u16, size: u8, value: u32) -> bool;
    /// MMIO read (only `MOV` / `MOVZX` reach MMIO).
    fn mmio_read(&mut self, gpa: u64, size: u8) -> Option<u32>;
    /// MMIO write.
    fn mmio_write(&mut self, gpa: u64, size: u8, value: u32) -> bool;
}

/// A bus with nothing on it: every I/O exits (the emulated backend).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoBus;

impl Bus for NoBus {
    fn port_in(&mut self, _: u16, _: u8) -> Option<u32> {
        None
    }
    fn port_out(&mut self, _: u16, _: u8, _: u32) -> bool {
        false
    }
    fn mmio_read(&mut self, _: u64, _: u8) -> Option<u32> {
        None
    }
    fn mmio_write(&mut self, _: u64, _: u8, _: u32) -> bool {
        false
    }
}

/// An operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operand {
    /// 32-bit register.
    Reg(u8),
    /// 8-bit register (AL, CL, DL, BL, AH, CH, DH, BH).
    Reg8(u8),
    /// Memory at a guest physical address.
    Mem(u32),
    /// Immediate.
    Imm(u32),
}

/// ALU operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AluOp {
    /// `ADD`.
    Add,
    /// `OR`.
    Or,
    /// `AND`.
    And,
    /// `SUB`.
    Sub,
    /// `XOR`.
    Xor,
    /// `CMP` (flags only).
    Cmp,
    /// `TEST` (flags only).
    Test,
}

/// Port operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Port {
    /// Immediate byte.
    Imm(u8),
    /// DX.
    Dx,
}

/// A decoded operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// `NOP`.
    Nop,
    /// `HLT`.
    Hlt,
    /// `CLI`.
    Cli,
    /// `STI`.
    Sti,
    /// `CPUID`.
    Cpuid,
    /// `VMCALL` (Intel) or `VMMCALL` (AMD).
    Hypercall {
        /// The Intel encoding.
        vmcall: bool,
    },
    /// `dst <- src` of `size` bytes (1 or 4); a 1-byte source into a 32-bit
    /// register zero-extends (`MOVZX`).
    Mov {
        /// Destination.
        dst: Operand,
        /// Source.
        src: Operand,
        /// Bytes moved.
        size: u8,
    },
    /// 32-bit ALU operation.
    Alu {
        /// Operation.
        op: AluOp,
        /// Destination (and first source).
        dst: Operand,
        /// Second source.
        src: Operand,
    },
    /// `INC r32`.
    Inc(u8),
    /// `DEC r32`.
    Dec(u8),
    /// `PUSH r32`.
    Push(u8),
    /// `POP r32`.
    Pop(u8),
    /// Conditional jump.
    Jcc {
        /// Condition code (low nibble of the opcode).
        cc: u8,
        /// Target.
        target: u32,
    },
    /// `JMP`.
    Jmp(u32),
    /// `CALL`.
    Call(u32),
    /// `RET`.
    Ret,
    /// `IN AL/EAX, port`.
    In {
        /// Port.
        port: Port,
        /// Bytes.
        size: u8,
    },
    /// `OUT port, AL/EAX`.
    Out {
        /// Port.
        port: Port,
        /// Bytes.
        size: u8,
    },
}

/// One decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    /// Length in bytes.
    pub len: u8,
    /// Operation.
    pub op: Op,
}

impl Insn {
    /// The instruction's explicit memory operand: (address, bytes, write).
    pub fn mem_operand(&self) -> Option<(u32, u8, bool)> {
        match self.op {
            Op::Mov { dst: Operand::Mem(a), size, .. } => Some((a, size, true)),
            Op::Mov { src: Operand::Mem(a), size, .. } => Some((a, size, false)),
            Op::Alu { dst: Operand::Mem(a), op, .. } => Some((a, 4, !matches!(op, AluOp::Cmp | AluOp::Test))),
            Op::Alu { src: Operand::Mem(a), .. } => Some((a, 4, false)),
            _ => None,
        }
    }
}

/// The port an `IN` / `OUT` addresses.
pub fn port_of(regs: &Regs, p: Port) -> u16 {
    match p {
        Port::Imm(v) => u16::from(v),
        Port::Dx => regs.gpr[EDX] as u16,
    }
}

const UD: RawExit = RawExit::Exception(6);
const GP: RawExit = RawExit::Exception(13);

struct Fetch<'a, B> {
    mem: &'a GuestMemory<B>,
    eip: u32,
    n: u8,
}

impl<B: Backing> Fetch<'_, B> {
    fn byte(&mut self) -> Result<u8, RawExit> {
        if self.n >= 15 {
            return Err(GP);
        }
        let mut b = [0u8];
        let at = u64::from(self.eip.wrapping_add(u32::from(self.n)));
        self.mem.read(at, &mut b, true).map_err(|f| RawExit::Npf { gpa: f.gpa, write: false, fetch: true })?;
        self.n += 1;
        Ok(b[0])
    }

    fn imm8s(&mut self) -> Result<u32, RawExit> {
        Ok(self.byte()? as i8 as i32 as u32)
    }

    fn imm32(&mut self) -> Result<u32, RawExit> {
        let mut v = 0u32;
        for i in 0..4 {
            v |= u32::from(self.byte()?) << (8 * i);
        }
        Ok(v)
    }

    fn next_eip(&self) -> u32 {
        self.eip.wrapping_add(u32::from(self.n))
    }

    /// ModRM (+ SIB + displacement): (reg field, r/m operand).
    fn modrm(&mut self, regs: &Regs, byte: bool) -> Result<(u8, Operand), RawExit> {
        let m = self.byte()?;
        let (md, reg, rm) = (m >> 6, (m >> 3) & 7, m & 7);
        if md == 3 {
            return Ok((reg, if byte { Operand::Reg8(rm) } else { Operand::Reg(rm) }));
        }
        let mut addr = if rm == 4 {
            let sib = self.byte()?;
            let (scale, index, base) = (sib >> 6, (sib >> 3) & 7, sib & 7);
            let mut a = if base == 5 && md == 0 { self.imm32()? } else { regs.gpr[usize::from(base)] };
            if index != 4 {
                a = a.wrapping_add(regs.gpr[usize::from(index)] << scale);
            }
            a
        } else if rm == 5 && md == 0 {
            self.imm32()?
        } else {
            regs.gpr[usize::from(rm)]
        };
        match md {
            1 => addr = addr.wrapping_add(self.imm8s()?),
            2 => addr = addr.wrapping_add(self.imm32()?),
            _ => {}
        }
        Ok((reg, Operand::Mem(addr)))
    }
}

fn alu_of(opcode: u8) -> AluOp {
    match opcode >> 3 {
        0 => AluOp::Add,
        1 => AluOp::Or,
        4 => AluOp::And,
        5 => AluOp::Sub,
        6 => AluOp::Xor,
        _ => AluOp::Cmp,
    }
}

/// Decode the instruction at `regs.eip`.
pub fn decode<B: Backing>(regs: &Regs, mem: &GuestMemory<B>) -> Result<Insn, RawExit> {
    let mut f = Fetch { mem, eip: regs.eip, n: 0 };
    let b = f.byte()?;
    let op = match b {
        0x01 | 0x09 | 0x21 | 0x29 | 0x31 | 0x39 => {
            let (r, rm) = f.modrm(regs, false)?;
            Op::Alu { op: alu_of(b), dst: rm, src: Operand::Reg(r) }
        }
        0x03 | 0x0B | 0x23 | 0x2B | 0x33 | 0x3B => {
            let (r, rm) = f.modrm(regs, false)?;
            Op::Alu { op: alu_of(b), dst: Operand::Reg(r), src: rm }
        }
        0x05 | 0x0D | 0x25 | 0x2D | 0x35 | 0x3D => {
            Op::Alu { op: alu_of(b), dst: Operand::Reg(EAX as u8), src: Operand::Imm(f.imm32()?) }
        }
        0x0F => match f.byte()? {
            0x01 => match f.byte()? {
                0xC1 => Op::Hypercall { vmcall: true },
                0xD9 => Op::Hypercall { vmcall: false },
                _ => return Err(UD),
            },
            0xA2 => Op::Cpuid,
            c @ 0x80..=0x8F => {
                let rel = f.imm32()?;
                Op::Jcc { cc: c & 15, target: f.next_eip().wrapping_add(rel) }
            }
            0xB6 => {
                let (r, rm) = f.modrm(regs, true)?;
                Op::Mov { dst: Operand::Reg(r), src: rm, size: 1 }
            }
            _ => return Err(UD),
        },
        0x40..=0x47 => Op::Inc(b - 0x40),
        0x48..=0x4F => Op::Dec(b - 0x48),
        0x50..=0x57 => Op::Push(b - 0x50),
        0x58..=0x5F => Op::Pop(b - 0x58),
        0x70..=0x7F => {
            let rel = f.imm8s()?;
            Op::Jcc { cc: b & 15, target: f.next_eip().wrapping_add(rel) }
        }
        0x81 | 0x83 => {
            let (r, rm) = f.modrm(regs, false)?;
            let imm = if b == 0x81 { f.imm32()? } else { f.imm8s()? };
            let op = match r {
                0 => AluOp::Add,
                1 => AluOp::Or,
                4 => AluOp::And,
                5 => AluOp::Sub,
                6 => AluOp::Xor,
                7 => AluOp::Cmp,
                _ => return Err(UD),
            };
            Op::Alu { op, dst: rm, src: Operand::Imm(imm) }
        }
        0x85 => {
            let (r, rm) = f.modrm(regs, false)?;
            Op::Alu { op: AluOp::Test, dst: rm, src: Operand::Reg(r) }
        }
        0x88 => {
            let (r, rm) = f.modrm(regs, true)?;
            Op::Mov { dst: rm, src: Operand::Reg8(r), size: 1 }
        }
        0x89 => {
            let (r, rm) = f.modrm(regs, false)?;
            Op::Mov { dst: rm, src: Operand::Reg(r), size: 4 }
        }
        0x8A => {
            let (r, rm) = f.modrm(regs, true)?;
            Op::Mov { dst: Operand::Reg8(r), src: rm, size: 1 }
        }
        0x8B => {
            let (r, rm) = f.modrm(regs, false)?;
            Op::Mov { dst: Operand::Reg(r), src: rm, size: 4 }
        }
        0x90 => Op::Nop,
        0xB0..=0xB7 => Op::Mov { dst: Operand::Reg8(b - 0xB0), src: Operand::Imm(u32::from(f.byte()?)), size: 1 },
        0xB8..=0xBF => Op::Mov { dst: Operand::Reg(b - 0xB8), src: Operand::Imm(f.imm32()?), size: 4 },
        0xC3 => Op::Ret,
        0xC6 | 0xC7 => {
            let byte = b == 0xC6;
            let (r, rm) = f.modrm(regs, byte)?;
            if r != 0 {
                return Err(UD);
            }
            let imm = if byte { u32::from(f.byte()?) } else { f.imm32()? };
            Op::Mov { dst: rm, src: Operand::Imm(imm), size: if byte { 1 } else { 4 } }
        }
        0xE4 | 0xE5 => Op::In { port: Port::Imm(f.byte()?), size: if b == 0xE4 { 1 } else { 4 } },
        0xE6 | 0xE7 => Op::Out { port: Port::Imm(f.byte()?), size: if b == 0xE6 { 1 } else { 4 } },
        0xEC | 0xED => Op::In { port: Port::Dx, size: if b == 0xEC { 1 } else { 4 } },
        0xEE | 0xEF => Op::Out { port: Port::Dx, size: if b == 0xEE { 1 } else { 4 } },
        0xE8 | 0xE9 => {
            let rel = f.imm32()?;
            let t = f.next_eip().wrapping_add(rel);
            if b == 0xE8 { Op::Call(t) } else { Op::Jmp(t) }
        }
        0xEB => {
            let rel = f.imm8s()?;
            Op::Jmp(f.next_eip().wrapping_add(rel))
        }
        0xF4 => Op::Hlt,
        0xFA => Op::Cli,
        0xFB => Op::Sti,
        _ => return Err(UD),
    };
    Ok(Insn { len: f.n, op })
}

fn npf(gpa: u64, write: bool) -> RawExit {
    RawExit::Npf { gpa, write, fetch: false }
}

fn load<B: Backing>(
    r: &Regs,
    mem: &GuestMemory<B>,
    bus: &mut dyn Bus,
    op: Operand,
    size: u8,
    mmio: bool,
) -> Result<u32, RawExit> {
    match op {
        Operand::Reg(x) => Ok(if size == 1 { r.gpr[usize::from(x)] & 0xFF } else { r.gpr[usize::from(x)] }),
        Operand::Reg8(x) => Ok(r.reg8(x)),
        Operand::Imm(v) => Ok(v),
        Operand::Mem(a) => {
            let gpa = u64::from(a);
            let mut b = [0u8; 4];
            match mem.read(gpa, &mut b[..usize::from(size)], false) {
                Ok(()) => Ok(u32::from_le_bytes(b)),
                Err(_) if mmio && matches!(mem.lookup(gpa), Kind::Mmio { .. }) => {
                    bus.mmio_read(gpa, size).ok_or(npf(gpa, false))
                }
                Err(_) => Err(npf(gpa, false)),
            }
        }
    }
}

fn store<B: Backing>(
    r: &mut Regs,
    mem: &GuestMemory<B>,
    bus: &mut dyn Bus,
    op: Operand,
    size: u8,
    v: u32,
    mmio: bool,
) -> Result<(), RawExit> {
    match op {
        Operand::Reg(x) => {
            r.gpr[usize::from(x)] = v;
            Ok(())
        }
        Operand::Reg8(x) => {
            r.set_reg8(x, v);
            Ok(())
        }
        Operand::Imm(_) => Err(UD),
        Operand::Mem(a) => {
            let gpa = u64::from(a);
            let bytes = v.to_le_bytes();
            match mem.write(gpa, &bytes[..usize::from(size)]) {
                Ok(()) => Ok(()),
                Err(_) if mmio && matches!(mem.lookup(gpa), Kind::Mmio { .. }) => {
                    if bus.mmio_write(gpa, size, v) {
                        Ok(())
                    } else {
                        Err(npf(gpa, true))
                    }
                }
                Err(_) => Err(npf(gpa, true)),
            }
        }
    }
}

fn result_flags(r: u32) -> u32 {
    let mut f = 0;
    if r == 0 {
        f |= flags::ZF;
    }
    if r >> 31 != 0 {
        f |= flags::SF;
    }
    if (r as u8).count_ones() % 2 == 0 {
        f |= flags::PF;
    }
    f
}

/// `a op b`: (result, arithmetic flags).
pub fn alu(op: AluOp, a: u32, b: u32) -> (u32, u32) {
    match op {
        AluOp::Add => {
            let (r, c) = a.overflowing_add(b);
            let of = ((a ^ r) & (b ^ r)) >> 31;
            let f = result_flags(r) | (u32::from(c) * flags::CF) | (of * flags::OF) | ((a ^ b ^ r) & flags::AF);
            (r, f)
        }
        AluOp::Sub | AluOp::Cmp => {
            let (r, c) = a.overflowing_sub(b);
            let of = ((a ^ b) & (a ^ r)) >> 31;
            let f = result_flags(r) | (u32::from(c) * flags::CF) | (of * flags::OF) | ((a ^ b ^ r) & flags::AF);
            (r, f)
        }
        AluOp::And | AluOp::Test => (a & b, result_flags(a & b)),
        AluOp::Or => (a | b, result_flags(a | b)),
        AluOp::Xor => (a ^ b, result_flags(a ^ b)),
    }
}

/// Whether condition `cc` holds.
pub fn condition(cc: u8, f: u32) -> bool {
    let (cf, zf, sf, of, pf) =
        (f & flags::CF != 0, f & flags::ZF != 0, f & flags::SF != 0, f & flags::OF != 0, f & flags::PF != 0);
    let v = match (cc >> 1) & 7 {
        0 => of,
        1 => cf,
        2 => zf,
        3 => cf || zf,
        4 => sf,
        5 => pf,
        6 => sf != of,
        _ => zf || sf != of,
    };
    v != (cc & 1 != 0)
}

/// Run `insn` (decoded at `regs.eip`). On `Err` nothing changed.
pub fn execute<B: Backing>(
    regs: &mut Regs,
    mem: &GuestMemory<B>,
    insn: &Insn,
    bus: &mut dyn Bus,
) -> Result<(), RawExit> {
    let mut r = *regs;
    let next = r.eip.wrapping_add(u32::from(insn.len));
    r.eip = next;
    match insn.op {
        Op::Nop => {}
        Op::Hlt => return Err(RawExit::Hlt),
        Op::Cpuid => return Err(RawExit::Cpuid),
        Op::Hypercall { .. } => return Err(RawExit::Hypercall),
        Op::Cli => r.eflags &= !flags::IF,
        Op::Sti => r.eflags |= flags::IF,
        Op::Mov { dst, src, size } => {
            let v = load(&r, mem, bus, src, size, true)?;
            store(&mut r, mem, bus, dst, if matches!(dst, Operand::Reg(_)) { 4 } else { size }, v, true)?;
        }
        Op::Alu { op, dst, src } => {
            let a = load(&r, mem, bus, dst, 4, false)?;
            let b = load(&r, mem, bus, src, 4, false)?;
            let (v, f) = alu(op, a, b);
            if !matches!(op, AluOp::Cmp | AluOp::Test) {
                store(&mut r, mem, bus, dst, 4, v, false)?;
            }
            r.eflags = (r.eflags & !flags::ARITH) | f;
        }
        Op::Inc(x) | Op::Dec(x) => {
            let x = usize::from(x);
            let op = if matches!(insn.op, Op::Inc(_)) { AluOp::Add } else { AluOp::Sub };
            let (v, f) = alu(op, r.gpr[x], 1);
            r.gpr[x] = v;
            r.eflags = (r.eflags & !(flags::ARITH & !flags::CF)) | (f & !flags::CF);
        }
        Op::Push(x) => {
            let v = r.gpr[usize::from(x)];
            let sp = r.gpr[ESP].wrapping_sub(4);
            store(&mut r, mem, bus, Operand::Mem(sp), 4, v, false)?;
            r.gpr[ESP] = sp;
        }
        Op::Pop(x) => {
            let sp = r.gpr[ESP];
            let v = load(&r, mem, bus, Operand::Mem(sp), 4, false)?;
            r.gpr[ESP] = sp.wrapping_add(4);
            r.gpr[usize::from(x)] = v;
        }
        Op::Jcc { cc, target } => {
            if condition(cc, r.eflags) {
                r.eip = target;
            }
        }
        Op::Jmp(t) => r.eip = t,
        Op::Call(t) => {
            let sp = r.gpr[ESP].wrapping_sub(4);
            store(&mut r, mem, bus, Operand::Mem(sp), 4, next, false)?;
            r.gpr[ESP] = sp;
            r.eip = t;
        }
        Op::Ret => {
            let sp = r.gpr[ESP];
            let v = load(&r, mem, bus, Operand::Mem(sp), 4, false)?;
            r.gpr[ESP] = sp.wrapping_add(4);
            r.eip = v;
        }
        Op::In { port, size } => {
            let p = port_of(&r, port);
            let v = bus.port_in(p, size).ok_or(RawExit::Io { port: p, size, write: false })?;
            if size == 1 {
                r.set_reg8(0, v);
            } else {
                r.gpr[EAX] = v;
            }
        }
        Op::Out { port, size } => {
            let p = port_of(&r, port);
            let v = if size == 1 { r.gpr[EAX] & 0xFF } else { r.gpr[EAX] };
            if !bus.port_out(p, size, v) {
                return Err(RawExit::Io { port: p, size, write: true });
            }
        }
    }
    *regs = r;
    Ok(())
}

/// Decode and run one instruction.
pub fn step<B: Backing>(regs: &mut Regs, mem: &GuestMemory<B>, bus: &mut dyn Bus) -> Result<(), RawExit> {
    let insn = decode(regs, mem)?;
    execute(regs, mem, &insn, bus)
}
