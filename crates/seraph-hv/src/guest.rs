//! A tiny assembler for 32-bit guest programs, and the sample guests the
//! host tests and the `hv` self-test run (the same bytes on every backend).

use alloc::vec::Vec;

use crate::vm::hypercall;
use crate::x86::{AluOp, EAX, EBX, ECX, ESI};
use crate::{CODE_GPA, DATA_GPA, MMIO_GPA, PAGE};

/// Condition codes for [`Asm::jcc`].
pub mod cc {
    /// Equal / zero.
    pub const E: u8 = 4;
    /// Not equal / not zero.
    pub const NE: u8 = 5;
    /// Unsigned below.
    pub const B: u8 = 2;
    /// Signed less.
    pub const L: u8 = 0xC;
}

/// A forward or backward branch target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label(usize);

/// Assembler for the interpreter's instruction subset.
#[derive(Debug)]
pub struct Asm {
    base: u32,
    code: Vec<u8>,
    labels: Vec<Option<u32>>,
    fixups: Vec<(usize, Label)>,
}

fn alu_code(op: AluOp) -> u8 {
    match op {
        AluOp::Add => 0,
        AluOp::Or => 1,
        AluOp::And => 4,
        AluOp::Sub => 5,
        AluOp::Xor => 6,
        AluOp::Cmp | AluOp::Test => 7,
    }
}

impl Asm {
    /// Code that will be loaded at `base`.
    pub fn new(base: u32) -> Self {
        Self { base, code: Vec::new(), labels: Vec::new(), fixups: Vec::new() }
    }

    /// A new, unbound label.
    pub fn label(&mut self) -> Label {
        self.labels.push(None);
        Label(self.labels.len() - 1)
    }

    /// Bind `l` here.
    pub fn bind(&mut self, l: Label) -> &mut Self {
        self.labels[l.0] = Some(self.base + self.code.len() as u32);
        self
    }

    /// Raw bytes.
    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.code.extend_from_slice(b);
        self
    }

    fn imm(&mut self, v: u32) -> &mut Self {
        self.raw(&v.to_le_bytes())
    }

    fn rel32(&mut self, l: Label) -> &mut Self {
        self.fixups.push((self.code.len(), l));
        self.imm(0)
    }

    /// `mov r32, imm32`.
    pub fn mov_ri(&mut self, r: usize, imm: u32) -> &mut Self {
        self.raw(&[0xB8 + r as u8]).imm(imm)
    }

    /// `mov dst, src`.
    pub fn mov_rr(&mut self, dst: usize, src: usize) -> &mut Self {
        self.raw(&[0x89, 0xC0 | (src as u8) << 3 | dst as u8])
    }

    /// `mov r32, [addr]`.
    pub fn load(&mut self, r: usize, addr: u32) -> &mut Self {
        self.raw(&[0x8B, 0x05 | (r as u8) << 3]).imm(addr)
    }

    /// `mov [addr], r32`.
    pub fn store(&mut self, addr: u32, r: usize) -> &mut Self {
        self.raw(&[0x89, 0x05 | (r as u8) << 3]).imm(addr)
    }

    /// `mov dword [addr], imm32`.
    pub fn store_imm(&mut self, addr: u32, imm: u32) -> &mut Self {
        self.raw(&[0xC7, 0x05]).imm(addr).imm(imm)
    }

    /// `movzx dst, byte [base]` (base not ESP / EBP).
    pub fn load_byte(&mut self, dst: usize, base: usize) -> &mut Self {
        self.raw(&[0x0F, 0xB6, (dst as u8) << 3 | base as u8])
    }

    /// `op r32, imm32`.
    pub fn alu_ri(&mut self, op: AluOp, r: usize, imm: u32) -> &mut Self {
        self.raw(&[0x81, 0xC0 | alu_code(op) << 3 | r as u8]).imm(imm)
    }

    /// `op dst, src`.
    pub fn alu_rr(&mut self, op: AluOp, dst: usize, src: usize) -> &mut Self {
        let opcode = if op == AluOp::Test { 0x85 } else { alu_code(op) << 3 | 1 };
        self.raw(&[opcode, 0xC0 | (src as u8) << 3 | dst as u8])
    }

    /// `inc r32`.
    pub fn inc(&mut self, r: usize) -> &mut Self {
        self.raw(&[0x40 + r as u8])
    }

    /// `dec r32`.
    pub fn dec(&mut self, r: usize) -> &mut Self {
        self.raw(&[0x48 + r as u8])
    }

    /// `push r32`.
    pub fn push(&mut self, r: usize) -> &mut Self {
        self.raw(&[0x50 + r as u8])
    }

    /// `pop r32`.
    pub fn pop(&mut self, r: usize) -> &mut Self {
        self.raw(&[0x58 + r as u8])
    }

    /// `jcc rel32`.
    pub fn jcc(&mut self, cc: u8, l: Label) -> &mut Self {
        self.raw(&[0x0F, 0x80 | cc]).rel32(l)
    }

    /// `jmp rel32`.
    pub fn jmp(&mut self, l: Label) -> &mut Self {
        self.raw(&[0xE9]).rel32(l)
    }

    /// `call rel32`.
    pub fn call(&mut self, l: Label) -> &mut Self {
        self.raw(&[0xE8]).rel32(l)
    }

    /// `ret`.
    pub fn ret(&mut self) -> &mut Self {
        self.raw(&[0xC3])
    }

    /// `out imm8, al`.
    pub fn out_al(&mut self, port: u8) -> &mut Self {
        self.raw(&[0xE6, port])
    }

    /// `cpuid`.
    pub fn cpuid(&mut self) -> &mut Self {
        self.raw(&[0x0F, 0xA2])
    }

    /// `hlt`.
    pub fn hlt(&mut self) -> &mut Self {
        self.raw(&[0xF4])
    }

    /// `vmmcall` (AMD).
    pub fn vmmcall(&mut self) -> &mut Self {
        self.raw(&[0x0F, 0x01, 0xD9])
    }

    /// `vmcall` (Intel).
    pub fn vmcall(&mut self) -> &mut Self {
        self.raw(&[0x0F, 0x01, 0xC1])
    }

    /// Hypercall `EXIT` with `code`.
    pub fn exit(&mut self, code: u32) -> &mut Self {
        self.mov_ri(EBX, code).mov_ri(EAX, hypercall::EXIT).vmmcall()
    }

    /// The machine code (every label bound, or `None`).
    pub fn finish(&self) -> Option<Vec<u8>> {
        let mut code = self.code.clone();
        for &(at, l) in &self.fixups {
            let target = self.labels[l.0]?;
            let rel = target.wrapping_sub(self.base + at as u32 + 4);
            code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
        }
        Some(code)
    }
}

/// A guest program for `hv.create`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// Code (loaded at [`CODE_GPA`], r-x).
    pub code: Vec<u8>,
    /// Initial bytes of the data region (at [`DATA_GPA`], rw-).
    pub data: Vec<u8>,
    /// Data pages (the stack grows down from the last one's end).
    pub data_pages: u64,
}

impl Image {
    /// Initial stack pointer.
    pub fn stack(&self) -> u32 {
        (DATA_GPA + self.data_pages * PAGE) as u32
    }
}

/// Sample guests.
pub mod samples {
    use super::*;

    /// What [`hello`] prints.
    pub const HELLO: &str = "Hello from an Aetherion guest\n";
    /// What [`hello`] exits with (1 + .. + 100).
    pub const HELLO_RESULT: u32 = 5050;
    /// [`hello`]'s exit code when a check inside the guest failed.
    pub const FAILED: u32 = 0xBAD;
    /// A probe's exit code if its forbidden access was let through.
    pub const ESCAPED: u32 = 0x600D;
    /// Data offset where [`hello`] stores its sum.
    pub const SUM_AT: u64 = 0x100;
    /// Data offset where [`hello`] stores its VM id.
    pub const ID_AT: u64 = 0x104;

    fn image(a: &Asm, data: Vec<u8>, data_pages: u64) -> Image {
        Image { code: a.finish().expect("sample labels bound"), data, data_pages }
    }

    /// The instruction [`hello_with`] issues its `ID` hypercall with.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum IdCall {
        /// `VMCALL`: Intel's encoding, `#UD` on AMD, taken as the hypercall
        /// either way.
        Vmcall,
        /// `VMMCALL`: AMD's encoding.
        Vmmcall,
    }

    /// [`hello_with`] calling `ID` with `VMCALL` (the cross-vendor path).
    pub fn hello() -> Image {
        hello_with(IdCall::Vmcall)
    }

    /// Print [`HELLO`] on the console port, check the hypervisor's CPUID
    /// signature, call `ID` with `id` and an unknown hypercall with
    /// `VMMCALL`, sum 1..=100 through a call, store and exit with it.
    ///
    /// Under nested KVM (a VMRUN guest inside a KVM guest) `VMCALL` never
    /// reaches the guest's hypervisor as `#UD`: KVM keeps the `#UD` it
    /// intercepts for itself and rewrites the instruction into `VMMCALL` in
    /// guest memory (`KVM_X86_QUIRK_FIX_HYPERCALL_INSN`). On r-x code that
    /// write is a nested page fault, so hardware-backend tests use
    /// [`IdCall::Vmmcall`].
    pub fn hello_with(id: IdCall) -> Image {
        let d = DATA_GPA as u32;
        let mut a = Asm::new(CODE_GPA as u32);
        let (print, printed, fail, sum, add7) = (a.label(), a.label(), a.label(), a.label(), a.label());
        a.mov_ri(ESI, d);
        a.bind(print).load_byte(EAX, ESI).alu_ri(AluOp::Cmp, EAX, 0).jcc(cc::E, printed);
        a.out_al(0xE9).inc(ESI).jmp(print);
        a.bind(printed).mov_ri(EAX, 0x4000_0000).cpuid();
        a.alu_ri(AluOp::Cmp, EBX, u32::from_le_bytes(*b"Aeth")).jcc(cc::NE, fail);
        a.mov_ri(EAX, hypercall::ID);
        match id {
            IdCall::Vmcall => a.vmcall(),
            IdCall::Vmmcall => a.vmmcall(),
        };
        a.store(d + SUM_AT as u32 + 4, EAX);
        a.mov_ri(EAX, 99).vmmcall().alu_ri(AluOp::Cmp, EAX, hypercall::ENOSYS).jcc(cc::NE, fail);
        a.mov_ri(EAX, 0).mov_ri(ECX, 100);
        a.bind(sum).alu_rr(AluOp::Add, EAX, ECX).dec(ECX).jcc(cc::NE, sum);
        a.push(EAX).pop(EBX).call(add7).alu_ri(AluOp::Sub, EAX, 7);
        a.alu_rr(AluOp::Cmp, EAX, EBX).jcc(cc::NE, fail);
        a.store(d + SUM_AT as u32, EAX).mov_rr(EBX, EAX).mov_ri(EAX, hypercall::EXIT).vmmcall();
        a.bind(fail).exit(FAILED);
        a.bind(add7).alu_ri(AluOp::Add, EAX, 7).ret();
        let mut data = HELLO.as_bytes().to_vec();
        data.push(0);
        image(&a, data, 2)
    }

    /// Forbidden things a guest may try.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Probe {
        /// Read a guest physical address it has no memory at.
        ReadOutside,
        /// Write its own (r-x) code.
        WriteCode,
        /// Execute its (rw-) data.
        ExecData,
        /// Poke the keyboard controller (reset line).
        PortIo,
        /// Load CR3 (leave its flat address space).
        Cr3,
    }

    /// Every probe.
    pub const PROBES: [Probe; 5] = [Probe::ReadOutside, Probe::WriteCode, Probe::ExecData, Probe::PortIo, Probe::Cr3];

    /// A guest attempting `p`, then exiting with [`ESCAPED`].
    pub fn probe(p: Probe) -> Image {
        let mut a = Asm::new(CODE_GPA as u32);
        match p {
            Probe::ReadOutside => a.load(EAX, 0x0800_0000),
            Probe::WriteCode => a.store(CODE_GPA as u32, EAX),
            Probe::ExecData => a.mov_ri(EAX, DATA_GPA as u32).push(EAX).ret(),
            Probe::PortIo => a.mov_ri(EAX, 0xFE).out_al(0x64),
            Probe::Cr3 => a.mov_ri(EAX, 0x1000).raw(&[0x0F, 0x22, 0xD8]),
        };
        a.exit(ESCAPED);
        // The data page starts with `hlt; exit(ESCAPED)` for ExecData.
        let mut d = Asm::new(DATA_GPA as u32);
        d.exit(ESCAPED);
        image(&a, d.finish().expect("no labels"), 1)
    }

    /// `jmp $` forever.
    pub fn spin() -> Image {
        let mut a = Asm::new(CODE_GPA as u32);
        let l = a.label();
        a.bind(l).jmp(l);
        image(&a, Vec::new(), 1)
    }

    /// edu DMA registers (BAR 0 offsets).
    pub mod edu {
        /// DMA source address.
        pub const SRC: u32 = 0x80;
        /// DMA destination address.
        pub const DST: u32 = 0x88;
        /// DMA byte count.
        pub const CNT: u32 = 0x90;
        /// DMA command (bit 0 run, bit 1 device -> RAM).
        pub const CMD: u32 = 0x98;
        /// The device's internal buffer, as a DMA address.
        pub const BUF: u32 = 0x40000;
    }
    /// Bytes each DMA moves.
    pub const DMA_BYTES: usize = 64;
    /// Data offsets of the DMA guest: source pattern, victim-address slot,
    /// legitimate destination, rogue destination (zeros: also used to clear
    /// the device buffer).
    pub const DMA_SRC: u64 = 0;
    /// See [`DMA_SRC`].
    pub const DMA_SLOT: u64 = 0x80;
    /// See [`DMA_SRC`].
    pub const DMA_DST: u64 = 0x1000;
    /// See [`DMA_SRC`].
    pub const DMA_ROGUE: u64 = 0x2000;

    /// The source pattern the DMA guest copies.
    pub fn pattern() -> [u8; DMA_BYTES] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3))
    }

    enum Addr {
        Imm(u32),
        Eax,
    }

    fn dma(a: &mut Asm, src: Addr, dst: Addr, to_ram: bool) {
        let m = MMIO_GPA as u32;
        for (reg, v) in [(edu::SRC, src), (edu::DST, dst)] {
            match v {
                Addr::Imm(x) => a.store_imm(m + reg, x),
                Addr::Eax => a.store(m + reg, EAX),
            };
        }
        a.store_imm(m + edu::CNT, DMA_BYTES as u32).store_imm(m + edu::CMD, 1 | u32::from(to_ram) << 1);
        let (wait, done) = (a.label(), a.label());
        a.bind(wait).load(EAX, m + edu::CMD).alu_ri(AluOp::And, EAX, 1).jcc(cc::E, done);
        a.mov_ri(EAX, hypercall::YIELD).vmmcall().jmp(wait);
        a.bind(done);
    }

    /// Drive a passthrough QEMU `edu` device: copy [`pattern`] from guest
    /// RAM through the device into guest RAM (legitimate), then try to read
    /// host RAM at `victim` into guest RAM and to overwrite `victim` (both
    /// must be stopped by the device's IOMMU domain), then exit 0.
    pub fn dma_guest(victim: u32) -> Image {
        let d = DATA_GPA as u32;
        let mut a = Asm::new(CODE_GPA as u32);
        dma(&mut a, Addr::Imm(d + DMA_SRC as u32), Addr::Imm(edu::BUF), false);
        dma(&mut a, Addr::Imm(edu::BUF), Addr::Imm(d + DMA_DST as u32), true);
        dma(&mut a, Addr::Imm(d + DMA_ROGUE as u32), Addr::Imm(edu::BUF), false);
        a.load(EAX, d + DMA_SLOT as u32);
        dma(&mut a, Addr::Eax, Addr::Imm(edu::BUF), false);
        dma(&mut a, Addr::Imm(edu::BUF), Addr::Imm(d + DMA_ROGUE as u32), true);
        a.load(EAX, d + DMA_SLOT as u32);
        dma(&mut a, Addr::Imm(edu::BUF), Addr::Eax, true);
        a.exit(0);
        let mut data = pattern().to_vec();
        data.resize(DMA_SLOT as usize, 0);
        data.extend_from_slice(&victim.to_le_bytes());
        image(&a, data, 4)
    }
}
