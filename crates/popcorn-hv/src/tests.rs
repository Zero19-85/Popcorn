use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::exit::{RawExit, classify_svm, classify_vmx};
use crate::guest::samples::{self, Probe};
use crate::guest::{Asm, Image};
use crate::mem::{Access, GuestMemory, Kind};
use crate::vcpu::{BackendKind, Emulated, VcpuBackend};
use crate::vm::{Device, Outcome, State, Vm};
use crate::x86::{self, AluOp, EAX, Regs};
use crate::{Backing, CODE_GPA, DATA_GPA, GPA_LIMIT, HvError, MMIO_GPA, MMIO_LEN, PAGE};

/// Guest RAM for host tests: shared words (clones see the same memory, as
/// a device domain and the guest do).
#[derive(Clone, Debug)]
struct VecRam(Arc<Vec<AtomicU64>>);

impl VecRam {
    fn new(pages: usize) -> Self {
        Self(Arc::new((0..pages * 512).map(|_| AtomicU64::new(0)).collect()))
    }
}

impl Backing for VecRam {
    fn pages(&self) -> usize {
        self.0.len() / 512
    }
    fn words(&self) -> &[AtomicU64] {
        &self.0
    }
}

fn memory(img: &Image) -> GuestMemory<VecRam> {
    let mut m = GuestMemory::new();
    m.add_ram(CODE_GPA, Access::ReadExecute, VecRam::new(1)).unwrap();
    m.add_ram(DATA_GPA, Access::ReadWrite, VecRam::new(img.data_pages as usize)).unwrap();
    assert!(m.poke(CODE_GPA, &img.code) && m.poke(DATA_GPA, &img.data));
    m
}

/// A backend that behaves like AMD-V: the interpreter runs the guest, but
/// every exit goes through the SVM `#VMEXIT` encoding and back
/// (`classify_svm`), and `VMCALL` raises #UD as it does on AMD parts.
#[derive(Debug)]
struct FakeSvm(Emulated);

fn svm_encode(e: RawExit) -> (u64, u64, u64) {
    use popcorn_frame::svm::exit as x;
    match e {
        RawExit::Io { port, size, write } => {
            let sz = match size {
                1 => 1 << 4,
                2 => 1 << 5,
                _ => 1 << 6,
            };
            (x::IOIO, (u64::from(port) << 16) | sz | u64::from(!write), 0)
        }
        RawExit::Npf { gpa, write, fetch } => (x::NPF, 1 | (u64::from(write) << 1) | (u64::from(fetch) << 4), gpa),
        RawExit::Cpuid => (x::CPUID, 0, 0),
        RawExit::Hlt => (x::HLT, 0, 0),
        RawExit::Hypercall => (x::VMMCALL, 0, 0),
        RawExit::Exception(v) => (x::EXCP_BASE + u64::from(v), 0, 0),
        RawExit::Interrupted => (x::INTR, 0, 0),
        RawExit::Shutdown => (x::SHUTDOWN, 0, 0),
        RawExit::Forbidden(c) => (c, 0, 0),
        RawExit::Invalid => (x::INVALID, 0, 0),
    }
}

impl<B: Backing> VcpuBackend<B> for FakeSvm {
    fn kind(&self) -> BackendKind {
        BackendKind::Svm
    }
    fn regs(&self) -> Regs {
        <Emulated as VcpuBackend<B>>::regs(&self.0)
    }
    fn set_regs(&mut self, r: &Regs) {
        <Emulated as VcpuBackend<B>>::set_regs(&mut self.0, r)
    }
    fn run(&mut self, mem: &GuestMemory<B>) -> RawExit {
        let mut e = self.0.run(mem);
        if e == RawExit::Hypercall {
            let regs = <Emulated as VcpuBackend<B>>::regs(&self.0);
            if let Ok(i) = x86::decode(&regs, mem)
                && i.op == (x86::Op::Hypercall { vmcall: true })
            {
                e = RawExit::Exception(6);
            }
        }
        // `mov cr3` is a CR3-write intercept on SVM (#UD in the interpreter).
        if e == RawExit::Exception(6) {
            let regs = <Emulated as VcpuBackend<B>>::regs(&self.0);
            let mut b = [0u8; 2];
            if mem.read(u64::from(regs.eip), &mut b, true).is_ok() && b == [0x0F, 0x22] {
                return RawExit::Forbidden(0x13);
            }
        }
        let (c, i1, i2) = svm_encode(e);
        classify_svm(c, i1, i2)
    }
}

fn vm(img: &Image, svm: bool, slice: u64) -> Vm<VecRam> {
    let cpu = Emulated::with_slice(CODE_GPA as u32, img.stack(), slice);
    let backend: Box<dyn VcpuBackend<VecRam>> = if svm { Box::new(FakeSvm(cpu)) } else { Box::new(cpu) };
    Vm::new(7, memory(img), backend)
}

fn run_to_end(v: &mut Vm<VecRam>) -> Outcome {
    loop {
        match v.run(1_000) {
            Outcome::Yield | Outcome::Budget => continue,
            o => return o,
        }
    }
}

#[test]
fn exits_decode_from_svm_and_vmx_encodings() {
    use popcorn_frame::svm::exit as x;
    // OUT 0xE9, AL: IOIO, SZ8, port in bits 16..31, TYPE = 0 (out).
    assert_eq!(classify_svm(x::IOIO, 0x00E9_0010, 0), RawExit::Io { port: 0xE9, size: 1, write: true });
    assert_eq!(classify_svm(x::IOIO, 0x0064_0041, 0), RawExit::Io { port: 0x64, size: 4, write: false });
    assert_eq!(classify_svm(x::NPF, 0x7, 0xC000_0098), RawExit::Npf { gpa: 0xC000_0098, write: true, fetch: false });
    assert_eq!(classify_svm(x::NPF, 0x11, 0x20_0000), RawExit::Npf { gpa: 0x20_0000, write: false, fetch: true });
    assert_eq!(classify_svm(x::EXCP_BASE + 14, 0, 0), RawExit::Exception(14));
    assert_eq!(classify_svm(x::INTR, 0, 0), RawExit::Interrupted);
    assert_eq!(classify_svm(x::VMMCALL, 0, 0), RawExit::Hypercall);
    assert_eq!(classify_svm(0x13, 0, 0), RawExit::Forbidden(0x13), "CR3 write");
    assert_eq!(classify_svm(x::MSR, 1, 0), RawExit::Forbidden(x::MSR));
    assert_eq!(classify_svm(x::VMRUN, 0, 0), RawExit::Forbidden(x::VMRUN));
    assert_eq!(classify_svm(x::INVALID, 0, 0), RawExit::Invalid);
    // VT-x: I/O qualification (size - 1, IN bit 3, port 31:16), EPT violation
    // (bit 1 write, bit 2 fetch), entry failure (bit 31).
    assert_eq!(classify_vmx(30, 0x00E9_0000, 0, 0), RawExit::Io { port: 0xE9, size: 1, write: true });
    assert_eq!(classify_vmx(30, 0x0060_000B, 0, 0), RawExit::Io { port: 0x60, size: 4, write: false });
    assert_eq!(classify_vmx(48, 0x2, 0, 0xC000_0080), RawExit::Npf { gpa: 0xC000_0080, write: true, fetch: false });
    assert_eq!(classify_vmx(48, 0x4, 0, 0x20_0000), RawExit::Npf { gpa: 0x20_0000, write: false, fetch: true });
    assert_eq!(classify_vmx(0, 0, 0x8000_0306, 0), RawExit::Exception(6));
    assert_eq!(classify_vmx(18, 0, 0, 0), RawExit::Hypercall);
    assert_eq!(classify_vmx(33 | 1 << 31, 0, 0, 0), RawExit::Invalid);
    assert_eq!(classify_vmx(31, 0, 0, 0), RawExit::Forbidden(31), "RDMSR");
    // VMCS field encodings the VT-x path would use decode to their groups.
    use popcorn_frame::vmx::{Group, Width, decode, field};
    assert_eq!(decode(field::EXIT_QUALIFICATION).map(|d| (d.0, d.1)), Some((Width::Natural, Group::ExitInfo)));
    assert_eq!(decode(field::GUEST_PHYSICAL_ADDRESS).map(|d| (d.0, d.1)), Some((Width::W64, Group::ExitInfo)));
    // Every audit code is distinct per exit class.
    let codes: Vec<u64> = [
        RawExit::Io { port: 1, size: 1, write: true },
        RawExit::Npf { gpa: 0, write: true, fetch: false },
        RawExit::Cpuid,
        RawExit::Hlt,
        RawExit::Hypercall,
        RawExit::Exception(6),
        RawExit::Interrupted,
        RawExit::Shutdown,
        RawExit::Forbidden(0x13),
        RawExit::Invalid,
    ]
    .iter()
    .map(|e| e.code() >> 16)
    .collect();
    let mut d = codes.clone();
    d.dedup();
    assert_eq!(d.len(), codes.len());
}

#[test]
fn guest_memory_is_bounded_and_w_xor_x() {
    let mut m: GuestMemory<VecRam> = GuestMemory::new();
    assert_eq!(m.add_ram(0x1001, Access::ReadWrite, VecRam::new(1)), Err(HvError::BadLayout), "unaligned");
    assert_eq!(m.add_ram(GPA_LIMIT - PAGE, Access::ReadWrite, VecRam::new(2)), Err(HvError::BadLayout), "past 4 GiB");
    assert_eq!(m.add_ram(0xFEE0_0000, Access::ReadWrite, VecRam::new(1)), Err(HvError::BadLayout), "MSI window");
    assert_eq!(m.add_ram(0xFED0_0000, Access::ReadWrite, VecRam::new(512)), Err(HvError::BadLayout), "into MSI");
    m.add_ram(0x10_0000, Access::ReadExecute, VecRam::new(2)).unwrap();
    m.add_ram(0x20_0000, Access::ReadWrite, VecRam::new(3)).unwrap();
    assert_eq!(m.add_ram(0x10_1000, Access::Read, VecRam::new(1)), Err(HvError::BadLayout), "overlap");
    m.add_mmio(MMIO_GPA, MMIO_LEN).unwrap();
    assert_eq!(m.add_ram(MMIO_GPA, Access::Read, VecRam::new(1)), Err(HvError::BadLayout), "RAM over MMIO");
    assert_eq!(m.add_mmio(0x20_2000, PAGE), Err(HvError::BadLayout), "MMIO over RAM");
    // The nested plan is exactly the RAM pages, with their permissions.
    let plan = m.nested_plan();
    assert_eq!(plan.len(), 5);
    assert!(plan.iter().all(|e| e.gpa < GPA_LIMIT && !(MMIO_GPA..MMIO_GPA + MMIO_LEN).contains(&e.gpa)));
    assert_eq!(plan.iter().filter(|e| e.access == Access::ReadExecute).count(), 2);
    assert!(plan.iter().all(|e| !(e.access.writable() && e.access.executable())), "W^X");
    // Guest accesses follow the permissions.
    let mut b = [0u8; 4];
    assert!(m.read(0x10_0000, &mut b, true).is_ok(), "fetch code");
    assert!(m.write(0x10_0000, &b).is_err(), "write code");
    assert!(m.read(0x20_0000, &mut b, true).is_err(), "fetch data");
    assert!(m.write(0x20_0ffe, &b).is_ok(), "within data");
    assert!(m.write(0x20_2ffe, &b).is_err(), "straddles the end");
    assert!(m.read(0x3000_0000, &mut b, false).is_err(), "unmapped");
    assert_eq!(m.lookup(MMIO_GPA + 8), Kind::Mmio { window: 0, off: 8 });
    assert!(m.read(MMIO_GPA, &mut b, false).is_err(), "MMIO is never RAM");
}

#[test]
fn interpreter_flags_and_branches() {
    assert_eq!(x86::alu(AluOp::Sub, 1, 2).1 & (x86::flags::CF | x86::flags::SF), x86::flags::CF | x86::flags::SF);
    assert_eq!(x86::alu(AluOp::Add, 0x7FFF_FFFF, 1).1 & x86::flags::OF, x86::flags::OF);
    assert_eq!(x86::alu(AluOp::Xor, 5, 5), (0, x86::flags::ZF | x86::flags::PF));
    let f = x86::alu(AluOp::Cmp, 3, 5).1;
    assert!(x86::condition(0xC, f) && x86::condition(2, f) && !x86::condition(4, f), "3 < 5");
    // An instruction that exits commits nothing.
    let img = samples::hello();
    let m = memory(&img);
    let mut a = Asm::new(CODE_GPA as u32);
    a.mov_ri(EAX, 0x41).out_al(0xE9);
    assert!(m.poke(CODE_GPA, &a.finish().unwrap()));
    let mut r = Regs::new(CODE_GPA as u32, img.stack());
    x86::step(&mut r, &m, &mut x86::NoBus).unwrap();
    let before = r;
    assert_eq!(x86::step(&mut r, &m, &mut x86::NoBus), Err(RawExit::Io { port: 0xE9, size: 1, write: true }));
    assert_eq!(r, before);
}

#[test]
fn guests_run_deterministically_on_every_backend() {
    let mut results = Vec::new();
    // `ID` through VMCALL (#UD on AMD) and through VMMCALL: both encodings are
    // three bytes, so registers and exits must match exactly.
    let ids = [samples::IdCall::Vmcall, samples::IdCall::Vmmcall];
    for (id, (svm, slice)) in ids
        .into_iter()
        .flat_map(|id| [(false, 20_000), (false, 7), (true, 20_000), (true, 3)].into_iter().map(move |b| (id, b)))
    {
        let img = samples::hello_with(id);
        let mut v = vm(&img, svm, slice);
        assert_eq!(run_to_end(&mut v), Outcome::Exited(samples::HELLO_RESULT), "{id:?} svm {svm} slice {slice}");
        assert_eq!(v.console(), samples::HELLO.as_bytes());
        let mut sum = [0u8; 8];
        assert!(v.peek(DATA_GPA + samples::SUM_AT, &mut sum));
        assert_eq!(u32::from_le_bytes(sum[..4].try_into().unwrap()), 5050);
        assert_eq!(u32::from_le_bytes(sum[4..].try_into().unwrap()), 7, "hypercall ID");
        // IO per character, one CPUID, three hypercalls (ID, unknown, EXIT).
        assert_eq!(v.stats().guest_visible(), (samples::HELLO.len() as u64, 0, 1, 3));
        assert_eq!(v.state(), State::Exited(5050));
        assert_eq!(v.run(10), Outcome::Exited(5050), "a finished VM stays finished");
        results.push((v.regs(), v.stats().guest_visible()));
    }
    assert!(results.windows(2).all(|w| w[0] == w[1]), "same registers and exits everywhere");
}

#[test]
fn rogue_guests_fault_without_touching_anything() {
    for svm in [false, true] {
        for p in samples::PROBES {
            let img = samples::probe(p);
            let mut v = vm(&img, svm, 1000);
            let o = run_to_end(&mut v);
            let Outcome::Fault(e) = o else { panic!("{p:?} on svm={svm}: {o:?}") };
            match p {
                Probe::ReadOutside => assert_eq!(e, RawExit::Npf { gpa: 0x0800_0000, write: false, fetch: false }),
                Probe::WriteCode => assert_eq!(e, RawExit::Npf { gpa: CODE_GPA, write: true, fetch: false }),
                Probe::ExecData => assert_eq!(e, RawExit::Npf { gpa: DATA_GPA, write: false, fetch: true }),
                Probe::PortIo => assert_eq!(e, RawExit::Io { port: 0x64, size: 1, write: true }),
                Probe::Cr3 => assert_eq!(e, if svm { RawExit::Forbidden(0x13) } else { RawExit::Exception(6) }),
            }
            assert_eq!(v.state(), State::Faulted(e));
            assert_eq!(v.run(10), Outcome::Fault(e), "a faulted VM never runs again");
            let mut code = vec![0u8; img.code.len()];
            assert!(v.peek(CODE_GPA, &mut code));
            assert_eq!(code, img.code, "{p:?}: code page unchanged");
            assert!(v.console().is_empty());
        }
    }
}

#[test]
fn forged_exits_are_checked_against_the_instruction() {
    let img = samples::hello();
    // The first instruction is `mov esi, imm32`: no exit matches it.
    for e in [
        RawExit::Io { port: 0xE9, size: 1, write: true },
        RawExit::Npf { gpa: MMIO_GPA, write: true, fetch: false },
        RawExit::Cpuid,
        RawExit::Hlt,
        RawExit::Hypercall,
    ] {
        let mut v = vm(&img, false, 10);
        assert_eq!(v.handle_vmexit(e), Outcome::Fault(e), "{e:?}");
    }
    // An `OUT 0xE9` reported as port 0x80 is refused too.
    let mut a = Asm::new(CODE_GPA as u32);
    a.out_al(0xE9);
    let mut v = vm(&img, false, 10);
    assert!(v.memory().poke(CODE_GPA, &a.finish().unwrap()));
    let lie = RawExit::Io { port: 0x80, size: 1, write: true };
    assert_eq!(v.handle_vmexit(lie), Outcome::Fault(lie));
}

#[test]
fn a_runaway_guest_is_preempted_and_bounded() {
    let mut v = vm(&samples::spin(), true, 100);
    assert_eq!(v.run(1), Outcome::Yield, "a slice ends in a yield to the host");
    let mut yields = 0;
    for _ in 0..50 {
        if v.run(1) == Outcome::Yield {
            yields += 1;
        }
    }
    assert_eq!(yields, 50);
    assert_eq!(v.state(), State::Ready, "still runnable");
}

/// A simulated IOMMU domain + QEMU `edu` device: DMA goes only through the
/// domain's mappings.
#[derive(Debug)]
struct SimDomain {
    guarded: bool,
    attached: bool,
    master: bool,
    maps: Vec<(u64, VecRam, bool)>,
    log: Vec<&'static str>,
    faults: Vec<(u64, bool)>,
    /// edu registers.
    regs: [u64; 4],
    buf: [u8; 4096],
}

impl Default for SimDomain {
    fn default() -> Self {
        Self {
            guarded: false,
            attached: false,
            master: false,
            maps: Vec::new(),
            log: Vec::new(),
            faults: Vec::new(),
            regs: [0; 4],
            buf: [0; 4096],
        }
    }
}

#[derive(Debug)]
struct SimEdu(Arc<Mutex<SimDomain>>);

impl SimDomain {
    fn translate(&self, iova: u64, write: bool) -> Option<(&VecRam, u64)> {
        if !self.attached || !self.master {
            return None;
        }
        self.maps
            .iter()
            .find(|(base, r, w)| (*base..*base + r.pages() as u64 * PAGE).contains(&iova) && (!write || *w))
            .map(|(base, r, _)| (r, iova - base))
    }

    fn dma(&mut self, iova: u64, len: usize, to_ram: bool) {
        for i in 0..len as u64 {
            let at = iova + i;
            let Some((r, off)) = self.translate(at, to_ram) else {
                self.faults.push((at & !(PAGE - 1), to_ram));
                return;
            };
            let w = &r.words()[(off / 8) as usize];
            let shift = (off % 8) * 8;
            if to_ram {
                let b = u64::from(self.buf[i as usize]);
                let _ =
                    w.try_update(Ordering::AcqRel, Ordering::Acquire, |v| Some((v & !(0xFF << shift)) | (b << shift)));
            } else {
                self.buf[i as usize] = (w.load(Ordering::Acquire) >> shift) as u8;
            }
        }
    }
}

impl Device<VecRam> for SimEdu {
    fn bdf(&self) -> u16 {
        0x0018
    }
    fn guarded(&self) -> bool {
        self.0.lock().unwrap().guarded
    }
    fn map(&mut self, iova: u64, backing: &VecRam, writable: bool) -> Result<(), HvError> {
        let mut d = self.0.lock().unwrap();
        d.log.push("map");
        d.maps.push((iova, backing.clone(), writable));
        Ok(())
    }
    fn unmap(&mut self, iova: u64, _pages: u64) -> Result<(), HvError> {
        let mut d = self.0.lock().unwrap();
        d.log.push("unmap");
        d.maps.retain(|m| m.0 != iova);
        Ok(())
    }
    fn attach(&mut self) -> Result<(), HvError> {
        let mut d = self.0.lock().unwrap();
        d.log.push("attach");
        d.attached = true;
        Ok(())
    }
    fn detach(&mut self) -> Result<(), HvError> {
        let mut d = self.0.lock().unwrap();
        d.log.push("detach");
        d.attached = false;
        Ok(())
    }
    fn bus_master(&mut self, on: bool) -> Result<(), HvError> {
        let mut d = self.0.lock().unwrap();
        d.log.push(if on { "master on" } else { "master off" });
        d.master = on;
        Ok(())
    }
    fn mmio_read(&mut self, off: u64, size: u8) -> Option<u32> {
        let d = self.0.lock().unwrap();
        (size == 4 && (0x80..0xA0).contains(&off)).then(|| d.regs[((off - 0x80) / 8) as usize] as u32)
    }
    fn mmio_write(&mut self, off: u64, size: u8, value: u32) -> bool {
        let mut d = self.0.lock().unwrap();
        if size != 4 || !(0x80..0xA0).contains(&off) || off % 8 != 0 {
            return false;
        }
        d.regs[((off - 0x80) / 8) as usize] = u64::from(value);
        if off == 0x98 && value & 1 != 0 {
            let (src, dst, cnt) = (d.regs[0], d.regs[1], d.regs[2] as usize);
            let to_ram = value & 2 != 0;
            let (iova, b) = if to_ram { (dst, src) } else { (src, dst) };
            assert_eq!(b, u64::from(samples::edu::BUF), "guest programs the device buffer side correctly");
            d.dma(iova, cnt, to_ram);
            d.regs[3] = 0; // done
        }
        true
    }
}

#[test]
fn passthrough_is_refused_without_an_enforcing_iommu() {
    let img = samples::dma_guest(0x5000_0000);
    let sim = Arc::new(Mutex::new(SimDomain::default()));
    let mut v = vm(&img, false, 1000);
    let (e, _) = v.assign(Box::new(SimEdu(sim.clone())), MMIO_GPA, MMIO_LEN).unwrap_err();
    assert_eq!(e, HvError::NoIommu);
    assert!(sim.lock().unwrap().log.is_empty(), "nothing touched");
    assert!(v.memory().windows().is_empty(), "no window left behind");
    assert!(matches!(run_to_end(&mut v), Outcome::Fault(RawExit::Npf { gpa, .. }) if gpa == MMIO_GPA + 0x80));
}

#[test]
fn vfio_domain_isolates_guest_dma_from_host_ram() {
    for svm in [false, true] {
        // "Host RAM": a page the guest has no mapping for.
        let host = VecRam::new(1);
        host.words()[0].store(0x5EC2_E75E_C2E7_5EC2, Ordering::Release);
        let victim = 0x0400_0000u32;
        let img = samples::dma_guest(victim);
        let sim = Arc::new(Mutex::new(SimDomain { guarded: true, ..SimDomain::default() }));
        let mut v = vm(&img, svm, 1000);
        v.assign(Box::new(SimEdu(sim.clone())), MMIO_GPA, MMIO_LEN).unwrap();
        {
            let d = sim.lock().unwrap();
            assert_eq!(d.log, ["map", "map", "attach", "master on"], "map, attach, then bus mastering");
            // IOVA = GPA, exactly the RAM regions; code read-only to the device.
            let maps: Vec<(u64, usize, bool)> = d.maps.iter().map(|(i, r, w)| (*i, r.pages(), *w)).collect();
            assert_eq!(maps, [(CODE_GPA, 1, false), (DATA_GPA, img.data_pages as usize, true)]);
        }
        assert_eq!(
            v.assign(Box::new(SimEdu(sim.clone())), MMIO_GPA + 0x10_0000, MMIO_LEN).unwrap_err().0,
            HvError::Busy
        );
        assert_eq!(run_to_end(&mut v), Outcome::Exited(0));
        // The legitimate copy went through guest RAM only.
        let mut dst = [0u8; samples::DMA_BYTES];
        assert!(v.peek(DATA_GPA + samples::DMA_DST, &mut dst));
        assert_eq!(dst, samples::pattern());
        // The rogue read of "host RAM" was blocked: the guest got zeros.
        let mut rogue = [0xAAu8; samples::DMA_BYTES];
        assert!(v.peek(DATA_GPA + samples::DMA_ROGUE, &mut rogue));
        assert_eq!(rogue, [0u8; samples::DMA_BYTES]);
        assert_eq!(host.words()[0].load(Ordering::Acquire), 0x5EC2_E75E_C2E7_5EC2, "host page untouched");
        let faults = sim.lock().unwrap().faults.clone();
        assert_eq!(faults, [(u64::from(victim), false), (u64::from(victim), true)], "read + write blocked");
        // Every edu register access was a trapped, forwarded MMIO exit.
        assert!(v.stats().mmio >= 6 * 4, "{:?}", v.stats());
        // The device cannot write guest code either.
        sim.lock().unwrap().buf = [0x90; 4096];
        sim.lock().unwrap().dma(CODE_GPA, 4, true);
        let mut code = vec![0u8; img.code.len()];
        assert!(v.peek(CODE_GPA, &mut code));
        assert_eq!(code, img.code);
        // Teardown in reverse; nothing stays mapped.
        assert!(v.release());
        let d = sim.lock().unwrap();
        assert_eq!(&d.log[4..], ["master off", "detach", "unmap", "unmap"]);
        assert!(d.maps.is_empty() && !d.attached && !d.master);
        assert_eq!(v.device(), None);
    }
}

mod service {
    use super::*;
    use crate::service::{self, Auth, Choice, Entry, Request, Table};
    use popcorn_agent::{AgentId, AuditKind, Budget, Object, Registry, Resource};
    use popcorn_bus::{Bus, Connection, Inbound, MessageWriter};
    use popcorn_cap::{CapId, Rights};
    use popcorn_ring::{Backing as RingBacking, zeroed};

    struct World {
        reg: Registry,
        bus: Bus,
        init: AgentId,
        vmm: AgentId,
        rogue: AgentId,
        hv_orig: CapId,
        hv: CapId,
        dev: CapId,
        dev_ro: CapId,
        conns: Vec<(Connection, Inbound)>,
        rogue_conns: Vec<(Connection, Inbound)>,
        table: Table<Vm<VecRam>>,
    }

    fn world(memory: u64) -> World {
        let mut reg = Registry::new();
        let mut bus = Bus::new();
        let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
        let auth = reg.agent(init).unwrap().self_cap();
        let (vmm, to_vmm) =
            reg.spawn(init, auth, "vmm", Budget::new(0, 0, 0, 0), Rights::READ | Rights::BUDGET).unwrap();
        let (rogue, to_rogue) = reg.spawn(init, auth, "rogue", Budget::ZERO, Rights::READ).unwrap();
        reg.transfer(init, to_vmm, Resource::MemoryBytes, memory).unwrap();
        let hv_orig = reg.grant_original(init, Object::Hypervisor(1), Rights::ALL).unwrap();
        let dev_orig = reg.grant_original(init, Object::PciDevice(0x18), Rights::ALL).unwrap();
        let hv = reg.delegate(init, hv_orig, to_vmm, Rights::READ | Rights::WRITE | Rights::EXECUTE).unwrap();
        let dev = reg.delegate(init, dev_orig, to_vmm, Rights::WRITE).unwrap();
        let dev_ro = reg.delegate(init, dev_orig, to_vmm, Rights::READ).unwrap();
        let root = bus.create_root(&mut reg, init).unwrap();
        let ns = bus.create_namespace(&mut reg, init, root, "hv").unwrap();
        let intents: Vec<CapId> =
            service::schemas().into_iter().map(|s| bus.register(&mut reg, init, ns, s).unwrap().1).collect();
        let conns = |reg: &mut Registry, bus: &mut Bus, who: AgentId, to: CapId| -> Vec<(Connection, Inbound)> {
            intents
                .iter()
                .map(|&i| {
                    let c = reg.delegate(init, i, to, Rights::EXECUTE).unwrap();
                    let mem: Arc<dyn RingBacking> = Arc::new(zeroed(1024));
                    let conn = bus.connect(reg, who, c, mem, 4).unwrap();
                    (conn, bus.listen(reg, init, i).unwrap().accept().unwrap())
                })
                .collect()
        };
        let conns_v = conns(&mut reg, &mut bus, vmm, to_vmm);
        let conns_r = conns(&mut reg, &mut bus, rogue, to_rogue);
        World {
            reg,
            bus,
            init,
            vmm,
            rogue,
            hv_orig,
            hv,
            dev,
            dev_ro,
            conns: conns_v,
            rogue_conns: conns_r,
            table: Table::default(),
        }
    }

    /// A stand-in for the kernel: decode, authorize, act on the table, audit.
    fn call(w: &mut World, rogue: bool, k: usize, build: &dyn Fn(MessageWriter<'_>) -> MessageWriter<'_>) -> i64 {
        let (conn, inbound) = if rogue { &mut w.rogue_conns[k] } else { &mut w.conns[k] };
        let n = build(conn.writer(0)).finish().unwrap();
        w.bus.invoke(&mut w.reg, conn, 0, n, 5).unwrap();
        let (reg, table) = (&mut w.reg, &mut w.table);
        inbound
            .serve(1, |d| {
                let req = match service::decode(d) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                let auth = match service::authorize(reg, &req) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                match (&req, auth) {
                    (
                        Request::Create { client, code, data_pages, data, backend, .. },
                        Auth::Create { parent, device },
                    ) => {
                        if device.is_some_and(|b| table.device_in_use(b)) {
                            return service::denied(reg, *client, 0, 16);
                        }
                        let bytes = (1 + data_pages) * PAGE;
                        if let Err(e) = service::charge(reg, *client, bytes) {
                            return e;
                        }
                        let id = table.next_id();
                        let img = Image { code: code.clone(), data: data.clone(), data_pages: *data_pages };
                        let mut v = vm(&img, *backend == Choice::Auto, 1000);
                        if device.is_some() {
                            let sim = SimDomain { guarded: true, ..SimDomain::default() };
                            v.assign(Box::new(SimEdu(Arc::new(Mutex::new(sim)))), MMIO_GPA, MMIO_LEN).unwrap();
                        }
                        match service::finish_create(reg, *client, parent, id, 1 + data_pages, device) {
                            Ok(cap) => {
                                table.insert(id, Entry { vm: v, owner: *client, cap, charged: bytes, device });
                                cap.handle() as i64
                            }
                            Err(e) => {
                                let _ = reg.refund(*client, Resource::MemoryBytes, bytes);
                                e
                            }
                        }
                    }
                    (Request::Run { client, exits, .. }, Auth::Vm { id, .. }) => {
                        let Some(e) = table.get_mut(id) else { return -2 };
                        let mut left = *exits;
                        let o = loop {
                            let o = e.vm.run(left);
                            left = left.saturating_sub(e.vm.stats().exits.min(left));
                            match o {
                                Outcome::Yield if left > 0 => continue,
                                o => break o,
                            }
                        };
                        service::audit_run(reg, *client, id, o)
                    }
                    (Request::Destroy { client, .. }, Auth::Vm { id, cap }) => {
                        let Some(e) = table.remove(id) else { return -2 };
                        let _ = reg.refund(e.owner, Resource::MemoryBytes, e.charged);
                        let _ = reg.delete(*client, cap);
                        service::audit_destroy(reg, *client, id, e.vm.stats().exits)
                    }
                    _ => -22,
                }
            })
            .unwrap();
        conn.reap().unwrap().unwrap().result
    }

    const CREATE: usize = 0;
    const RUN: usize = 1;
    const DESTROY: usize = 2;

    fn audits(w: &World, who: AgentId, k: AuditKind) -> usize {
        w.reg.agent(who).unwrap().audit().count(k)
    }

    fn create(w: &mut World, img: &Image, backend: u64, dev: u64) -> i64 {
        let (hv, code, data, pages) = (w.hv.handle(), img.code.clone(), img.data.clone(), img.data_pages);
        call(w, false, CREATE, &|m| {
            let m = m.u64("hv", hv).bytes("code", &code).u64("data_pages", pages);
            let m = if data.is_empty() { m } else { m.bytes("data", &data) };
            let m = m.u64("backend", backend);
            if dev != 0 { m.u64("dev", dev) } else { m }
        })
    }

    #[test]
    fn create_run_destroy_are_capability_gated_and_audited() {
        let mut w = world(1 << 20);
        let hello = samples::hello();
        // The rogue holds nothing.
        let (hv, code) = (w.hv.handle(), hello.code.clone());
        let r = call(&mut w, true, CREATE, &|m| m.u64("hv", hv).bytes("code", &code).u64("data_pages", 1));
        assert_eq!(r, -13);
        assert_eq!(audits(&w, w.rogue, AuditKind::HvDenied), 1);
        // Malformed: no data pages.
        let r = call(&mut w, false, CREATE, &|m| m.u64("hv", hv).bytes("code", &code).u64("data_pages", 0));
        assert_eq!(r, -22);
        for backend in [0, 1] {
            let h = create(&mut w, &hello, backend, 0);
            assert!(h > 0, "create -> {h}");
            assert_eq!(call(&mut w, true, RUN, &|m| m.u64("vm", h as u64)), -13, "the rogue cannot run it");
            assert_eq!(call(&mut w, false, RUN, &|m| m.u64("vm", h as u64)), 5050);
            assert_eq!(call(&mut w, false, DESTROY, &|m| m.u64("vm", h as u64)), 0);
            assert_eq!(call(&mut w, false, RUN, &|m| m.u64("vm", h as u64)), -13, "destroyed");
        }
        assert_eq!(audits(&w, w.vmm, AuditKind::HvCreated), 2);
        assert_eq!(audits(&w, w.vmm, AuditKind::HvDestroyed), 2);
        // A probe faults (-EFAULT, HvFault audited with the exit code).
        let h = create(&mut w, &samples::probe(Probe::WriteCode), 1, 0);
        assert_eq!(call(&mut w, false, RUN, &|m| m.u64("vm", h as u64)), -14);
        let fault = w.reg.agent(w.vmm).unwrap().audit().iter().rev().find(|e| e.kind() == AuditKind::HvFault).unwrap();
        assert_eq!(fault.args(), (2 + 1, RawExit::Npf { gpa: CODE_GPA, write: true, fetch: false }.code()));
        assert_eq!(call(&mut w, false, DESTROY, &|m| m.u64("vm", h as u64)), 0);
        // A spinning guest runs out of its exit budget (-EAGAIN), still alive.
        let h = create(&mut w, &samples::spin(), 1, 0);
        assert_eq!(call(&mut w, false, RUN, &|m| m.u64("vm", h as u64).u64("exits", 5)), -11);
        assert_eq!(call(&mut w, false, DESTROY, &|m| m.u64("vm", h as u64)), 0);
        assert!(w.table.is_empty());
        assert_eq!(w.reg.agent(w.vmm).unwrap().budget().used(Resource::MemoryBytes), 0, "all refunded");
    }

    #[test]
    fn passthrough_needs_the_device_capability_and_is_exclusive() {
        let mut w = world(1 << 20);
        let img = samples::dma_guest(0x0400_0000);
        let ro = w.dev_ro.handle();
        assert_eq!(create(&mut w, &img, 1, ro), -13, "device capability without WRITE");
        let dev = w.dev.handle();
        let h = create(&mut w, &img, 1, dev);
        assert!(h > 0);
        assert_eq!(audits(&w, w.vmm, AuditKind::HvAssigned), 1);
        assert_eq!(create(&mut w, &img, 1, dev), -16, "already passed through");
        assert_eq!(call(&mut w, false, RUN, &|m| m.u64("vm", h as u64)), 0);
        assert_eq!(call(&mut w, false, DESTROY, &|m| m.u64("vm", h as u64)), 0);
        let h2 = create(&mut w, &img, 1, dev);
        assert!(h2 > 0, "free again after destroy");
        assert_eq!(call(&mut w, false, DESTROY, &|m| m.u64("vm", h2 as u64)), 0);
    }

    #[test]
    fn guest_ram_is_charged_and_revocation_sweeps_vms() {
        let mut w = world(4 * PAGE);
        let img = samples::hello(); // 1 code + 2 data pages
        let h = create(&mut w, &img, 1, 0);
        assert!(h > 0);
        assert_eq!(w.reg.agent(w.vmm).unwrap().budget().used(Resource::MemoryBytes), 3 * PAGE);
        assert_eq!(create(&mut w, &img, 1, 0), -12, "over the memory budget");
        // Dropping the VM capability: the sweep destroys the VM.
        let cap = w.reg.resolve_handle(w.vmm, h as u64).unwrap();
        w.reg.delete(w.vmm, cap).unwrap();
        let dead = w.table.sweep(&w.reg);
        assert_eq!(dead.len(), 1);
        for (_, e) in dead {
            w.reg.refund(e.owner, Resource::MemoryBytes, e.charged).unwrap();
        }
        assert!(w.table.is_empty());
        assert!(create(&mut w, &img, 1, 0) > 0, "budget back");
        // Revoking the hypervisor capability takes every VM with it.
        w.reg.revoke(w.init, w.hv_orig).unwrap();
        assert_eq!(w.table.sweep(&w.reg).len(), 1);
    }
}
