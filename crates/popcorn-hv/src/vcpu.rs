//! vCPU backends: something that runs guest code until the next exit.

use crate::Backing;
use crate::exit::RawExit;
use crate::mem::GuestMemory;
use crate::x86::{self, NoBus, Regs};

/// Which backend runs a vCPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendKind {
    /// AMD-V: `VMRUN` with nested paging.
    Svm,
    /// The deterministic interpreter.
    Emulated,
}

/// A vCPU backend. `run` stops at the instruction that exits (nothing of
/// it committed); the VM's exit handler emulates it through
/// [`VcpuBackend::regs`] / [`VcpuBackend::set_regs`].
pub trait VcpuBackend<B: Backing>: Send {
    /// The backend.
    fn kind(&self) -> BackendKind;
    /// The guest's registers.
    fn regs(&self) -> Regs;
    /// Replace the guest's registers.
    fn set_regs(&mut self, r: &Regs);
    /// Run until the next exit.
    fn run(&mut self, mem: &GuestMemory<B>) -> RawExit;
}

/// Instructions the emulated backend runs before it reports
/// [`RawExit::Interrupted`] (its "timer").
pub const SLICE: u64 = 20_000;

/// The emulated vCPU: the interpreter with nothing on its bus, so every
/// port, MMIO access, `CPUID`, hypercall and fault is an exit, exactly where
/// the hardware would have exited.
#[derive(Clone, Debug)]
pub struct Emulated {
    regs: Regs,
    slice: u64,
    /// Instructions retired.
    pub retired: u64,
}

impl Emulated {
    /// A vCPU at `eip` with stack `esp`.
    pub fn new(eip: u32, esp: u32) -> Self {
        Self::with_slice(eip, esp, SLICE)
    }

    /// Same, with `slice` instructions per run.
    pub fn with_slice(eip: u32, esp: u32, slice: u64) -> Self {
        Self { regs: Regs::new(eip, esp), slice: slice.max(1), retired: 0 }
    }
}

impl<B: Backing> VcpuBackend<B> for Emulated {
    fn kind(&self) -> BackendKind {
        BackendKind::Emulated
    }

    fn regs(&self) -> Regs {
        self.regs
    }

    fn set_regs(&mut self, r: &Regs) {
        self.regs = *r;
    }

    fn run(&mut self, mem: &GuestMemory<B>) -> RawExit {
        for _ in 0..self.slice {
            match x86::step(&mut self.regs, mem, &mut NoBus) {
                Ok(()) => self.retired += 1,
                Err(e) => return e,
            }
        }
        RawExit::Interrupted
    }
}
