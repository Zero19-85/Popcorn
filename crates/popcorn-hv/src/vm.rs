//! Virtual machines: guest memory, one vCPU on a backend, VM-exit handling,
//! and VFIO-style PCIe passthrough.
//!
//! **Exit handling.** Every exit leaves the vCPU at the trapping
//! instruction. [`Vm::handle_vmexit`] decodes that instruction from guest
//! memory and checks it against the exit (an `IN`/`OUT` must name the
//! reported port and size; an MMIO access must be a `MOV` whose operand
//! covers the faulting address inside a device window) before emulating it.
//! Anything else (a fetch from or write to memory the guest does not have,
//! an unknown port, an exception, an escape attempt such as a CR3 or MSR
//! write) stops the VM for good: [`State::Faulted`].
//!
//! **Passthrough.** [`Vm::assign`] hands a PCIe function to the guest:
//! refused unless an enforcing IOMMU guards it; its own domain maps
//! *exactly* the guest's RAM at IOVA = guest physical address (read-only
//! regions read-only to the device: a device can never write guest code);
//! then the domain is attached, *then* bus mastering is turned on. The BAR
//! is never mapped into the guest: every access traps and is forwarded. A
//! guest that programs the device to DMA anywhere else (host RAM) gets an
//! IOMMU fault, never data. [`Vm::release`] undoes it in reverse.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::exit::RawExit;
use crate::mem::{GuestMemory, Kind};
use crate::vcpu::{BackendKind, VcpuBackend};
use crate::x86::{self, Bus, EAX, EBX, ECX, EDX, Insn, Op, Regs};
use crate::{Backing, HvError, PAGE};

/// Hypercall numbers (EAX at `VMMCALL` / `VMCALL`).
pub mod hypercall {
    /// Stop the VM with exit code EBX.
    pub const EXIT: u32 = 0;
    /// Give the host CPU away (the VM keeps running after).
    pub const YIELD: u32 = 1;
    /// EAX <- the VM's id.
    pub const ID: u32 = 2;
    /// What an unknown hypercall returns in EAX (-ENOSYS).
    pub const ENOSYS: u32 = (-38i32) as u32;
}

/// The debug console port (`OUT` one byte; `IN` reads 0xE9).
pub const CONSOLE_PORT: u16 = 0xE9;
/// Console bytes kept per VM.
pub const CONSOLE_MAX: usize = 4096;
/// The hypervisor's CPUID vendor (leaf 0x4000_0000).
pub const CPUID_SIGNATURE: &[u8; 12] = b"PopcornHV\0\0\0";

/// A PCIe function handed to a guest, behind its own IOMMU domain.
pub trait Device<B>: Send + core::fmt::Debug {
    /// Requester ID.
    fn bdf(&self) -> u16;
    /// An enforcing IOMMU guards it.
    fn guarded(&self) -> bool;
    /// Map `backing` at `iova` in the device's domain (one invalidation).
    fn map(&mut self, iova: u64, backing: &B, writable: bool) -> Result<(), HvError>;
    /// Unmap `pages` at `iova` (the IOTLB invalidated before it returns).
    fn unmap(&mut self, iova: u64, pages: u64) -> Result<(), HvError>;
    /// Attach the function to its domain.
    fn attach(&mut self) -> Result<(), HvError>;
    /// Detach it (back to default deny).
    fn detach(&mut self) -> Result<(), HvError>;
    /// Bus mastering on / off.
    fn bus_master(&mut self, on: bool) -> Result<(), HvError>;
    /// BAR read at `off` (1 or 4 bytes).
    fn mmio_read(&mut self, off: u64, size: u8) -> Option<u32>;
    /// BAR write.
    fn mmio_write(&mut self, off: u64, size: u8, value: u32) -> bool;
}

/// A refused assignment: why, and the device handed back.
pub type Refused<B> = (HvError, Box<dyn Device<B>>);

/// A VM's lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Runnable.
    Ready,
    /// The guest executed `HLT`.
    Halted,
    /// The guest called `EXIT` with this code.
    Exited(u32),
    /// Stopped for good on this exit.
    Faulted(RawExit),
}

/// What one handled exit (or [`Vm::run`]) leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Handled; run on.
    Continue,
    /// Handled; give the host CPU away, then run on.
    Yield,
    /// `HLT`.
    Halted,
    /// `EXIT` hypercall.
    Exited(u32),
    /// Stopped on a guest fault or forbidden access.
    Fault(RawExit),
    /// [`Vm::run`]'s exit budget ran out (the VM is still runnable).
    Budget,
}

/// Exit counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Every exit.
    pub exits: u64,
    /// Port I/O emulated.
    pub io: u64,
    /// MMIO accesses forwarded.
    pub mmio: u64,
    /// `CPUID`s emulated.
    pub cpuid: u64,
    /// Hypercalls.
    pub hypercalls: u64,
    /// Host interrupts / emulator slices.
    pub interrupts: u64,
}

impl Stats {
    /// The counts that do not depend on host timing (everything but
    /// interrupts and the total).
    pub fn guest_visible(&self) -> (u64, u64, u64, u64) {
        (self.io, self.mmio, self.cpuid, self.hypercalls)
    }
}

/// A virtual machine with one vCPU.
pub struct Vm<B: Backing> {
    id: u64,
    mem: GuestMemory<B>,
    backend: Box<dyn VcpuBackend<B>>,
    device: Option<(Box<dyn Device<B>>, usize)>,
    console: Vec<u8>,
    state: State,
    stats: Stats,
}

impl<B: Backing> core::fmt::Debug for Vm<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Vm")
            .field("id", &self.id)
            .field("backend", &self.backend.kind())
            .field("ram_pages", &self.mem.ram_pages())
            .field("device", &self.device.as_ref().map(|d| d.0.bdf()))
            .field("state", &self.state)
            .field("stats", &self.stats)
            .finish()
    }
}

/// The VM's view of its bus while an exit is emulated.
struct VmBus<'a, B> {
    console: &'a mut Vec<u8>,
    device: Option<&'a mut (Box<dyn Device<B>>, usize)>,
    windows: &'a [crate::mem::Window],
}

impl<B> VmBus<'_, B> {
    fn device_off(&mut self, gpa: u64) -> Option<(&mut Box<dyn Device<B>>, u64)> {
        let (dev, w) = self.device.as_mut().map(|d| (&mut d.0, d.1))?;
        let win = self.windows.get(w)?;
        (win.gpa..win.gpa + win.len).contains(&gpa).then(|| (dev, gpa - win.gpa))
    }
}

impl<B> Bus for VmBus<'_, B> {
    fn port_in(&mut self, port: u16, _size: u8) -> Option<u32> {
        (port == CONSOLE_PORT).then_some(0xE9)
    }

    fn port_out(&mut self, port: u16, size: u8, value: u32) -> bool {
        if port != CONSOLE_PORT || size != 1 {
            return false;
        }
        if self.console.len() < CONSOLE_MAX {
            self.console.push(value as u8);
        }
        true
    }

    fn mmio_read(&mut self, gpa: u64, size: u8) -> Option<u32> {
        let (dev, off) = self.device_off(gpa)?;
        dev.mmio_read(off, size)
    }

    fn mmio_write(&mut self, gpa: u64, size: u8, value: u32) -> bool {
        match self.device_off(gpa) {
            Some((dev, off)) => dev.mmio_write(off, size, value),
            None => false,
        }
    }
}

impl<B: Backing> Vm<B> {
    /// A VM over `mem` running on `backend`.
    pub fn new(id: u64, mem: GuestMemory<B>, backend: Box<dyn VcpuBackend<B>>) -> Self {
        Self { id, mem, backend, device: None, console: Vec::new(), state: State::Ready, stats: Stats::default() }
    }

    /// Id.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Backend.
    pub fn backend(&self) -> BackendKind {
        self.backend.kind()
    }

    /// Guest memory.
    pub fn memory(&self) -> &GuestMemory<B> {
        &self.mem
    }

    /// The guest's registers.
    pub fn regs(&self) -> Regs {
        self.backend.regs()
    }

    /// What the guest wrote to its console.
    pub fn console(&self) -> &[u8] {
        &self.console
    }

    /// State.
    pub fn state(&self) -> State {
        self.state
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The assigned device's requester ID.
    pub fn device(&self) -> Option<u16> {
        self.device.as_ref().map(|d| d.0.bdf())
    }

    /// Hand `dev` to the guest with its BAR window at `window_gpa`. On
    /// failure everything done is undone and the device handed back.
    pub fn assign(&mut self, mut dev: Box<dyn Device<B>>, window_gpa: u64, window_len: u64) -> Result<(), Refused<B>> {
        if !dev.guarded() {
            return Err((HvError::NoIommu, dev));
        }
        if self.device.is_some() {
            return Err((HvError::Busy, dev));
        }
        let window = match self.mem.add_mmio(window_gpa, window_len) {
            Ok(w) => w,
            Err(e) => return Err((e, dev)),
        };
        let mut mapped = 0;
        let mut result = Ok(());
        for r in self.mem.regions() {
            if let Err(e) = dev.map(r.gpa, &r.backing, r.access.writable()) {
                result = Err(e);
                break;
            }
            mapped += 1;
        }
        if result.is_ok() {
            result = dev.attach();
            if result.is_ok() {
                result = dev.bus_master(true);
                if result.is_err() {
                    let _ = dev.detach();
                }
            }
        }
        if let Err(e) = result {
            for r in &self.mem.regions()[..mapped] {
                let _ = dev.unmap(r.gpa, r.len() / PAGE);
            }
            self.mem.pop_mmio();
            return Err((e, dev));
        }
        self.device = Some((dev, window));
        Ok(())
    }

    /// Take the device back: bus mastering off, detached, every guest page
    /// unmapped (IOTLB invalidated). `false` if a step failed (the device
    /// is still dropped; its domain keeps whatever it could not unmap).
    pub fn release(&mut self) -> bool {
        let Some((mut dev, _)) = self.device.take() else { return true };
        let mut ok = dev.bus_master(false).is_ok();
        ok &= dev.detach().is_ok();
        for r in self.mem.regions() {
            ok &= dev.unmap(r.gpa, r.len() / PAGE).is_ok();
        }
        ok
    }

    fn fault(&mut self, exit: RawExit) -> Outcome {
        self.state = State::Faulted(exit);
        Outcome::Fault(exit)
    }

    fn emulate(&mut self, regs: &Regs, insn: &Insn) -> Result<Regs, RawExit> {
        let mut r = *regs;
        let mut bus = VmBus { console: &mut self.console, device: self.device.as_mut(), windows: self.mem.windows() };
        x86::execute(&mut r, &self.mem, insn, &mut bus)?;
        Ok(r)
    }

    fn cpuid(leaf: u32, id: u64) -> [u32; 4] {
        let w = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        match leaf {
            0 => [1, w(b"Popc"), w(b"Virt"), w(b"ornH")],
            1 => [0, 0, 1 << 31, 0], // ECX bit 31: running under a hypervisor
            0x4000_0000 => {
                [0x4000_0000, w(&CPUID_SIGNATURE[0..4]), w(&CPUID_SIGNATURE[4..8]), w(&CPUID_SIGNATURE[8..12])]
            }
            0x4000_0001 => [id as u32, 0, 0, 0],
            _ => [0; 4],
        }
    }

    fn hypercall(&mut self, mut r: Regs, len: u8) -> Outcome {
        self.stats.hypercalls += 1;
        r.eip = r.eip.wrapping_add(u32::from(len));
        let out = match r.gpr[EAX] {
            hypercall::EXIT => {
                let code = r.gpr[EBX];
                self.state = State::Exited(code);
                Outcome::Exited(code)
            }
            hypercall::YIELD => Outcome::Yield,
            hypercall::ID => {
                r.gpr[EAX] = self.id as u32;
                Outcome::Continue
            }
            _ => {
                r.gpr[EAX] = hypercall::ENOSYS;
                Outcome::Continue
            }
        };
        self.backend.set_regs(&r);
        out
    }

    /// Handle one exit (see the module docs).
    pub fn handle_vmexit(&mut self, exit: RawExit) -> Outcome {
        self.stats.exits += 1;
        if exit == RawExit::Interrupted {
            self.stats.interrupts += 1;
            return Outcome::Yield;
        }
        let regs = self.backend.regs();
        let insn = match x86::decode(&regs, &self.mem) {
            Ok(i) => i,
            // Whatever the hardware said, the instruction is not one the
            // guest may run here (or not even fetchable): report the exit.
            Err(_) => return self.fault(exit),
        };
        match exit {
            RawExit::Io { port, size, write } => {
                let matches = match insn.op {
                    Op::In { port: p, size: s } => !write && s == size && x86::port_of(&regs, p) == port,
                    Op::Out { port: p, size: s } => write && s == size && x86::port_of(&regs, p) == port,
                    _ => false,
                };
                if !matches {
                    return self.fault(exit);
                }
                match self.emulate(&regs, &insn) {
                    Ok(r) => {
                        self.stats.io += 1;
                        self.backend.set_regs(&r);
                        Outcome::Continue
                    }
                    Err(_) => self.fault(exit),
                }
            }
            RawExit::Npf { gpa, write, fetch: false } if matches!(self.mem.lookup(gpa), Kind::Mmio { .. }) => {
                let covers = match (insn.op, insn.mem_operand()) {
                    (Op::Mov { .. }, Some((a, size, w))) => {
                        w == write && (u64::from(a)..u64::from(a) + u64::from(size)).contains(&gpa)
                    }
                    _ => false,
                };
                if !covers {
                    return self.fault(exit);
                }
                match self.emulate(&regs, &insn) {
                    Ok(r) => {
                        self.stats.mmio += 1;
                        self.backend.set_regs(&r);
                        Outcome::Continue
                    }
                    Err(_) => self.fault(exit),
                }
            }
            RawExit::Cpuid if insn.op == Op::Cpuid => {
                let mut r = regs;
                let [a, b, c, d] = Self::cpuid(r.gpr[EAX], self.id);
                (r.gpr[EAX], r.gpr[EBX], r.gpr[ECX], r.gpr[EDX]) = (a, b, c, d);
                r.eip = r.eip.wrapping_add(u32::from(insn.len));
                self.stats.cpuid += 1;
                self.backend.set_regs(&r);
                Outcome::Continue
            }
            RawExit::Hlt if insn.op == Op::Hlt => {
                let mut r = regs;
                r.eip = r.eip.wrapping_add(u32::from(insn.len));
                self.backend.set_regs(&r);
                self.state = State::Halted;
                Outcome::Halted
            }
            // VMMCALL on AMD; VMCALL raises #UD there (and VMMCALL on Intel):
            // both encodings are the hypercall, whatever the vendor.
            RawExit::Hypercall | RawExit::Exception(6) if matches!(insn.op, Op::Hypercall { .. }) => {
                self.hypercall(regs, insn.len)
            }
            _ => self.fault(exit),
        }
    }

    /// Run the vCPU for at most `max_exits` exits.
    pub fn run(&mut self, max_exits: u64) -> Outcome {
        match self.state {
            State::Ready => {}
            State::Halted => return Outcome::Halted,
            State::Exited(c) => return Outcome::Exited(c),
            State::Faulted(e) => return Outcome::Fault(e),
        }
        for _ in 0..max_exits {
            let exit = self.backend.run(&self.mem);
            match self.handle_vmexit(exit) {
                Outcome::Continue => {}
                o => return o,
            }
        }
        Outcome::Budget
    }

    /// Guest RAM read by the host (any permission).
    pub fn peek(&self, gpa: u64, buf: &mut [u8]) -> bool {
        self.mem.peek(gpa, buf)
    }
}

impl<B: Backing> Drop for Vm<B> {
    fn drop(&mut self) {
        self.release();
    }
}
