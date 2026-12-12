//! Binding to the frame: the AMD-V backend (`frame::svm`: VMCB, nested
//! page tables over the guest's `SharedMemory` regions, `VMRUN`) and a PCIe
//! function confined to its own IOMMU domain (`frame::iommu::Domain`,
//! `frame::pci`) for passthrough.

use core::sync::atomic::AtomicU64;

use popcorn_frame::iommu::{self, Domain};
use popcorn_frame::mmio::MmioRegion;
use popcorn_frame::pci::{self, PciAddress};
use popcorn_frame::shm::SharedMemory;
use popcorn_frame::svm::{self, Gprs, NestedAccess, NestedSpace, SvmCaps};
use popcorn_frame::vmx::{self, VmxCaps};

use crate::exit::{self, RawExit};
use crate::mem::{Access, GuestMemory};
use crate::vcpu::{BackendKind, VcpuBackend};
use crate::vm::Device;
use crate::x86::Regs;
use crate::{Backing, HvError, PAGE};

impl Backing for SharedMemory {
    fn pages(&self) -> usize {
        SharedMemory::pages(self)
    }
    fn words(&self) -> &[AtomicU64] {
        SharedMemory::words(self)
    }
}

/// What the CPU offers for hardware virtualization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hardware {
    /// AMD-V, enabled on every online CPU (`None`: absent or unusable).
    pub svm: Option<SvmCaps>,
    /// Intel VT-x capabilities (detected and decoded; guests on Intel parts
    /// run on the emulated backend: no VMX launch path yet).
    pub vmx: VmxCaps,
}

/// Detect VT-x and AMD-V and enable SVM on every online CPU if usable
/// (once, after SMP bring-up).
pub fn bring_up() -> Hardware {
    Hardware { svm: svm::enable_all().ok(), vmx: vmx::detect() }
}

fn nested(a: Access) -> NestedAccess {
    match a {
        Access::Read => NestedAccess::Read,
        Access::ReadWrite => NestedAccess::ReadWrite,
        Access::ReadExecute => NestedAccess::ReadExecute,
    }
}

/// An AMD-V vCPU: its VMCB, the guest's nested page tables (exactly the
/// guest's RAM pages, with their permissions) and its general registers.
#[derive(Debug)]
pub struct SvmBackend {
    vcpu: svm::Vcpu,
    space: NestedSpace,
    gprs: Gprs,
}

impl SvmBackend {
    /// A vCPU at `eip` / `esp` over `mem` (its RAM must be complete: later
    /// regions would not be in the nested tables).
    pub fn new(mem: &GuestMemory<SharedMemory>, eip: u32, esp: u32) -> Result<Self, HvError> {
        let mut space = NestedSpace::new().map_err(|_| HvError::NoMemory)?;
        for e in mem.nested_plan() {
            let r = &mem.regions()[e.region];
            space.map(e.gpa, &r.backing, e.page, nested(e.access)).map_err(|err| match err {
                svm::SvmError::NoMemory => HvError::NoMemory,
                _ => HvError::BadLayout,
            })?;
        }
        let vcpu = svm::Vcpu::new(eip, esp).map_err(|e| match e {
            svm::SvmError::NoMemory => HvError::NoMemory,
            _ => HvError::Unsupported,
        })?;
        let mut gprs = Gprs::default();
        gprs.0[4] = u64::from(esp);
        Ok(Self { vcpu, space, gprs })
    }

    /// Nested table frames (root included).
    pub fn tables(&self) -> usize {
        self.space.tables()
    }
}

impl VcpuBackend<SharedMemory> for SvmBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Svm
    }

    fn regs(&self) -> Regs {
        let mut gpr = [0u32; 8];
        for (g, v) in gpr.iter_mut().zip(self.gprs.0.iter()) {
            *g = *v as u32;
        }
        Regs { gpr, eip: self.vcpu.rip() as u32, eflags: self.vcpu.rflags() as u32 }
    }

    fn set_regs(&mut self, r: &Regs) {
        for (g, v) in self.gprs.0.iter_mut().zip(r.gpr.iter()) {
            *g = u64::from(*v);
        }
        self.vcpu.set_rip(r.eip);
        self.vcpu.set_rflags(u64::from(r.eflags));
    }

    fn run(&mut self, _mem: &GuestMemory<SharedMemory>) -> RawExit {
        match self.vcpu.run(&self.space, &mut self.gprs) {
            Ok(e) => exit::classify_svm(e.code, e.info1, e.info2),
            Err(_) => RawExit::Invalid,
        }
    }
}

/// A PCIe function for passthrough: its own IOMMU domain and its BAR.
#[derive(Debug)]
pub struct PciPassthrough {
    addr: PciAddress,
    domain: Domain,
    bar: MmioRegion,
    window: u64,
}

impl PciPassthrough {
    /// Take function `addr` (BAR `bar`, the first `window` bytes shown to
    /// the guest). Refused unless an enforcing IOMMU guards it.
    pub fn open(addr: PciAddress, bar: u8, window: u64) -> Result<Self, HvError> {
        if !iommu::guards(addr) {
            return Err(HvError::NoIommu);
        }
        let domain = Domain::new().map_err(|_| HvError::NoIommu)?;
        let bar = pci::map_bar(addr, bar).map_err(|_| HvError::Device)?;
        let window = window.min(bar.len());
        Ok(Self { addr, domain, bar, window })
    }

    /// The function.
    pub fn addr(&self) -> PciAddress {
        self.addr
    }

    /// Pages mapped in its domain.
    pub fn mapped(&self) -> usize {
        self.domain.mappings().count()
    }
}

impl Device<SharedMemory> for PciPassthrough {
    fn bdf(&self) -> u16 {
        self.addr.bdf()
    }

    fn guarded(&self) -> bool {
        iommu::guards(self.addr)
    }

    fn map(&mut self, iova: u64, backing: &SharedMemory, writable: bool) -> Result<(), HvError> {
        self.domain.map_shared_range(iova, backing, writable).map_err(|_| HvError::Device)
    }

    fn unmap(&mut self, iova: u64, pages: u64) -> Result<(), HvError> {
        self.domain.unmap_shared_range(iova, pages).map_err(|_| HvError::Device)
    }

    fn attach(&mut self) -> Result<(), HvError> {
        self.domain.attach(self.addr).map_err(|_| HvError::Device)
    }

    fn detach(&mut self) -> Result<(), HvError> {
        self.domain.detach(self.addr).map_err(|_| HvError::Device)
    }

    fn bus_master(&mut self, on: bool) -> Result<(), HvError> {
        pci::set_bus_master(self.addr, on).map_err(|_| HvError::NoIommu)
    }

    fn mmio_read(&mut self, off: u64, size: u8) -> Option<u32> {
        if off + u64::from(size) > self.window {
            return None;
        }
        match size {
            1 => self.bar.read8(off).map(u32::from),
            4 => self.bar.read32(off),
            _ => None,
        }
    }

    fn mmio_write(&mut self, off: u64, size: u8, value: u32) -> bool {
        if off + u64::from(size) > self.window {
            return false;
        }
        match size {
            1 => self.bar.write8(off, value as u8),
            4 => self.bar.write32(off, value),
            _ => false,
        }
    }
}

impl Drop for PciPassthrough {
    fn drop(&mut self) {
        // Already off after `Vm::release`; dropping the domain detaches and
        // unmaps whatever is left.
        let _ = pci::set_bus_master(self.addr, false);
    }
}

/// Pages of guest RAM a passthrough domain should hold for `mem`.
pub fn expected_mappings(mem: &GuestMemory<SharedMemory>) -> usize {
    mem.regions().iter().map(|r| (r.len() / PAGE) as usize).sum()
}
