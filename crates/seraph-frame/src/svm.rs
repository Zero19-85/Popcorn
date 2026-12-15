//! AMD-V (SVM) primitives: detection, per-CPU enable, VMCBs, nested page
//! tables (NPT) and `VMRUN`. Mechanism only: what a guest is and what its
//! exits mean is `seraph-hv`'s business.
//!
//! Soundness rules kept here:
//! * A guest reaches **only** pages of [`SharedMemory`] regions mapped into
//!   its [`NestedSpace`] (r--, rw- NX or r-x, never rwx); the space holds a
//!   handle to each region until it is dropped. Table frames are owned by the
//!   space and never visible to safe code.
//! * Every VMCB intercepts `VMRUN` and the rest of SVM (`VMMCALL`, `VMLOAD`,
//!   `VMSAVE`, `STGI`, `CLGI`, `SKINIT`), every I/O port and MSR (shared
//!   all-ones permission maps), physical interrupts / NMI / SMI / INIT,
//!   `HLT`, `CPUID`, `INVD`, `WBINVD`, `XSETBV`, `MONITOR`/`MWAIT`, task
//!   switches, shutdown and every exception. Safe code cannot change any of
//!   that, the permission-map addresses, nested paging, the nested root or
//!   the ASID: it only sets the guest's registers.
//! * The guest TLB is flushed on every `VMRUN` (ASID reuse can never expose
//!   a dropped space's pages), and a space is borrowed for the whole run.
//! * `VMRUN` runs with GIF clear around it and `V_INTR_MASKING`, so host
//!   interrupts end the guest's slice (`#VMEXIT(INTR)`) instead of being lost
//!   or delivered into it.
//! * Host state `VMRUN` does not switch (FS, GS, TR, LDTR with their hidden
//!   bases, `KERNEL_GS_BASE`, the SYSCALL / SYSENTER MSRs) is saved with
//!   `VMSAVE` into a per-CPU host-state page before the guest's is loaded
//!   with `VMLOAD`, and loaded back before GIF is set again: a guest that
//!   reloads GS can never leave its base behind on the host (the per-CPU
//!   `gs:[0]` pointer and the Ring-3 segment shadow stay exact).
//! * CR0/CR3/CR4/CR8 writes and every debug-register access are intercepted
//!   too: a guest stays in the flat 32-bit mode it was created in and cannot
//!   arm breakpoints on host addresses.

use alloc::collections::BTreeMap;
use core::arch::naked_asm;

use crate::addr::PageSize;
use crate::mem::PhysFrame;
use crate::shm::SharedMemory;
use crate::sync::SpinLock;

/// `VM_CR` MSR.
const MSR_VM_CR: u32 = 0xC001_0114;
/// `VM_HSAVE_PA` MSR.
const MSR_VM_HSAVE_PA: u32 = 0xC001_0117;
/// `EFER.SVME`.
pub const EFER_SVME: u64 = 1 << 12;
/// `VM_CR.SVMDIS`.
const VM_CR_SVMDIS: u64 = 1 << 4;

/// VMCB layout (AMD APM vol. 2, appendix B): byte offsets.
pub mod vmcb {
    /// Intercepts: CR reads (u16) / writes (u16).
    pub const INTERCEPT_CR: u64 = 0x000;
    /// Intercepts: DR reads (u16) / writes (u16).
    pub const INTERCEPT_DR: u64 = 0x004;
    /// Intercepts: exception vectors (u32 bitmap).
    pub const INTERCEPT_EXCEPTIONS: u64 = 0x008;
    /// Intercept vector 3 (u32).
    pub const INTERCEPT_MISC1: u64 = 0x00C;
    /// Intercept vector 4 (u32).
    pub const INTERCEPT_MISC2: u64 = 0x010;
    /// I/O permission map physical address.
    pub const IOPM_BASE_PA: u64 = 0x040;
    /// MSR permission map physical address.
    pub const MSRPM_BASE_PA: u64 = 0x048;
    /// TSC offset.
    pub const TSC_OFFSET: u64 = 0x050;
    /// Guest ASID (u32).
    pub const GUEST_ASID: u64 = 0x058;
    /// TLB control (u8).
    pub const TLB_CONTROL: u64 = 0x05C;
    /// Virtual interrupt control (u64; bit 24 `V_INTR_MASKING`).
    pub const V_INTR: u64 = 0x060;
    /// Interrupt shadow.
    pub const INTERRUPT_SHADOW: u64 = 0x068;
    /// Exit code.
    pub const EXITCODE: u64 = 0x070;
    /// Exit information 1.
    pub const EXITINFO1: u64 = 0x078;
    /// Exit information 2.
    pub const EXITINFO2: u64 = 0x080;
    /// Exit interrupt information.
    pub const EXITINTINFO: u64 = 0x088;
    /// Nested paging enable (bit 0).
    pub const NP_ENABLE: u64 = 0x090;
    /// Event injection.
    pub const EVENTINJ: u64 = 0x0A8;
    /// Nested page table root (N_CR3).
    pub const N_CR3: u64 = 0x0B0;
    /// VMCB clean bits (u32).
    pub const CLEAN_BITS: u64 = 0x0C0;
    /// Next sequential instruction pointer (with NRIPS).
    pub const NEXT_RIP: u64 = 0x0C8;
    /// State save area: segment registers, 16 bytes each.
    pub const ES: u64 = 0x400;
    /// CS.
    pub const CS: u64 = 0x410;
    /// SS.
    pub const SS: u64 = 0x420;
    /// DS.
    pub const DS: u64 = 0x430;
    /// FS.
    pub const FS: u64 = 0x440;
    /// GS.
    pub const GS: u64 = 0x450;
    /// GDTR.
    pub const GDTR: u64 = 0x460;
    /// LDTR.
    pub const LDTR: u64 = 0x470;
    /// IDTR.
    pub const IDTR: u64 = 0x480;
    /// TR.
    pub const TR: u64 = 0x490;
    /// CPL (u8).
    pub const CPL: u64 = 0x4CB;
    /// EFER.
    pub const EFER: u64 = 0x4D0;
    /// CR4.
    pub const CR4: u64 = 0x548;
    /// CR3.
    pub const CR3: u64 = 0x550;
    /// CR0.
    pub const CR0: u64 = 0x558;
    /// DR7.
    pub const DR7: u64 = 0x560;
    /// DR6.
    pub const DR6: u64 = 0x568;
    /// RFLAGS.
    pub const RFLAGS: u64 = 0x570;
    /// RIP.
    pub const RIP: u64 = 0x578;
    /// RSP.
    pub const RSP: u64 = 0x5D8;
    /// RAX.
    pub const RAX: u64 = 0x5F8;
    /// CR2.
    pub const CR2: u64 = 0x640;
    /// Guest PAT.
    pub const G_PAT: u64 = 0x668;
    /// Size of a VMCB.
    pub const SIZE: u64 = 0x1000;
}

/// `#VMEXIT` codes `seraph-hv` handles (AMD APM vol. 2, appendix C).
pub mod exit {
    /// Exception `n` is `EXCP_BASE + n`.
    pub const EXCP_BASE: u64 = 0x40;
    /// Physical interrupt.
    pub const INTR: u64 = 0x60;
    /// NMI.
    pub const NMI: u64 = 0x61;
    /// SMI.
    pub const SMI: u64 = 0x62;
    /// INIT.
    pub const INIT: u64 = 0x63;
    /// `CPUID`.
    pub const CPUID: u64 = 0x72;
    /// `HLT`.
    pub const HLT: u64 = 0x78;
    /// I/O instruction.
    pub const IOIO: u64 = 0x7B;
    /// `RDMSR` / `WRMSR`.
    pub const MSR: u64 = 0x7C;
    /// Shutdown (triple fault).
    pub const SHUTDOWN: u64 = 0x7F;
    /// `VMRUN` in the guest.
    pub const VMRUN: u64 = 0x80;
    /// `VMMCALL`.
    pub const VMMCALL: u64 = 0x81;
    /// Nested page fault.
    pub const NPF: u64 = 0x400;
    /// Invalid guest state (`VMRUN` refused it).
    pub const INVALID: u64 = u64::MAX;
}

/// Intercept vector 3: INTR, NMI, SMI, INIT, CPUID, INVD, HLT, INVLPGA,
/// IOIO_PROT, MSR_PROT, task switch, FERR_FREEZE, shutdown.
const MISC1: u32 = 1
    | (1 << 1)
    | (1 << 2)
    | (1 << 3)
    | (1 << 18)
    | (1 << 22)
    | (1 << 24)
    | (1 << 26)
    | (1 << 27)
    | (1 << 28)
    | (1 << 29)
    | (1 << 30)
    | (1 << 31);
/// Intercept vector 4: VMRUN, VMMCALL, VMLOAD, VMSAVE, STGI, CLGI, SKINIT,
/// ICEBP, WBINVD, MONITOR, MWAIT, MWAIT_CONDITIONAL, XSETBV.
const MISC2: u32 = 0x3FFF & !(1 << 7);

/// CR intercepts (reads bits 0..15, writes 16..31): writes of CR0, CR3,
/// CR4 and CR8.
const CR_WRITES: u32 = (1 << 16) | (1 << 19) | (1 << 20) | (1 << 24);
/// DR intercepts: every read and write.
const DR_ALL: u32 = u32::MAX;

/// What the CPU offers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SvmCaps {
    /// CPUID says SVM.
    pub svm: bool,
    /// `VM_CR.SVMDIS`: firmware disabled it.
    pub disabled: bool,
    /// SVM revision.
    pub revision: u8,
    /// Number of ASIDs.
    pub asids: u32,
    /// Nested paging.
    pub npt: bool,
    /// Next-RIP saving.
    pub nrips: bool,
    /// Decode assists.
    pub decode_assists: bool,
}

impl SvmCaps {
    /// Whether guests can run (SVM, not disabled, nested paging, an ASID).
    pub fn usable(&self) -> bool {
        self.svm && !self.disabled && self.npt && self.asids > 1
    }
}

/// Read the CPU's SVM capabilities (`VM_CR` only when CPUID reports SVM).
pub fn detect() -> SvmCaps {
    let ext = crate::cpu::cpuid(0x8000_0000, 0).eax;
    if ext < 0x8000_000A || crate::cpu::cpuid(0x8000_0001, 0).ecx & (1 << 2) == 0 {
        return SvmCaps::default();
    }
    let f = crate::cpu::cpuid(0x8000_000A, 0);
    // SAFETY: VM_CR exists on every CPU reporting SVM.
    let vm_cr = unsafe { crate::cpu::read_msr(MSR_VM_CR) };
    SvmCaps {
        svm: true,
        disabled: vm_cr & VM_CR_SVMDIS != 0,
        revision: f.eax as u8,
        asids: f.ebx,
        npt: f.edx & 1 != 0,
        nrips: f.edx & (1 << 3) != 0,
        decode_assists: f.edx & (1 << 7) != 0,
    }
}

/// Why SVM is unavailable or a run failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SvmError {
    /// No usable SVM (absent, disabled, no nested paging).
    Unsupported,
    /// Out of frames.
    NoMemory,
    /// SVM is not enabled on this CPU (`enable_all` not run, or a new CPU).
    NotEnabled,
    /// Guest physical address unaligned, too high or already mapped.
    BadGpa,
    /// Page index outside the region.
    BadPage,
}

struct Global {
    /// Per CPU index: the host save area (`VM_HSAVE_PA`) and the `VMSAVE`
    /// host-state page (never freed: hardware may write them).
    host: BTreeMap<usize, (PhysFrame, PhysFrame)>,
    /// IOPM (12 KiB) + MSRPM (8 KiB), all ones: every port and MSR intercepted.
    maps: Option<PhysFrame>,
    caps: SvmCaps,
}

static GLOBAL: SpinLock<Option<Global>> = SpinLock::new(None);

fn alloc(size: PageSize) -> Result<PhysFrame, SvmError> {
    // Claimed frames are zero (`mem::claim`).
    crate::paging::frame_source().and_then(|s| s.allocate_frame(size)).ok_or(SvmError::NoMemory)
}

fn free(frame: PhysFrame) {
    if let Some(s) = crate::paging::frame_source() {
        s.release_frame(frame);
    }
}

fn enable_cpu(hsave_pa: usize) {
    // SAFETY: called only when CPUID reports usable SVM. Setting EFER.SVME
    // changes nothing about paging; VM_HSAVE_PA names an owned 4 KiB frame
    // kept for the life of the kernel (`Global::host`).
    unsafe {
        crate::cpu::write_msr(MSR_VM_HSAVE_PA, hsave_pa as u64);
        crate::cpu::write_msr(crate::cpu::MSR_EFER, crate::cpu::read_efer() | EFER_SVME);
    }
}

/// Enable SVM on every online CPU (BSP only, once, after SMP bring-up):
/// a host save area per CPU, `EFER.SVME`, and the shared permission maps.
pub fn enable_all() -> Result<SvmCaps, SvmError> {
    let caps = detect();
    if !caps.usable() {
        return Err(SvmError::Unsupported);
    }
    let mut g = GLOBAL.lock();
    if let Some(g) = g.as_ref() {
        return Ok(g.caps);
    }
    // 2 MiB block: IOPM at 0 (12 KiB), MSRPM at 12 KiB (8 KiB), contiguous.
    let maps = alloc(PageSize::Size2M)?;
    let ones = [0xFFu8; 4096];
    for page in 0..5u64 {
        maps.write_bytes(page * 4096, &ones);
    }
    let mut host = BTreeMap::new();
    for cpu in crate::smp::cpus().filter(|c| c.online).map(|c| c.index) {
        let hsave = alloc(PageSize::Size4K)?;
        let state = alloc(PageSize::Size4K)?;
        let pa = hsave.start() as usize;
        host.insert(cpu, (hsave, state));
        if crate::smp::run_on(cpu, enable_cpu, pa).is_err() {
            return Err(SvmError::NotEnabled);
        }
    }
    *g = Some(Global { host, maps: Some(maps), caps });
    Ok(caps)
}

/// Whether [`enable_all`] succeeded.
pub fn enabled() -> Option<SvmCaps> {
    GLOBAL.lock().as_ref().map(|g| g.caps)
}

/// Guest page permissions in a nested space (no rwx).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NestedAccess {
    /// r--.
    Read,
    /// rw- (no execute).
    ReadWrite,
    /// r-x.
    ReadExecute,
}

/// Highest guest physical address a nested space maps (exclusive).
pub const GPA_LIMIT: u64 = 1 << 32;
const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const P: u64 = 1;
const RW: u64 = 1 << 1;
const US: u64 = 1 << 2;
const NX: u64 = 1 << 63;

/// Leaf entry flags for `access`.
fn leaf_flags(access: NestedAccess) -> u64 {
    match access {
        NestedAccess::Read => P | US | NX,
        NestedAccess::ReadWrite => P | RW | US | NX,
        NestedAccess::ReadExecute => P | US,
    }
}

/// A guest's physical address space: nested page tables mapping guest
/// physical pages to pages of shared regions it holds handles to.
pub struct NestedSpace {
    levels: u32,
    root: Option<PhysFrame>,
    tables: BTreeMap<u64, PhysFrame>,
    mapped: BTreeMap<u64, (SharedMemory, usize, NestedAccess)>,
}

impl core::fmt::Debug for NestedSpace {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NestedSpace({} levels, {} pages, {} tables)", self.levels, self.mapped.len(), self.tables.len() + 1)
    }
}

impl NestedSpace {
    /// An empty space (the host's paging depth: the CPU walks nested tables
    /// in the host's mode).
    pub fn new() -> Result<Self, SvmError> {
        let levels = if crate::paging::current_mode() == crate::addr::PagingMode::Level5 { 5 } else { 4 };
        Ok(Self { levels, root: Some(alloc(PageSize::Size4K)?), tables: BTreeMap::new(), mapped: BTreeMap::new() })
    }

    fn root_pa(&self) -> u64 {
        self.root.as_ref().map_or(0, PhysFrame::start)
    }

    fn table(&self, pa: u64) -> Option<&PhysFrame> {
        match &self.root {
            Some(r) if r.start() == pa => Some(r),
            _ => self.tables.get(&pa),
        }
    }

    /// Map page `page` of `shm` at guest physical `gpa` with `access`.
    pub fn map(&mut self, gpa: u64, shm: &SharedMemory, page: usize, access: NestedAccess) -> Result<(), SvmError> {
        if !gpa.is_multiple_of(4096) || gpa >= GPA_LIMIT || self.mapped.contains_key(&gpa) {
            return Err(SvmError::BadGpa);
        }
        if page >= shm.pages() {
            return Err(SvmError::BadPage);
        }
        let mut table = self.root_pa();
        for level in (2..=self.levels).rev() {
            let index = (gpa >> (12 + 9 * (level - 1))) & 511;
            let entry = self.table(table).and_then(|t| t.read_u64(index * 8)).unwrap_or(0);
            table = if entry & P != 0 {
                entry & ADDR_MASK
            } else {
                let new = alloc(PageSize::Size4K)?;
                let pa = new.start();
                self.tables.insert(pa, new);
                if let Some(t) = self.table(table) {
                    t.write_u64(index * 8, pa | P | RW | US);
                }
                pa
            };
        }
        let flags = leaf_flags(access);
        if let Some(t) = self.table(table) {
            t.write_u64(((gpa >> 12) & 511) * 8, shm.page_pa(page) | flags);
        }
        self.mapped.insert(gpa, (shm.clone(), page, access));
        Ok(())
    }

    /// Guest pages mapped.
    pub fn pages(&self) -> usize {
        self.mapped.len()
    }

    /// Table frames (root included).
    pub fn tables(&self) -> usize {
        self.tables.len() + usize::from(self.root.is_some())
    }
}

impl Drop for NestedSpace {
    fn drop(&mut self) {
        // No CPU runs a guest in this space (runs borrow it) and every run
        // flushes the guest TLB first: tables and handles can go.
        for (_, t) in core::mem::take(&mut self.tables) {
            free(t);
        }
        if let Some(r) = self.root.take() {
            free(r);
        }
        self.mapped.clear();
    }
}

/// Guest general-purpose registers `VMRUN` does not save in the VMCB, in
/// `RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..R15` order (RAX and RSP live
/// in the VMCB; their slots here are copies).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Gprs(pub [u64; 16]);

/// One `#VMEXIT`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Exit {
    /// Exit code ([`exit`]).
    pub code: u64,
    /// EXITINFO1.
    pub info1: u64,
    /// EXITINFO2.
    pub info2: u64,
    /// Next RIP (0 without NRIPS).
    pub next_rip: u64,
}

/// A virtual CPU: its VMCB (an owned frame no one else can reach).
pub struct Vcpu {
    vmcb: Option<PhysFrame>,
    maps_pa: u64,
}

impl core::fmt::Debug for Vcpu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "svm::Vcpu(rip {:#x})", self.rip())
    }
}

/// A 32-bit flat code segment / data segment / busy TSS, as VMCB attributes.
const CODE32: (u16, u32) = (0xC9B, 0xFFFF_FFFF);
const DATA32: (u16, u32) = (0xC93, 0xFFFF_FFFF);
const TSS32: (u16, u32) = (0x08B, 0x67);

impl Vcpu {
    /// A vCPU in 32-bit protected mode with flat segments, paging off,
    /// interrupts off, at `rip` with stack `rsp` (guest physical).
    pub fn new(rip: u32, rsp: u32) -> Result<Self, SvmError> {
        let maps_pa =
            GLOBAL.lock().as_ref().and_then(|g| g.maps.as_ref().map(PhysFrame::start)).ok_or(SvmError::NotEnabled)?;
        let vmcb = alloc(PageSize::Size4K)?;
        let v = Self { vmcb: Some(vmcb), maps_pa };
        v.w32(vmcb::INTERCEPT_CR, CR_WRITES);
        v.w32(vmcb::INTERCEPT_DR, DR_ALL);
        v.w32(vmcb::INTERCEPT_EXCEPTIONS, u32::MAX);
        v.w32(vmcb::INTERCEPT_MISC1, MISC1);
        v.w32(vmcb::INTERCEPT_MISC2, MISC2);
        v.w64(vmcb::IOPM_BASE_PA, maps_pa);
        v.w64(vmcb::MSRPM_BASE_PA, maps_pa + 3 * 4096);
        v.w32(vmcb::GUEST_ASID, 1);
        v.w64(vmcb::V_INTR, 1 << 24);
        v.w64(vmcb::NP_ENABLE, 1);
        for (seg, (attr, limit)) in [
            (vmcb::CS, CODE32),
            (vmcb::DS, DATA32),
            (vmcb::ES, DATA32),
            (vmcb::SS, DATA32),
            (vmcb::FS, DATA32),
            (vmcb::GS, DATA32),
            (vmcb::TR, TSS32),
        ] {
            v.segment(
                seg,
                if seg == vmcb::CS {
                    8
                } else if seg == vmcb::TR {
                    0x18
                } else {
                    0x10
                },
                attr,
                limit,
            );
        }
        v.segment(vmcb::LDTR, 0, 0x82, 0);
        v.w64(vmcb::CR0, 0x31); // PE | ET | NE, paging off
        v.w64(vmcb::EFER, EFER_SVME);
        v.w64(vmcb::DR6, 0xFFFF_0FF0);
        v.w64(vmcb::DR7, 0x400);
        v.w64(vmcb::RFLAGS, 2);
        v.w64(vmcb::G_PAT, 0x0007_0406_0007_0406);
        v.w64(vmcb::RIP, u64::from(rip));
        v.w64(vmcb::RSP, u64::from(rsp));
        Ok(v)
    }

    fn frame(&self) -> &PhysFrame {
        self.vmcb.as_ref().expect("live vmcb")
    }

    fn w64(&self, off: u64, v: u64) {
        self.frame().write_u64(off, v);
    }

    fn w32(&self, off: u64, v: u32) {
        self.frame().write_u32(off, v);
    }

    fn r64(&self, off: u64) -> u64 {
        self.vmcb.as_ref().and_then(|f| f.read_u64(off)).unwrap_or(0)
    }

    fn segment(&self, off: u64, sel: u16, attr: u16, limit: u32) {
        self.w64(off, u64::from(sel) | (u64::from(attr) << 16) | (u64::from(limit) << 32));
        self.w64(off + 8, 0);
    }

    /// Guest RIP.
    pub fn rip(&self) -> u64 {
        self.r64(vmcb::RIP)
    }

    /// Set the guest RIP (32-bit guest).
    pub fn set_rip(&mut self, rip: u32) {
        self.w64(vmcb::RIP, u64::from(rip));
    }

    /// Guest RFLAGS.
    pub fn rflags(&self) -> u64 {
        self.r64(vmcb::RFLAGS)
    }

    /// Set guest RFLAGS (reserved bit 1 forced; only the arithmetic flags,
    /// DF and IF are taken).
    pub fn set_rflags(&mut self, f: u64) {
        self.w64(vmcb::RFLAGS, (f & 0x0ED5) | 2);
    }

    /// Run the guest in `space` until the next `#VMEXIT`. `regs` holds the
    /// guest's general registers (RAX and RSP are moved through the VMCB).
    pub fn run(&mut self, space: &NestedSpace, regs: &mut Gprs) -> Result<Exit, SvmError> {
        self.w64(vmcb::N_CR3, space.root_pa());
        self.w64(vmcb::RAX, regs.0[0]);
        self.w64(vmcb::RSP, regs.0[4] & 0xFFFF_FFFF);
        // Flush all guest translations: a dropped space's pages are never
        // reachable through a stale entry.
        self.frame().write_u32(vmcb::TLB_CONTROL, 1);
        self.w32(vmcb::CLEAN_BITS, 0);
        self.w64(vmcb::EVENTINJ, 0);
        // Re-assert everything safe code must not change (it cannot, but
        // the run must not depend on that).
        self.w32(vmcb::INTERCEPT_CR, CR_WRITES);
        self.w32(vmcb::INTERCEPT_DR, DR_ALL);
        self.w32(vmcb::INTERCEPT_EXCEPTIONS, u32::MAX);
        self.w32(vmcb::INTERCEPT_MISC1, MISC1);
        self.w32(vmcb::INTERCEPT_MISC2, MISC2);
        self.w64(vmcb::IOPM_BASE_PA, self.maps_pa);
        self.w64(vmcb::MSRPM_BASE_PA, self.maps_pa + 3 * 4096);
        self.w64(vmcb::NP_ENABLE, 1);
        self.w64(vmcb::EFER, self.r64(vmcb::EFER) | EFER_SVME);
        let pa = self.frame().start();
        let was = crate::cpu::interrupts_enabled();
        crate::cpu::disable_interrupts();
        // Interrupts are off: this thread stays on this CPU until the run ends.
        let host = GLOBAL.lock().as_ref().and_then(|g| g.host.get(&crate::smp::cpu_index()).map(|h| h.1.start()));
        let host = match host {
            Some(h) if crate::cpu::read_efer() & EFER_SVME != 0 => h,
            _ => {
                if was {
                    crate::cpu::enable_interrupts();
                }
                return Err(SvmError::NotEnabled);
            }
        };
        // SAFETY: the VMCB is an owned frame set up above with every
        // intercept that keeps the guest away from host state (see the
        // module docs), nested paging on and the nested root a live space
        // borrowed for this call; SVM is enabled on this CPU (checked, with
        // its host save area) and `host` is this CPU's own host-state page;
        // `regs` is a valid 16-word buffer. The stub saves and restores every
        // callee-saved register and the VMSAVE/VMLOAD state, keeps GIF clear
        // from before the guest state is loaded until the host's is back,
        // and returns with interrupts disabled.
        unsafe { svm_vmrun(pa, &raw mut regs.0, host) };
        if was {
            crate::cpu::enable_interrupts();
        }
        regs.0[0] = self.r64(vmcb::RAX);
        regs.0[4] = self.r64(vmcb::RSP);
        Ok(Exit {
            code: self.r64(vmcb::EXITCODE),
            info1: self.r64(vmcb::EXITINFO1),
            info2: self.r64(vmcb::EXITINFO2),
            next_rip: self.r64(vmcb::NEXT_RIP),
        })
    }
}

impl Drop for Vcpu {
    fn drop(&mut self) {
        if let Some(f) = self.vmcb.take() {
            free(f);
        }
    }
}

/// `VMRUN` with the guest's GPRs. `rdi` = VMCB physical address, `rsi` =
/// 16-word register array (see [`Gprs`]), `rdx` = this CPU's host-state page.
///
/// # Safety
/// SVM must be enabled on this CPU with a host save area; the VMCB must be
/// valid and keep the guest away from host state; `host` must be an owned
/// page no one else uses on this CPU; interrupts disabled.
#[unsafe(naked)]
unsafe extern "sysv64" fn svm_vmrun(_vmcb_pa: u64, _regs: *mut [u64; 16], _host: u64) {
    naked_asm!(
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "push rdx",
        "push rsi",
        // GIF clear from here until the host's segment state is back.
        "clgi",
        "mov rax, rdx",
        "vmsave rax",
        "mov rax, rdi",
        "vmload rax",
        "mov rcx, [rsi + 8]",
        "mov rdx, [rsi + 16]",
        "mov rbx, [rsi + 24]",
        "mov rbp, [rsi + 40]",
        "mov rdi, [rsi + 56]",
        "mov r8, [rsi + 64]",
        "mov r9, [rsi + 72]",
        "mov r10, [rsi + 80]",
        "mov r11, [rsi + 88]",
        "mov r12, [rsi + 96]",
        "mov r13, [rsi + 104]",
        "mov r14, [rsi + 112]",
        "mov r15, [rsi + 120]",
        "mov rsi, [rsi + 48]",
        "sti",
        "vmrun rax",
        "cli",
        // Host RAX (= VMCB) and RSP are back; the guest's other GPRs are live.
        "push rax",
        "mov rax, [rsp + 8]",
        "mov [rax + 8], rcx",
        "mov [rax + 16], rdx",
        "mov [rax + 24], rbx",
        "mov [rax + 40], rbp",
        "mov [rax + 48], rsi",
        "mov [rax + 56], rdi",
        "mov [rax + 64], r8",
        "mov [rax + 72], r9",
        "mov [rax + 80], r10",
        "mov [rax + 88], r11",
        "mov [rax + 96], r12",
        "mov [rax + 104], r13",
        "mov [rax + 112], r14",
        "mov [rax + 120], r15",
        "pop rax",
        "vmsave rax",
        "mov rax, [rsp + 8]",
        "vmload rax",
        "stgi",
        "pop rsi",
        "pop rdx",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "ret",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmcb_layout_matches_the_apm() {
        // Control area.
        assert_eq!((vmcb::INTERCEPT_EXCEPTIONS, vmcb::INTERCEPT_MISC1, vmcb::INTERCEPT_MISC2), (0x8, 0xC, 0x10));
        assert_eq!(
            (vmcb::IOPM_BASE_PA, vmcb::MSRPM_BASE_PA, vmcb::GUEST_ASID, vmcb::TLB_CONTROL),
            (0x40, 0x48, 0x58, 0x5C)
        );
        assert_eq!(
            (vmcb::EXITCODE, vmcb::EXITINFO1, vmcb::EXITINFO2, vmcb::NP_ENABLE, vmcb::N_CR3),
            (0x70, 0x78, 0x80, 0x90, 0xB0)
        );
        assert_eq!(vmcb::NEXT_RIP, 0xC8);
        // Save area: segments 16 bytes apart from 0x400, then the registers.
        let segs =
            [vmcb::ES, vmcb::CS, vmcb::SS, vmcb::DS, vmcb::FS, vmcb::GS, vmcb::GDTR, vmcb::LDTR, vmcb::IDTR, vmcb::TR];
        for (i, s) in segs.iter().enumerate() {
            assert_eq!(*s, 0x400 + 16 * i as u64);
        }
        assert_eq!(
            (vmcb::EFER, vmcb::CR4, vmcb::CR3, vmcb::CR0, vmcb::RFLAGS, vmcb::RIP),
            (0x4D0, 0x548, 0x550, 0x558, 0x570, 0x578)
        );
        assert_eq!((vmcb::RSP, vmcb::RAX, vmcb::CR2, vmcb::G_PAT), (0x5D8, 0x5F8, 0x640, 0x668));
        // Every field lies inside the page, 8-byte aligned except CPL.
        for f in [vmcb::RAX, vmcb::RIP, vmcb::N_CR3, vmcb::G_PAT] {
            assert!(f % 8 == 0 && f + 8 <= vmcb::SIZE);
        }
    }

    #[test]
    fn intercepts_keep_the_guest_out_of_host_state() {
        // VMRUN must be intercepted (or VMRUN fails); so are VMMCALL, the
        // other SVM instructions, I/O, MSRs, interrupts, HLT, CPUID, shutdown.
        assert_eq!(MISC2 & 0x7F, 0x7F);
        for bit in [0, 1, 2, 3, 18, 24, 27, 28, 31] {
            assert_ne!(MISC1 & (1 << bit), 0, "misc1 bit {bit}");
        }
        // Segment attributes: 32-bit flat code is present, DPL 0, exec/read,
        // D and G set; data is read/write.
        assert_eq!(CR_WRITES & 0xFFFF, 0, "CR reads stay direct");
        for cr in [0, 3, 4, 8] {
            assert_ne!(CR_WRITES & (1 << (16 + cr)), 0, "cr{cr} write");
        }
        assert_eq!(DR_ALL, u32::MAX);
        assert_eq!(vmcb::INTERCEPT_DR, 4);
        assert_eq!(CODE32.0 & 0xFF, 0x9B);
        assert_eq!(CODE32.0 >> 8, 0xC);
        assert_eq!(DATA32.0 & 0xFF, 0x93);
    }

    #[test]
    fn nested_entries_are_never_rwx() {
        for a in [NestedAccess::Read, NestedAccess::ReadWrite, NestedAccess::ReadExecute] {
            let e = leaf_flags(a);
            assert!(e & RW == 0 || e & NX != 0, "{a:?} is writable and executable");
            assert_ne!(e & US, 0, "nested walks are user accesses");
        }
    }
}
