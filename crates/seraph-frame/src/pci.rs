//! PCI Express configuration space (ECAM) and the validated writes safe code
//! may perform on it.
//!
//! The frame finds the ECAM windows in its own copy of the MCFG and maps them
//! through [`MmioRegion`] (so they can never alias RAM). Safe code may *read*
//! any configuration register, but can only *change* a device through the
//! narrow operations below, each of which keeps a frame invariant:
//!
//! * **Bus mastering** (`set_bus_master`) is the switch that lets a device
//!   issue DMA. [`init`] clears it on every endpoint, and it can only be
//!   turned back on when an enforcing IOMMU stands between the device and RAM
//!   ([`crate::iommu::guards`]); then the device can reach only pages its
//!   IOMMU domain holds as owned [`PhysFrame`](crate::mem::PhysFrame)s.
//! * **MSI / MSI-X** messages are composed by the frame: they always target an
//!   online CPU with an *allocated* dynamic vector, so a device can never be
//!   told to raise an exception vector (which would desynchronise the trap
//!   stack layout) or a frame-owned vector.
//! * **BARs** are sized by the frame and mapped as claimed [`MmioRegion`]s;
//!   the MSI-X table and PBA are holes in them. I/O-port BARs are refused.
//!
//!   Behind an AMD-Vi unit that remaps interrupts, the message is a remapped
//!   one (address `0xFEE00000`, data = the device's remapping-table index)
//!   and the frame writes the table entry first
//!   ([`crate::iommu`]); disabling MSI or masking an MSI-X entry invalidates
//!   it again.
//!
//! With interrupt remapping (AMD-Vi), a bus master cannot forge an MSI: a
//! write into the MSI window is an interrupt request checked against its own
//! remapping table, and every device without one is aborted. Without it
//! (VT-d, or a unit firmware gives no I/O APIC), a device that *is* allowed
//! to master can still forge an MSI write on its own; drivers are trusted not
//! to program such DMA targets (and IOVA ranges never include the MSI
//! window).

use alloc::vec::Vec;
use core::fmt;

use crate::iommu::IrqSource;
use crate::mmio::{MmioError, MmioRegion, Owner};
use crate::sync::SpinLock;

/// Configuration space size of one function (PCIe extended).
pub const CONFIG_SIZE: u16 = 4096;
const CMD_IO: u16 = 1 << 0;
const CMD_MEMORY: u16 = 1 << 1;
const CMD_BUS_MASTER: u16 = 1 << 2;
const CMD_INTX_DISABLE: u16 = 1 << 10;
const STATUS_CAP_LIST: u32 = 1 << (16 + 4);
const CAP_MSI: u8 = 0x05;
const CAP_MSIX: u8 = 0x11;
const MSI_ADDRESS_BASE: u64 = 0xfee0_0000;

/// A PCI function address (segment, bus, device < 32, function < 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PciAddress {
    segment: u16,
    bus: u8,
    device: u8,
    function: u8,
}

impl PciAddress {
    /// `None` if `device >= 32` or `function >= 8`.
    pub const fn new(segment: u16, bus: u8, device: u8, function: u8) -> Option<Self> {
        if device >= 32 || function >= 8 {
            return None;
        }
        Some(Self { segment, bus, device, function })
    }

    /// From a segment and a 16-bit requester ID (`bus << 8 | dev << 3 | fn`).
    pub const fn from_bdf(segment: u16, bdf: u16) -> Self {
        Self { segment, bus: (bdf >> 8) as u8, device: ((bdf >> 3) & 0x1f) as u8, function: (bdf & 7) as u8 }
    }

    /// PCI segment group.
    pub const fn segment(&self) -> u16 {
        self.segment
    }

    /// Bus.
    pub const fn bus(&self) -> u8 {
        self.bus
    }

    /// Device (0..32).
    pub const fn device(&self) -> u8 {
        self.device
    }

    /// Function (0..8).
    pub const fn function(&self) -> u8 {
        self.function
    }

    /// Requester / source ID: `bus << 8 | device << 3 | function`.
    pub const fn bdf(&self) -> u16 {
        ((self.bus as u16) << 8) | ((self.device as u16) << 3) | self.function as u16
    }
}

impl fmt::Display for PciAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04x}:{:02x}:{:02x}.{}", self.segment, self.bus, self.device, self.function)
    }
}

/// PCI failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciError {
    /// No ECAM (no MCFG, or not initialised).
    NoEcam,
    /// Address outside every ECAM window, or no function there.
    NoDevice,
    /// Offset out of range or misaligned.
    BadOffset,
    /// Bus mastering refused: no enforcing IOMMU covers the device.
    NoIommu,
    /// The capability is absent.
    NoCapability,
    /// Vector not allocated (see `irq::alloc_vector`).
    BadVector,
    /// CPU not online, or its APIC ID is not addressable by an MSI.
    BadCpu,
    /// BAR index invalid, unimplemented, unassigned, or an I/O BAR.
    BadBar,
    /// MSI-X entry index out of range.
    BadEntry,
    /// Mapping refused.
    Mmio(MmioError),
    /// The IOMMU refused or failed to program the interrupt remapping entry.
    Remap(crate::iommu::IommuError),
}

struct Window {
    segment: u16,
    bus_start: u8,
    bus_end: u8,
    region: MmioRegion,
}

/// What [`init`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciReport {
    /// ECAM windows mapped.
    pub windows: usize,
    /// Windows refused by the MMIO gatekeeper.
    pub refused: usize,
    /// Functions found.
    pub functions: usize,
    /// Endpoints whose bus mastering the frame switched off.
    pub bus_master_cleared: usize,
}

static ECAM: SpinLock<Vec<Window>> = SpinLock::new(Vec::new());
/// Frame-held views of MSI-X tables (aliases inside BARs).
static MSIX: SpinLock<Vec<(PciAddress, MmioRegion)>> = SpinLock::new(Vec::new());

/// MCFG entries `(base, segment, bus_start, bus_end)` from the frame's own
/// copy of the table.
fn mcfg_windows() -> Vec<(u64, u16, u8, u8)> {
    let Ok(t) = crate::acpi::tables() else { return Vec::new() };
    let Some(mcfg) = t.find(b"MCFG") else { return Vec::new() };
    mcfg.bytes()
        .get(44..)
        .unwrap_or(&[])
        .as_chunks::<16>()
        .0
        .iter()
        .filter_map(|e| {
            let base = u64::from_le_bytes(e[0..8].try_into().ok()?);
            let segment = u16::from_le_bytes([e[8], e[9]]);
            (e[10] <= e[11]).then_some((base, segment, e[10], e[11]))
        })
        .collect()
}

/// Map every ECAM window and switch bus mastering off on all endpoints, so
/// no device can DMA until a driver re-enables it behind an IOMMU.
/// Idempotent: a second call only reports.
pub fn init() -> PciReport {
    let mut report = PciReport::default();
    {
        let mut ecam = ECAM.lock();
        if ecam.is_empty() {
            for (base, segment, bus_start, bus_end) in mcfg_windows() {
                let start = base + (u64::from(bus_start) << 20);
                let len = (u64::from(bus_end - bus_start) + 1) << 20;
                match MmioRegion::claim(start, len, Owner::Ecam) {
                    Ok(region) => ecam.push(Window { segment, bus_start, bus_end, region }),
                    Err(_) => report.refused += 1,
                }
            }
        }
        report.windows = ecam.len();
    }
    for addr in functions() {
        report.functions += 1;
        let class = read32(addr, 8).unwrap_or(0) >> 16;
        let header = (read32(addr, 0xc).unwrap_or(0) >> 16) & 0x7f;
        // Leave bridges (they only forward their children's DMA, which the
        // children's own bit gates) and IOMMU functions (class 08/06) alone.
        if header != 0 || class >> 8 == 0x06 || class == 0x0806 {
            continue;
        }
        let cmd = command(addr).unwrap_or(0);
        if cmd & CMD_BUS_MASTER != 0 {
            write_command(addr, cmd & !CMD_BUS_MASTER);
            report.bus_master_cleared += 1;
        }
    }
    report
}

/// ECAM windows: `(segment, bus_start, bus_end)`.
pub fn segments() -> Vec<(u16, u8, u8)> {
    ECAM.lock().iter().map(|w| (w.segment, w.bus_start, w.bus_end)).collect()
}

/// Every present function (vendor != 0xffff), in address order.
pub fn functions() -> Vec<PciAddress> {
    let mut out = Vec::new();
    for (segment, bus_start, bus_end) in segments() {
        for bus in bus_start..=bus_end {
            for device in 0..32 {
                for function in 0..8 {
                    let Some(addr) = PciAddress::new(segment, bus, device, function) else { continue };
                    let Some(id) = read32(addr, 0) else { continue };
                    if id & 0xffff == 0xffff {
                        if function == 0 {
                            break;
                        }
                        continue;
                    }
                    out.push(addr);
                    let multi = read32(addr, 0xc).is_some_and(|v| v & (1 << 23) != 0);
                    if function == 0 && !multi {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn with_config<R>(addr: PciAddress, offset: u16, f: impl FnOnce(&MmioRegion, u64) -> R) -> Option<R> {
    if offset >= CONFIG_SIZE || !offset.is_multiple_of(4) {
        return None;
    }
    let ecam = ECAM.lock();
    let w = ecam.iter().find(|w| w.segment == addr.segment && (w.bus_start..=w.bus_end).contains(&addr.bus))?;
    let off = (u64::from(addr.bus - w.bus_start) << 20)
        | (u64::from(addr.device) << 15)
        | (u64::from(addr.function) << 12)
        | u64::from(offset);
    Some(f(&w.region, off))
}

/// Read the configuration dword at `offset` (aligned, < 4096). `None` if no
/// ECAM window covers `addr`. Absent functions read as all-ones.
pub fn read32(addr: PciAddress, offset: u16) -> Option<u32> {
    with_config(addr, offset, |r, off| r.read32(off)).flatten()
}

fn write32(addr: PciAddress, offset: u16, value: u32) -> bool {
    with_config(addr, offset, |r, off| r.write32(off, value)).unwrap_or(false)
}

fn present(addr: PciAddress) -> Result<(), PciError> {
    match read32(addr, 0) {
        None => Err(PciError::NoEcam),
        Some(id) if id & 0xffff == 0xffff => Err(PciError::NoDevice),
        Some(_) => Ok(()),
    }
}

/// Command register.
pub fn command(addr: PciAddress) -> Option<u16> {
    read32(addr, 4).map(|v| v as u16)
}

fn write_command(addr: PciAddress, cmd: u16) {
    // Status (upper half) is RW1C: writing zeros there leaves it alone.
    write32(addr, 4, u32::from(cmd));
}

/// Enable or disable memory-space decoding (and always disable I/O decoding:
/// port I/O is not exposed).
pub fn set_memory_decode(addr: PciAddress, on: bool) -> Result<(), PciError> {
    present(addr)?;
    let cmd = command(addr).ok_or(PciError::NoEcam)? & !CMD_IO;
    write_command(addr, if on { cmd | CMD_MEMORY } else { cmd & !CMD_MEMORY });
    Ok(())
}

/// Allow or forbid the device to master the bus (issue DMA and MSIs).
/// Allowing needs an enforcing IOMMU that covers the device.
pub fn set_bus_master(addr: PciAddress, on: bool) -> Result<(), PciError> {
    present(addr)?;
    if on && !crate::iommu::guards(addr) {
        return Err(PciError::NoIommu);
    }
    let cmd = command(addr).ok_or(PciError::NoEcam)?;
    write_command(addr, if on { cmd | CMD_BUS_MASTER } else { cmd & !CMD_BUS_MASTER });
    Ok(())
}

/// PCI Express capability.
const CAP_PCIE: u8 = 0x10;
/// Link Control's offset in the PCI Express capability (the low half of the
/// dword; Link Status, with write-1-to-clear bits, is the high half).
const PCIE_LNKCTL: u16 = 0x10;
/// Link Control: ASPM Control (bit 0 = L0s, bit 1 = L1).
const LNKCTL_ASPM: u32 = 0b11;

/// What [`disable_aspm`] found enabled (bit 0 = L0s, bit 1 = L1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AspmWas {
    /// ORed over every function on the device's link.
    pub link: u8,
    /// The downstream port above the link; `None` if there is none (a
    /// root-complex integrated endpoint) or it has no PCIe capability.
    pub port: Option<u8>,
}

/// Clear ASPM Control in one function's Link Control; what was set.
fn clear_aspm(addr: PciAddress) -> Option<u8> {
    let cap = find_capability(addr, CAP_PCIE)?;
    let v = read32(addr, cap + PCIE_LNKCTL)?;
    let was = (v & LNKCTL_ASPM) as u8;
    if was != 0 {
        // Only Link Control is written; zeros in the Link Status half leave
        // its write-1-to-clear bits alone.
        write32(addr, cap + PCIE_LNKCTL, v & 0xffff & !LNKCTL_ASPM);
    }
    Some(was)
}

/// The bridge whose secondary bus is `addr`'s bus.
fn upstream_port(addr: PciAddress) -> Option<PciAddress> {
    functions().into_iter().find(|&f| {
        f.segment() == addr.segment()
            && f.bus() < addr.bus()
            && read32(f, 0xc).is_some_and(|v| (v >> 16) & 0x7f == 1)
            && read32(f, 0x18).is_some_and(|v| (v >> 8) as u8 == addr.bus())
    })
}

/// Turn Active State Power Management (L0s and L1, so the L1 substates
/// too) off on `addr`'s PCIe link: first on every function of the link's
/// bus, then on the downstream port above it (PCIe's order for disabling
/// L1, as Linux's `pcie_config_aspm_link`). Only the two ASPM Control bits
/// change; nothing is turned on. Mechanism only: the driver binding decides
/// (some NICs drop packets or stall with ASPM, e.g. the RTL8125).
pub fn disable_aspm(addr: PciAddress) -> Result<AspmWas, PciError> {
    present(addr)?;
    find_capability(addr, CAP_PCIE).ok_or(PciError::NoCapability)?;
    let port = upstream_port(addr);
    let mut link = 0;
    let siblings: Vec<PciAddress> = match port {
        Some(_) => functions().into_iter().filter(|f| f.segment() == addr.segment() && f.bus() == addr.bus()).collect(),
        None => alloc::vec![addr],
    };
    for f in siblings {
        link |= clear_aspm(f).unwrap_or(0);
    }
    Ok(AspmWas { link, port: port.and_then(clear_aspm) })
}

/// Every capability in the function's list, as `(id, offset)` in list
/// order (at most 48; a malformed list ends the walk).
pub fn capabilities(addr: PciAddress) -> Vec<(u8, u16)> {
    let mut out = Vec::new();
    let Some(status) = read32(addr, 4) else { return out };
    if status & STATUS_CAP_LIST == 0 {
        return out;
    }
    let mut ptr = (read32(addr, 0x34).unwrap_or(0) & 0xfc) as u16;
    for _ in 0..48 {
        if ptr < 0x40 {
            break;
        }
        let Some(v) = read32(addr, ptr) else { break };
        out.push((v as u8, ptr));
        ptr = ((v >> 8) & 0xfc) as u16;
    }
    out
}

/// Offset of capability `id`, if present.
pub fn find_capability(addr: PciAddress, id: u8) -> Option<u16> {
    if read32(addr, 4)? & STATUS_CAP_LIST == 0 {
        return None;
    }
    let mut ptr = (read32(addr, 0x34)? & 0xfc) as u16;
    for _ in 0..48 {
        if ptr < 0x40 {
            return None;
        }
        let v = read32(addr, ptr)?;
        if v as u8 == id {
            return Some(ptr);
        }
        ptr = ((v >> 8) & 0xfc) as u16;
    }
    None
}

/// The MSI message (address, data) for `vector` on CPU `cpu` from `source`
/// of `addr`, if both are legal targets. When an IOMMU remaps the device's
/// interrupts, its remapping entry is written (and invalidated) here, before
/// the device is told the message.
fn message(addr: PciAddress, source: IrqSource, cpu: usize, vector: u8) -> Result<(u64, u32), PciError> {
    if !crate::irq::is_allocated(vector) {
        return Err(PciError::BadVector);
    }
    let info = crate::smp::cpu_info(cpu).filter(|c| c.online).ok_or(PciError::BadCpu)?;
    if info.apic_id > 0xff {
        return Err(PciError::BadCpu); // 8-bit destinations only (no x2APIC remapping)
    }
    match crate::iommu::remap_irq(addr, source, info.apic_id, vector).map_err(PciError::Remap)? {
        Some(remapped) => Ok(remapped),
        // Physical destination, fixed delivery, edge triggered.
        None => Ok((MSI_ADDRESS_BASE | (u64::from(info.apic_id) << 12), u32::from(vector))),
    }
}

/// Route the device's (single) MSI to `vector` on CPU `cpu`, and disable
/// INTx. The vector must be allocated and the CPU online.
pub fn enable_msi(addr: PciAddress, cpu: usize, vector: u8) -> Result<(), PciError> {
    present(addr)?;
    let cap = find_capability(addr, CAP_MSI).ok_or(PciError::NoCapability)?;
    let (address, data) = message(addr, IrqSource::Msi, cpu, vector)?;
    let head = read32(addr, cap).ok_or(PciError::NoEcam)?;
    let control = (head >> 16) as u16;
    let is64 = control & (1 << 7) != 0;
    // Disable, program, enable with exactly one vector (MME = 0).
    let disabled = u32::from(control & !(1 | (7 << 4))) << 16;
    write32(addr, cap, disabled | (head & 0xffff));
    write32(addr, cap + 4, address as u32);
    let data_off = if is64 {
        write32(addr, cap + 8, (address >> 32) as u32);
        cap + 12
    } else {
        cap + 8
    };
    write32(addr, data_off, data);
    if control & (1 << 8) != 0 {
        write32(addr, data_off + 4, 0); // per-vector mask: unmask vector 0
    }
    let cmd = command(addr).ok_or(PciError::NoEcam)?;
    write_command(addr, cmd | CMD_INTX_DISABLE);
    write32(addr, cap, disabled | (1 << 16) | (head & 0xffff));
    Ok(())
}

/// Turn MSI off (and, with interrupt remapping, invalidate its entry).
pub fn disable_msi(addr: PciAddress) -> Result<(), PciError> {
    present(addr)?;
    let cap = find_capability(addr, CAP_MSI).ok_or(PciError::NoCapability)?;
    let head = read32(addr, cap).ok_or(PciError::NoEcam)?;
    write32(addr, cap, head & !(1 << 16));
    crate::iommu::unmap_irq(addr, IrqSource::Msi).map_err(PciError::Remap)
}

/// Sizing result for one BAR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarInfo {
    /// Physical base (as assigned by firmware).
    pub base: u64,
    /// Size in bytes.
    pub size: u64,
    /// 64-bit BAR (occupies `index` and `index + 1`).
    pub is64: bool,
    /// Prefetchable.
    pub prefetchable: bool,
}

/// Size memory BAR `index` (0..6). Memory decoding is switched off while the
/// all-ones pattern is in place and restored afterwards.
pub fn bar_info(addr: PciAddress, index: u8) -> Result<BarInfo, PciError> {
    present(addr)?;
    let header = (read32(addr, 0xc).ok_or(PciError::NoEcam)? >> 16) & 0x7f;
    let max = if header == 0 {
        6
    } else if header == 1 {
        2
    } else {
        0
    };
    if index >= max {
        return Err(PciError::BadBar);
    }
    let off = 0x10 + 4 * u16::from(index);
    let lo = read32(addr, off).ok_or(PciError::NoEcam)?;
    if lo & 1 != 0 {
        return Err(PciError::BadBar); // I/O BAR
    }
    let is64 = (lo >> 1) & 3 == 2;
    if is64 && index + 1 >= max {
        return Err(PciError::BadBar);
    }
    let hi = if is64 { read32(addr, off + 4).ok_or(PciError::NoEcam)? } else { 0 };
    let cmd = command(addr).ok_or(PciError::NoEcam)?;
    write_command(addr, cmd & !(CMD_MEMORY | CMD_IO));
    write32(addr, off, u32::MAX);
    let size_lo = read32(addr, off).unwrap_or(0);
    write32(addr, off, lo);
    let size_hi = if is64 {
        write32(addr, off + 4, u32::MAX);
        let v = read32(addr, off + 4).unwrap_or(0);
        write32(addr, off + 4, hi);
        v
    } else {
        u32::MAX
    };
    write_command(addr, cmd);
    let mask = (u64::from(size_hi) << 32) | u64::from(size_lo & !0xf);
    let size = (!mask).wrapping_add(1);
    let size = if is64 { size } else { size & 0xffff_ffff };
    let base = (u64::from(hi) << 32) | u64::from(lo & !0xf);
    if size == 0 || !size.is_power_of_two() || base == 0 || !base.is_multiple_of(size) {
        return Err(PciError::BadBar);
    }
    Ok(BarInfo { base, size, is64, prefetchable: lo & 8 != 0 })
}

/// MSI-X geometry: (table BIR, table offset, entries, PBA BIR, PBA offset).
fn msix_layout(addr: PciAddress) -> Option<(u16, u8, u64, u16, u8, u64)> {
    let cap = find_capability(addr, CAP_MSIX)?;
    let entries = ((read32(addr, cap)? >> 16) & 0x7ff) as u16 + 1;
    let table = read32(addr, cap + 4)?;
    let pba = read32(addr, cap + 8)?;
    Some((cap, (table & 7) as u8, u64::from(table & !7), entries, (pba & 7) as u8, u64::from(pba & !7)))
}

/// Number of MSI-X vectors the function has.
pub fn msix_entries(addr: PciAddress) -> Option<u16> {
    msix_layout(addr).map(|l| l.3)
}

/// Claim and map memory BAR `index` for a driver. The MSI-X table and PBA,
/// if they live in this BAR, are holes (only the frame programs them).
/// Memory decoding is enabled; bus mastering is not touched.
pub fn map_bar(addr: PciAddress, index: u8) -> Result<MmioRegion, PciError> {
    let bar = bar_info(addr, index)?;
    let mut region = MmioRegion::claim(bar.base, bar.size, Owner::Bar).map_err(PciError::Mmio)?;
    if let Some((_, tbir, toff, n, pbir, poff)) = msix_layout(addr) {
        if tbir == index {
            region = region.with_hole(toff, u64::from(n) * 16);
        }
        if pbir == index {
            region = region.with_hole(poff, u64::from(n).div_ceil(64) * 8);
        }
    }
    set_memory_decode(addr, true)?;
    Ok(region)
}

/// Route MSI-X `entry` to `vector` on CPU `cpu`, enable MSI-X (and disable
/// INTx). Other entries keep their state (masked after reset).
pub fn enable_msix(addr: PciAddress, entry: u16, cpu: usize, vector: u8) -> Result<(), PciError> {
    present(addr)?;
    let (cap, bir, toff, n, _, _) = msix_layout(addr).ok_or(PciError::NoCapability)?;
    if entry >= n {
        return Err(PciError::BadEntry);
    }
    let (address, data) = message(addr, IrqSource::Msix(entry), cpu, vector)?;
    let mut tables = MSIX.lock();
    if !tables.iter().any(|(a, _)| *a == addr) {
        let bar = bar_info(addr, bir)?;
        let len = u64::from(n) * 16;
        if toff.checked_add(len).is_none_or(|end| end > bar.size) {
            return Err(PciError::BadBar);
        }
        let view = MmioRegion::alias(bar.base + toff, len).map_err(PciError::Mmio)?;
        tables.push((addr, view));
    }
    let table = &tables.iter().find(|(a, _)| *a == addr).ok_or(PciError::NoCapability)?.1;
    set_memory_decode(addr, true)?;
    let head = read32(addr, cap).ok_or(PciError::NoEcam)?;
    // Enable + function mask while the entry is rewritten.
    write32(addr, cap, head | (1 << 31) | (1 << 30));
    let e = u64::from(entry) * 16;
    table.write32(e + 12, 1);
    table.write32(e, address as u32);
    table.write32(e + 4, (address >> 32) as u32);
    table.write32(e + 8, data);
    table.write32(e + 12, 0);
    let cmd = command(addr).ok_or(PciError::NoEcam)?;
    write_command(addr, cmd | CMD_INTX_DISABLE);
    write32(addr, cap, (head | (1 << 31)) & !(1 << 30));
    Ok(())
}

/// Mask MSI-X `entry` (and, with interrupt remapping, invalidate its entry).
pub fn mask_msix(addr: PciAddress, entry: u16) -> Result<(), PciError> {
    {
        let tables = MSIX.lock();
        let table = &tables.iter().find(|(a, _)| *a == addr).ok_or(PciError::NoCapability)?.1;
        if u64::from(entry) * 16 >= table.len() {
            return Err(PciError::BadEntry);
        }
        table.write32(u64::from(entry) * 16 + 12, 1);
    }
    crate::iommu::unmap_irq(addr, IrqSource::Msix(entry)).map_err(PciError::Remap)
}
