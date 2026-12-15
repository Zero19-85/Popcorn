//! IOMMU DMA firewall engine (Intel VT-d and AMD-Vi).
//!
//! The frame finds the remapping units in its *own* copies of the DMAR/IVRS
//! tables, claims their registers through [`MmioRegion`](crate::mmio) and
//! switches each one to **default deny**:
//!
//! * VT-d: an empty root table with translation enabled, so every request
//!   fails at the root entry and is logged as a fault record;
//! * AMD-Vi: a device table whose 65 536 entries all point at an empty I/O
//!   page table (V=1, TV=1), so every request faults into the event log.
//!
//! A [`Domain`] is the only way to open a hole: it holds the I/O page tables
//! and every mapped page as an owned [`PhysFrame`], so a device attached to
//! it can reach exactly those pages and nothing a Rust object lives in.
//! Unmapping invalidates the IOTLB *before* the page is handed back, and
//! dropping a domain detaches its devices first. Once enabled, translation is
//! never switched off again, and bus mastering is only allowed for devices an
//! enforcing unit covers ([`guards`], used by `pci::set_bus_master`).
//!
//! A page of a [`SharedMemory`] region (zero-copy buffers that are also
//! mapped into user space, e.g. GPU scanout buffers) can be mapped too: the
//! domain then keeps a *handle* to the region, so its frames cannot be
//! released while a device can still reach them; the handle is dropped only
//! after the unmap's IOTLB invalidation completed.
//!
//! **Interrupt remapping (AMD-Vi).** When the IVRS lists an I/O APIC for a
//! unit (Linux's condition), every device's interrupts are target-aborted by
//! default, and an MSI / MSI-X message is valid only through an entry the
//! frame wrote into that device's own remapping table ([`remap_irq`], called
//! by `pci::enable_msi` / `enable_msix`): a device cannot raise another
//! vector, CPU or delivery mode (NMI, INIT, ExtINT) by writing into the MSI
//! window. Legacy 32-bit entries, xAPIC destinations (APIC IDs up to 255).
//! VT-d interrupt remapping is not enabled: MSIs pass through untranslated.

mod amdvi;
mod vtd;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::addr::PageSize;
use crate::mem::PhysFrame;
use crate::mmio::MmioError;
use crate::pci::PciAddress;
use crate::shm::SharedMemory;
use crate::sync::SpinLock;

/// I/O virtual addresses are below `1 << IOVA_BITS` (3-level tables).
pub const IOVA_BITS: u32 = 39;
/// Never mappable: the MSI doorbell range (interrupt requests on VT-d/AMD-Vi).
pub const IOVA_RESERVED: (u64, u64) = (0xfee0_0000, 0xff00_0000);
const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

/// Remapping hardware family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Intel VT-d (ACPI DMAR).
    IntelVtd,
    /// AMD-Vi (ACPI IVRS).
    AmdVi,
}

/// IOMMU failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IommuError {
    /// No DMAR/IVRS remapping unit.
    NotPresent,
    /// Register window refused.
    Mmio(MmioError),
    /// Hardware lacks a feature the engine needs.
    Unsupported(&'static str),
    /// Hardware did not complete a command.
    Timeout,
    /// No frame source / out of memory.
    OutOfFrames,
    /// No enforcing unit (call [`enable`] first).
    NotEnforcing,
    /// No enforcing unit covers the device.
    NotCovered,
    /// Device is already attached to a domain.
    AlreadyAttached,
    /// Device is not attached to this domain.
    NotAttached,
    /// Domain IDs exhausted.
    NoDomainIds,
    /// IOVA misaligned, too high or in the reserved MSI range.
    BadIova,
    /// Only 4 KiB frames can be mapped.
    BadFrame,
    /// Something is already mapped there.
    AlreadyMapped,
    /// Nothing is mapped there.
    NotMapped,
    /// The mapping is of the other kind (owned frame vs shared page).
    WrongKind,
    /// The device's DMA alias (IVRS) is another attached device's ID, or
    /// another attached device's alias is this device: requests with one
    /// ID cannot be told apart, so they cannot be in different domains.
    AliasInUse,
    /// The interrupt source has no entry in a remapping table (MSI-X
    /// entries beyond the table's 511th).
    BadIrqIndex,
    /// The unit refused a queued invalidation descriptor or reported an
    /// invalidation error (VT-d IQE / ICE / ITE).
    InvalidationFailed,
}

/// One remapping unit as the frame sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnitInfo {
    /// Family.
    pub kind: Kind,
    /// Register base.
    pub base: u64,
    /// PCI segment it serves.
    pub segment: u16,
    /// Serves every device of the segment (VT-d INCLUDE_PCI_ALL; AMD-Vi
    /// device tables always cover all 65 536 IDs).
    pub covers_all: bool,
    /// Version register.
    pub version: u32,
    /// Capability register (VT-d CAP / AMD-Vi EFR).
    pub cap: u64,
    /// VT-d ECAP (0 on AMD-Vi).
    pub ecap: u64,
    /// Default-deny translation is active.
    pub enforcing: bool,
    /// Interrupts are remapped (AMD-Vi: every other device's aborted).
    pub interrupt_remap: bool,
    /// VT-d invalidation goes through the invalidation queue (QI); false on
    /// AMD-Vi (its command buffer) and on a VT-d unit without QI.
    pub queued_invalidation: bool,
    /// Why enabling failed, if it did.
    pub error: Option<IommuError>,
}

/// One blocked or failed DMA request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    /// Unit index (see [`units`]).
    pub unit: usize,
    /// Segment.
    pub segment: u16,
    /// Requester ID (`bus << 8 | dev << 3 | fn`).
    pub source: u16,
    /// Faulting (I/O virtual) address, page granular on VT-d.
    pub address: u64,
    /// Write request.
    pub write: bool,
    /// VT-d fault reason / AMD-Vi event code.
    pub reason: u8,
}

enum Engine {
    Vtd(vtd::Unit),
    Amd(amdvi::Unit),
}

struct Slot {
    info: UnitInfo,
    /// VT-d explicit device scopes (single-hop endpoints), as BDFs.
    scopes: Vec<u16>,
    /// AMD-Vi: IVRS DMA aliases (requests of these devices carry `to`).
    aliases: Vec<Alias>,
    /// AMD-Vi: I/O APICs the IVRS lists for the unit (special entries).
    ioapics: usize,
    engine: Option<Engine>,
}

/// An IVHD alias entry: requests from devices `start..=end` reach the IOMMU
/// with requester ID `to` (a PCIe-to-PCI bridge, or firmware's say-so).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Alias {
    start: u16,
    end: u16,
    to: u16,
}

struct State {
    units: Vec<Slot>,
    attached: Vec<(PciAddress, u16)>,
    free_ids: Vec<u16>,
    next_id: u16,
    max_id: u16,
    /// Translation levels of every domain (3 = 39-bit, 4 = 48-bit).
    levels: u32,
    /// Page-table writes must be flushed from the CPU caches (VT-d ECAP.C=0).
    flush: bool,
    faults: u64,
}

static STATE: SpinLock<State> = SpinLock::new(State {
    units: Vec::new(),
    attached: Vec::new(),
    free_ids: Vec::new(),
    next_id: 1,
    max_id: 0,
    levels: 3,
    flush: false,
    faults: 0,
});

fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn le64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

fn unit(kind: Kind, base: u64, segment: u16, covers_all: bool) -> UnitInfo {
    UnitInfo {
        kind,
        base,
        segment,
        covers_all,
        version: 0,
        cap: 0,
        ecap: 0,
        enforcing: false,
        interrupt_remap: false,
        queued_invalidation: false,
        error: None,
    }
}

/// DRHD units from the DMAR copy: (info, single-hop scope BDFs).
fn discover_vtd(b: &[u8]) -> Vec<Slot> {
    let mut out = Vec::new();
    let mut off = 48;
    while let (Some(typ), Some(len)) = (le16(b, off), le16(b, off + 2)) {
        let len = usize::from(len);
        if len < 4 || off + len > b.len() {
            break;
        }
        if typ == 0 && len >= 16 {
            let (Some(segment), Some(base)) = (le16(b, off + 6), le64(b, off + 8)) else { break };
            let mut scopes = Vec::new();
            let mut s = off + 16;
            while s + 6 <= off + len {
                let (kind, slen, bus) = (b[s], usize::from(b[s + 1]), b[s + 4]);
                if slen < 6 || s + slen > off + len {
                    break;
                }
                if matches!(kind, 1 | 2) && slen == 8 {
                    let (dev, func) = (b[s + 6], b[s + 7]);
                    scopes.push((u16::from(bus) << 8) | (u16::from(dev & 0x1f) << 3) | u16::from(func & 7));
                }
                s += slen;
            }
            out.push(Slot {
                info: unit(Kind::IntelVtd, base, segment, b[off + 4] & 1 != 0),
                scopes,
                aliases: Vec::new(),
                ioapics: 0,
                engine: None,
            });
        }
        off += len;
    }
    out
}

/// IVHD units from the IVRS copy (one per register base).
fn discover_amd(b: &[u8]) -> Vec<Slot> {
    let mut out: Vec<Slot> = Vec::new();
    let mut off = 48;
    while let (Some(&typ), Some(len)) = (b.get(off), le16(b, off + 2)) {
        let len = usize::from(len);
        if len < 4 || off + len > b.len() {
            break;
        }
        if matches!(typ, 0x10 | 0x11 | 0x40) && len >= 24 {
            let (Some(base), Some(segment)) = (le64(b, off + 8), le16(b, off + 16)) else { break };
            let i = match out.iter().position(|s| s.info.base == base) {
                Some(i) => i,
                None => {
                    out.push(Slot {
                        info: unit(Kind::AmdVi, base, segment, true),
                        scopes: Vec::new(),
                        aliases: Vec::new(),
                        ioapics: 0,
                        engine: None,
                    });
                    out.len() - 1
                }
            };
            // Device entries follow the 24-byte (type 0x10) or 40-byte
            // header. Several IVHD types describe one unit: merge.
            let head = if typ == 0x10 { 24 } else { 40 };
            if len > head {
                let (aliases, ioapics) = ivhd_entries(&b[off + head..off + len]);
                for a in aliases {
                    if !out[i].aliases.contains(&a) {
                        out[i].aliases.push(a);
                    }
                }
                // The unit's IVHD types repeat the same entries: keep the most.
                out[i].ioapics = out[i].ioapics.max(ioapics);
            }
        }
        off += len;
    }
    out
}

/// The alias entries and the number of I/O APIC special entries (type 0x48,
/// variety 1) of one IVHD block's device entries (the walk of
/// `seraph_hal::acpi`'s IVRS parser: 4- and 8-byte entries, the variable
/// ACPI-HID entry; a reserved variable-length entry or a truncated one ends
/// it).
fn ivhd_entries(mut e: &[u8]) -> (Vec<Alias>, usize) {
    let mut out = Vec::new();
    let mut ioapics = 0;
    // Range start: (first device, alias for alias ranges).
    let mut start: Option<(u16, Option<u16>)> = None;
    while let Some(&kind) = e.first() {
        let len = match kind {
            0..=63 => 4,
            64..=127 => 8,
            0xf0 => 22 + usize::from(*e.get(21).unwrap_or(&0)),
            _ => break,
        };
        if e.len() < len {
            break;
        }
        let id = le16(e, 1).unwrap_or(0);
        match kind {
            0x42 => {
                let to = le16(e, 5).unwrap_or(id);
                out.push(Alias { start: id, end: id, to });
            }
            3 | 0x47 => start = Some((id, None)),
            0x43 => start = Some((id, le16(e, 5))),
            0x48 if e[7] == 1 => ioapics += 1,
            4 => {
                if let Some((first, Some(to))) = start.take()
                    && id >= first
                {
                    out.push(Alias { start: first, end: id, to });
                }
            }
            _ => {}
        }
        e = &e[len..];
    }
    (out, ioapics)
}

/// The DMA alias of `addr` on the units that serve it (AMD-Vi only; never
/// the device's own ID).
fn alias_of(st: &State, addr: PciAddress) -> Option<u16> {
    let bdf = addr.bdf();
    covering(st, addr)
        .into_iter()
        .find_map(|i| st.units[i].aliases.iter().find(|a| a.start <= bdf && bdf <= a.end && a.to != bdf).map(|a| a.to))
}

/// The requester ID `addr`'s DMA carries when firmware (IVRS) says it is not
/// its own: its device-table entry is programmed along with the device's.
pub fn dma_alias(addr: PciAddress) -> Option<PciAddress> {
    let st = STATE.lock();
    alias_of(&st, addr).map(|bdf| PciAddress::from_bdf(addr.segment(), bdf))
}

/// Remapping units described by firmware (without touching hardware).
pub fn discover() -> Vec<UnitInfo> {
    let Ok(t) = crate::acpi::tables() else { return Vec::new() };
    let mut slots = t.find(b"DMAR").map(|d| discover_vtd(d.bytes())).unwrap_or_default();
    if slots.is_empty() {
        slots = t.find(b"IVRS").map(|d| discover_amd(d.bytes())).unwrap_or_default();
    }
    slots.into_iter().map(|s| s.info).collect()
}

/// Bring every unit up in default-deny mode. Idempotent: later calls just
/// report. Units that fail stay non-enforcing (and devices they serve can
/// never master the bus).
pub fn enable() -> Result<Vec<UnitInfo>, IommuError> {
    let mut st = STATE.lock();
    if st.units.is_empty() {
        let t = crate::acpi::tables().map_err(|_| IommuError::NotPresent)?;
        let mut slots = t.find(b"DMAR").map(|d| discover_vtd(d.bytes())).unwrap_or_default();
        if slots.is_empty() {
            slots = t.find(b"IVRS").map(|d| discover_amd(d.bytes())).unwrap_or_default();
        }
        if slots.is_empty() {
            return Err(IommuError::NotPresent);
        }
        let mut levels = 3;
        let mut max_id = u16::MAX;
        let mut flush = false;
        for slot in &mut slots {
            let result = match slot.info.kind {
                Kind::IntelVtd => vtd::Unit::enable(slot.info.base).map(|u| {
                    let cap = u.cap();
                    slot.info.version = u.version();
                    slot.info.ecap = u.ecap();
                    slot.info.cap = cap;
                    flush |= !u.coherent();
                    slot.info.queued_invalidation = u.queued();
                    // SAGAW bit 1 = 39-bit (3-level), bit 2 = 48-bit (4-level).
                    if (cap >> 8) & 0b10 == 0 {
                        levels = 4;
                    }
                    max_id = max_id.min(((1u32 << (4 + 2 * (cap & 7))) - 1).min(u32::from(u16::MAX)) as u16);
                    Engine::Vtd(u)
                }),
                Kind::AmdVi => amdvi::Unit::enable(slot.info.base, slot.ioapics > 0).map(|u| {
                    slot.info.version = 0;
                    slot.info.cap = u.efr();
                    slot.info.interrupt_remap = u.remaps_interrupts();
                    Engine::Amd(u)
                }),
            };
            match result {
                Ok(e) => {
                    slot.engine = Some(e);
                    slot.info.enforcing = true;
                }
                Err(e) => slot.info.error = Some(e),
            }
        }
        st.levels = levels;
        st.max_id = max_id;
        st.flush = flush;
        st.units = slots;
    }
    Ok(st.units.iter().map(|s| s.info).collect())
}

/// Units after [`enable`] (empty before).
pub fn units() -> Vec<UnitInfo> {
    STATE.lock().units.iter().map(|s| s.info).collect()
}

/// Units of `addr`'s segment that serve it.
fn covering(st: &State, addr: PciAddress) -> Vec<usize> {
    let on_segment = |s: &&Slot| s.info.segment == addr.segment();
    let explicit: Vec<usize> = st
        .units
        .iter()
        .enumerate()
        .filter(|(_, s)| on_segment(s) && s.scopes.contains(&addr.bdf()))
        .map(|(i, _)| i)
        .collect();
    if !explicit.is_empty() {
        return explicit;
    }
    st.units.iter().enumerate().filter(|(_, s)| on_segment(s) && s.info.covers_all).map(|(i, _)| i).collect()
}

/// Whether `addr`'s DMA is confined by an IOMMU: every unit on its segment
/// is enforcing and at least one of them serves it.
pub fn guards(addr: PciAddress) -> bool {
    let st = STATE.lock();
    let mut on_segment = st.units.iter().filter(|s| s.info.segment == addr.segment()).peekable();
    on_segment.peek().is_some() && on_segment.all(|s| s.info.enforcing) && !covering(&st, addr).is_empty()
}

/// Collect (and clear) logged faults of every unit.
pub fn drain_faults() -> Vec<Fault> {
    let mut st = STATE.lock();
    let mut out = Vec::new();
    for (i, slot) in st.units.iter_mut().enumerate() {
        let segment = slot.info.segment;
        match &mut slot.engine {
            Some(Engine::Vtd(u)) => u.drain(i, segment, &mut out),
            Some(Engine::Amd(u)) => u.drain(i, segment, &mut out),
            None => {}
        }
    }
    st.faults += out.len() as u64;
    out
}

/// Faults drained so far.
pub fn faults_seen() -> u64 {
    STATE.lock().faults
}

/// What raises an interrupt: a function's MSI, or one of its MSI-X entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IrqSource {
    Msi,
    Msix(u16),
}

impl IrqSource {
    /// The remapping-table entry: MSI uses 0, MSI-X entry `n` uses `n + 1`.
    fn index(self) -> Result<u16, IommuError> {
        match self {
            IrqSource::Msi => Ok(0),
            IrqSource::Msix(n) if n < amdvi::IRTE_COUNT - 1 => Ok(n + 1),
            IrqSource::Msix(_) => Err(IommuError::BadIrqIndex),
        }
    }
}

/// The MSI address every remapped message carries (destination 0, physical:
/// the remapping entry decides; the address's own destination is ignored).
const MSI_REMAPPED_ADDRESS: u64 = 0xfee0_0000;

/// Units remapping `addr`'s interrupts.
fn remapping(st: &State, addr: PciAddress) -> Vec<usize> {
    covering(st, addr)
        .into_iter()
        .filter(|&i| matches!(&st.units[i].engine, Some(Engine::Amd(u)) if u.remaps_interrupts()))
        .collect()
}

/// Point `source` of `addr` at `vector` on the CPU with xAPIC ID `apic_id`
/// in the device's remapping table(s), and return the MSI message (address,
/// data) the device must send for it; `Ok(None)` when no unit remaps the
/// device's interrupts (compose a plain message). The entry is live, and
/// every cached copy dropped, before this returns.
pub(crate) fn remap_irq(
    addr: PciAddress,
    source: IrqSource,
    apic_id: u32,
    vector: u8,
) -> Result<Option<(u64, u32)>, IommuError> {
    let index = source.index()?;
    let apic = u8::try_from(apic_id).map_err(|_| IommuError::Unsupported("x2APIC destination (XTSup = 0)"))?;
    let mut st = STATE.lock();
    let units = remapping(&st, addr);
    if units.is_empty() {
        return Ok(None);
    }
    let requester = alias_of(&st, addr).unwrap_or(addr.bdf());
    for &i in &units {
        if let Some(Engine::Amd(u)) = &mut st.units[i].engine {
            u.set_irte(addr.bdf(), requester, index, amdvi::irte(apic, vector))?;
        }
    }
    // Data bits 10:0 index the table (512 entries: bits 10:9 stay clear, so
    // the delivery mode reads fixed or lowest priority, the two remapped).
    Ok(Some((MSI_REMAPPED_ADDRESS, u32::from(index))))
}

/// Invalidate `source`'s remapping entry (the device must no longer send
/// it: MSI disabled or the MSI-X entry masked). A device's last entry takes
/// its table away: its interrupts are aborted again.
pub(crate) fn unmap_irq(addr: PciAddress, source: IrqSource) -> Result<(), IommuError> {
    let index = source.index()?;
    let mut st = STATE.lock();
    let requester = alias_of(&st, addr).unwrap_or(addr.bdf());
    for i in remapping(&st, addr) {
        if let Some(Engine::Amd(u)) = &mut st.units[i].engine {
            u.clear_irte(addr.bdf(), requester, index)?;
        }
    }
    Ok(())
}

/// Interrupt-remapping state, summed over the units.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RemapStats {
    /// Units remapping interrupts.
    pub units: usize,
    /// Remapping tables (one per device with a live MSI / MSI-X entry).
    pub tables: usize,
    /// Live remapping entries.
    pub entries: usize,
    /// Interrupt-table invalidations completed.
    pub invalidations: u64,
}

/// Interrupt-remapping state.
pub fn remap_stats() -> RemapStats {
    let st = STATE.lock();
    let mut out = RemapStats::default();
    for slot in &st.units {
        if let Some(Engine::Amd(u)) = &slot.engine
            && u.remaps_interrupts()
        {
            let c = u.ir_counts();
            out.units += 1;
            out.tables += c.tables;
            out.entries += c.entries;
            out.invalidations += c.invalidations;
        }
    }
    out
}

/// VT-d queued invalidation: (units with QI on, wait descriptors completed
/// on them since boot).
pub fn queued_invalidations() -> (usize, u64) {
    let st = STATE.lock();
    let mut out = (0, 0);
    for slot in &st.units {
        if let Some(Engine::Vtd(u)) = &slot.engine
            && u.queued()
        {
            out.0 += 1;
            out.1 += u.queued_waits();
        }
    }
    out
}

/// Live remapping entries of `addr` (0 when its interrupts are aborted or
/// not remapped).
pub fn remap_entries(addr: PciAddress) -> usize {
    let st = STATE.lock();
    remapping(&st, addr)
        .into_iter()
        .map(|i| match &st.units[i].engine {
            Some(Engine::Amd(u)) => u.ir_entries_of(addr.bdf()),
            _ => 0,
        })
        .sum()
}

fn alloc_zeroed(size: PageSize) -> Result<PhysFrame, IommuError> {
    // Claimed frames are zero (`mem::claim`).
    crate::paging::frame_source().and_then(|s| s.allocate_frame(size)).ok_or(IommuError::OutOfFrames)
}

fn free(frame: PhysFrame) {
    if let Some(s) = crate::paging::frame_source() {
        s.release_frame(frame);
    }
}

/// Make `[off, off + len)` of `frame` visible to a non-snooping walker.
fn flush_lines(frame: &PhysFrame, off: u64, len: u64) {
    let base = crate::mem::hhdm() + frame.start();
    let mut line = (off & !63).min(frame.size().bytes());
    while line < (off + len).min(frame.size().bytes()) {
        crate::cpu::clflush(base + line);
        line += 64;
    }
    // Order the flushes before the register write that makes hardware look.
    crate::cpu::store_fence_before_wrmsr();
}

fn invalidate_all(st: &mut State, id: u16) -> Result<(), IommuError> {
    for slot in &mut st.units {
        match &mut slot.engine {
            Some(Engine::Vtd(u)) => u.invalidate_iotlb()?,
            Some(Engine::Amd(u)) => u.invalidate_domain(id)?,
            None => {}
        }
    }
    Ok(())
}

/// What backs one mapped IOVA page.
enum Backing {
    /// An owned frame, handed back by [`Domain::unmap`].
    Owned(PhysFrame),
    /// Page `.1` of a shared region; the handle keeps its frames alive.
    Shared(SharedMemory, usize),
}

impl Backing {
    fn pa(&self) -> u64 {
        match self {
            Backing::Owned(f) => f.start(),
            Backing::Shared(m, i) => m.page_pa(*i),
        }
    }
}

/// An I/O address space. Devices attached to it can DMA only to the pages
/// mapped in it, each of which the domain owns (or holds a shared-region
/// handle to) until it is unmapped.
pub struct Domain {
    id: u16,
    kind: Kind,
    levels: u32,
    flush: bool,
    root: Option<PhysFrame>,
    tables: BTreeMap<u64, PhysFrame>,
    mapped: BTreeMap<u64, (Backing, bool)>,
    attached: Vec<PciAddress>,
}

impl Domain {
    /// A new, empty domain (needs at least one enforcing unit).
    pub fn new() -> Result<Self, IommuError> {
        let (id, kind, levels, flush) = {
            let mut st = STATE.lock();
            let kind =
                st.units.iter().find(|s| s.info.enforcing).map(|s| s.info.kind).ok_or(IommuError::NotEnforcing)?;
            let id = match st.free_ids.pop() {
                Some(id) => id,
                None if st.next_id < st.max_id => {
                    st.next_id += 1;
                    st.next_id - 1
                }
                None => return Err(IommuError::NoDomainIds),
            };
            let levels = if kind == Kind::AmdVi { 3 } else { st.levels };
            (id, kind, levels, st.flush)
        };
        let root = match alloc_zeroed(PageSize::Size4K) {
            Ok(r) => r,
            Err(e) => {
                STATE.lock().free_ids.push(id);
                return Err(e);
            }
        };
        if flush {
            flush_lines(&root, 0, 4096);
        }
        Ok(Self {
            id,
            kind,
            levels,
            flush,
            root: Some(root),
            tables: BTreeMap::new(),
            mapped: BTreeMap::new(),
            attached: Vec::new(),
        })
    }

    /// Hardware domain ID.
    pub fn id(&self) -> u16 {
        self.id
    }

    /// Hardware family.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Devices attached.
    pub fn devices(&self) -> &[PciAddress] {
        &self.attached
    }

    /// Whether `iova` is mapped.
    pub fn is_mapped(&self, iova: u64) -> bool {
        self.mapped.contains_key(&iova)
    }

    /// Mapped IOVAs.
    pub fn mappings(&self) -> impl Iterator<Item = (u64, u64, bool)> + '_ {
        self.mapped.iter().map(|(&iova, (b, w))| (iova, b.pa(), *w))
    }

    fn table_entry(&self, pa: u64, next_level: u32) -> u64 {
        match self.kind {
            Kind::IntelVtd => pa | 0b11,
            Kind::AmdVi => pa | 1 | (u64::from(next_level) << 9) | (1 << 61) | (1 << 62),
        }
    }

    fn leaf_entry(&self, pa: u64, writable: bool) -> u64 {
        match self.kind {
            Kind::IntelVtd => pa | 1 | if writable { 2 } else { 0 },
            Kind::AmdVi => pa | 1 | (1 << 61) | if writable { 1 << 62 } else { 0 },
        }
    }

    fn table(&self, pa: u64) -> Option<&PhysFrame> {
        match &self.root {
            Some(r) if r.start() == pa => Some(r),
            _ => self.tables.get(&pa),
        }
    }

    fn write(&self, table: u64, index: u64, value: u64) {
        if let Some(t) = self.table(table) {
            t.write_u64(index * 8, value);
            if self.flush {
                flush_lines(t, index * 8, 8);
            }
        }
    }

    /// Physical address of the leaf table for `iova`, creating tables.
    fn leaf_table(&mut self, iova: u64) -> Result<u64, IommuError> {
        let mut table = self.root.as_ref().map(PhysFrame::start).ok_or(IommuError::OutOfFrames)?;
        for level in (2..=self.levels).rev() {
            let index = (iova >> (12 + 9 * (level - 1))) & 511;
            let entry = self.table(table).and_then(|t| t.read_u64(index * 8)).unwrap_or(0);
            table = if entry & 1 != 0 {
                entry & ADDR_MASK
            } else {
                let new = alloc_zeroed(PageSize::Size4K)?;
                if self.flush {
                    flush_lines(&new, 0, 4096);
                }
                let pa = new.start();
                self.tables.insert(pa, new);
                self.write(table, index, self.table_entry(pa, level - 1));
                pa
            };
        }
        Ok(table)
    }

    fn check_iova(iova: u64) -> Result<(), IommuError> {
        let ok =
            iova.is_multiple_of(4096) && iova < 1 << IOVA_BITS && !(IOVA_RESERVED.0..IOVA_RESERVED.1).contains(&iova);
        ok.then_some(()).ok_or(IommuError::BadIova)
    }

    /// Map the 4 KiB `frame` at `iova` (read, and write if `writable`). The
    /// domain keeps the frame; on failure it is handed back.
    pub fn map(&mut self, iova: u64, frame: PhysFrame, writable: bool) -> Result<(), (IommuError, PhysFrame)> {
        if let Err(e) = Self::check_iova(iova) {
            return Err((e, frame));
        }
        if frame.size() != PageSize::Size4K {
            return Err((IommuError::BadFrame, frame));
        }
        if self.mapped.contains_key(&iova) {
            return Err((IommuError::AlreadyMapped, frame));
        }
        let leaf = match self.leaf_table(iova) {
            Ok(l) => l,
            Err(e) => return Err((e, frame)),
        };
        self.install(leaf, iova, Backing::Owned(frame), writable);
        Ok(())
    }

    /// Map page `page` of the shared region `shm` at `iova` (read, and write
    /// if `writable`). The domain keeps a handle to the region until the
    /// page is unmapped (and the IOTLB invalidated) or the domain dropped.
    pub fn map_shared(&mut self, iova: u64, shm: &SharedMemory, page: usize, writable: bool) -> Result<(), IommuError> {
        Self::check_iova(iova)?;
        if page >= shm.pages() {
            return Err(IommuError::BadFrame);
        }
        if self.mapped.contains_key(&iova) {
            return Err(IommuError::AlreadyMapped);
        }
        let leaf = self.leaf_table(iova)?;
        self.install(leaf, iova, Backing::Shared(shm.clone(), page), writable);
        Ok(())
    }

    fn install(&mut self, leaf: u64, iova: u64, backing: Backing, writable: bool) {
        self.write(leaf, (iova >> 12) & 511, self.leaf_entry(backing.pa(), writable));
        self.mapped.insert(iova, (backing, writable));
        // Hardware may cache non-present entries (VT-d caching mode, AMD-Vi):
        // invalidate so the new page is visible. A failure here only delays
        // visibility; it cannot expose memory.
        let _ = invalidate_all(&mut STATE.lock(), self.id);
    }

    /// Clear the entry for `iova` (which must hold `shared` backing or not)
    /// and invalidate; the backing is removed only once that completed.
    fn clear(&mut self, iova: u64, shared: bool) -> Result<Backing, IommuError> {
        match self.mapped.get(&iova) {
            None => return Err(IommuError::NotMapped),
            Some((Backing::Shared(..), _)) if !shared => return Err(IommuError::WrongKind),
            Some((Backing::Owned(_), _)) if shared => return Err(IommuError::WrongKind),
            Some(_) => {}
        }
        let leaf = self.leaf_table(iova)?;
        self.write(leaf, (iova >> 12) & 511, 0);
        invalidate_all(&mut STATE.lock(), self.id)?;
        self.mapped.remove(&iova).map(|(b, _)| b).ok_or(IommuError::NotMapped)
    }

    /// Unmap `iova` and return its frame once no device can reach it (the
    /// IOTLBs have been invalidated). On invalidation failure the frame is
    /// kept (leaked to the domain) and an error returned.
    pub fn unmap(&mut self, iova: u64) -> Result<PhysFrame, IommuError> {
        match self.clear(iova, false)? {
            Backing::Owned(f) => Ok(f),
            Backing::Shared(..) => Err(IommuError::WrongKind),
        }
    }

    /// Unmap the shared page at `iova`; the domain's handle to its region
    /// is dropped only after the IOTLB invalidation completed. On failure
    /// the handle is kept (the region stays alive).
    pub fn unmap_shared(&mut self, iova: u64) -> Result<(), IommuError> {
        self.clear(iova, true).map(drop)
    }

    /// Map every page of `shm` at `iova..iova + pages * 4096` with **one**
    /// IOTLB invalidation (instead of one per page). All or nothing: every
    /// IOVA is checked first; if a table cannot be allocated midway, the
    /// entries already written are cleared and invalidated before their
    /// handles are dropped (kept, leaked to the domain, if that fails).
    pub fn map_shared_range(&mut self, iova: u64, shm: &SharedMemory, writable: bool) -> Result<(), IommuError> {
        let pages = shm.pages() as u64;
        for i in 0..pages {
            let at = iova.checked_add(i * 4096).ok_or(IommuError::BadIova)?;
            Self::check_iova(at)?;
            if self.mapped.contains_key(&at) {
                return Err(IommuError::AlreadyMapped);
            }
        }
        for i in 0..pages {
            let at = iova + i * 4096;
            let leaf = match self.leaf_table(at) {
                Ok(l) => l,
                Err(e) => {
                    let _ = self.unmap_shared_range(iova, i);
                    return Err(e);
                }
            };
            let backing = Backing::Shared(shm.clone(), i as usize);
            self.write(leaf, (at >> 12) & 511, self.leaf_entry(backing.pa(), writable));
            self.mapped.insert(at, (backing, writable));
        }
        // Hardware may cache non-present entries: one invalidation makes the
        // whole range visible (a failure only delays visibility).
        let _ = invalidate_all(&mut STATE.lock(), self.id);
        Ok(())
    }

    /// Unmap `pages` shared pages at `iova` with **one** IOTLB invalidation.
    /// Every page must be a shared mapping (checked first: nothing changes
    /// otherwise). The domain's handles are dropped only after the
    /// invalidation completed; on failure they are all kept.
    pub fn unmap_shared_range(&mut self, iova: u64, pages: u64) -> Result<(), IommuError> {
        for i in 0..pages {
            let at = iova.checked_add(i * 4096).ok_or(IommuError::BadIova)?;
            match self.mapped.get(&at) {
                Some((Backing::Shared(..), _)) => {}
                Some(_) => return Err(IommuError::WrongKind),
                None => return Err(IommuError::NotMapped),
            }
        }
        for i in 0..pages {
            let at = iova + i * 4096;
            // Mapped, so its tables exist: this allocates nothing.
            let leaf = self.leaf_table(at)?;
            self.write(leaf, (at >> 12) & 511, 0);
        }
        invalidate_all(&mut STATE.lock(), self.id)?;
        let mut gone = Vec::with_capacity(pages as usize);
        for i in 0..pages {
            if let Some((b, _)) = self.mapped.remove(&(iova + i * 4096)) {
                gone.push(b);
            }
        }
        drop(gone);
        Ok(())
    }

    /// The owned frame mapped at `iova` (read/write it by copy); `None` for
    /// shared pages (their owner reaches them through the region).
    pub fn frame(&self, iova: u64) -> Option<&PhysFrame> {
        match self.mapped.get(&iova) {
            Some((Backing::Owned(f), _)) => Some(f),
            _ => None,
        }
    }

    /// Route `addr`'s DMA through this domain.
    pub fn attach(&mut self, addr: PciAddress) -> Result<(), IommuError> {
        let root = self.root.as_ref().map(PhysFrame::start).ok_or(IommuError::OutOfFrames)?;
        let mut st = STATE.lock();
        if st.attached.iter().any(|(a, _)| *a == addr) {
            return Err(IommuError::AlreadyAttached);
        }
        let targets = covering(&st, addr);
        if targets.is_empty() || targets.iter().any(|&i| !st.units[i].info.enforcing) {
            return Err(IommuError::NotCovered);
        }
        let alias = alias_of(&st, addr);
        let clash = st.attached.iter().any(|&(a, _)| {
            a.segment() == addr.segment() && {
                let other = alias_of(&st, a);
                alias.is_some_and(|x| x == a.bdf() || other == Some(x)) || other == Some(addr.bdf())
            }
        });
        if clash {
            return Err(IommuError::AliasInUse);
        }
        for &i in &targets {
            let r = match &mut st.units[i].engine {
                Some(Engine::Vtd(u)) => u.attach(addr.bdf(), root, self.levels, self.id),
                Some(Engine::Amd(u)) => u.attach(addr.bdf(), root, self.levels, self.id).and_then(|()| match alias {
                    Some(to) => u.attach(to, root, self.levels, self.id),
                    None => Ok(()),
                }),
                None => Err(IommuError::NotEnforcing),
            };
            if let Err(e) = r {
                for &j in &targets {
                    deny_with_alias(&mut st, j, addr, self.id);
                }
                return Err(e);
            }
        }
        st.attached.push((addr, self.id));
        self.attached.push(addr);
        Ok(())
    }

    /// Return `addr` to default deny.
    pub fn detach(&mut self, addr: PciAddress) -> Result<(), IommuError> {
        let pos = self.attached.iter().position(|a| *a == addr).ok_or(IommuError::NotAttached)?;
        let mut st = STATE.lock();
        for i in covering(&st, addr) {
            deny_with_alias(&mut st, i, addr, self.id);
        }
        st.attached.retain(|(a, _)| *a != addr);
        self.attached.swap_remove(pos);
        Ok(())
    }
}

/// Put `bdf` back to deny on unit `i` (best effort; failures leave the unit
/// with stale translations only to frames this domain still owns).
fn deny(st: &mut State, i: usize, bdf: u16, id: u16) {
    match &mut st.units[i].engine {
        Some(Engine::Vtd(u)) => {
            let _ = u.detach(bdf);
        }
        Some(Engine::Amd(u)) => {
            let _ = u.detach(bdf, id);
        }
        None => {}
    }
}

/// [`deny`] for `addr` and, on AMD-Vi, its DMA alias.
fn deny_with_alias(st: &mut State, i: usize, addr: PciAddress, id: u16) {
    deny(st, i, addr.bdf(), id);
    if let Some(to) = alias_of(st, addr)
        && matches!(st.units[i].engine, Some(Engine::Amd(_)))
    {
        deny(st, i, to, id);
    }
}

impl Drop for Domain {
    fn drop(&mut self) {
        for addr in core::mem::take(&mut self.attached) {
            let mut st = STATE.lock();
            for i in covering(&st, addr) {
                deny_with_alias(&mut st, i, addr, self.id);
            }
            st.attached.retain(|(a, _)| *a != addr);
        }
        let flushed = invalidate_all(&mut STATE.lock(), self.id).is_ok();
        if !flushed {
            // Hardware may still hold translations into our frames: leak them
            // (dropping a `PhysFrame` token leaves its frame OWNED forever;
            // a shared region handle is forgotten, so the region never frees).
            for (_, (b, _)) in core::mem::take(&mut self.mapped) {
                if let Backing::Shared(m, _) = b {
                    core::mem::forget(m);
                }
            }
            self.tables.clear();
            self.root = None;
            return;
        }
        for (_, (b, _)) in core::mem::take(&mut self.mapped) {
            match b {
                Backing::Owned(f) => free(f),
                Backing::Shared(m, _) => drop(m),
            }
        }
        for (_, f) in core::mem::take(&mut self.tables) {
            free(f);
        }
        if let Some(r) = self.root.take() {
            free(r);
        }
        STATE.lock().free_ids.push(self.id);
    }
}

impl core::fmt::Debug for Domain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Domain")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("mapped", &self.mapped.len())
            .field("devices", &self.attached)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmar_units_and_scopes() {
        let mut b = alloc::vec![0u8; 48];
        // DRHD: flags=0, segment 0, base 0xfed90000, one endpoint scope 00:03.0
        let mut drhd = alloc::vec![0u8, 0, 0, 0, 0, 0, 0, 0];
        drhd.extend_from_slice(&0xfed9_0000u64.to_le_bytes());
        drhd.extend_from_slice(&[1, 8, 0, 0, 0, 0, 3, 0]);
        let len = drhd.len() as u16;
        drhd[2..4].copy_from_slice(&len.to_le_bytes());
        b.extend_from_slice(&drhd);
        // DRHD INCLUDE_PCI_ALL, segment 0
        let mut all = alloc::vec![0u8, 0, 16, 0, 1, 0, 0, 0];
        all.extend_from_slice(&0xfed9_1000u64.to_le_bytes());
        b.extend_from_slice(&all);
        let units = discover_vtd(&b);
        assert_eq!(units.len(), 2);
        assert_eq!((units[0].info.base, units[0].info.covers_all), (0xfed9_0000, false));
        assert_eq!(units[0].scopes, [3 << 3]);
        assert!(units[1].info.covers_all);
    }

    #[test]
    fn ivrs_dedups_by_base() {
        let mut b = alloc::vec![0u8; 48];
        for typ in [0x10u8, 0x11] {
            let mut h = alloc::vec![typ, 0, 0, 0, 0x10, 0, 0x40, 0];
            h.extend_from_slice(&0xfed8_0000u64.to_le_bytes());
            h.extend_from_slice(&[0; 8]);
            if typ == 0x11 {
                h.extend_from_slice(&[0; 16]);
            }
            let len = h.len() as u16;
            h[2..4].copy_from_slice(&len.to_le_bytes());
            b.extend_from_slice(&h);
        }
        let units = discover_amd(&b);
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].info.base, 0xfed8_0000);
        assert!(units[0].info.covers_all);
    }

    /// One IVHD block (type `typ`) at `base` with `entries`.
    fn ivhd(typ: u8, base: u64, entries: &[u8]) -> Vec<u8> {
        let mut h = alloc::vec![typ, 0, 0, 0, 0x10, 0, 0x40, 0];
        h.extend_from_slice(&base.to_le_bytes());
        h.extend_from_slice(&[0; 8]);
        if typ != 0x10 {
            h.extend_from_slice(&[0; 16]);
        }
        h.extend_from_slice(entries);
        let len = h.len() as u16;
        h[2..4].copy_from_slice(&len.to_le_bytes());
        h
    }

    #[test]
    fn ivrs_aliases() {
        let entries: &[u8] = &[
            1, 0, 0, 0, // all devices
            0x42, 0x08, 0x01, 0, 0, 0x00, 0x02, 0, // alias select 01:01.0 -> 02:00.0
            0x43, 0x00, 0x03, 0, 0, 0x10, 0x03, 0, // alias range 03:00.0 ..
            4, 0xff, 0x03, 0, //                      .. 03:1f.7 -> 03:02.0
            3, 0x00, 0x05, 0, 4, 0xff, 0x05, 0, // plain range (no alias)
            0xf0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0xaa,
            0xbb, // ACPI HID, 2 bytes UID
            0x48, 0, 0, 0, 0xa0, 0, 0, 0, // special (variety 0: neither IOAPIC nor HPET)
            0x42, 0x10, 0x06, 0, 0, 0x10, 0x06, 0, // aliased to itself: ignored by lookups
            0xff, 0, 0, 0, // reserved variable-length entry: the walk ends
            0x42, 0x08, 0x07, 0, 0, 0x00, 0x08, 0,
        ];
        let mut b = alloc::vec![0u8; 48];
        b.extend_from_slice(&ivhd(0x10, 0xfed8_0000, entries));
        b.extend_from_slice(&ivhd(0x40, 0xfed8_0000, entries)); // same unit again
        let units = discover_amd(&b);
        assert_eq!(units.len(), 1);
        assert_eq!(
            units[0].aliases,
            [
                Alias { start: 0x0108, end: 0x0108, to: 0x0200 },
                Alias { start: 0x0300, end: 0x03ff, to: 0x0310 },
                Alias { start: 0x0610, end: 0x0610, to: 0x0610 },
            ],
            "merged across the unit's IVHD types, the walk stopping at a reserved entry"
        );
        assert_eq!(units[0].ioapics, 0, "no I/O APIC special entry: interrupts stay untranslated");
        // The lookup the attach path uses.
        let st = State {
            units: units
                .into_iter()
                .map(|mut s| {
                    s.info.enforcing = true;
                    s
                })
                .collect(),
            attached: Vec::new(),
            free_ids: Vec::new(),
            next_id: 1,
            max_id: 0,
            levels: 3,
            flush: false,
            faults: 0,
        };
        let a = |bus, dev, f| PciAddress::new(0, bus, dev, f).unwrap();
        assert_eq!(alias_of(&st, a(1, 1, 0)), Some(0x0200));
        assert_eq!(alias_of(&st, a(3, 4, 1)), Some(0x0310));
        assert_eq!(alias_of(&st, a(3, 2, 0)), None, "the alias target itself");
        assert_eq!(alias_of(&st, a(5, 0, 0)), None, "plain range");
        assert_eq!(alias_of(&st, a(6, 2, 0)), None, "self-alias");
        assert_eq!(alias_of(&st, a(7, 1, 0)), None, "after the reserved entry");
        assert_eq!(alias_of(&st, PciAddress::new(1, 1, 1, 0).unwrap()), None, "other segment");
    }

    #[test]
    fn interrupt_remapping_encodings() {
        // Legacy IRTE: RemapEn | dest 15:8 | vector 23:16, fixed + physical.
        assert_eq!(amdvi::irte(0x03, 0x41), 0x0041_0301);
        assert_eq!(amdvi::irte(0xff, 0xef), 0x00ef_ff01);
        assert_eq!(IrqSource::Msi.index(), Ok(0));
        assert_eq!(IrqSource::Msix(0).index(), Ok(1));
        assert_eq!(IrqSource::Msix(510).index(), Ok(511));
        assert_eq!(IrqSource::Msix(511).index(), Err(IommuError::BadIrqIndex));
    }

    #[test]
    fn queued_invalidation_descriptors() {
        // Context-cache invalidate: type 1, global granularity (G = 01 at 5:4).
        assert_eq!(vtd::desc_context_global(), [0x11, 0]);
        // IOTLB invalidate: type 2, global, DW bit 6, DR bit 7 (Linux's
        // QI_IOTLB_DW / QI_IOTLB_DR), address / AM unused.
        assert_eq!(vtd::desc_iotlb_global(false, false), [0x12, 0]);
        assert_eq!(vtd::desc_iotlb_global(true, false), [0x52, 0]);
        assert_eq!(vtd::desc_iotlb_global(false, true), [0x92, 0]);
        assert_eq!(vtd::desc_iotlb_global(true, true), [0xd2, 0]);
        // Invalidation wait: type 5, SW (bit 5), FN (bit 6), status data in
        // 63:32, status address dword-aligned in the high quadword.
        assert_eq!(vtd::desc_wait(0x1234_5000, 7), [0x0000_0007_0000_0065, 0x1234_5000]);
        assert_eq!(vtd::desc_wait(0x0000_1003, u32::MAX), [0xffff_ffff_0000_0065, 0x1000]);
        // Every descriptor of the queue is legacy 128-bit: the type field's
        // high bits (11:9) stay zero.
        for d in [vtd::desc_context_global(), vtd::desc_iotlb_global(true, true), vtd::desc_wait(0x1000, 1)] {
            assert_eq!(d[0] & 0xe00, 0);
        }
    }

    #[test]
    fn truncated_tables_are_ignored() {
        let mut b = alloc::vec![0u8; 48];
        b.extend_from_slice(&[0, 0, 200, 0, 0, 0]);
        assert!(discover_vtd(&b).is_empty());
        assert!(discover_amd(&b).is_empty());
    }

    /// The device entries of a Ryzen 9800X3D / B850 board's IVRS (AGESA, BIOS
    /// F5; the same in its IVHD types 0x10, 0x11 and 0x40): a select range
    /// over every device, then an alias range for bus 0xff behind the FCH's
    /// 00:14.5, then IOAPIC/HPET special entries.
    #[test]
    fn ivrs_aliases_of_an_am5_board() {
        let entries: &[u8] = &[
            0x03, 0x03, 0x00, 0, 0x04, 0xfe, 0xff, 0, // 00:00.3 ..= ff:1f.6
            0x43, 0x00, 0xff, 0, 0, 0xa5, 0x00, 0, // ff:00.0 .. alias 00:14.5
            0x04, 0xff, 0xff, 0, //                   .. ff:1f.7
            0x48, 0, 0, 0, 0, 0xa0, 0, 2, // HPET 0 at 00:14.0
            0x48, 0, 0, 0xd7, 32, 0xa0, 0, 1, // IOAPIC 32 at 00:14.0
            0x48, 0, 0, 0, 33, 0x01, 0, 1, // IOAPIC 33 at 00:00.1
        ];
        let mut b = alloc::vec![0u8; 48];
        for typ in [0x10, 0x11, 0x40] {
            b.extend_from_slice(&ivhd(typ, 0xf760_0000, entries));
        }
        let units = discover_amd(&b);
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].aliases, [Alias { start: 0xff00, end: 0xffff, to: 0x00a5 }]);
        assert_eq!(units[0].ioapics, 2, "IOAPICs 32 and 33 (the HPET entry is not one): interrupts get remapped");
        let mut st = State {
            units,
            attached: Vec::new(),
            free_ids: Vec::new(),
            next_id: 1,
            max_id: 0,
            levels: 3,
            flush: false,
            faults: 0,
        };
        st.units[0].info.enforcing = true;
        let a = |bus, dev, f| PciAddress::new(0, bus, dev, f).unwrap();
        assert_eq!(alias_of(&st, a(7, 0, 0)), None, "the RTL8125 at 07:00.0 is its own requester");
        assert_eq!(alias_of(&st, a(0xff, 3, 1)), Some(0x00a5));
        assert_eq!(alias_of(&st, a(0, 0x14, 5)), None);
    }
}
