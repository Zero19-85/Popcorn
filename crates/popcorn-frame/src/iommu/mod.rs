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
//! Interrupt remapping is not enabled: MSIs pass through untranslated.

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
    engine: Option<Engine>,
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
    UnitInfo { kind, base, segment, covers_all, version: 0, cap: 0, ecap: 0, enforcing: false, error: None }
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
            out.push(Slot { info: unit(Kind::IntelVtd, base, segment, b[off + 4] & 1 != 0), scopes, engine: None });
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
            if !out.iter().any(|s| s.info.base == base) {
                out.push(Slot { info: unit(Kind::AmdVi, base, segment, true), scopes: Vec::new(), engine: None });
            }
        }
        off += len;
    }
    out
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
                    // SAGAW bit 1 = 39-bit (3-level), bit 2 = 48-bit (4-level).
                    if (cap >> 8) & 0b10 == 0 {
                        levels = 4;
                    }
                    max_id = max_id.min(((1u32 << (4 + 2 * (cap & 7))) - 1).min(u32::from(u16::MAX)) as u16);
                    Engine::Vtd(u)
                }),
                Kind::AmdVi => amdvi::Unit::enable(slot.info.base).map(|u| {
                    slot.info.version = 0;
                    slot.info.cap = u.efr();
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

fn alloc_zeroed(size: PageSize) -> Result<PhysFrame, IommuError> {
    let f = crate::paging::frame_source().and_then(|s| s.allocate_frame(size)).ok_or(IommuError::OutOfFrames)?;
    f.zero();
    Ok(f)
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
        for &i in &targets {
            let r = match &mut st.units[i].engine {
                Some(Engine::Vtd(u)) => u.attach(addr.bdf(), root, self.levels, self.id),
                Some(Engine::Amd(u)) => u.attach(addr.bdf(), root, self.levels, self.id),
                None => Err(IommuError::NotEnforcing),
            };
            if let Err(e) = r {
                for &j in &targets {
                    deny(&mut st, j, addr.bdf(), self.id);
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
            deny(&mut st, i, addr.bdf(), self.id);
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

impl Drop for Domain {
    fn drop(&mut self) {
        for addr in core::mem::take(&mut self.attached) {
            let mut st = STATE.lock();
            for i in covering(&st, addr) {
                deny(&mut st, i, addr.bdf(), self.id);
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

    #[test]
    fn truncated_tables_are_ignored() {
        let mut b = alloc::vec![0u8; 48];
        b.extend_from_slice(&[0, 0, 200, 0, 0, 0]);
        assert!(discover_vtd(&b).is_empty());
        assert!(discover_amd(&b).is_empty());
    }
}
