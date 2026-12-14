//! A Linux process's memory: virtual memory areas over a [`UserSpace`].
//!
//! * Areas (VMAs) record what the process may touch and how; pages are
//!   populated lazily on the first fault or kernel copy (anonymous memory,
//!   heap, stack, `.bss`), or eagerly when they carry file data (ELF
//!   segments).
//! * **W^X is strict**: no area or page is ever writable and executable;
//!   `mmap`/`mprotect` asking for both fail with `EACCES`, and the frame's
//!   user mappings cannot express RWX anyway.
//! * `PROT_NONE` pages that hold data are unmapped and *parked* (the page is
//!   kept, so `mprotect` back restores the contents).
//! * Every page is accounted: [`Mm::release`] gives each one back to the
//!   space (`free_page`), so a process leaves nothing behind.
//! * **Device mappings** (`MAP_SHARED` of a `/dev/dri` dumb buffer) map
//!   shared device memory ([`UserSpace::Shared`]) eagerly, rw- or r--,
//!   **never executable**. They are not private pages (not counted in
//!   [`Mm::pages`]), are shared with a forked child, cannot be re-protected
//!   or resized, and are removed whole: an `munmap` touching any part of
//!   one removes all of it. Kernel copies (`read` into a mapped memfd,
//!   `write` from a dumb buffer...) go through them as atomics, which is
//!   how the frame exposes shared memory to the kernel. The same mappings
//!   carry `memfd` pages, `MAP_SHARED` file caches ([`crate::shm`]) and
//!   Ring-3 mesh lanes ([`crate::netdev`]).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::elf::{Image, USER_BOTTOM, USER_TOP};
use crate::errno::{EACCES, EEXIST, EFAULT, EINVAL, ENOMEM, Errno};

/// Page size.
pub const PAGE: u64 = 4096;
/// Top of the main thread's stack (exclusive).
pub const STACK_TOP: u64 = 0x7fff_ffff_f000;
/// Stack area size (populated on demand).
pub const STACK_SIZE: u64 = 8 << 20;
/// `mmap` allocates downwards from here.
pub const MMAP_TOP: u64 = STACK_TOP - STACK_SIZE - (1 << 30);
/// Pages one address space may populate (256 MiB).
pub const MAX_PAGES: usize = 1 << 16;

/// Round down to a page boundary.
pub const fn page_down(x: u64) -> u64 {
    x & !(PAGE - 1)
}

/// Round up to a page boundary (saturating).
pub const fn page_up(x: u64) -> u64 {
    match x.checked_add(PAGE - 1) {
        Some(v) => v & !(PAGE - 1),
        None => !(PAGE - 1),
    }
}

/// Page permissions (Linux `PROT_*` bits).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Prot(u8);

impl Prot {
    /// No access.
    pub const NONE: Prot = Prot(0);
    /// `PROT_READ`.
    pub const READ: Prot = Prot(1);
    /// `PROT_WRITE`.
    pub const WRITE: Prot = Prot(2);
    /// `PROT_EXEC`.
    pub const EXEC: Prot = Prot(4);
    /// rw-.
    pub const RW: Prot = Prot(3);

    /// From bits (unknown bits dropped).
    pub const fn from_bits(b: u8) -> Prot {
        Prot(b & 7)
    }
    /// From a `prot` system-call argument.
    pub fn from_linux(p: u64) -> Result<Prot, Errno> {
        if p & !7 != 0 { Err(EINVAL) } else { Ok(Prot(p as u8)) }
    }
    /// Raw bits.
    pub const fn bits(self) -> u8 {
        self.0
    }
    /// Both permissions.
    pub const fn union(self, o: Prot) -> Prot {
        Prot(self.0 | o.0)
    }
    /// Has every bit of `o`.
    pub const fn contains(self, o: Prot) -> bool {
        self.0 & o.0 == o.0
    }
    /// Writable and executable (never allowed).
    pub const fn is_wx(self) -> bool {
        self.0 & 6 == 6
    }
    /// User code can read it (x86: any mapped page is readable).
    pub const fn readable(self) -> bool {
        self.0 != 0
    }
    /// `/proc/<pid>/maps` permission string.
    pub fn letters(self) -> [u8; 3] {
        [
            if self.contains(Prot::READ) { b'r' } else { b'-' },
            if self.contains(Prot::WRITE) { b'w' } else { b'-' },
            if self.contains(Prot::EXEC) { b'x' } else { b'-' },
        ]
    }
}

/// Where a process's pages come from and go to (the frame's address space
/// in the kernel, a hash map in host tests). A clone is another handle to
/// the *same* space (threads keep running in it while a fork copies it).
pub trait UserSpace: Clone {
    /// An owned page of memory.
    type Page;
    /// Shared device memory (GPU buffers): a handle that keeps its pages
    /// alive while the mapping exists.
    type Shared: popcorn_gpu::Memory;
    /// A zeroed page with `init` copied to its start.
    fn alloc_page(&self, init: &[u8]) -> Result<Self::Page, Errno>;
    /// Give a page back.
    fn free_page(&self, page: Self::Page);
    /// Read a page that is not mapped (a parked page).
    fn page_bytes(&self, page: &Self::Page, out: &mut [u8]);
    /// Map `page` at `va` with `prot` (never NONE, never W+X). On failure the
    /// page has been given back.
    fn map(&self, va: u64, page: Self::Page, prot: Prot) -> Result<(), Errno>;
    /// Unmap the page at `va` (all CPUs stop seeing it), returning it.
    fn unmap(&self, va: u64) -> Option<Self::Page>;
    /// Copy from mapped user memory; `Err(addr)` names the faulting address.
    fn read(&self, va: u64, buf: &mut [u8]) -> Result<(), u64>;
    /// Copy into mapped, writable user memory.
    fn write(&self, va: u64, data: &[u8]) -> Result<(), u64>;
    /// Map every page of `mem` at `va` (rw- if `writable`, else r--; never
    /// executable). The space keeps a handle to `mem` until unmapped.
    fn map_shared(&self, va: u64, mem: &Self::Shared, writable: bool) -> Result<(), Errno>;
    /// Remove the mapping [`map_shared`](Self::map_shared) made at `va`
    /// (all CPUs stop seeing it first).
    fn unmap_shared(&self, va: u64);
}

/// What an area holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmaKind {
    /// ELF segments.
    Image,
    /// `brk` heap.
    Heap,
    /// Main-thread stack.
    Stack,
    /// Anonymous `mmap`.
    Anon,
    /// Private copy of a file (`mmap` of a file).
    File,
    /// Shared device memory (`MAP_SHARED` of a `/dev/dri` buffer).
    Device,
}

/// One device mapping: chunks of shared memory mapped back to back.
struct DeviceMap<M> {
    end: u64,
    chunks: Vec<(u64, M)>,
    writable: bool,
}

/// One virtual memory area `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vma {
    /// End (exclusive).
    pub end: u64,
    /// Permissions.
    pub prot: Prot,
    /// Contents.
    pub kind: VmaKind,
}

/// A process address space with its areas and pages.
pub struct Mm<S: UserSpace> {
    space: S,
    vmas: BTreeMap<u64, Vma>,
    mapped: BTreeMap<u64, Prot>,
    parked: BTreeMap<u64, S::Page>,
    devices: BTreeMap<u64, DeviceMap<S::Shared>>,
    /// Start of the heap.
    pub brk_start: u64,
    /// Current program break.
    pub brk: u64,
    /// Highest page count reached.
    pub peak_pages: usize,
    /// Pages populated on demand (faults + kernel copies).
    pub demand_faults: u64,
}

impl<S: UserSpace> core::fmt::Debug for Mm<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Mm({} areas, {} pages, brk {:#x})", self.vmas.len(), self.pages(), self.brk)
    }
}

/// Access kind of a fault or copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Load.
    Read,
    /// Store.
    Write,
    /// Instruction fetch.
    Exec,
}

impl Access {
    fn allowed(self, p: Prot) -> bool {
        match self {
            Access::Read => p.readable(),
            Access::Write => p.contains(Prot::WRITE),
            Access::Exec => p.contains(Prot::EXEC),
        }
    }
}

impl<S: UserSpace> Mm<S> {
    /// Empty memory over `space`.
    pub fn new(space: S) -> Self {
        Self {
            space,
            vmas: BTreeMap::new(),
            mapped: BTreeMap::new(),
            parked: BTreeMap::new(),
            devices: BTreeMap::new(),
            brk_start: 0,
            brk: 0,
            peak_pages: 0,
            demand_faults: 0,
        }
    }

    /// The underlying space.
    pub fn space(&self) -> &S {
        &self.space
    }

    /// Pages held (mapped + parked).
    pub fn pages(&self) -> usize {
        self.mapped.len() + self.parked.len()
    }

    /// Pages of device memory mapped (not private memory).
    pub fn device_pages(&self) -> usize {
        self.devices.values().map(|d| d.chunks.iter().map(|c| popcorn_gpu::Memory::pages(&c.1)).sum::<usize>()).sum()
    }

    /// Bytes of address space in areas.
    pub fn vsize(&self) -> u64 {
        self.vmas.iter().map(|(s, v)| v.end - s).sum()
    }

    /// The area containing `addr`.
    pub fn vma(&self, addr: u64) -> Option<(u64, Vma)> {
        let (&s, &v) = self.vmas.range(..=addr).next_back()?;
        (addr < v.end).then_some((s, v))
    }

    /// Areas, in address order.
    pub fn vmas(&self) -> impl Iterator<Item = (u64, Vma)> + '_ {
        self.vmas.iter().map(|(&s, &v)| (s, v))
    }

    /// Permissions of the mapped page at `page`, if populated.
    pub fn page_prot(&self, page: u64) -> Option<Prot> {
        self.mapped.get(&page).copied()
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.vmas.range(..end).next_back().is_some_and(|(_, v)| v.end > start)
    }

    fn insert(&mut self, start: u64, end: u64, prot: Prot, kind: VmaKind) {
        if start < end {
            self.vmas.insert(start, Vma { end, prot, kind });
        }
    }

    /// Split the area containing `addr` (strictly inside) in two.
    fn split(&mut self, addr: u64) {
        if let Some((s, v)) = self.vma(addr)
            && s < addr
        {
            self.vmas.insert(s, Vma { end: addr, ..v });
            self.vmas.insert(addr, v);
        }
    }

    fn charge(&mut self) -> Result<(), Errno> {
        if self.pages() >= MAX_PAGES {
            return Err(ENOMEM);
        }
        Ok(())
    }

    fn note_peak(&mut self) {
        self.peak_pages = self.peak_pages.max(self.pages());
    }

    /// Populate `page` with `init` and map it `prot` (NONE: parked).
    fn populate(&mut self, page: u64, prot: Prot, init: &[u8]) -> Result<(), Errno> {
        self.charge()?;
        let p = self.space.alloc_page(init)?;
        if prot == Prot::NONE {
            self.parked.insert(page, p);
        } else {
            self.space.map(page, p, prot)?;
            self.mapped.insert(page, prot);
        }
        self.note_peak();
        Ok(())
    }

    /// Drop the page at `page`, wherever it is.
    fn drop_page(&mut self, page: u64) {
        if self.mapped.remove(&page).is_some() {
            if let Some(p) = self.space.unmap(page) {
                self.space.free_page(p);
            }
        } else if let Some(p) = self.parked.remove(&page) {
            self.space.free_page(p);
        }
    }

    /// Give `page` new permissions, keeping its contents.
    fn reprotect(&mut self, page: u64, prot: Prot) -> Result<(), Errno> {
        if let Some(old) = self.mapped.get(&page).copied() {
            if old == prot {
                return Ok(());
            }
            let p = self.space.unmap(page).ok_or(EFAULT)?;
            self.mapped.remove(&page);
            if prot == Prot::NONE {
                self.parked.insert(page, p);
            } else {
                self.space.map(page, p, prot)?;
                self.mapped.insert(page, prot);
            }
        } else if prot != Prot::NONE
            && let Some(p) = self.parked.remove(&page)
        {
            self.space.map(page, p, prot)?;
            self.mapped.insert(page, prot);
        }
        Ok(())
    }

    fn pages_in(&self, start: u64, end: u64) -> Vec<u64> {
        self.mapped.range(start..end).map(|(&p, _)| p).chain(self.parked.range(start..end).map(|(&p, _)| p)).collect()
    }

    /// Remove every area and page in `[start, end)` (page aligned). A device
    /// mapping that intersects the range is removed whole.
    pub fn unmap_range(&mut self, start: u64, end: u64) {
        let (mut start, mut end) = (start, end);
        let hit: Vec<u64> = self.devices.range(..end).filter(|(_, d)| d.end > start).map(|(&s, _)| s).collect();
        for s in hit {
            if let Some(d) = self.devices.remove(&s) {
                start = start.min(s);
                end = end.max(d.end);
                for (va, _) in d.chunks {
                    self.space.unmap_shared(va);
                }
            }
        }
        self.split(start);
        self.split(end);
        let doomed: Vec<u64> = self.vmas.range(start..end).map(|(&s, _)| s).collect();
        for s in doomed {
            self.vmas.remove(&s);
        }
        for p in self.pages_in(start, end) {
            self.drop_page(p);
        }
    }

    /// A free range of `len` bytes below the mmap top (highest first).
    fn find_free(&self, len: u64) -> Option<u64> {
        let mut top = MMAP_TOP;
        for (&s, v) in self.vmas.range(..MMAP_TOP).rev() {
            if v.end <= top && top - v.end >= len {
                return Some(top - len);
            }
            top = top.min(s);
        }
        (top >= len && top - len >= USER_BOTTOM).then(|| top - len)
    }

    /// Anonymous mapping (zero-filled on demand). `fixed` replaces whatever
    /// is there; `noreplace` fails with `EEXIST` instead; otherwise `hint`
    /// is used if free.
    pub fn map_anon(
        &mut self,
        hint: u64,
        len: u64,
        prot: Prot,
        kind: VmaKind,
        fixed: bool,
        noreplace: bool,
    ) -> Result<u64, Errno> {
        if prot.is_wx() {
            return Err(EACCES);
        }
        if len == 0 {
            return Err(EINVAL);
        }
        let len = page_up(len);
        let start = if fixed || noreplace {
            if !hint.is_multiple_of(PAGE) {
                return Err(EINVAL);
            }
            let end = hint.checked_add(len).ok_or(ENOMEM)?;
            if hint < USER_BOTTOM || end > USER_TOP {
                return Err(ENOMEM);
            }
            if self.overlaps(hint, end) {
                if noreplace {
                    return Err(EEXIST);
                }
                self.unmap_range(hint, end);
            }
            hint
        } else {
            let h = page_down(hint);
            match h.checked_add(len) {
                Some(end) if h >= USER_BOTTOM && end <= MMAP_TOP && !self.overlaps(h, end) => h,
                _ => self.find_free(len).ok_or(ENOMEM)?,
            }
        };
        self.insert(start, start + len, prot, kind);
        Ok(start)
    }

    /// Map shared device memory `chunks` (back to back) for `len` bytes:
    /// `MAP_SHARED` of a device. Whole chunks are mapped, so the area may be
    /// longer than `len`. Never executable; `fixed` replaces what is there.
    pub fn map_device(
        &mut self,
        hint: u64,
        len: u64,
        prot: Prot,
        chunks: &[S::Shared],
        fixed: bool,
    ) -> Result<u64, Errno> {
        if prot.contains(Prot::EXEC) {
            return Err(EACCES);
        }
        if prot == Prot::NONE || len == 0 {
            return Err(EINVAL);
        }
        let total: u64 = chunks.iter().map(|c| popcorn_gpu::Memory::pages(c) as u64 * PAGE).sum();
        if total < page_up(len) {
            return Err(EINVAL);
        }
        // Buffer memory is mapped in whole chunks, so a short mapping covers
        // a little more than asked. At a fixed address that would replace
        // the caller's pages past `len`: refuse it there.
        if fixed && total != page_up(len) {
            return Err(EINVAL);
        }
        let start = self.map_anon(hint, total, prot, VmaKind::Device, fixed, false)?;
        let writable = prot.contains(Prot::WRITE);
        let mut mapped = Vec::with_capacity(chunks.len());
        let mut va = start;
        for c in chunks {
            if let Err(e) = self.space.map_shared(va, c, writable) {
                for (v, _) in mapped {
                    self.space.unmap_shared(v);
                }
                self.vmas.remove(&start);
                return Err(e);
            }
            mapped.push((va, c.clone()));
            va += popcorn_gpu::Memory::pages(c) as u64 * PAGE;
        }
        self.devices.insert(start, DeviceMap { end: start + total, chunks: mapped, writable });
        Ok(start)
    }

    fn touches_device(&self, start: u64, end: u64) -> bool {
        self.devices.range(..end).next_back().is_some_and(|(_, d)| d.end > start)
    }

    /// `munmap`.
    pub fn munmap(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        if !addr.is_multiple_of(PAGE) || len == 0 {
            return Err(EINVAL);
        }
        let end = addr.checked_add(page_up(len)).filter(|&e| e <= USER_TOP).ok_or(EINVAL)?;
        self.unmap_range(addr, end);
        Ok(())
    }

    /// `mremap` without moving: the old range must lie in one area
    /// (`EFAULT` otherwise); shrinking unmaps the tail, growing extends the
    /// area in place if the space after it is free (`ENOMEM` if not:
    /// callers fall back to copying).
    pub fn mremap(&mut self, addr: u64, old: u64, new: u64) -> Result<u64, Errno> {
        if !addr.is_multiple_of(PAGE) || new == 0 {
            return Err(EINVAL);
        }
        let (old, new) = (page_up(old.max(1)), page_up(new));
        let old_end = addr.checked_add(old).filter(|&e| e <= USER_TOP).ok_or(EFAULT)?;
        let (_, v) = self.vma(addr).ok_or(EFAULT)?;
        if old_end > v.end {
            return Err(EFAULT);
        }
        if v.kind == VmaKind::Device {
            return Err(EINVAL);
        }
        if new <= old {
            self.unmap_range(addr + new, old_end);
            return Ok(addr);
        }
        let new_end = addr.checked_add(new).filter(|&e| e <= USER_TOP).ok_or(ENOMEM)?;
        if old_end != v.end || self.overlaps(old_end, new_end) {
            return Err(ENOMEM);
        }
        self.insert(old_end, new_end, v.prot, v.kind);
        Ok(addr)
    }

    /// `mprotect`: the whole range must be mapped; never W+X.
    pub fn mprotect(&mut self, addr: u64, len: u64, prot: Prot) -> Result<(), Errno> {
        if !addr.is_multiple_of(PAGE) {
            return Err(EINVAL);
        }
        if prot.is_wx() {
            return Err(EACCES);
        }
        let end = addr.checked_add(page_up(len)).filter(|&e| e <= USER_TOP).ok_or(ENOMEM)?;
        if addr == end {
            return Ok(());
        }
        let mut at = addr;
        while at < end {
            let (_, v) = self.vma(at).ok_or(ENOMEM)?;
            at = v.end;
        }
        // Device mappings keep the permissions they were mapped with.
        if self.touches_device(addr, end) {
            let same = self.vmas.range(..end).filter(|(_, v)| v.end > addr).all(|(_, v)| v.prot == prot);
            return if same {
                Ok(())
            } else if prot.contains(Prot::EXEC) {
                Err(EACCES)
            } else {
                Err(EINVAL)
            };
        }
        self.split(addr);
        self.split(end);
        let starts: Vec<u64> = self.vmas.range(addr..end).map(|(&s, _)| s).collect();
        for s in starts {
            if let Some(v) = self.vmas.get_mut(&s) {
                v.prot = prot;
            }
        }
        for p in self.pages_in(addr, end) {
            self.reprotect(p, prot)?;
        }
        Ok(())
    }

    /// `brk`: move the break (growing maps lazily, shrinking frees);
    /// returns the (possibly unchanged) break.
    pub fn set_brk(&mut self, new: u64) -> u64 {
        if new < self.brk_start || new >= MMAP_TOP {
            return self.brk;
        }
        let (old_end, new_end) = (page_up(self.brk), page_up(new));
        if new_end > old_end {
            if self.overlaps(old_end, new_end) {
                return self.brk;
            }
            // Extend the heap area (or create it).
            match self.vma(old_end.saturating_sub(1)) {
                Some((s, v)) if v.kind == VmaKind::Heap && v.end == old_end => {
                    self.vmas.insert(s, Vma { end: new_end, ..v });
                }
                _ => self.insert(old_end, new_end, Prot::RW, VmaKind::Heap),
            }
        } else if new_end < old_end {
            self.unmap_range(new_end, old_end);
        }
        self.brk = new;
        self.brk
    }

    /// A page fault at `addr`: populate it if an area allows `access`.
    /// `Ok` also for a fault that is already resolved (raced with another
    /// thread or `mprotect`).
    pub fn fault(&mut self, addr: u64, access: Access) -> Result<(), Errno> {
        let page = page_down(addr);
        if let Some(p) = self.mapped.get(&page) {
            return if access.allowed(*p) { Ok(()) } else { Err(EFAULT) };
        }
        if self.parked.contains_key(&page) {
            return Err(EFAULT);
        }
        let (_, v) = self.vma(addr).ok_or(EFAULT)?;
        // Device pages are always mapped: a fault there is a violation, and
        // the kernel does not copy through them.
        if !access.allowed(v.prot) || v.kind == VmaKind::Device {
            return Err(EFAULT);
        }
        self.populate(page, v.prot, &[])?;
        self.demand_faults += 1;
        Ok(())
    }

    /// Whether `addr` lies in a mapping (populated, parked `PROT_NONE` or
    /// an area): a fault there was refused (`SEGV_ACCERR`), not unmapped
    /// (`SEGV_MAPERR`).
    pub fn covers(&self, addr: u64) -> bool {
        let page = page_down(addr);
        self.mapped.contains_key(&page) || self.parked.contains_key(&page) || self.vma(addr).is_some()
    }

    /// Populate `page` (inside an area, not yet populated) with `init`,
    /// with the area's permissions (file mappings).
    pub fn fill(&mut self, page: u64, init: &[u8]) -> Result<(), Errno> {
        let (_, v) = self.vma(page).ok_or(EFAULT)?;
        if v.kind == VmaKind::Device {
            return Err(EFAULT);
        }
        if !page.is_multiple_of(PAGE) || init.len() > PAGE as usize {
            return Err(EINVAL);
        }
        if self.mapped.contains_key(&page) || self.parked.contains_key(&page) {
            return Err(EEXIST);
        }
        self.populate(page, v.prot, init)
    }

    /// Make `[addr, addr + len)` accessible for a kernel copy.
    fn ensure(&mut self, addr: u64, len: usize, access: Access) -> Result<(), Errno> {
        if len == 0 {
            return Ok(());
        }
        let end = addr.checked_add(len as u64).filter(|&e| e <= USER_TOP).ok_or(EFAULT)?;
        let mut page = page_down(addr);
        while page < end {
            self.fault(page, access)?;
            page += PAGE;
        }
        Ok(())
    }

    /// The shared chunk mapped at `va`: (chunk, offset in it, writable,
    /// end of the chunk's mapping).
    fn device_at(&self, va: u64) -> Option<(S::Shared, u64, bool, u64)> {
        let (_, d) = self.devices.range(..=va).next_back().filter(|(_, d)| d.end > va)?;
        d.chunks.iter().find_map(|(cva, c)| {
            let end = cva + popcorn_gpu::Memory::pages(c) as u64 * PAGE;
            (*cva <= va && va < end).then(|| (c.clone(), va - cva, d.writable, end))
        })
    }

    /// Copy user memory into `buf` (`EFAULT` if not readable). Shared
    /// mappings are read as atomics.
    pub fn copy_in(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let end = addr.checked_add(buf.len() as u64).ok_or(EFAULT)?;
        if !self.touches_device(addr, end) {
            self.ensure(addr, buf.len(), Access::Read)?;
            return self.space.read(addr, buf).map_err(|_| EFAULT);
        }
        let mut done = 0;
        while done < buf.len() {
            let va = addr + done as u64;
            let rest = buf.len() - done;
            if let Some((c, off, _, cend)) = self.device_at(va) {
                let k = ((cend - va) as usize).min(rest);
                crate::shm::mem_read(core::slice::from_ref(&c), off, &mut buf[done..done + k]);
                done += k;
            } else {
                let k = ((page_down(va) + PAGE - va) as usize).min(rest);
                self.ensure(va, k, Access::Read)?;
                self.space.read(va, &mut buf[done..done + k]).map_err(|_| EFAULT)?;
                done += k;
            }
        }
        Ok(())
    }

    /// Copy `data` to user memory (`EFAULT` if not writable). Shared
    /// mappings are written as atomics.
    pub fn copy_out(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        let end = addr.checked_add(data.len() as u64).ok_or(EFAULT)?;
        if !self.touches_device(addr, end) {
            self.ensure(addr, data.len(), Access::Write)?;
            return self.space.write(addr, data).map_err(|_| EFAULT);
        }
        // Check the whole range first: nothing is written on EFAULT.
        let mut va = addr;
        while va < end {
            match self.device_at(va) {
                Some((_, _, true, cend)) => va = cend.min(end),
                Some(_) => return Err(EFAULT),
                None => {
                    let k = (page_down(va) + PAGE).min(end) - va;
                    self.ensure(va, k as usize, Access::Write)?;
                    va += k;
                }
            }
        }
        let mut done = 0;
        while done < data.len() {
            let va = addr + done as u64;
            let rest = data.len() - done;
            if let Some((c, off, _, cend)) = self.device_at(va) {
                let k = ((cend - va) as usize).min(rest);
                crate::shm::mem_write(core::slice::from_ref(&c), off, &data[done..done + k]);
                done += k;
            } else {
                let k = ((page_down(va) + PAGE - va) as usize).min(rest);
                self.space.write(va, &data[done..done + k]).map_err(|_| EFAULT)?;
                done += k;
            }
        }
        Ok(())
    }

    /// Identities ([`popcorn_gpu::Memory::id`]) of every shared chunk
    /// mapped, with whether its mapping is writable.
    pub fn device_ids(&self) -> impl Iterator<Item = (u64, bool)> + '_ {
        self.devices.values().flat_map(|d| d.chunks.iter().map(move |(_, c)| (popcorn_gpu::Memory::id(c), d.writable)))
    }

    /// Identities of the shared chunks mapped in `[start, end)`.
    pub fn device_ids_in(&self, start: u64, end: u64) -> impl Iterator<Item = u64> + '_ {
        self.devices.values().flat_map(move |d| {
            d.chunks.iter().filter_map(move |(va, c)| {
                let cend = va + popcorn_gpu::Memory::pages(c) as u64 * PAGE;
                (*va < end && cend > start).then(|| popcorn_gpu::Memory::id(c))
            })
        })
    }

    /// Read a little-endian u64.
    pub fn read_u64(&mut self, addr: u64) -> Result<u64, Errno> {
        let mut b = [0u8; 8];
        self.copy_in(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    /// Read a little-endian u32.
    pub fn read_u32(&mut self, addr: u64) -> Result<u32, Errno> {
        let mut b = [0u8; 4];
        self.copy_in(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    /// Write a little-endian u32.
    pub fn write_u32(&mut self, addr: u64, v: u32) -> Result<(), Errno> {
        self.copy_out(addr, &v.to_le_bytes())
    }

    /// Write a little-endian u64.
    pub fn write_u64(&mut self, addr: u64, v: u64) -> Result<(), Errno> {
        self.copy_out(addr, &v.to_le_bytes())
    }

    /// Read a NUL-terminated string of at most `max` bytes (without the NUL).
    pub fn read_cstr(&mut self, addr: u64, max: usize) -> Result<Vec<u8>, Errno> {
        let mut out = Vec::new();
        let mut at = addr;
        loop {
            let n = (PAGE - at % PAGE) as usize;
            let mut chunk = alloc::vec![0u8; n];
            self.copy_in(at, &mut chunk)?;
            if let Some(z) = chunk.iter().position(|&b| b == 0) {
                out.extend_from_slice(&chunk[..z]);
                return Ok(out);
            }
            out.extend_from_slice(&chunk);
            if out.len() > max {
                return Err(crate::errno::ENAMETOOLONG);
            }
            at += n as u64;
        }
    }

    /// Load an executable: one area per run of pages with equal
    /// permissions, pages with file data populated now, `.bss`-only pages
    /// on demand. Sets the break after the image.
    pub fn load_image(&mut self, img: &Image, file: &[u8]) -> Result<(), Errno> {
        self.load_segments(img, file)?;
        let end = img.end();
        self.brk_start = end;
        self.brk = end;
        Ok(())
    }

    /// Load an image's segments like [`load_image`](Self::load_image)
    /// without touching the break (a program interpreter beside the
    /// program). Refuses (`EEXIST`) an image overlapping existing areas.
    pub fn load_segments(&mut self, img: &Image, file: &[u8]) -> Result<(), Errno> {
        let first = page_down(img.segments[0].vaddr);
        let end = img.end();
        if self.overlaps(first, end) {
            return Err(EEXIST);
        }
        let mut run: Option<(u64, Prot)> = None;
        let mut page = first;
        while page <= end {
            let prot = if page < end { img.page_prot(page) } else { Prot::NONE };
            let covered =
                page < end && img.segments.iter().any(|s| page_down(s.vaddr) <= page && page < page_up(s.end()));
            let next = covered.then_some(prot);
            match (run, next) {
                (Some((_, p)), Some(q)) if p == q => {}
                (r, n) => {
                    if let Some((s, p)) = r {
                        self.insert(s, page, p, VmaKind::Image);
                    }
                    run = n.map(|q| (page, q));
                }
            }
            if covered {
                let mut buf = [0u8; PAGE as usize];
                let mut has_data = false;
                for s in &img.segments {
                    let lo = s.vaddr.max(page);
                    let hi = (s.vaddr + s.filesz).min(page + PAGE);
                    if lo < hi {
                        let off = (s.offset + (lo - s.vaddr)) as usize;
                        let len = (hi - lo) as usize;
                        buf[(lo - page) as usize..][..len].copy_from_slice(&file[off..off + len]);
                        has_data = true;
                    }
                }
                if has_data {
                    self.populate(page, prot, &buf)?;
                }
            }
            page += PAGE;
        }
        Ok(())
    }

    /// Create the main stack area and write `image` to its top.
    pub fn load_stack(&mut self, image: &[u8]) -> Result<(), Errno> {
        self.insert(STACK_TOP - STACK_SIZE, STACK_TOP, Prot::RW, VmaKind::Stack);
        self.copy_out(STACK_TOP - image.len() as u64, image)
    }

    /// A private copy of this memory in `space` (fork): areas, break and
    /// every page's contents.
    pub fn fork(&self, space: S) -> Result<Mm<S>, Errno> {
        let mut m = Mm::new(space);
        m.vmas = self.vmas.clone();
        m.brk_start = self.brk_start;
        m.brk = self.brk;
        let mut buf = alloc::vec![0u8; PAGE as usize];
        let copy = |m: &mut Mm<S>, page: u64, prot: Prot, buf: &[u8]| m.populate(page, prot, buf);
        for (&page, &prot) in &self.mapped {
            if let Err(e) =
                self.space.read(page, &mut buf).map_err(|_| EFAULT).and_then(|()| copy(&mut m, page, prot, &buf))
            {
                m.release();
                return Err(e);
            }
        }
        for (&page, p) in &self.parked {
            self.space.page_bytes(p, &mut buf);
            if let Err(e) = copy(&mut m, page, Prot::NONE, &buf) {
                m.release();
                return Err(e);
            }
        }
        // Shared mappings stay shared: the child maps the same memory.
        for (&start, d) in &self.devices {
            let mut chunks = Vec::with_capacity(d.chunks.len());
            for (va, c) in &d.chunks {
                if let Err(e) = m.space.map_shared(*va, c, d.writable) {
                    for (v, _) in chunks {
                        m.space.unmap_shared(v);
                    }
                    m.release();
                    return Err(e);
                }
                chunks.push((*va, c.clone()));
            }
            m.devices.insert(start, DeviceMap { end: d.end, chunks, writable: d.writable });
        }
        Ok(m)
    }

    /// Whether any device memory is mapped (such a space cannot be
    /// checkpointed: device memory is not the process's to copy).
    pub fn has_devices(&self) -> bool {
        !self.devices.is_empty()
    }

    /// Visit every private page in address order with its permissions and
    /// contents (parked pages as `Prot::NONE`): a checkpoint's copy. Stops at
    /// the first error `f` returns.
    pub fn for_each_page<E>(
        &self,
        mut f: impl FnMut(u64, Prot, &[u8; PAGE as usize]) -> Result<(), E>,
        unreadable: impl Fn(u64) -> E,
    ) -> Result<(), E> {
        let mut buf = [0u8; PAGE as usize];
        let mut parked = self.parked.iter().peekable();
        let mut mapped = self.mapped.iter().peekable();
        loop {
            let take_mapped = match (mapped.peek(), parked.peek()) {
                (Some((m, _)), Some((p, _))) => m < p,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => return Ok(()),
            };
            if take_mapped {
                let (&va, &prot) = mapped.next().expect("peeked");
                self.space.read(va, &mut buf).map_err(|_| unreadable(va))?;
                f(va, prot, &buf)?;
            } else {
                let (&va, p) = parked.next().expect("peeked");
                self.space.page_bytes(p, &mut buf);
                f(va, Prot::NONE, &buf)?;
            }
        }
    }

    /// Memory rebuilt from a checkpoint: `areas` (start, end, prot, kind)
    /// in address order, page aligned, inside the user range, never W+X and
    /// never device memory, then the heap bounds. Pages follow with
    /// [`restore_page`](Self::restore_page). On error nothing is kept.
    pub fn rebuild(
        space: S,
        areas: impl IntoIterator<Item = (u64, u64, Prot, VmaKind)>,
        brk_start: u64,
        brk: u64,
    ) -> Result<Self, Errno> {
        let mut m = Mm::new(space);
        let mut last = USER_BOTTOM;
        for (start, end, prot, kind) in areas {
            let ok = start >= last
                && start < end
                && end <= USER_TOP
                && start.is_multiple_of(PAGE)
                && end.is_multiple_of(PAGE)
                && !prot.is_wx()
                && kind != VmaKind::Device;
            if !ok {
                return Err(EINVAL);
            }
            m.vmas.insert(start, Vma { end, prot, kind });
            last = end;
        }
        if brk < brk_start || brk > USER_TOP {
            return Err(EINVAL);
        }
        m.brk_start = brk_start;
        m.brk = brk;
        Ok(m)
    }

    /// Put a checkpointed page back: inside an area, with exactly the
    /// area's permissions (`Prot::NONE` for a parked page of a `PROT_NONE`
    /// area), not populated yet, pages in increasing order.
    pub fn restore_page(&mut self, va: u64, prot: Prot, data: &[u8; PAGE as usize]) -> Result<(), Errno> {
        let (_, v) = self.vma(va).ok_or(EINVAL)?;
        if !va.is_multiple_of(PAGE) || v.prot != prot || prot.is_wx() {
            return Err(EINVAL);
        }
        if self.mapped.contains_key(&va) || self.parked.contains_key(&va) {
            return Err(EEXIST);
        }
        self.populate(va, prot, data)
    }

    /// Give every page back; returns the space (now empty).
    pub fn release(mut self) -> S {
        let pages: Vec<u64> = self.mapped.keys().chain(self.parked.keys()).copied().collect();
        for p in pages {
            self.drop_page(p);
        }
        for (_, d) in core::mem::take(&mut self.devices) {
            for (va, _) in d.chunks {
                self.space.unmap_shared(va);
            }
        }
        self.vmas.clear();
        self.space
    }

    /// `/proc/<pid>/maps` text.
    pub fn maps(&self, exe: &str) -> String {
        let mut out = String::new();
        for (s, v) in self.vmas() {
            let l = v.prot.letters();
            let name = match v.kind {
                VmaKind::Image => exe,
                VmaKind::Heap => "[heap]",
                VmaKind::Stack => "[stack]",
                VmaKind::Device => "/dev/dri/card0",
                VmaKind::Anon | VmaKind::File => "",
            };
            let share = if v.kind == VmaKind::Device { 's' } else { 'p' };
            let _ = writeln!(
                out,
                "{:08x}-{:08x} {}{}{}{} 00000000 00:00 0 {}",
                s, v.end, l[0] as char, l[1] as char, l[2] as char, share, name
            );
        }
        out
    }
}

#[cfg(test)]
pub(crate) mod mock {
    //! A user space in a hash map, counting pages in and out.
    use super::*;
    use alloc::boxed::Box;
    use core::cell::RefCell;
    use std::collections::HashMap;
    use std::rc::Rc;

    #[derive(Default, Debug)]
    pub struct State {
        pub pages: HashMap<u64, (Box<[u8; 4096]>, Prot)>,
        pub live: i64,
        pub allocs: u64,
        /// Shared mappings: start -> (memory, writable).
        pub shared: HashMap<u64, (popcorn_gpu::soft::SoftMemory, bool)>,
    }

    /// Shared so tests can inspect it after handing a clone to an `Mm`.
    #[derive(Clone, Default, Debug)]
    pub struct MockSpace(pub Rc<RefCell<State>>);

    impl MockSpace {
        pub fn live(&self) -> i64 {
            self.0.borrow().live
        }
        pub fn prot(&self, va: u64) -> Option<Prot> {
            self.0.borrow().pages.get(&va).map(|p| p.1)
        }
        /// The shared memory mapped at `va` (start of a chunk) and whether it is writable.
        pub fn shared_at(&self, va: u64) -> Option<(popcorn_gpu::soft::SoftMemory, bool)> {
            self.0.borrow().shared.get(&va).cloned()
        }
        /// Shared chunks mapped.
        pub fn shared_maps(&self) -> usize {
            self.0.borrow().shared.len()
        }
    }

    impl UserSpace for MockSpace {
        type Page = Box<[u8; 4096]>;
        type Shared = popcorn_gpu::soft::SoftMemory;
        fn map_shared(&self, va: u64, mem: &Self::Shared, writable: bool) -> Result<(), Errno> {
            let mut s = self.0.borrow_mut();
            let pages = popcorn_gpu::Memory::pages(mem) as u64;
            for i in 0..pages {
                assert!(!s.pages.contains_key(&(va + i * PAGE)), "mock: shared over private at {va:#x}");
            }
            assert!(s.shared.insert(va, (mem.clone(), writable)).is_none(), "mock: double shared map");
            Ok(())
        }
        fn unmap_shared(&self, va: u64) {
            assert!(self.0.borrow_mut().shared.remove(&va).is_some(), "mock: unmap of unmapped shared {va:#x}");
        }
        fn alloc_page(&self, init: &[u8]) -> Result<Self::Page, Errno> {
            let mut s = self.0.borrow_mut();
            s.live += 1;
            s.allocs += 1;
            let mut p = Box::new([0u8; 4096]);
            p[..init.len()].copy_from_slice(init);
            Ok(p)
        }
        fn free_page(&self, _: Self::Page) {
            self.0.borrow_mut().live -= 1;
        }
        fn page_bytes(&self, page: &Self::Page, out: &mut [u8]) {
            out.copy_from_slice(&page[..out.len()]);
        }
        fn map(&self, va: u64, page: Self::Page, prot: Prot) -> Result<(), Errno> {
            assert!(prot != Prot::NONE && !prot.is_wx(), "mock: bad prot {prot:?}");
            let old = self.0.borrow_mut().pages.insert(va, (page, prot));
            assert!(old.is_none(), "mock: double map at {va:#x}");
            Ok(())
        }
        fn unmap(&self, va: u64) -> Option<Self::Page> {
            self.0.borrow_mut().pages.remove(&va).map(|p| p.0)
        }
        fn read(&self, va: u64, buf: &mut [u8]) -> Result<(), u64> {
            let s = self.0.borrow();
            for (i, b) in buf.iter_mut().enumerate() {
                let a = va + i as u64;
                let p = s.pages.get(&page_down(a)).ok_or(a)?;
                *b = p.0[(a % PAGE) as usize];
            }
            Ok(())
        }
        fn write(&self, va: u64, data: &[u8]) -> Result<(), u64> {
            let mut s = self.0.borrow_mut();
            for (i, b) in data.iter().enumerate() {
                let a = va + i as u64;
                let p = s.pages.get_mut(&page_down(a)).ok_or(a)?;
                if !p.1.contains(Prot::WRITE) {
                    return Err(a);
                }
                p.0[(a % PAGE) as usize] = *b;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::MockSpace;
    use super::*;

    fn mm() -> (Mm<MockSpace>, MockSpace) {
        let s = MockSpace::default();
        (Mm::new(s.clone()), s)
    }

    #[test]
    fn anonymous_memory_is_lazy_and_zeroed() {
        let (mut m, s) = mm();
        let a = m.map_anon(0, 3 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        assert_eq!(a + 3 * PAGE, MMAP_TOP, "top-down placement");
        assert_eq!(s.live(), 0, "nothing populated yet");
        m.copy_out(a + PAGE + 10, b"hello").unwrap();
        assert_eq!(s.live(), 1, "only the touched page");
        let mut b = [1u8; 7];
        m.copy_in(a + PAGE + 9, &mut b).unwrap();
        assert_eq!(&b, b"\0hello\0");
        m.fault(a, Access::Write).unwrap();
        assert_eq!(m.fault(a, Access::Exec), Err(EFAULT), "rw- is not executable");
        assert_eq!(m.demand_faults, 2);
        m.release();
        assert_eq!(s.live(), 0, "every page given back");
    }

    #[test]
    fn write_and_execute_never_meet() {
        let (mut m, s) = mm();
        let wx = Prot::WRITE.union(Prot::EXEC);
        assert_eq!(m.map_anon(0, PAGE, wx, VmaKind::Anon, false, false), Err(EACCES));
        assert_eq!(m.map_anon(0, PAGE, Prot::RW.union(Prot::EXEC), VmaKind::Anon, false, false), Err(EACCES));
        let a = m.map_anon(0, 2 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        m.copy_out(a, &[0xc3]).unwrap();
        assert_eq!(m.mprotect(a, PAGE, Prot::RW.union(Prot::EXEC)), Err(EACCES));
        assert_eq!(s.prot(a), Some(Prot::RW), "unchanged after the refusal");
        // W -> X is a transition, not a mix: allowed, and the data stays.
        m.mprotect(a, PAGE, Prot::READ.union(Prot::EXEC)).unwrap();
        assert_eq!(s.prot(a), Some(Prot::READ.union(Prot::EXEC)));
        assert_eq!(m.copy_out(a, &[0x90]), Err(EFAULT), "kernel copies honour r-x too");
        let mut b = [0u8; 1];
        m.copy_in(a, &mut b).unwrap();
        assert_eq!(b, [0xc3]);
        assert_eq!(m.vmas().count(), 2, "the area was split at the protection boundary");
        m.release();
        assert_eq!(s.live(), 0);
    }

    #[test]
    fn prot_none_parks_and_restores_contents() {
        let (mut m, s) = mm();
        let a = m.map_anon(0, PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        m.copy_out(a, b"keep").unwrap();
        m.mprotect(a, PAGE, Prot::NONE).unwrap();
        assert_eq!(s.prot(a), None, "unmapped while PROT_NONE");
        assert_eq!(m.fault(a, Access::Read), Err(EFAULT));
        assert_eq!(s.live(), 1, "but the page is kept");
        m.mprotect(a, PAGE, Prot::READ).unwrap();
        let mut b = [0u8; 4];
        m.copy_in(a, &mut b).unwrap();
        assert_eq!(&b, b"keep");
        assert_eq!(m.mprotect(a + PAGE, PAGE, Prot::READ), Err(ENOMEM), "unmapped range");
        m.release();
        assert_eq!(s.live(), 0);
    }

    #[test]
    fn munmap_splits_and_frees() {
        let (mut m, s) = mm();
        let a = m.map_anon(0, 4 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        for i in 0..4 {
            m.copy_out(a + i * PAGE, &[i as u8]).unwrap();
        }
        m.munmap(a + PAGE, 2 * PAGE).unwrap();
        assert_eq!(s.live(), 2);
        assert_eq!(m.vmas().count(), 2);
        let mut b = [0u8; 1];
        assert_eq!(m.copy_in(a + PAGE, &mut b), Err(EFAULT));
        m.copy_in(a + 3 * PAGE, &mut b).unwrap();
        assert_eq!(b, [3]);
        assert_eq!(m.munmap(a + 1, PAGE), Err(EINVAL));
        // MAP_FIXED over the hole, NOREPLACE over a live page.
        assert_eq!(m.map_anon(a + PAGE, PAGE, Prot::READ, VmaKind::Anon, true, false), Ok(a + PAGE));
        assert_eq!(m.map_anon(a, PAGE, Prot::READ, VmaKind::Anon, false, true), Err(EEXIST));
        m.map_anon(a, PAGE, Prot::READ, VmaKind::Anon, true, false).unwrap();
        assert_eq!(s.live(), 1, "MAP_FIXED replaced (and freed) the old page");
        m.release();
        assert_eq!(s.live(), 0);
    }

    #[test]
    fn mremap_resizes_in_place_or_refuses() {
        let (mut m, s) = mm();
        let a = m.map_anon(0, 2 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        m.copy_out(a + PAGE, b"x").unwrap();
        assert_eq!(m.mremap(a, PAGE, 2 * PAGE), Err(ENOMEM), "next page in use (musl probes the stack this way)");
        assert_eq!(m.mremap(a - PAGE, PAGE, 2 * PAGE), Err(EFAULT), "not mapped");
        assert_eq!(m.mremap(a, 2 * PAGE, PAGE), Ok(a));
        assert_eq!(s.live(), 0, "the shrunk tail was freed");
        assert_eq!(m.mremap(a, PAGE, 3 * PAGE), Ok(a), "grows into free space");
        m.copy_out(a + 2 * PAGE, b"y").unwrap();
        assert_eq!(m.vsize(), 3 * PAGE);
    }

    #[test]
    fn brk_grows_lazily_and_shrinks() {
        let (mut m, s) = mm();
        m.brk_start = 0x60_0000;
        m.brk = 0x60_0000;
        assert_eq!(m.set_brk(0x60_2100), 0x60_2100);
        m.copy_out(0x60_2000, b"x").unwrap();
        assert_eq!(s.live(), 1);
        assert_eq!(m.set_brk(0x60_1000), 0x60_1000);
        assert_eq!(s.live(), 0, "shrinking frees");
        assert_eq!(m.set_brk(0x10), 0x60_1000, "below the start: unchanged");
        assert_eq!(m.set_brk(0), 0x60_1000, "brk(0) queries");
    }

    #[test]
    fn fork_copies_everything() {
        let (mut m, s) = mm();
        let a = m.map_anon(0, 2 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        m.copy_out(a, b"parent").unwrap();
        m.copy_out(a + PAGE, b"hidden").unwrap();
        m.mprotect(a + PAGE, PAGE, Prot::NONE).unwrap();
        let s2 = MockSpace::default();
        let mut c = m.fork(s2.clone()).unwrap();
        c.copy_out(a, b"child!").unwrap();
        let mut b = [0u8; 6];
        m.copy_in(a, &mut b).unwrap();
        assert_eq!(&b, b"parent", "copies are private");
        c.mprotect(a + PAGE, PAGE, Prot::READ).unwrap();
        c.copy_in(a + PAGE, &mut b).unwrap();
        assert_eq!(&b, b"hidden", "parked pages are copied too");
        c.release();
        m.release();
        assert_eq!((s.live(), s2.live()), (0, 0));
    }

    #[test]
    fn strings_cross_pages() {
        let (mut m, _) = mm();
        let a = m.map_anon(0, 2 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        m.copy_out(a + PAGE - 3, b"abcdef\0").unwrap();
        assert_eq!(m.read_cstr(a + PAGE - 3, 64).unwrap(), b"abcdef");
        assert_eq!(m.read_cstr(a + PAGE - 3, 2), Err(crate::errno::ENAMETOOLONG));
        assert_eq!(m.read_cstr(0x1000, 8), Err(EFAULT));
        m.release();
    }

    #[test]
    fn images_load_with_segment_permissions() {
        use crate::elf;
        let f = elf::build(
            2,
            0x40_1000,
            &[
                (1, 4, 0, 0x40_0000, 0x200, 0x200),
                (1, 5, 0x1000, 0x40_1000, 0x800, 0x800),
                (1, 6, 0x2000, 0x40_2000, 0x100, 0x3000),
            ],
        );
        let img = elf::parse(&f).unwrap();
        let (mut m, s) = mm();
        m.load_image(&img, &f).unwrap();
        assert_eq!(s.prot(0x40_0000), Some(Prot::READ));
        assert_eq!(s.prot(0x40_1000), Some(Prot::READ.union(Prot::EXEC)));
        assert_eq!(s.prot(0x40_2000), Some(Prot::RW));
        assert_eq!(s.live(), 3, ".bss pages come on demand");
        let mut b = [0u8; 4];
        m.copy_in(0x40_1000, &mut b).unwrap();
        assert_eq!(b, [f[0x1000], f[0x1001], f[0x1002], f[0x1003]]);
        m.copy_in(0x40_2100, &mut b).unwrap();
        assert_eq!(b, [0; 4], "bytes past p_filesz are zero");
        m.copy_in(0x40_4000, &mut b).unwrap();
        assert_eq!(m.brk, 0x40_5000);
        let maps = m.maps("/bin/t");
        assert!(maps.contains("00401000-00402000 r-xp") && maps.contains("rw-p"), "{maps}");
        assert!(!maps.contains("rwx"));
        m.release();
        assert_eq!(s.live(), 0);
    }
}
