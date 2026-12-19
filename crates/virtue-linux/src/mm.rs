//! A Linux process's memory: virtual memory areas over a [`UserSpace`].
//!
//! * Areas (VMAs) record what the process may touch and how; pages are
//!   populated lazily on the first fault or kernel copy (anonymous memory,
//!   heap, stack, `.bss`), or eagerly when they carry file data (ELF
//!   segments).
//! * **File-backed pages** ([`Backing`]): ELF segments and read-only
//!   private file mappings are *pieces* of a file mapped at an address. A
//!   read-only page with file bytes is filled on demand: the fault (or
//!   kernel copy) records a [`FillReq`] and fails with the internal
//!   [`EFILL`]; the personality reads the bytes in a job (the volume cannot
//!   be read under its lock) and [`Mm::install`]s them, and the access runs
//!   again. Such *clean* pages are not charged like private memory
//!   ([`MAX_PAGES`] vs [`MAX_CLEAN`]), are not copied by `fork` (the child
//!   fills them again) and are dropped rather than parked by
//!   `PROT_NONE`. A program's backing is **pinned**: its 64 KiB chunks were
//!   hashed when it was measured, and a fill that reads anything else fails
//!   (`SIGBUS`). A small program's read-only pages are installed at exec
//!   from the bytes just measured ([`Mm::prefill`]), as clean pages too.
//!   Writable pages with file bytes are filled eagerly (`.data`), and
//!   `mprotect` adding write fills a range first, so a kernel write into
//!   user memory never needs a fill.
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

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicUsize, Ordering};

use cherub_cap::CapId;
use ophanim_agent::AgentId;

use crate::elf::{Image, USER_BOTTOM, USER_TOP};
use crate::errno::{EACCES, EAGAIN, EEXIST, EFAULT, EINVAL, EIO, ENOMEM, EPERM, Errno};

/// Page size.
pub const PAGE: u64 = 4096;
/// Top of the main thread's stack (exclusive).
pub const STACK_TOP: u64 = crate::elf::USER_TOP;
/// Stack area size (populated on demand).
pub const STACK_SIZE: u64 = 8 << 20;
/// `mmap` allocates downwards from here.
pub const MMAP_TOP: u64 = STACK_TOP - STACK_SIZE - (1 << 30);
/// Private pages one address space may hold (64 GiB, PUI-43): anonymous
/// memory, heap, stack, written and parked pages. A bound on the
/// bookkeeping (one map entry per page, about 1% of the memory it tracks),
/// not a promise: the kernel's frame reserve refuses user pages first when
/// RAM runs low (`ENOMEM`; a fault that cannot be served is an OOM kill).
pub const MAX_PAGES: usize = 1 << 24;
/// Clean file-backed pages one address space may hold (64 GiB).
pub const MAX_CLEAN: usize = 1 << 24;
/// A pinned backing's chunk (one digest each; AetherionFS's extent size).
pub const CHUNK: u64 = 64 << 10;
/// Pages one fill reads at most (the faulting page's 64 KiB window).
pub const FILL_PAGES: u64 = CHUNK / PAGE;
/// A user-atomic read-modify-write of a `u32` ([`UserSpace::rmw_u32`]):
/// the operations of `FUTEX_WAKE_OP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rmw {
    /// Store the operand.
    Set(u32),
    /// Add the operand (wrapping).
    Add(u32),
    /// OR the operand in.
    Or(u32),
    /// Clear the operand's bits.
    AndNot(u32),
    /// XOR the operand in.
    Xor(u32),
}

impl Rmw {
    /// The new value for `old`.
    pub const fn apply(self, old: u32) -> u32 {
        match self {
            Rmw::Set(v) => v,
            Rmw::Add(v) => old.wrapping_add(v),
            Rmw::Or(v) => old | v,
            Rmw::AndNot(v) => old & !v,
            Rmw::Xor(v) => old ^ v,
        }
    }
}

/// Why [`UserSpace::rmw_u32`] changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RmwFault {
    /// Not mapped writable at this address.
    Fault(u64),
    /// Other CPUs kept storing to the word (the bitwise operations retry a
    /// bounded number of times).
    Contended,
}

/// Internal "fill a file-backed page first" marker (see the module docs):
/// never returned to user space.
pub(crate) const EFILL: Errno = (1 << 20) | 1;

/// A file that pages are filled from: the personality's own read handle
/// (it outlives the descriptor and the process that mapped it). Shared by
/// every address space mapping it (`Arc`); the last holder closes the
/// handle ([`crate::jobs::Deferred`]).
#[derive(Debug)]
pub struct Backing {
    /// AetherionFS object.
    pub obj: u64,
    /// The personality's agent and its read handle (`None` only for an
    /// in-memory image in host tests).
    pub handle: Option<(AgentId, CapId)>,
    /// File size when it was opened.
    pub size: u64,
    /// BLAKE3 of every [`CHUNK`] as measured (a program image): fills are
    /// checked against them. `None`: a file mapping, which reads what the
    /// file holds now (as Linux does for pages not yet faulted in).
    pub digests: Option<Vec<[u8; 32]>>,
    /// Counted in the personality's [`Tally`] while it lives.
    pub ticket: Ticket,
}

/// Counts the backings alive (leak accounting:
/// [`Linux::backing_residue`](crate::Linux::backing_residue)). A counter,
/// not weak references: a `Weak` would keep a dead backing's allocation
/// until it was pruned, and heap counts would depend on when that ran.
#[derive(Clone, Debug, Default)]
pub struct Tally(Arc<AtomicUsize>);

impl Tally {
    /// A place for one more backing.
    pub fn ticket(&self) -> Ticket {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ticket(Some(self.0.clone()))
    }

    /// Backings alive.
    pub fn live(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// One backing's place in a [`Tally`] (`None`: not counted, host tests).
#[derive(Debug)]
pub struct Ticket(Option<Arc<AtomicUsize>>);

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Some(t) = &self.0 {
            t.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Backing {
    /// The content is pinned to what was measured.
    pub fn pinned(&self) -> bool {
        self.digests.is_some()
    }
}

/// `[start, end)` holds the backing's bytes from `off` on.
#[derive(Clone, Debug)]
struct Piece {
    end: u64,
    off: u64,
    backing: Arc<Backing>,
}

/// File bytes of one page: (offset in the page, file offset, length).
pub type Part = (u16, u64, u16);

/// Pages to read from one backing (a job's work, no lock held).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FillReq {
    /// The backing's object.
    pub obj: u64,
    /// Its holder and read handle.
    pub handle: Option<(AgentId, CapId)>,
    /// File size when opened.
    pub size: u64,
    /// Digests of the chunks the parts touch (pinned backings only).
    pub digests: Vec<(u64, [u8; 32])>,
    /// Each page with its parts (the rest of the page is zero).
    pub pages: Vec<(u64, Vec<Part>)>,
}

impl FillReq {
    /// The digest chunk `c` must have (pinned backings).
    pub fn digest(&self, c: u64) -> Option<&[u8; 32]> {
        self.digests.iter().find(|(k, _)| *k == c).map(|(_, d)| d)
    }

    /// The pages' bytes, `chunk(c)` giving the file's [`CHUNK`] `c`
    /// (checked against its digest by the caller; shorter at the end of
    /// the file, whose missing bytes read as zeros).
    pub fn compose(&self, mut chunk: impl FnMut(u64) -> Result<Vec<u8>, Errno>) -> Result<Vec<u8>, Errno> {
        let mut bufs = FillBufs::default();
        self.compose_into(&mut bufs, |c, buf| {
            *buf = chunk(c)?;
            Ok(())
        })?;
        Ok(bufs.out)
    }

    /// [`FillReq::compose`] into reused buffers: the pages' bytes end up in
    /// `bufs` ([`FillBufs::data`]); `read(c, buf)` replaces `buf`'s
    /// contents with chunk `c` (keeping its capacity). Neither buffer is
    /// reallocated once it has held a whole [`CHUNK`].
    pub fn compose_into(
        &self,
        bufs: &mut FillBufs,
        mut read: impl FnMut(u64, &mut Vec<u8>) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let FillBufs { out, chunk } = bufs;
        out.clear();
        out.resize(self.pages.len() * PAGE as usize, 0);
        let mut cached: Option<u64> = None;
        for (i, (_, parts)) in self.pages.iter().enumerate() {
            let page = &mut out[i * PAGE as usize..][..PAGE as usize];
            for &(dst, off, len) in parts {
                let mut done = 0u64;
                while done < u64::from(len) {
                    let at = off + done;
                    let c = at / CHUNK;
                    let within = at - c * CHUNK;
                    let n = (u64::from(len) - done).min(CHUNK - within);
                    if cached != Some(c) {
                        read(c, chunk)?;
                        cached = Some(c);
                    }
                    let have = (chunk.len() as u64).saturating_sub(within).min(n);
                    let to = usize::from(dst) + done as usize;
                    page[to..to + have as usize].copy_from_slice(&chunk[within as usize..][..have as usize]);
                    done += n;
                }
            }
        }
        Ok(())
    }
}

/// The buffers of one fill: the composed pages and one file [`CHUNK`].
/// Both reach 64 KiB, a heap run whose release unmaps it with a TLB
/// shootdown on every CPU, so fill jobs reuse them
/// ([`Linux`](crate::linux::Linux)'s pool, [`FILL_POOL`] sets).
#[derive(Default)]
pub struct FillBufs {
    out: Vec<u8>,
    chunk: Vec<u8>,
}

impl FillBufs {
    /// The pages composed by the last [`FillReq::compose_into`].
    pub fn data(&self) -> &[u8] {
        &self.out
    }

    /// Take the composed pages.
    pub fn into_data(self) -> Vec<u8> {
        self.out
    }
}

impl core::fmt::Debug for FillBufs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "FillBufs({} + {} bytes)", self.out.capacity(), self.chunk.capacity())
    }
}

/// Fill buffer sets the personality keeps for reuse (at most this many
/// fills run at once without allocating).
pub const FILL_POOL: usize = 4;

/// Test helper: an in-memory backing of `file` (pinned).
#[cfg(test)]
pub(crate) fn test_backing(file: &[u8]) -> Backing {
    let digests = file.chunks(CHUNK as usize).map(|c| *cherub_crypto::blake3::hash(c).as_bytes()).collect();
    Backing { obj: u64::MAX, handle: None, size: file.len() as u64, digests: Some(digests), ticket: Ticket(None) }
}

/// Test helper: a fill served from `file` in memory.
#[cfg(test)]
pub(crate) fn fill_from(file: &[u8], req: &FillReq) -> Vec<u8> {
    req.compose(|c| {
        let lo = (c * CHUNK) as usize;
        Ok(file[lo.min(file.len())..(lo + CHUNK as usize).min(file.len())].to_vec())
    })
    .expect("in memory")
}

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
    type Shared: seraph_gpu::Memory;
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
    /// Apply `op` to the `u32` at `va` (4-byte aligned, mapped writable) as
    /// **one** atomic access: user threads on other CPUs see a single update
    /// and none of theirs is lost. Returns the old value.
    fn rmw_u32(&self, va: u64, op: Rmw) -> Result<u32, RmwFault>;
    /// Map every page of `mem` at `va` (rw- if `writable`, else r--; never
    /// executable). The space keeps a handle to `mem` until unmapped.
    fn map_shared(&self, va: u64, mem: &Self::Shared, writable: bool) -> Result<(), Errno>;
    /// Remove the mapping [`map_shared`](Self::map_shared) made at `va`
    /// (all CPUs stop seeing it first).
    fn unmap_shared(&self, va: u64);
    /// Set LDT entry `index` (`modify_ldt`; an empty descriptor clears
    /// it). Every thread of the space sees it from its next kernel entry.
    fn set_ldt(&self, index: usize, d: seraph_frame::seg::Descriptor) -> Result<(), Errno>;
    /// Copy the raw LDT descriptors into `out`; returns the LDT's length in
    /// entries (0: no LDT).
    fn ldt(&self, out: &mut [u64]) -> usize;
    /// Give this fresh space a copy of `src`'s LDT (fork).
    fn copy_ldt(&self, src: &Self) -> Result<(), Errno>;
    /// PUI-42: let this space hold W+X private pages from now on (one way).
    fn enable_wx(&self) -> Result<(), Errno>;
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
    /// File bytes behind address ranges (non-overlapping).
    pieces: BTreeMap<u64, Piece>,
    /// Mapped pages filled from a backing and never writable since.
    clean: BTreeSet<u64>,
    /// Pages whose fill failed (I/O error, changed file): `SIGBUS`.
    failed: BTreeSet<u64>,
    /// Backings no piece names any more, kept until release (the last
    /// holder closes the handle after the personality lock).
    retired: Vec<Arc<Backing>>,
    /// The fill the last [`EFILL`] asked for.
    want: Option<Box<FillReq>>,
    /// Start of the heap.
    pub brk_start: u64,
    /// Current program break.
    pub brk: u64,
    /// Highest page count reached.
    pub peak_pages: usize,
    /// Pages populated on demand (faults + kernel copies).
    pub demand_faults: u64,
    /// Pages filled from a backing.
    pub file_fills: u64,
    /// Read-only file pages installed by [`prefill`](Self::prefill) (from
    /// the bytes `execve` measured, without a fill job).
    pub prefilled: u64,
    /// Areas `mremap` moved (pages carried, never copied).
    pub moved_areas: u64,
    /// PUI-42: W+X private areas allowed (`PR_AETHERION_WX`; one way, gone
    /// with the memory at `execve`).
    wx: bool,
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
            pieces: BTreeMap::new(),
            clean: BTreeSet::new(),
            failed: BTreeSet::new(),
            retired: Vec::new(),
            want: None,
            brk_start: 0,
            brk: 0,
            peak_pages: 0,
            demand_faults: 0,
            file_fills: 0,
            prefilled: 0,
            moved_areas: 0,
            wx: false,
        }
    }

    /// PUI-42: whether W+X private areas are allowed
    /// ([`enable_wx`](Self::enable_wx)).
    pub fn wx(&self) -> bool {
        self.wx
    }

    /// PUI-42: allow W+X private (anonymous or file-copy) areas in this
    /// memory from now on. Shared and device memory stay never executable;
    /// the ELF loader's strict W^X is untouched.
    pub fn enable_wx(&mut self) -> Result<(), Errno> {
        if !self.wx {
            self.space.enable_wx()?;
            self.wx = true;
        }
        Ok(())
    }

    /// Whether any area is W+X right now.
    pub fn has_wx(&self) -> bool {
        self.vmas.values().any(|v| v.prot.is_wx())
    }

    /// The underlying space.
    pub fn space(&self) -> &S {
        &self.space
    }

    /// Pages held (mapped + parked), clean file pages included.
    pub fn pages(&self) -> usize {
        self.mapped.len() + self.parked.len()
    }

    /// Private pages (charged against [`MAX_PAGES`]).
    pub fn private_pages(&self) -> usize {
        self.pages() - self.clean.len()
    }

    /// Clean file-backed pages (charged against [`MAX_CLEAN`]).
    pub fn clean_pages(&self) -> usize {
        self.clean.len()
    }

    /// Pages of device memory mapped (not private memory).
    pub fn device_pages(&self) -> usize {
        self.devices.values().map(|d| d.chunks.iter().map(|c| seraph_gpu::Memory::pages(&c.1)).sum::<usize>()).sum()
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

    /// Whether anything is mapped in `[start, end)`.
    pub fn occupied(&self, start: u64, end: u64) -> bool {
        self.overlaps(start, end)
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
        if self.private_pages() >= MAX_PAGES {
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

    /// Populate `page` with file bytes `init`, mapped `prot` (readable, not
    /// writable): a clean page.
    fn populate_clean(&mut self, page: u64, prot: Prot, init: &[u8]) -> Result<(), Errno> {
        if self.clean.len() >= MAX_CLEAN {
            return Err(ENOMEM);
        }
        let p = self.space.alloc_page(init)?;
        self.space.map(page, p, prot)?;
        self.mapped.insert(page, prot);
        self.clean.insert(page);
        self.note_peak();
        Ok(())
    }

    /// Drop the page at `page`, wherever it is.
    fn drop_page(&mut self, page: u64) {
        self.clean.remove(&page);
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
        if self.clean.contains(&page) {
            if prot == Prot::NONE {
                // It can be filled again: no need to keep it.
                self.drop_page(page);
                return Ok(());
            }
            if prot.contains(Prot::WRITE) {
                // Writable from now on: a private page.
                self.clean.remove(&page);
            }
        }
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
        self.trim_pieces(start, end);
        let failed: Vec<u64> = self.failed.range(start..end).copied().collect();
        for p in failed {
            self.failed.remove(&p);
        }
    }

    /// Cut `[start, end)` out of the file pieces.
    fn trim_pieces(&mut self, start: u64, end: u64) {
        let hit: Vec<u64> = self.pieces.range(..end).filter(|(_, p)| p.end > start).map(|(&s, _)| s).collect();
        for s in hit {
            let Some(p) = self.pieces.remove(&s) else { continue };
            if s < start {
                self.pieces.insert(s, Piece { end: start, ..p.clone() });
            }
            if p.end > end {
                self.pieces.insert(end, Piece { end: p.end, off: p.off + (end - s), backing: p.backing.clone() });
            }
            self.retire(p.backing);
        }
    }

    /// Keep `b` until release if no piece names it any more.
    fn retire(&mut self, b: Arc<Backing>) {
        let named = self.pieces.values().any(|p| Arc::ptr_eq(&p.backing, &b));
        if !named && !self.retired.iter().any(|r| Arc::ptr_eq(r, &b)) {
            self.retired.push(b);
        }
    }

    /// Map `[start, start + len)` to `backing`'s bytes from `off` on
    /// (inside existing areas, nothing populated there yet).
    pub fn add_piece(&mut self, start: u64, len: u64, off: u64, backing: &Arc<Backing>) {
        if len > 0 {
            self.trim_pieces(start, start + len);
            self.pieces.insert(start, Piece { end: start + len, off, backing: backing.clone() });
        }
    }

    /// The file bytes of `page` and the backing they come from.
    fn parts(&self, page: u64) -> Option<(Arc<Backing>, Vec<Part>)> {
        let mut parts = Vec::new();
        let mut from: Option<Arc<Backing>> = None;
        for (&s, p) in self.pieces.range(..page + PAGE).rev() {
            if p.end <= page {
                break;
            }
            let lo = s.max(page);
            let hi = p.end.min(page + PAGE);
            let off = p.off + (lo - s);
            // Bytes past the end of the file read as zeros.
            let hi = hi.min(lo + p.backing.size.saturating_sub(off));
            if lo >= hi {
                continue;
            }
            match &from {
                Some(b) if !Arc::ptr_eq(b, &p.backing) => continue,
                Some(_) => {}
                None => from = Some(p.backing.clone()),
            }
            parts.push(((lo - page) as u16, off, (hi - lo) as u16));
        }
        parts.reverse();
        from.map(|b| (b, parts))
    }

    /// The fill for `page` and the unfilled file-backed pages after it in
    /// its 64 KiB window and area, from the same backing.
    fn fill_req(&self, page: u64) -> Option<FillReq> {
        let (b, first) = self.parts(page)?;
        let (_, v) = self.vma(page)?;
        let hi = (page_down(page) & !(CHUNK - 1)).saturating_add(CHUNK).min(v.end);
        let mut pages = alloc::vec![(page, first)];
        let mut at = page + PAGE;
        while at < hi {
            if self.mapped.contains_key(&at) || self.parked.contains_key(&at) || self.failed.contains(&at) {
                break;
            }
            match self.parts(at) {
                Some((bb, parts)) if Arc::ptr_eq(&bb, &b) => pages.push((at, parts)),
                _ => break,
            }
            at += PAGE;
        }
        let digests = match &b.digests {
            None => Vec::new(),
            Some(d) => {
                let mut chunks: BTreeSet<u64> = BTreeSet::new();
                for (_, parts) in &pages {
                    for &(_, off, len) in parts {
                        for c in off / CHUNK..=(off + u64::from(len) - 1) / CHUNK {
                            chunks.insert(c);
                        }
                    }
                }
                chunks.into_iter().filter_map(|c| d.get(c as usize).map(|h| (c, *h))).collect()
            }
        };
        Some(FillReq { obj: b.obj, handle: b.handle, size: b.size, digests, pages })
    }

    /// The fill the last [`EFILL`] asked for (taken).
    pub fn take_want(&mut self) -> Option<FillReq> {
        self.want.take().map(|r| *r)
    }

    /// Put the bytes of a fill in (`Err`: it failed; its pages fault with
    /// `SIGBUS` from now on). A page that was populated, unmapped or mapped
    /// to other bytes in the meantime is left alone.
    pub fn install(&mut self, req: &FillReq, data: Result<&[u8], Errno>) {
        for (i, (va, parts)) in req.pages.iter().enumerate() {
            let va = *va;
            if self.mapped.contains_key(&va) || self.parked.contains_key(&va) {
                continue;
            }
            let Some((_, v)) = self.vma(va) else { continue };
            match self.parts(va) {
                Some((b, now)) if b.obj == req.obj && b.handle == req.handle && now == *parts => {}
                _ => continue,
            }
            let r = match data {
                Ok(d) => {
                    let page = &d[i * PAGE as usize..][..PAGE as usize];
                    if v.prot == Prot::NONE || v.prot.contains(Prot::WRITE) {
                        // Materialised for a detach, or made writable.
                        self.populate(va, v.prot, page)
                    } else {
                        self.populate_clean(va, v.prot, page)
                    }
                }
                Err(_) => Err(EIO),
            };
            match r {
                Ok(()) => self.file_fills += 1,
                Err(_) => {
                    self.failed.insert(va);
                }
            }
        }
    }

    /// Fill the read-only pages of `[start, end)` that `backing` holds the
    /// bytes of now, `read(off, out)` copying the file's bytes at `off` (as
    /// `execve` just read and measured them: no job, no second read of the
    /// volume). They become clean pages like those of a demand fill, with
    /// their area's permissions. Each page is composed in one reused 4 KiB
    /// buffer: no large temporary allocation (a freed heap run of 64 KiB or
    /// more is unmapped at once, a TLB shootdown on every CPU). Best effort:
    /// a page that cannot be installed (no memory, [`MAX_CLEAN`]) or whose
    /// bytes `read` does not have ends it, and what is left is filled on
    /// demand (never marked failed). Returns the pages installed.
    pub fn prefill(
        &mut self,
        start: u64,
        end: u64,
        backing: &Arc<Backing>,
        read: impl Fn(u64, &mut [u8]) -> bool,
    ) -> usize {
        let mut installed = 0;
        let mut buf = alloc::vec![0u8; PAGE as usize];
        let mut page = page_down(start);
        while page < end {
            let unfilled =
                !self.mapped.contains_key(&page) && !self.parked.contains_key(&page) && !self.failed.contains(&page);
            // Writable pages hold their bytes already; PROT_NONE ones are
            // left to a later fill.
            let prot = self.vma(page).map(|(_, v)| v.prot).filter(|p| p.readable() && !p.contains(Prot::WRITE));
            if unfilled
                && let Some(prot) = prot
                && let Some((b, parts)) = self.parts(page)
                && Arc::ptr_eq(&b, backing)
            {
                // The rest of the page (past a segment's file bytes) is zero.
                buf.fill(0);
                for (dst, off, len) in parts {
                    let to = usize::from(dst);
                    if !read(off, &mut buf[to..to + usize::from(len)]) {
                        return installed;
                    }
                }
                if self.populate_clean(page, prot, &buf).is_err() {
                    return installed;
                }
                installed += 1;
                self.prefilled += 1;
            }
            page += PAGE;
        }
        installed
    }

    /// A page of `[start, end)` that still needs file bytes: its fill.
    fn unfilled_in(&self, start: u64, end: u64, obj: Option<u64>) -> Option<FillReq> {
        for (&s, p) in self.pieces.range(..end).filter(|(_, p)| p.end > start) {
            if obj.is_some_and(|o| o != p.backing.obj) {
                continue;
            }
            let mut page = page_down(s.max(start));
            while page < p.end.min(end) {
                if !self.mapped.contains_key(&page)
                    && !self.parked.contains_key(&page)
                    && !self.failed.contains(&page)
                    && self.vma(page).is_some()
                    && self.parts(page).is_some()
                {
                    return self.fill_req(page);
                }
                page += PAGE;
            }
        }
        None
    }

    /// Whether any piece maps object `obj`'s bytes.
    pub fn maps_object(&self, obj: u64) -> bool {
        self.pieces.values().any(|p| p.backing.obj == obj)
    }

    /// Objects whose bytes are mapped (`pinned`: program images only).
    pub fn objects(&self, pinned: bool) -> impl Iterator<Item = u64> + '_ {
        self.pieces.values().filter(move |p| !pinned || p.backing.pinned()).map(|p| p.backing.obj)
    }

    /// A fill for a page of object `obj` not filled yet.
    pub fn unfilled_of(&self, obj: u64) -> Option<FillReq> {
        self.unfilled_in(0, USER_TOP, Some(obj))
    }

    /// Record `req` as the fill this memory wants (see [`EFILL`]).
    pub fn set_want(&mut self, req: FillReq) {
        self.want = Some(Box::new(req));
    }

    /// Object `obj` went away (unlink, rename over it) after every page of
    /// it was filled ([`unfilled_of`](Self::unfilled_of) was `None`): drop
    /// its pieces; its clean pages become private ones (they can no longer
    /// be filled again). A page that lost its contents since (a racing
    /// `PROT_NONE`) cannot be filled any more either: it faults with
    /// `SIGBUS` rather than reading as zeros.
    pub fn detach(&mut self, obj: u64) {
        let doomed: Vec<(u64, u64)> =
            self.pieces.iter().filter(|(_, p)| p.backing.obj == obj).map(|(&s, p)| (s, p.end)).collect();
        for (s, e) in doomed {
            let pages: Vec<u64> = self.clean.range(page_down(s)..page_up(e)).copied().collect();
            for p in pages {
                self.clean.remove(&p);
            }
            let mut page = page_down(s);
            while page < e {
                if !self.mapped.contains_key(&page)
                    && !self.parked.contains_key(&page)
                    && self.vma(page).is_some()
                    && self.parts(page).is_some()
                {
                    self.failed.insert(page);
                }
                page += PAGE;
            }
            self.trim_pieces(s, e);
        }
    }

    /// File-backed pages not filled yet (what a checkpoint reads in).
    pub fn unfilled_pages(&self) -> usize {
        let mut pages = BTreeSet::new();
        for (&s, p) in &self.pieces {
            let mut page = page_down(s);
            while page < p.end {
                if !self.mapped.contains_key(&page)
                    && !self.parked.contains_key(&page)
                    && self.vma(page).is_some()
                    && self.parts(page).is_some()
                {
                    pages.insert(page);
                }
                page += PAGE;
            }
        }
        pages.len()
    }

    /// The backings pieces name.
    pub fn backings(&self) -> impl Iterator<Item = &Arc<Backing>> + '_ {
        self.pieces.values().map(|p| &p.backing)
    }

    /// The backings this memory holds (pieces and retired), each once:
    /// hand them to whoever closes the last handle.
    pub fn take_backings(&mut self) -> Vec<Arc<Backing>> {
        let mut out: Vec<Arc<Backing>> = core::mem::take(&mut self.retired);
        for (_, p) in core::mem::take(&mut self.pieces) {
            if !out.iter().any(|b| Arc::ptr_eq(b, &p.backing)) {
                out.push(p.backing);
            }
        }
        out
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
        if prot.is_wx() && !self.wx {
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
        let total: u64 = chunks.iter().map(|c| seraph_gpu::Memory::pages(c) as u64 * PAGE).sum();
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
            va += seraph_gpu::Memory::pages(c) as u64 * PAGE;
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

    /// The area `[addr, end)` lies in: consecutive areas with the same
    /// permissions and contents count as one (Linux would have merged
    /// them). Its start and end, or `None` if any byte is unmapped or the
    /// range crosses into a different area.
    fn one_area(&self, addr: u64, end: u64) -> Option<(u64, u64, Vma)> {
        let (s, v) = self.vma(addr)?;
        let mut stop = v.end;
        while stop < end {
            let (&n, &w) = self.vmas.range(stop..).next()?;
            if n != stop || w.prot != v.prot || w.kind != v.kind {
                return None;
            }
            stop = w.end;
        }
        Some((s, stop, v))
    }

    /// `mremap(addr, old, new, flags, new_addr)` (`MREMAP_MAYMOVE` = 1,
    /// `MREMAP_FIXED` = 2, which needs `MAYMOVE`; `MREMAP_DONTUNMAP` and
    /// other bits `EINVAL`), as Linux answers it for private mappings:
    /// * the old range must lie in one area (`EFAULT`); `old == 0` (Linux's
    ///   duplicate of a *shared* mapping) and device mappings `EINVAL`;
    /// * without `FIXED`: shrinking unmaps the tail; growing extends the
    ///   area where it ends if the space after it is free, else with
    ///   `MAYMOVE` moves it to a free range (`ENOMEM` if there is none, or
    ///   without `MAYMOVE`: musl then copies);
    /// * with `FIXED`: the ranges must not overlap (`EINVAL`), `new_addr`
    ///   must be page-aligned and the new range inside the user half
    ///   (`EINVAL`; below `mmap_min_addr` `EPERM`); whatever is mapped there
    ///   is unmapped, the old range shrinks to `new` first, then moves.
    ///
    /// Everything is checked before anything changes. A move carries the
    /// pages themselves (mapped, parked, clean and failed ones), the file
    /// pieces and the areas' permissions to the new address: nothing is
    /// copied or zeroed, and the old range is unmapped. A grown area's tail
    /// is filled on demand; a file mapping's piece that ended with the area
    /// grows with it (the next bytes of the file).
    pub fn mremap(&mut self, addr: u64, old: u64, new: u64, flags: u64, new_addr: u64) -> Result<u64, Errno> {
        const MAYMOVE: u64 = 1;
        const FIXED: u64 = 2;
        if flags & !(MAYMOVE | FIXED) != 0 || (flags & FIXED != 0 && flags & MAYMOVE == 0) {
            return Err(EINVAL);
        }
        if !addr.is_multiple_of(PAGE) || old == 0 || new == 0 || new > USER_TOP {
            return Err(EINVAL);
        }
        let (old, new) = (page_up(old), page_up(new));
        let old_end = addr.checked_add(old).filter(|&e| e <= USER_TOP).ok_or(EFAULT)?;
        let fixed = flags & FIXED != 0;
        if fixed {
            if !new_addr.is_multiple_of(PAGE) || new_addr > USER_TOP - new {
                return Err(EINVAL);
            }
            if new_addr < old_end && addr < new_addr + new {
                return Err(EINVAL);
            }
            if new_addr < USER_BOTTOM {
                return Err(EPERM);
            }
        }
        // The part that stays (or moves) must lie in one area.
        let keep = old.min(new);
        let (_, area_end, v) = if fixed || new > old {
            self.one_area(addr, addr + keep).ok_or(EFAULT)?
        } else {
            self.vma(addr).map(|(s, v)| (s, v.end, v)).ok_or(EFAULT)?
        };
        if v.kind == VmaKind::Device || self.touches_device(addr, old_end) {
            return Err(EINVAL);
        }
        if fixed {
            self.unmap_range(new_addr, new_addr + new);
            if new < old {
                self.unmap_range(addr + new, old_end);
            }
            self.move_range(addr, keep, new_addr, new);
            return Ok(new_addr);
        }
        if new <= old {
            self.unmap_range(addr + new, old_end);
            return Ok(addr);
        }
        let new_end = addr.checked_add(new).filter(|&e| e <= USER_TOP);
        if let Some(new_end) = new_end
            && old_end == area_end
            && !self.overlaps(old_end, new_end)
        {
            self.grow_area(old_end, new_end);
            return Ok(addr);
        }
        if flags & MAYMOVE == 0 {
            return Err(ENOMEM);
        }
        let to = self.find_free(new).ok_or(ENOMEM)?;
        self.move_range(addr, old, to, new);
        Ok(to)
    }

    /// Extend the area ending at `end` (in place) to `new_end`, free space:
    /// the same permissions and contents; a file piece ending there grows
    /// with it.
    fn grow_area(&mut self, end: u64, new_end: u64) {
        let Some((s, v)) = self.vma(end - 1) else { return };
        self.vmas.insert(s, Vma { end: new_end, ..v });
        if let Some((&ps, p)) = self.pieces.range(..end).next_back()
            && p.end == end
        {
            let p = Piece { end: new_end, ..p.clone() };
            self.pieces.insert(ps, p);
        }
    }

    /// Cut the file piece containing `at` (strictly inside) in two.
    fn split_piece(&mut self, at: u64) {
        if let Some((&s, p)) = self.pieces.range(..at).next_back()
            && p.end > at
        {
            let p = p.clone();
            self.pieces.insert(s, Piece { end: at, ..p.clone() });
            self.pieces.insert(at, Piece { end: p.end, off: p.off + (at - s), backing: p.backing });
        }
    }

    /// Move `[from, from + len)` (one area, nothing at the destination) to
    /// `to`, then grow it to `new` bytes there (`new >= len`). Pages keep
    /// their frames and permissions: each is unmapped (every CPU stops
    /// seeing it) and mapped again at its new address. A page the space
    /// cannot map again (no memory for its page tables) has been given
    /// back by it: it faults with `SIGBUS` (marked failed), never as a
    /// silent zero page.
    fn move_range(&mut self, from: u64, len: u64, to: u64, new: u64) {
        let end = from + len;
        let shift = |va: u64| va - from + to;
        self.split(from);
        self.split(end);
        let areas: Vec<(u64, Vma)> = self.vmas.range(from..end).map(|(&s, &v)| (s, v)).collect();
        for (s, v) in &areas {
            self.vmas.remove(s);
            self.vmas.insert(shift(*s), Vma { end: shift(v.end), ..*v });
        }
        self.split_piece(from);
        self.split_piece(end);
        let pieces: Vec<u64> = self.pieces.range(from..end).map(|(&s, _)| s).collect();
        for s in pieces {
            if let Some(p) = self.pieces.remove(&s) {
                self.pieces.insert(shift(s), Piece { end: shift(p.end), ..p });
            }
        }
        let mapped: Vec<(u64, Prot)> = self.mapped.range(from..end).map(|(&p, &r)| (p, r)).collect();
        for (va, prot) in mapped {
            self.mapped.remove(&va);
            let clean = self.clean.remove(&va);
            let Some(page) = self.space.unmap(va) else { continue };
            if self.space.map(shift(va), page, prot).is_ok() {
                self.mapped.insert(shift(va), prot);
                if clean {
                    self.clean.insert(shift(va));
                }
            } else {
                self.failed.insert(shift(va));
            }
        }
        let parked: Vec<u64> = self.parked.range(from..end).map(|(&p, _)| p).collect();
        for va in parked {
            if let Some(page) = self.parked.remove(&va) {
                self.parked.insert(shift(va), page);
            }
        }
        let failed: Vec<u64> = self.failed.range(from..end).copied().collect();
        for va in failed {
            self.failed.remove(&va);
            self.failed.insert(shift(va));
        }
        if new > len {
            self.grow_area(to + len, to + new);
        }
        self.moved_areas += 1;
    }

    /// `mprotect`: the whole range must be mapped; never W+X unless the
    /// memory opted in ([`enable_wx`](Self::enable_wx)), and device
    /// mappings never.
    pub fn mprotect(&mut self, addr: u64, len: u64, prot: Prot) -> Result<(), Errno> {
        if !addr.is_multiple_of(PAGE) {
            return Err(EINVAL);
        }
        if prot.is_wx() && !self.wx {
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
        if prot.contains(Prot::WRITE) {
            // File bytes first (jobs; nothing changes before them), then the
            // clean pages become private ones: room for them is checked now.
            if let Some(req) = self.unfilled_in(addr, end, None) {
                self.want = Some(Box::new(req));
                return Err(EFILL);
            }
            let cleaned = self.clean.range(addr..end).count();
            if self.private_pages() + cleaned > MAX_PAGES {
                return Err(ENOMEM);
            }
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
    /// thread or `mprotect`). `EFILL`: the page needs file bytes first
    /// ([`take_want`](Self::take_want)); `EIO`: its fill failed (`SIGBUS`);
    /// `EFAULT`: no area allows the access (the permission is checked before
    /// anything is read).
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
        if self.failed.contains(&page) {
            return Err(EIO);
        }
        if let Some(req) = self.fill_req(page) {
            self.want = Some(Box::new(req));
            return Err(EFILL);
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

    /// Whether `prot` would add something to an area of `[start, end)` that
    /// it lacks (MDWE: no mapping gains `PROT_EXEC`).
    pub fn gains(&self, start: u64, len: u64, prot: Prot) -> bool {
        let end = start.saturating_add(page_up(len));
        self.vmas.range(..end).filter(|(_, v)| v.end > start).any(|(_, v)| !v.prot.contains(prot))
    }

    /// Whether every page of `[start, end)` lies in an area: Linux's
    /// `ENOMEM` test of `madvise`, `msync` and `mincore`.
    pub fn fully_mapped(&self, start: u64, end: u64) -> bool {
        let mut at = start;
        while at < end {
            match self.vma(at) {
                Some((_, v)) => at = v.end,
                None => return false,
            }
        }
        true
    }

    /// `mincore` of `[start, end)` (page aligned, inside areas): one byte per
    /// page, bit 0 set when the page is resident (populated, parked or
    /// device memory, which is always mapped).
    pub fn residency(&self, start: u64, end: u64) -> Vec<u8> {
        let mut out = alloc::vec![0u8; ((end - start) / PAGE) as usize];
        let mut set = |p: u64| out[((p - start) / PAGE) as usize] = 1;
        for &p in self.mapped.range(start..end).map(|(p, _)| p).chain(self.parked.range(start..end).map(|(p, _)| p)) {
            set(p);
        }
        for (&s, v) in self.vmas.range(..end).filter(|(_, v)| v.end > start && v.kind == VmaKind::Device) {
            let mut p = s.max(start);
            while p < v.end.min(end) {
                set(p);
                p += PAGE;
            }
        }
        out
    }

    /// `MADV_DONTNEED` over `[start, end)`: anonymous pages (the heap and
    /// the stack included) go, so the next touch sees zeros, and clean file
    /// pages go, to be filled again from the file. Pages of a file mapping
    /// written since stay (writable file pages are always populated, see
    /// [`copy_out`](Self::copy_out)), and device and shared memory keeps
    /// its contents, as Linux keeps a shared mapping's.
    pub fn dont_need(&mut self, start: u64, end: u64) {
        let doomed: Vec<u64> = self
            .pages_in(start, end)
            .into_iter()
            .filter(|&p| {
                self.clean.contains(&p)
                    || self
                        .vma(p)
                        .is_some_and(|(_, v)| matches!(v.kind, VmaKind::Anon | VmaKind::Heap | VmaKind::Stack))
            })
            .collect();
        for p in doomed {
            self.drop_page(p);
        }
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
            // A page that cannot be filled is a bad address to a system call.
            self.fault(page, access).map_err(|e| if e == EIO { EFAULT } else { e })?;
            page += PAGE;
        }
        Ok(())
    }

    /// The shared chunk mapped at `va`: (chunk, offset in it, writable,
    /// end of the chunk's mapping).
    fn device_at(&self, va: u64) -> Option<(S::Shared, u64, bool, u64)> {
        let (_, d) = self.devices.range(..=va).next_back().filter(|(_, d)| d.end > va)?;
        d.chunks.iter().find_map(|(cva, c)| {
            let end = cva + seraph_gpu::Memory::pages(c) as u64 * PAGE;
            (*cva <= va && va < end).then(|| (c.clone(), va - cva, d.writable, end))
        })
    }

    /// The shared memory the byte at `va` lies in, as (its id, the offset
    /// in it): `None` for private memory (a futex there is the address
    /// space's own; see [`crate::futex::key`]).
    pub fn shared_word(&self, va: u64) -> Option<(u64, u64)> {
        self.device_at(va).map(|(c, off, _, _)| (seraph_gpu::Memory::id(&c), off))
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

    /// Identities ([`seraph_gpu::Memory::id`]) of every shared chunk
    /// mapped, with whether its mapping is writable.
    pub fn device_ids(&self) -> impl Iterator<Item = (u64, bool)> + '_ {
        self.devices.values().flat_map(|d| d.chunks.iter().map(move |(_, c)| (seraph_gpu::Memory::id(c), d.writable)))
    }

    /// Identities of the shared chunks mapped in `[start, end)`.
    pub fn device_ids_in(&self, start: u64, end: u64) -> impl Iterator<Item = u64> + '_ {
        self.devices.values().flat_map(move |d| {
            d.chunks.iter().filter_map(move |(va, c)| {
                let cend = va + seraph_gpu::Memory::pages(c) as u64 * PAGE;
                (*va < end && cend > start).then(|| seraph_gpu::Memory::id(c))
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

    /// Apply `op` atomically to the `u32` at `addr` (4-byte aligned,
    /// writable) and return the old value: user threads on other CPUs see
    /// one update and none of theirs is lost. The page is faulted in first,
    /// as for [`copy_out`](Self::copy_out); shared and device mappings are
    /// updated through their atomic words. `EAGAIN` if other CPUs kept
    /// storing to the word ([`RmwFault::Contended`]; arm64 Linux bounds its
    /// loop the same way).
    pub fn atomic_u32(&mut self, addr: u64, op: Rmw) -> Result<u32, Errno> {
        if !addr.is_multiple_of(4) {
            return Err(EINVAL);
        }
        let end = addr.checked_add(4).ok_or(EFAULT)?;
        if self.touches_device(addr, end) {
            return match self.device_at(addr) {
                Some((c, off, true, _)) => crate::shm::mem_rmw_u32(&c, off, |v| op.apply(v)).ok_or(EFAULT),
                _ => Err(EFAULT),
            };
        }
        self.ensure(addr, 4, Access::Write)?;
        self.space.rmw_u32(addr, op).map_err(|e| match e {
            RmwFault::Fault(_) => EFAULT,
            RmwFault::Contended => EAGAIN,
        })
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
    /// permissions; writable pages with file bytes are populated now
    /// (zeroed: the loader copies their bytes in with
    /// [`write_segments`](Self::write_segments) as it reads the file), the
    /// rest on demand: read-only file bytes once the image is backed
    /// ([`back_segments`](Self::back_segments)), `.bss` as zeros. Sets the
    /// break after the image.
    pub fn load_image(&mut self, img: &Image) -> Result<(), Errno> {
        self.load_segments(img)?;
        let end = img.end();
        self.brk_start = end;
        self.brk = end;
        Ok(())
    }

    /// Load an image's segments like [`load_image`](Self::load_image)
    /// without touching the break (a program interpreter beside the
    /// program). Refuses (`EEXIST`) an image overlapping existing areas.
    pub fn load_segments(&mut self, img: &Image) -> Result<(), Errno> {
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
            page += PAGE;
        }
        // Writable pages with file bytes are private from the start.
        for s in img.segments.iter().filter(|s| s.filesz > 0) {
            let mut page = page_down(s.vaddr);
            while page < s.vaddr + s.filesz {
                let prot = img.page_prot(page);
                if prot.contains(Prot::WRITE) && !self.mapped.contains_key(&page) {
                    self.populate(page, prot, &[])?;
                }
                page += PAGE;
            }
        }
        Ok(())
    }

    /// The loader read `data` at file offset `off` of `img`'s file: copy
    /// what falls on its writable pages.
    pub fn write_segments(&mut self, img: &Image, off: u64, data: &[u8]) -> Result<(), Errno> {
        let end = off + data.len() as u64;
        for s in &img.segments {
            let lo = s.offset.max(off);
            let hi = (s.offset + s.filesz).min(end);
            let mut at = lo;
            while at < hi {
                let va = s.vaddr + (at - s.offset);
                let n = (page_down(va) + PAGE - va).min(hi - at);
                if img.page_prot(page_down(va)).contains(Prot::WRITE) {
                    let src = &data[(at - off) as usize..][..n as usize];
                    self.space.write(va, src).map_err(|_| EFAULT)?;
                }
                at += n;
            }
        }
        Ok(())
    }

    /// Back `img`'s segments with `backing`: their read-only pages are
    /// filled from it on demand.
    pub fn back_segments(&mut self, img: &Image, backing: &Arc<Backing>) {
        for s in &img.segments {
            self.add_piece(s.vaddr, s.filesz, s.offset, backing);
        }
    }

    /// Test helper: load a whole image in memory (its own backing, with no
    /// handle) and fill every file page now.
    #[cfg(test)]
    pub(crate) fn load_bytes(&mut self, img: &Image, file: &[u8]) -> Result<(), Errno> {
        self.load_image(img)?;
        self.write_segments(img, 0, file)?;
        let b = Arc::new(test_backing(file));
        self.back_segments(img, &b);
        while let Some(req) = self.unfilled_in(0, USER_TOP, None) {
            let data = fill_from(file, &req);
            self.install(&req, Ok(&data));
        }
        Ok(())
    }

    /// Create the main stack area and write `image` to its top.
    pub fn load_stack(&mut self, image: &[u8]) -> Result<(), Errno> {
        self.insert(STACK_TOP - STACK_SIZE, STACK_TOP, Prot::RW, VmaKind::Stack);
        self.copy_out(STACK_TOP - image.len() as u64, image)
    }

    /// A private copy of this memory in `space` (fork): areas, break, file
    /// pieces and every private page's contents. Clean file pages are not
    /// copied: the child fills them from the same backing when it touches
    /// them. `wx`: the child keeps the W^X opt-in (PUI-42: the parent has it
    /// and the child receives the capability); otherwise every W+X area and
    /// page of the parent is rw- in the child.
    pub fn fork(&self, space: S, wx: bool) -> Result<Mm<S>, Errno> {
        let mut m = Mm::new(space);
        let wx = wx && self.wx;
        if wx && let Err(e) = m.enable_wx() {
            m.release();
            return Err(e);
        }
        let strip = |p: Prot| if p.is_wx() && !wx { Prot::RW } else { p };
        m.vmas = self.vmas.iter().map(|(&s, v)| (s, Vma { prot: strip(v.prot), ..*v })).collect();
        m.pieces = self.pieces.clone();
        m.failed = self.failed.clone();
        m.brk_start = self.brk_start;
        m.brk = self.brk;
        if let Err(e) = m.space.copy_ldt(&self.space) {
            m.release();
            return Err(e);
        }
        let mut buf = alloc::vec![0u8; PAGE as usize];
        let copy = |m: &mut Mm<S>, page: u64, prot: Prot, buf: &[u8]| m.populate(page, prot, buf);
        for (&page, &prot) in &self.mapped {
            if self.clean.contains(&page) {
                continue;
            }
            let prot = strip(prot);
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

    /// Visit every page in address order with its permissions and
    /// contents (parked pages as `Prot::NONE`): a checkpoint's copy. File
    /// pages not filled yet are read through `fill` (no personality lock
    /// held: the space is checked out), so a checkpoint never depends on a
    /// file. Stops at the first error.
    pub fn for_each_page<E>(
        &self,
        mut fill: impl FnMut(&FillReq) -> Result<Vec<u8>, E>,
        mut f: impl FnMut(u64, Prot, &[u8; PAGE as usize]) -> Result<(), E>,
        unreadable: impl Fn(u64) -> E,
    ) -> Result<(), E> {
        enum Src {
            Mapped(Prot),
            Parked,
            Unfilled(Prot),
        }
        let mut all: BTreeMap<u64, Src> = BTreeMap::new();
        for (&va, &p) in &self.mapped {
            all.insert(va, Src::Mapped(p));
        }
        for &va in self.parked.keys() {
            all.insert(va, Src::Parked);
        }
        for (&s, p) in &self.pieces {
            let mut page = page_down(s);
            while page < p.end {
                if !all.contains_key(&page)
                    && let Some((_, v)) = self.vma(page)
                {
                    if self.failed.contains(&page) {
                        return Err(unreadable(page));
                    }
                    if self.parts(page).is_some() {
                        all.insert(page, Src::Unfilled(v.prot));
                    }
                }
                page += PAGE;
            }
        }
        let mut buf = [0u8; PAGE as usize];
        let mut it = all.iter().peekable();
        while let Some((&va, src)) = it.next() {
            match *src {
                Src::Mapped(prot) => {
                    self.space.read(va, &mut buf).map_err(|_| unreadable(va))?;
                    f(va, prot, &buf)?;
                }
                Src::Parked => {
                    let p = self.parked.get(&va).ok_or_else(|| unreadable(va))?;
                    self.space.page_bytes(p, &mut buf);
                    f(va, Prot::NONE, &buf)?;
                }
                Src::Unfilled(prot) => {
                    // This page and the unfilled ones right after it that
                    // one fill reads.
                    let req = self.fill_req(va).ok_or_else(|| unreadable(va))?;
                    let data = fill(&req)?;
                    if data.len() < req.pages.len() * PAGE as usize {
                        return Err(unreadable(va));
                    }
                    for (i, (pva, _)) in req.pages.iter().enumerate() {
                        if i > 0 {
                            match it.peek() {
                                Some((next, Src::Unfilled(_))) if **next == *pva => {
                                    it.next();
                                }
                                _ => break,
                            }
                        }
                        let prot = match self.vma(*pva) {
                            Some((_, v)) => v.prot,
                            None => prot,
                        };
                        buf.copy_from_slice(&data[i * PAGE as usize..][..PAGE as usize]);
                        f(*pva, prot, &buf)?;
                    }
                }
            }
        }
        Ok(())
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

    /// Give every page back; returns the space (now empty). Backings still
    /// held are dropped: take them first ([`take_backings`](Self::take_backings))
    /// where they may be the last holders.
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
        pub shared: HashMap<u64, (seraph_gpu::soft::SoftMemory, bool)>,
        /// `rmw_u32` answers `Contended` (other CPUs keep storing).
        pub contended: bool,
        /// `map` refuses this address (no memory for page tables): the
        /// page is given back.
        pub refuse_map: Option<u64>,
        /// The LDT (raw descriptors; empty: none).
        pub ldt: Vec<u64>,
        /// W+X pages allowed (`enable_wx`).
        pub wx: bool,
        /// `alloc_page` answers `ENOMEM` (the kernel's frame reserve).
        pub refuse_alloc: bool,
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
        pub fn shared_at(&self, va: u64) -> Option<(seraph_gpu::soft::SoftMemory, bool)> {
            self.0.borrow().shared.get(&va).cloned()
        }
        /// Shared chunks mapped.
        pub fn shared_maps(&self) -> usize {
            self.0.borrow().shared.len()
        }
    }

    impl UserSpace for MockSpace {
        type Page = Box<[u8; 4096]>;
        fn rmw_u32(&self, va: u64, op: Rmw) -> Result<u32, RmwFault> {
            assert!(va.is_multiple_of(4), "mock: misaligned atomic at {va:#x}");
            let mut b = [0u8; 4];
            self.read(va, &mut b).map_err(RmwFault::Fault)?;
            let old = u32::from_le_bytes(b);
            if self.0.borrow().contended {
                // Still checked: a read-only page faults first.
                self.write(va, &b).map_err(RmwFault::Fault)?;
                return Err(RmwFault::Contended);
            }
            self.write(va, &op.apply(old).to_le_bytes()).map_err(RmwFault::Fault)?;
            Ok(old)
        }
        type Shared = seraph_gpu::soft::SoftMemory;
        fn map_shared(&self, va: u64, mem: &Self::Shared, writable: bool) -> Result<(), Errno> {
            let mut s = self.0.borrow_mut();
            let pages = seraph_gpu::Memory::pages(mem) as u64;
            for i in 0..pages {
                assert!(!s.pages.contains_key(&(va + i * PAGE)), "mock: shared over private at {va:#x}");
            }
            assert!(s.shared.insert(va, (mem.clone(), writable)).is_none(), "mock: double shared map");
            Ok(())
        }
        fn unmap_shared(&self, va: u64) {
            assert!(self.0.borrow_mut().shared.remove(&va).is_some(), "mock: unmap of unmapped shared {va:#x}");
        }
        fn set_ldt(&self, index: usize, d: seraph_frame::seg::Descriptor) -> Result<(), Errno> {
            let mut s = self.0.borrow_mut();
            if s.ldt.len() <= index {
                if d.is_empty() {
                    return Ok(());
                }
                s.ldt.resize(index + 1, 0);
            }
            s.ldt[index] = d.raw();
            while s.ldt.last() == Some(&0) {
                s.ldt.pop();
            }
            Ok(())
        }
        fn ldt(&self, out: &mut [u64]) -> usize {
            let s = self.0.borrow();
            let n = out.len().min(s.ldt.len());
            out[..n].copy_from_slice(&s.ldt[..n]);
            s.ldt.len()
        }
        fn copy_ldt(&self, src: &Self) -> Result<(), Errno> {
            let l = src.0.borrow().ldt.clone();
            self.0.borrow_mut().ldt = l;
            Ok(())
        }
        fn enable_wx(&self) -> Result<(), Errno> {
            self.0.borrow_mut().wx = true;
            Ok(())
        }
        fn alloc_page(&self, init: &[u8]) -> Result<Self::Page, Errno> {
            let mut s = self.0.borrow_mut();
            if s.refuse_alloc {
                return Err(ENOMEM);
            }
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
            assert!(prot != Prot::NONE, "mock: bad prot {prot:?}");
            assert!(!prot.is_wx() || self.0.borrow().wx, "mock: W+X page without the opt-in at {va:#x}");
            if self.0.borrow().refuse_map == Some(va) {
                self.free_page(page);
                return Err(ENOMEM);
            }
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
    fn fill_buffers_are_reused_without_stale_bytes() {
        let file: Vec<u8> = (0..CHUNK + 3000).map(|i| (i % 251) as u8 + 1).collect();
        let len = file.len();
        let req = |pages: Vec<(u64, Vec<Part>)>| FillReq {
            obj: 1,
            handle: None,
            size: len as u64,
            digests: Vec::new(),
            pages,
        };
        let read = |c: u64, buf: &mut Vec<u8>| {
            let lo = ((c * CHUNK) as usize).min(len);
            buf.clear();
            buf.extend_from_slice(&file[lo..(lo + CHUNK as usize).min(len)]);
            Ok(())
        };
        let mut bufs = FillBufs::default();
        // A whole window: 16 pages of chunk 0.
        let full = req((0..16).map(|i| (i * PAGE, alloc::vec![(0, i * PAGE, PAGE as u16)])).collect());
        full.compose_into(&mut bufs, read).unwrap();
        assert_eq!(bufs.data(), &file[..16 * PAGE as usize]);
        let caps = (bufs.out.capacity(), bufs.chunk.capacity());
        // The file's last page over the previous fill's bytes: 3000 bytes of
        // chunk 1, then zeros.
        req(alloc::vec![(CHUNK, alloc::vec![(0, CHUNK, 3000)])]).compose_into(&mut bufs, read).unwrap();
        assert_eq!(bufs.data().len(), PAGE as usize);
        assert_eq!(bufs.data()[..3000], file[CHUNK as usize..]);
        assert!(bufs.data()[3000..].iter().all(|&b| b == 0), "no stale bytes past the file");
        // A part inside a page: zeros around it.
        req(alloc::vec![(0, alloc::vec![(100, 5000, 50)])]).compose_into(&mut bufs, read).unwrap();
        assert!(bufs.data()[..100].iter().all(|&b| b == 0));
        assert_eq!(bufs.data()[100..150], file[5000..5050]);
        assert!(bufs.data()[150..].iter().all(|&b| b == 0));
        assert_eq!((bufs.out.capacity(), bufs.chunk.capacity()), caps, "nothing reallocated");
        // The one-shot path composes the same bytes.
        let once = full.compose(|c| {
            let mut b = Vec::new();
            read(c, &mut b)?;
            Ok(b)
        });
        assert_eq!(once.unwrap(), file[..16 * PAGE as usize]);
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
        assert_eq!(m.mremap(a, PAGE, 2 * PAGE, 0, 0), Err(ENOMEM), "next page in use (musl probes the stack this way)");
        assert_eq!(m.mremap(a - PAGE, PAGE, 2 * PAGE, 0, 0), Err(EFAULT), "not mapped");
        assert_eq!(m.mremap(a, 2 * PAGE, PAGE, 0, 0), Ok(a));
        assert_eq!(s.live(), 0, "the shrunk tail was freed");
        assert_eq!(m.mremap(a, PAGE, 3 * PAGE, 0, 0), Ok(a), "grows into free space");
        m.copy_out(a + 2 * PAGE, b"y").unwrap();
        assert_eq!(m.vsize(), 3 * PAGE);
        assert_eq!(m.vmas().count(), 1, "grown in place: still one area");
        // Grown twice in place, the whole of it resizes again.
        assert_eq!(m.mremap(a, 3 * PAGE, 4 * PAGE, 0, 0), Ok(a));
        assert_eq!(m.mremap(a, 4 * PAGE, 2 * PAGE, 0, 0), Ok(a));
        assert_eq!(m.moved_areas, 0);
    }

    #[test]
    fn mremap_refuses_what_linux_refuses() {
        let (mut m, s) = mm();
        let a = m.map_anon(0, 2 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        let b = m.map_anon(0, 2 * PAGE, Prot::READ, VmaKind::Anon, false, false).unwrap();
        m.copy_out(a, b"keep").unwrap();
        let before = (m.vmas().collect::<Vec<_>>(), s.live());
        assert_eq!(m.mremap(a + 1, PAGE, 2 * PAGE, 1, 0), Err(EINVAL), "unaligned");
        assert_eq!(m.mremap(a, 0, 2 * PAGE, 1, 0), Err(EINVAL), "old 0: only shared mappings duplicate");
        assert_eq!(m.mremap(a, PAGE, 0, 1, 0), Err(EINVAL), "new 0");
        assert_eq!(m.mremap(a, PAGE, 2 * PAGE, 2, b), Err(EINVAL), "FIXED without MAYMOVE");
        assert_eq!(m.mremap(a, PAGE, 2 * PAGE, 1 | 4, 0), Err(EINVAL), "DONTUNMAP is not offered");
        assert_eq!(m.mremap(a, PAGE, 2 * PAGE, 8, 0), Err(EINVAL), "unknown flag");
        assert_eq!(m.mremap(a, PAGE, 2 * PAGE, 3, b + 1), Err(EINVAL), "unaligned target");
        assert_eq!(m.mremap(a, 2 * PAGE, 2 * PAGE, 3, a + PAGE), Err(EINVAL), "overlapping ranges");
        assert_eq!(m.mremap(a, PAGE, PAGE, 3, PAGE), Err(EPERM), "below mmap_min_addr");
        assert_eq!(m.mremap(a, PAGE, 2 * PAGE, 3, USER_TOP - PAGE), Err(EINVAL), "past the user half");
        assert_eq!(m.mremap(a, 3 * PAGE, 4 * PAGE, 1, 0), Err(EFAULT), "old range leaves the area");
        assert_eq!(m.mremap(USER_BOTTOM, PAGE, 2 * PAGE, 1, 0), Err(EFAULT), "not mapped");
        // Areas of different permissions are different areas.
        let c = m.map_anon(0, 2 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        m.mprotect(c + PAGE, PAGE, Prot::READ).unwrap();
        assert_eq!(m.mremap(c, 2 * PAGE, 3 * PAGE, 1, 0), Err(EFAULT));
        m.munmap(c, 2 * PAGE).unwrap();
        assert_eq!((m.vmas().collect::<Vec<_>>(), s.live()), before, "nothing changed");
    }

    #[test]
    fn mremap_maymove_carries_the_pages() {
        let (mut m, s) = mm();
        let a = m.map_anon(0, 3 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        m.copy_out(a, b"first").unwrap();
        m.copy_out(a + 2 * PAGE + 7, b"third").unwrap();
        // Something right after it: it cannot grow in place.
        let block = m.map_anon(a + 3 * PAGE, PAGE, Prot::READ, VmaKind::Anon, true, false).unwrap();
        assert_eq!(m.mremap(a, 3 * PAGE, 6 * PAGE, 0, 0), Err(ENOMEM), "may not move");
        let (live, allocs) = (s.live(), s.0.borrow().allocs);
        let to = m.mremap(a, 3 * PAGE, 6 * PAGE, 1, 0).unwrap();
        assert_ne!(to, a);
        assert!(to + 6 * PAGE <= block || to >= block + PAGE);
        assert_eq!((s.live(), s.0.borrow().allocs), (live, allocs), "pages carried, none copied or made");
        let mut x = [0u8; 5];
        m.copy_in(to, &mut x).unwrap();
        assert_eq!(&x, b"first");
        m.copy_in(to + 2 * PAGE + 7, &mut x).unwrap();
        assert_eq!(&x, b"third");
        assert_eq!(s.prot(to), Some(Prot::RW));
        assert!(m.vma(a).is_none(), "the old range is gone");
        assert_eq!(m.copy_in(a, &mut x), Err(EFAULT));
        // The grown tail is fresh memory, zero on demand.
        m.copy_in(to + 5 * PAGE, &mut x).unwrap();
        assert_eq!(x, [0; 5]);
        assert_eq!(m.vsize(), 7 * PAGE);
        assert_eq!(m.moved_areas, 1);
        // Shrinking with MAYMOVE stays in place.
        assert_eq!(m.mremap(to, 6 * PAGE, PAGE, 1, 0), Ok(to));
        m.release();
        assert_eq!(s.live(), 0);
    }

    #[test]
    fn mremap_maymove_spans_areas_linux_would_have_merged() {
        let (mut m, _s) = mm();
        let a = m.map_anon(0, 4 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        m.munmap(a, 4 * PAGE).unwrap();
        // Two mappings side by side, same permissions: one area to Linux.
        m.map_anon(a, PAGE, Prot::RW, VmaKind::Anon, true, false).unwrap();
        m.map_anon(a + PAGE, PAGE, Prot::RW, VmaKind::Anon, true, false).unwrap();
        m.map_anon(a + 2 * PAGE, PAGE, Prot::READ, VmaKind::Anon, true, false).unwrap();
        m.copy_out(a + PAGE, b"2nd").unwrap();
        let to = m.mremap(a, 2 * PAGE, 3 * PAGE, 1, 0).unwrap();
        let mut x = [0u8; 3];
        m.copy_in(to + PAGE, &mut x).unwrap();
        assert_eq!(&x, b"2nd");
        assert_eq!(m.vma(a + 2 * PAGE).map(|(_, v)| v.prot), Some(Prot::READ), "the neighbour stayed");
    }

    #[test]
    fn mremap_fixed_replaces_the_target_and_shrinks_first() {
        let (mut m, s) = mm();
        let a = m.map_anon(0, 4 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        let t = m.map_anon(0, 2 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        for i in 0..4 {
            m.copy_out(a + i * PAGE, &[b'a' + i as u8]).unwrap();
        }
        m.copy_out(t, b"old target").unwrap();
        assert_eq!(s.live(), 5);
        // Move the first two pages onto the target: the target's page and
        // the tail [a + 2, a + 4) are freed, the two pages carried.
        assert_eq!(m.mremap(a, 4 * PAGE, 2 * PAGE, 3, t), Ok(t));
        assert_eq!(s.live(), 2);
        let mut x = [0u8; 1];
        m.copy_in(t + PAGE, &mut x).unwrap();
        assert_eq!(&x, b"b");
        assert!(m.vma(a).is_none() && m.vma(a + 3 * PAGE).is_none());
        // Growing while moving: the new tail is an extension of the area.
        let u = m.map_anon(0, 4 * PAGE, Prot::READ, VmaKind::Anon, false, false).unwrap();
        assert_eq!(m.mremap(t, 2 * PAGE, 4 * PAGE, 3, u), Ok(u));
        m.copy_out(u + 3 * PAGE, b"z").unwrap();
        assert_eq!(m.vma(u + 3 * PAGE).map(|(_, v)| v.prot), Some(Prot::RW));
        assert_eq!(m.moved_areas, 2);
        m.release();
        assert_eq!(s.live(), 0);
    }

    #[test]
    fn mremap_moves_parked_clean_and_unfilled_pages() {
        let file: Vec<u8> = (0..6 * PAGE).map(|i| (i / PAGE) as u8 + 1).collect();
        let b = Arc::new(test_backing(&file));
        let (mut m, s) = mm();
        // A read-only private file mapping: pieces, one page filled (clean).
        let f = m.map_anon(0, 3 * PAGE, Prot::READ, VmaKind::File, false, false).unwrap();
        m.add_piece(f, 3 * PAGE, PAGE, &b);
        assert_eq!(m.fault(f, Access::Read), Err(EFILL));
        let req = m.take_want().unwrap();
        m.install(&req, Ok(&fill_from(&file, &req)));
        let filled = m.clean_pages();
        assert!(filled >= 1);
        // A PROT_NONE anonymous area with a parked page.
        let n = m.map_anon(0, 2 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        m.copy_out(n + PAGE, b"parked").unwrap();
        m.mprotect(n, 2 * PAGE, Prot::NONE).unwrap();
        let live = s.live();
        let mut x = [0u8; 1];
        // Move the file mapping to a fixed place and grow it by one page.
        let dest = m.map_anon(0, 4 * PAGE, Prot::READ, VmaKind::Anon, false, false).unwrap();
        assert_eq!(m.mremap(f, 3 * PAGE, 4 * PAGE, 3, dest), Ok(dest));
        assert_eq!((s.live(), m.clean_pages()), (live, filled), "clean pages carried as clean");
        m.copy_in(dest, &mut x).unwrap();
        assert_eq!(x, [2], "file offset 1 page");
        // Unfilled pages ask for the same file bytes at their new address,
        // and the grown page continues the file.
        for (i, want) in [(2u64, 4u8), (3, 5)] {
            let page = dest + i * PAGE;
            if m.page_prot(page).is_none() {
                assert_eq!(m.fault(page, Access::Read), Err(EFILL), "page {i}");
                let req = m.take_want().unwrap();
                m.install(&req, Ok(&fill_from(&file, &req)));
            }
            m.copy_in(page, &mut x).unwrap();
            assert_eq!(x, [want], "page {i}");
        }
        // The parked page moves parked and comes back with its bytes.
        let to = m.mremap(n, 2 * PAGE, 2 * PAGE, 3, dest + 8 * PAGE).unwrap();
        assert_eq!(m.copy_in(to + PAGE, &mut x), Err(EFAULT), "still PROT_NONE");
        m.mprotect(to, 2 * PAGE, Prot::READ).unwrap();
        let mut y = [0u8; 6];
        m.copy_in(to + PAGE, &mut y).unwrap();
        assert_eq!(&y, b"parked");
        m.release();
        assert_eq!(s.live(), 0);
    }

    #[test]
    fn mremap_a_page_that_cannot_be_mapped_again_faults_sigbus() {
        let (mut m, s) = mm();
        let a = m.map_anon(0, 2 * PAGE, Prot::RW, VmaKind::Anon, false, false).unwrap();
        m.copy_out(a, b"x").unwrap();
        m.copy_out(a + PAGE, b"y").unwrap();
        let dest = m.map_anon(0, 2 * PAGE, Prot::READ, VmaKind::Anon, false, false).unwrap();
        s.0.borrow_mut().refuse_map = Some(dest + PAGE);
        assert_eq!(m.mremap(a, 2 * PAGE, 2 * PAGE, 3, dest), Ok(dest));
        s.0.borrow_mut().refuse_map = None;
        assert_eq!(s.live(), 1, "the refused page was given back");
        assert_eq!(m.fault(dest + PAGE, Access::Read), Err(EIO), "SIGBUS, never a silent zero page");
        let mut x = [0u8; 1];
        m.copy_in(dest, &mut x).unwrap();
        assert_eq!(&x, b"x");
        m.release();
        assert_eq!(s.live(), 0);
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
        let mut c = m.fork(s2.clone(), false).unwrap();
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
    fn file_pages_compose_fill_and_let_go() {
        use crate::elf;
        // Two read-only segments share the page at 0x40_2000, from
        // different file offsets.
        let f = elf::build(
            2,
            0x40_1000,
            &[(1, 5, 0x1000, 0x40_1000, 0x1800, 0x1800), (1, 5, 0x4800, 0x40_2800, 0x2000, 0x2000)],
        );
        let img = elf::parse(&f).unwrap();
        let (mut m, s) = mm();
        m.load_image(&img).unwrap();
        m.write_segments(&img, 0, &f).unwrap();
        let b = Arc::new(test_backing(&f));
        m.back_segments(&img, &b);
        assert_eq!((s.live(), m.clean_pages(), m.unfilled_pages()), (0, 0, 4), "nothing read yet");
        // A copy asks for a fill: one window, the shared page composed of
        // both segments.
        let mut x = [0u8; 2];
        assert_eq!(m.copy_in(0x40_1000, &mut x), Err(EFILL));
        let req = m.take_want().expect("a fill");
        assert_eq!(req.pages.len(), 4, "the window (forward) covers every page of the image");
        let shared = &req.pages.iter().find(|(va, _)| *va == 0x40_2000).unwrap().1;
        assert_eq!(shared.len(), 2, "two parts: {shared:?}");
        m.install(&req, Ok(&fill_from(&f, &req)));
        m.copy_in(0x40_27ff, &mut x).unwrap();
        assert_eq!(x, [f[0x27ff], f[0x4800]], "each part from its own file offset");
        assert_eq!((s.live(), m.clean_pages(), m.private_pages()), (4, 4, 0));
        // Stale fills (the pages changed meanwhile) are dropped.
        m.install(&req, Ok(&fill_from(&f, &req)));
        assert_eq!(s.live(), 4);
        // PROT_NONE drops a clean page; it is filled again afterwards.
        m.mprotect(0x40_3000, PAGE, Prot::NONE).unwrap();
        assert_eq!(m.clean_pages(), 3);
        m.mprotect(0x40_3000, PAGE, Prot::READ.union(Prot::EXEC)).unwrap();
        assert_eq!(m.fault(0x40_3000, Access::Read), Err(EFILL));
        let req = m.take_want().unwrap();
        assert_eq!(req.pages.len(), 1, "only what is missing");
        // The file goes away while that page is missing: it cannot be
        // filled any more and faults (SIGBUS) instead of reading zeros;
        // the clean pages become private copies.
        m.detach(u64::MAX);
        assert_eq!((m.clean_pages(), m.private_pages(), m.unfilled_pages()), (0, 3, 0));
        assert_eq!(m.fault(0x40_3000, Access::Read), Err(EIO));
        assert_eq!(m.copy_in(0x40_3000, &mut x), Err(EFAULT));
        m.copy_in(0x40_1000, &mut x).unwrap();
        assert_eq!(x, [f[0x1000], f[0x1001]]);
        // The backing is handed over once, by whoever releases the memory.
        let held = m.take_backings();
        assert_eq!(held.len(), 1);
        assert!(Arc::ptr_eq(&held[0], &b));
        drop(held);
        assert_eq!(Arc::strong_count(&b), 1);
        m.release();
        assert_eq!(s.live(), 0);
    }

    #[test]
    fn unmapping_trims_file_pieces() {
        use crate::elf;
        let f = elf::build(2, 0x40_1000, &[(1, 5, 0x1000, 0x40_1000, 0x4000, 0x4000)]);
        let img = elf::parse(&f).unwrap();
        let (mut m, s) = mm();
        m.load_image(&img).unwrap();
        m.back_segments(&img, &Arc::new(test_backing(&f)));
        assert_eq!(m.unfilled_pages(), 4);
        m.munmap(0x40_2000, 2 * PAGE).unwrap();
        assert_eq!(m.unfilled_pages(), 2, "the hole has no piece left");
        // A fill asked for before the unmap installs nothing in the hole.
        let mut x = [0u8; 1];
        assert_eq!(m.copy_in(0x40_4000, &mut x), Err(EFILL));
        let req = m.take_want().unwrap();
        assert!(req.pages.iter().all(|(va, _)| !(0x40_2000..0x40_4000).contains(va)));
        m.install(&req, Ok(&fill_from(&f, &req)));
        m.copy_in(0x40_4000, &mut x).unwrap();
        assert_eq!(x[0], f[0x4000]);
        assert_eq!(m.copy_in(0x40_2000, &mut x), Err(EFAULT), "unmapped");
        let _ = m.take_backings();
        m.release();
        assert_eq!(s.live(), 0);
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
        m.load_bytes(&img, &f).unwrap();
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
