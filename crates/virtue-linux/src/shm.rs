//! Shared memory objects: `memfd_create` files and the page caches behind
//! writable `MAP_SHARED` mappings of AetherionFS files.
//!
//! Both are pages of shared memory ([`UserSpace::Shared`], one page per
//! chunk) that every mapping maps directly (rw- or r--, **never
//! executable**: the memfd double-mapping JIT trick is refused), so a
//! store in one process is seen at once by every other mapping and by
//! `read`. The kernel reaches them only as atomics
//! ([`seraph_gpu::Memory::words`]).
//!
//! * **memfd**: a file with no name in any directory (`/proc/<pid>/fd`
//!   shows `/memfd:<name> (deleted)`), sized by `ftruncate` or by writing
//!   past its end, read and written with `read`/`write`/`pread`/`pwrite`,
//!   sealable with `F_ADD_SEALS` (`F_SEAL_SEAL`, `SHRINK`, `GROW`, `WRITE`,
//!   `FUTURE_WRITE`; without `MFD_ALLOW_SEALING` it starts sealed against
//!   sealing) and passed between processes with `SCM_RIGHTS`.
//! * **File caches**: the first `MAP_SHARED` mapping of a volume file reads
//!   the whole file (at most [`MAX_OBJECT`]) into a cache, and opens the
//!   personality's own read-write handle to it. While the cache lives,
//!   every `read`, `write`, `fstat` and `ftruncate` of that file goes
//!   through it, so mappings and file I/O stay coherent. `msync` and
//!   `fsync` write it back (a volume job); when no description of the file
//!   is open and nothing maps it any more, it is written back and dropped
//!   (deferred work, after the personality lock is released).
//!
//! * **Anonymous shared memory** (`MAP_SHARED | MAP_ANONYMOUS`): an object
//!   no description ever refers to, made for the one mapping; a `fork`
//!   child maps the same pages, so parent and child share stores and
//!   futexes ([`crate::futex::key`]). It dies with its last mapping.
//!
//! Objects die when no description refers to them and no address space
//! maps them; that is checked lazily ([`Linux::shm_sweep`]) after a close,
//! an `munmap` or a process ending. At most [`MAX_PAGES`] pages are held.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use cherub_cap::CapId;
use seraph_gpu::Memory;

use crate::errno::*;
use crate::jobs::{FsJob, FsVal};
use crate::linux::{Host, Id, Linux, Obj, Ret, SysResult};
use crate::mm::{PAGE, Prot, UserSpace, page_up};

/// Pages every shared object together may hold (256 MiB).
pub const MAX_PAGES: usize = 1 << 16;
/// Largest object (64 MiB).
pub const MAX_OBJECT: u64 = 64 << 20;

/// `F_SEAL_*`.
#[allow(missing_docs)]
pub mod seal {
    pub const SEAL: u32 = 1;
    pub const SHRINK: u32 = 2;
    pub const GROW: u32 = 4;
    pub const WRITE: u32 = 8;
    pub const FUTURE_WRITE: u32 = 0x10;
    pub const ALL: u32 = 0x1f;
}

/// What backs a cache.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Backing {
    /// AetherionFS object.
    pub obj: u64,
    /// The personality's read-write handle (written back through it).
    pub cap: CapId,
}

/// One shared object.
#[derive(Debug)]
pub(crate) struct Shm<M> {
    pages: Vec<M>,
    size: u64,
    seals: u32,
    name: String,
    file: Option<Backing>,
    /// Written through `write` or a writable mapping since the last write-back.
    dirty: bool,
    /// Mapped writable at some point (stores are invisible: always dirty).
    wmapped: bool,
}

/// Every shared object.
#[derive(Debug)]
pub struct ShmTable<M> {
    objs: BTreeMap<u64, Shm<M>>,
    /// Caches by AetherionFS object.
    by_file: BTreeMap<u64, u64>,
    pages: usize,
    /// Something may have become unreferenced.
    sweep: bool,
}

impl<M> Default for ShmTable<M> {
    fn default() -> Self {
        Self { objs: BTreeMap::new(), by_file: BTreeMap::new(), pages: 0, sweep: false }
    }
}

/// Read `out.len()` bytes at byte `off` of `chunks` (back to back).
pub fn mem_read<M: Memory>(chunks: &[M], mut off: u64, out: &mut [u8]) {
    let mut done = 0;
    for c in chunks {
        let len = c.pages() as u64 * PAGE;
        if done == out.len() {
            return;
        }
        if off >= len {
            off -= len;
            continue;
        }
        let words = c.words();
        while off < len && done < out.len() {
            let w = words[(off / 8) as usize].load(Ordering::Acquire).to_le_bytes();
            let s = (off % 8) as usize;
            let k = (8 - s).min(out.len() - done);
            out[done..done + k].copy_from_slice(&w[s..s + k]);
            done += k;
            off += k as u64;
        }
        off = 0;
    }
}

/// Write `data` at byte `off` of `chunks` (back to back); bytes beyond the
/// chunks are dropped.
pub fn mem_write<M: Memory>(chunks: &[M], mut off: u64, data: &[u8]) {
    let mut done = 0;
    for c in chunks {
        let len = c.pages() as u64 * PAGE;
        if done == data.len() {
            return;
        }
        if off >= len {
            off -= len;
            continue;
        }
        let words = c.words();
        while off < len && done < data.len() {
            let w = &words[(off / 8) as usize];
            let s = (off % 8) as usize;
            let k = (8 - s).min(data.len() - done);
            if k == 8 {
                w.store(u64::from_le_bytes(data[done..done + 8].try_into().expect("8")), Ordering::Release);
            } else {
                let mut bytes = [0u8; 8];
                bytes[s..s + k].copy_from_slice(&data[done..done + k]);
                let val = u64::from_le_bytes(bytes);
                let mask = if k == 8 { u64::MAX } else { ((1u64 << (8 * k)) - 1) << (8 * s) };
                let _ = w.try_update(Ordering::AcqRel, Ordering::Acquire, |old| Some((old & !mask) | (val & mask)));
            }
            done += k;
            off += k as u64;
        }
        off = 0;
    }
}

/// Atomically replace the `u32` at byte `off` (4-byte aligned) of `chunk`
/// with `f(old)`; returns `old`, or `None` if `off` is outside the chunk.
/// One compare-and-exchange of the containing 64-bit word, retried until no
/// other writer came in between, so Ring 3's own atomics on the other half
/// of the word are never lost.
pub fn mem_rmw_u32<M: Memory>(chunk: &M, off: u64, f: impl Fn(u32) -> u32) -> Option<u32> {
    if !off.is_multiple_of(4) || off >= chunk.pages() as u64 * PAGE {
        return None;
    }
    let shift = (off % 8) * 8;
    let w = &chunk.words()[(off / 8) as usize];
    let prev = w
        .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            let old = (v >> shift) as u32;
            Some((v & !(u64::from(u32::MAX) << shift)) | (u64::from(f(old)) << shift))
        })
        .unwrap_or_else(|v| v);
    Some((prev >> shift) as u32)
}

impl<S: UserSpace> Linux<S> {
    fn shm_obj(&self, id: u64) -> Result<&Shm<S::Shared>, Errno> {
        self.shm.objs.get(&id).ok_or(EBADF)
    }

    /// Make object `id` hold at least `pages` pages (fresh ones zeroed).
    fn shm_grow<H: Host<Space = S>>(&mut self, host: &mut H, id: u64, pages: usize) -> Result<(), Errno> {
        let have = self.shm_obj(id)?.pages.len();
        if pages <= have {
            return Ok(());
        }
        if self.shm.pages + (pages - have) > MAX_PAGES {
            return Err(ENOMEM);
        }
        let mut fresh = Vec::with_capacity(pages - have);
        for _ in have..pages {
            fresh.push(host.new_shared(1)?);
        }
        self.shm.pages += fresh.len();
        self.shm.objs.get_mut(&id).ok_or(EBADF)?.pages.extend(fresh);
        Ok(())
    }

    /// Set object `id`'s size (pages past it are released; mappings keep
    /// theirs).
    fn shm_resize<H: Host<Space = S>>(&mut self, host: &mut H, id: u64, size: u64) -> Result<(), Errno> {
        if size > MAX_OBJECT {
            return Err(EFBIG);
        }
        let want = (page_up(size) / PAGE) as usize;
        self.shm_grow(host, id, want)?;
        let o = self.shm.objs.get_mut(&id).ok_or(EBADF)?;
        let gone = o.pages.len().saturating_sub(want);
        o.pages.truncate(want);
        // Zero the tail of the last page (a later grow reads zeros there).
        if !size.is_multiple_of(PAGE) && size < o.size {
            let tail = (page_up(size) - size) as usize;
            mem_write(&o.pages, size, &alloc::vec![0u8; tail]);
        }
        o.size = size;
        o.dirty = true;
        self.shm.pages -= gone;
        Ok(())
    }

    // ---- memfd ------------------------------------------------------------------

    /// `memfd_create(name, flags)`.
    pub(crate) fn sys_memfd_create<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        a: [u64; 6],
    ) -> SysResult {
        const CLOEXEC: u64 = 1;
        const ALLOW_SEALING: u64 = 2;
        const HUGETLB: u64 = 4;
        const NOEXEC_SEAL: u64 = 8;
        const EXEC: u64 = 0x10;
        let flags = a[1];
        if flags & !(CLOEXEC | ALLOW_SEALING | HUGETLB | NOEXEC_SEAL | EXEC) != 0 || flags & HUGETLB != 0 {
            return Err(EINVAL);
        }
        let name = self.mm(tid)?.read_cstr(a[0], 249).map_err(|e| if e == ENAMETOOLONG { EINVAL } else { e })?;
        let name = String::from_utf8_lossy(&name).into_owned();
        let id = self.alloc_obj();
        let seals = if flags & ALLOW_SEALING != 0 { 0 } else { seal::SEAL };
        self.shm
            .objs
            .insert(id, Shm { pages: Vec::new(), size: 0, seals, name, file: None, dirty: false, wmapped: false });
        let f = self.new_file(Obj::Memfd(id), crate::files::o::RDWR);
        let fd = self.install_new(host, pid, f, flags & CLOEXEC != 0)?;
        Ok(Ret::Val(i64::from(fd)))
    }

    /// `mmap(MAP_SHARED | MAP_ANONYMOUS)`: a fresh zeroed object of
    /// `len` bytes (at most [`MAX_OBJECT`]) mapped once, never executable;
    /// swept when that mapping and every fork's copy of it are gone.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn shm_anon<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        addr: u64,
        len: u64,
        prot: Prot,
        fixed: bool,
        noreplace: bool,
    ) -> SysResult {
        if prot.contains(Prot::EXEC) {
            return Err(EACCES);
        }
        let size = page_up(len);
        if size > MAX_OBJECT {
            return Err(ENOMEM);
        }
        let mm = self.mm(tid)?;
        if noreplace && !fixed && addr.checked_add(size).is_some_and(|end| mm.occupied(addr, end)) {
            return Err(EEXIST);
        }
        let fixed = fixed || noreplace;
        let id = self.alloc_obj();
        let name = String::from("dev/zero");
        self.shm.objs.insert(
            id,
            Shm { pages: Vec::new(), size, seals: seal::SEAL, name, file: None, dirty: false, wmapped: false },
        );
        // Unreferenced from the start: the sweep frees it unless mapped.
        self.shm.sweep = true;
        self.shm_mmap(host, tid, id, addr, len, prot, true, fixed, 0)
    }

    /// `read`/`pread` of a shared object (memfd or file cache) at `off`.
    pub(crate) fn shm_read(&mut self, tid: Id, id: u64, off: u64, iov: &[(u64, usize)]) -> Result<usize, Errno> {
        let o = self.shm_obj(id)?;
        let room = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1)).min(1 << 20);
        let n = (o.size.saturating_sub(off) as usize).min(room);
        let mut b = alloc::vec![0u8; n];
        mem_read(&o.pages, off, &mut b);
        self.scatter(tid, iov, &b)
    }

    /// `write`/`pwrite` of a shared object at `off` (`None`: at the end).
    pub(crate) fn shm_write<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        id: u64,
        off: Option<u64>,
        iov: &[(u64, usize)],
    ) -> Result<(usize, u64), Errno> {
        let len = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1)).min(1 << 20);
        let o = self.shm_obj(id)?;
        if o.seals & (seal::WRITE | seal::FUTURE_WRITE) != 0 {
            return Err(EPERM);
        }
        let off = off.unwrap_or(o.size);
        let data = self.gather(tid, iov, len)?;
        let end = off.checked_add(data.len() as u64).ok_or(EFBIG)?;
        let o = self.shm_obj(id)?;
        if end > o.size {
            if o.seals & seal::GROW != 0 {
                return Err(EPERM);
            }
            self.shm_resize(host, id, end)?;
        }
        let o = self.shm.objs.get_mut(&id).ok_or(EBADF)?;
        mem_write(&o.pages, off, &data);
        o.dirty = true;
        Ok((data.len(), off))
    }

    /// Size of a shared object (`fstat`).
    pub(crate) fn shm_size(&self, id: u64) -> u64 {
        self.shm.objs.get(&id).map_or(0, |o| o.size)
    }

    /// `ftruncate` of a shared object.
    pub(crate) fn shm_truncate<H: Host<Space = S>>(&mut self, host: &mut H, id: u64, size: u64) -> Result<(), Errno> {
        let o = self.shm_obj(id)?;
        if (size < o.size && o.seals & seal::SHRINK != 0) || (size > o.size && o.seals & seal::GROW != 0) {
            return Err(EPERM);
        }
        self.shm_resize(host, id, size)
    }

    /// `F_ADD_SEALS` / `F_GET_SEALS`.
    pub(crate) fn shm_seals(&mut self, id: u64, add: Option<u32>) -> SysResult {
        let mapped_writable = add.is_some_and(|s| s & seal::WRITE != 0) && self.shm_mapped(id, true);
        let o = self.shm.objs.get_mut(&id).ok_or(EINVAL)?;
        if o.file.is_some() {
            return Err(EINVAL);
        }
        let Some(add) = add else { return Ok(Ret::Val(i64::from(o.seals))) };
        if add & !seal::ALL != 0 {
            return Err(EINVAL);
        }
        if o.seals & seal::SEAL != 0 {
            return Err(EPERM);
        }
        if mapped_writable {
            return Err(EBUSY);
        }
        o.seals |= add;
        Ok(Ret::Val(0))
    }

    /// Whether any address space maps object `id` (`writable`: rw-).
    fn shm_mapped(&self, id: u64, writable: bool) -> bool {
        let Some(o) = self.shm.objs.get(&id) else { return false };
        let ids: BTreeSet<u64> = o.pages.iter().map(Memory::id).collect();
        self.mms.values().any(|slot| match &slot.mm {
            Some(mm) => mm.device_ids().any(|(m, w)| ids.contains(&m) && (w || !writable)),
            // Checked out by a fork copy: assume it does.
            None => true,
        })
    }

    /// `mmap` of a shared object.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn shm_mmap<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        id: u64,
        addr: u64,
        len: u64,
        prot: Prot,
        shared: bool,
        fixed: bool,
        off: u64,
    ) -> SysResult {
        if prot.contains(Prot::EXEC) {
            return Err(EACCES);
        }
        let end = off.checked_add(page_up(len)).filter(|&e| e <= MAX_OBJECT).ok_or(ENOMEM)?;
        if !shared {
            // A private copy of the object's bytes.
            let o = self.shm_obj(id)?;
            let n = o.size.saturating_sub(off).min(page_up(len)) as usize;
            let mut data = alloc::vec![0u8; n];
            mem_read(&o.pages, off, &mut data);
            let mm = self.mm(tid)?;
            let start = mm.map_anon(addr, len, prot, crate::mm::VmaKind::File, fixed, false)?;
            for (i, chunk) in data.chunks(PAGE as usize).enumerate() {
                if let Err(e) = mm.fill(start + i as u64 * PAGE, chunk) {
                    let _ = mm.munmap(start, len);
                    return Err(e);
                }
            }
            return Ok(Ret::Val(start as i64));
        }
        let o = self.shm_obj(id)?;
        if prot.contains(Prot::WRITE) && o.seals & (seal::WRITE | seal::FUTURE_WRITE) != 0 {
            return Err(EPERM);
        }
        // Pages past the end are made (and read as zeros), as for a
        // mapping past the end of a Linux shmem file.
        self.shm_grow(host, id, (end / PAGE) as usize)?;
        let o = self.shm_obj(id)?;
        let chunks: Vec<S::Shared> = o.pages[(off / PAGE) as usize..(end / PAGE) as usize].to_vec();
        let start = self.mm(tid)?.map_device(addr, len, prot, &chunks, fixed)?;
        if prot.contains(Prot::WRITE) {
            let o = self.shm.objs.get_mut(&id).ok_or(EBADF)?;
            o.wmapped = true;
            o.dirty = true;
        }
        Ok(Ret::Val(start as i64))
    }

    // ---- file caches ---------------------------------------------------------------

    /// The cache of AetherionFS object `obj`, if one lives.
    pub(crate) fn file_cache(&self, obj: u64) -> Option<u64> {
        self.shm.by_file.get(&obj).copied()
    }

    /// Shared file caches alive (a directory rollback refuses while any is:
    /// it would keep serving the old bytes).
    pub(crate) fn shm_file_caches(&self) -> usize {
        self.shm.by_file.len()
    }

    /// The cache of the file behind volume description `file`, made if
    /// needed (jobs: read the file, open the personality's own handle).
    /// The handle is reopened from the description's capability, never by
    /// path: a file that is open and unlinked (wineserver's sections) maps,
    /// and a file created at its old path since is never the one mapped
    /// (PUI-48).
    pub(crate) fn cache_for<H: Host<Space = S>>(&mut self, host: &mut H, file: u64) -> Result<u64, Errno> {
        let f = self.files.get(&file).ok_or(EBADF)?;
        let Obj::Vol { cap, obj, dir: false, path, .. } = &f.obj else { return Err(ENODEV) };
        if let Some(id) = self.file_cache(*obj) {
            return Ok(id);
        }
        let (obj, cap, path) = (*obj, *cap, path.clone());
        let (agent, vol) = (self.cfg.agent, self.own_vol(&path).ok_or(ENODEV)?);
        let FsVal::Stat(st) = self.fs(FsJob::Fstat { agent, cap })? else { return Err(EIO) };
        if st.size > MAX_OBJECT {
            return Err(ENOMEM);
        }
        let FsVal::Data(data) = self.fs(FsJob::Read { agent, cap, off: 0, len: st.size as usize })? else {
            return Err(EIO);
        };
        // The personality's own read-write handle to the same object (the
        // descriptor's may close while mappings live on).
        let FsVal::Opened { cap: own, stat, .. } = self.fs(FsJob::Reopen { agent, vol, file: cap, write: true })?
        else {
            return Err(EIO);
        };
        if stat.obj != obj {
            self.close_vol(own, false);
            return Err(EIO);
        }
        // After the last job: build it.
        let pages = (page_up(st.size) / PAGE) as usize;
        if self.shm.pages + pages > MAX_PAGES {
            self.close_vol(own, false);
            return Err(ENOMEM);
        }
        let id = self.alloc_obj();
        self.shm.objs.insert(
            id,
            Shm {
                pages: Vec::new(),
                size: 0,
                seals: 0,
                name: String::new(),
                file: Some(Backing { obj, cap: own }),
                dirty: false,
                wmapped: false,
            },
        );
        self.shm.by_file.insert(obj, id);
        // A cache that fails to fill is swept away (its handle closed).
        self.shm.sweep = true;
        self.cache_load(host, id, &data)?;
        Ok(id)
    }

    /// Fill a fresh cache (allocations) and its contents.
    pub(crate) fn cache_load<H: Host<Space = S>>(&mut self, host: &mut H, id: u64, data: &[u8]) -> Result<(), Errno> {
        self.shm_grow(host, id, (page_up(data.len() as u64) / PAGE) as usize)?;
        let o = self.shm.objs.get_mut(&id).ok_or(EBADF)?;
        mem_write(&o.pages, 0, data);
        o.size = data.len() as u64;
        Ok(())
    }

    /// Write object `id` back to its file (jobs), if it is a dirty cache.
    pub(crate) fn shm_writeback(&mut self, id: u64) -> Result<(), Errno> {
        let Some(o) = self.shm.objs.get(&id) else { return Ok(()) };
        let (Some(b), true) = (o.file, o.dirty || o.wmapped) else { return Ok(()) };
        let mut data = alloc::vec![0u8; o.size as usize];
        mem_read(&o.pages, 0, &mut data);
        let agent = self.cfg.agent;
        let size = o.size;
        self.fs(FsJob::Truncate { agent, cap: b.cap, size })?;
        self.fs(FsJob::Write { agent, cap: b.cap, at: crate::jobs::WriteAt::At(0), data })?;
        if let Some(vol) = self.own_vol_of(b.obj) {
            self.fs(FsJob::Sync { agent, vol })?;
        }
        if let Some(o) = self.shm.objs.get_mut(&id) {
            o.dirty = false;
        }
        Ok(())
    }

    /// `msync(addr, len, flags)`: write back every cache the range maps.
    pub(crate) fn sys_msync(&mut self, tid: Id, a: [u64; 6]) -> SysResult {
        const ASYNC: u64 = 1;
        const INVALIDATE: u64 = 2;
        const SYNC: u64 = 4;
        let (addr, len, flags) = (a[0], a[1], a[2]);
        if !addr.is_multiple_of(PAGE)
            || flags & !(ASYNC | INVALIDATE | SYNC) != 0
            || flags & (ASYNC | SYNC) == (ASYNC | SYNC)
        {
            return Err(EINVAL);
        }
        let end = addr.checked_add(page_up(len)).ok_or(ENOMEM)?;
        // Linux: a range with an unmapped page answers ENOMEM, a plain
        // MS_ASYNC at once, anything else after the mapped parts were
        // written back.
        let whole = self.mm(tid)?.fully_mapped(addr, end);
        if !whole && flags == ASYNC {
            return Err(ENOMEM);
        }
        let mapped: BTreeSet<u64> = self.mm(tid)?.device_ids_in(addr, end).collect();
        let caches: Vec<u64> = self
            .shm
            .objs
            .iter()
            .filter(|(_, o)| o.file.is_some() && o.pages.iter().any(|p| mapped.contains(&p.id())))
            .map(|(&id, _)| id)
            .collect();
        for id in caches {
            self.shm_writeback(id)?;
        }
        if whole { Ok(Ret::Val(0)) } else { Err(ENOMEM) }
    }

    /// Note that a shared object may have lost its last user.
    pub(crate) fn shm_note(&mut self) {
        if !self.shm.objs.is_empty() {
            self.shm.sweep = true;
        }
    }

    /// Drop every object no description refers to and no address space
    /// maps (dirty caches are written back, deferred).
    pub fn shm_sweep(&mut self) {
        if !core::mem::take(&mut self.shm.sweep) {
            return;
        }
        let mut referenced = BTreeSet::new();
        let mut files = BTreeSet::new();
        for f in self.files.values() {
            match &f.obj {
                Obj::Memfd(id) => {
                    referenced.insert(*id);
                }
                Obj::Vol { obj, .. } => {
                    files.insert(*obj);
                }
                _ => {}
            }
        }
        let mut mapped = BTreeSet::new();
        let mut busy = false;
        for slot in self.mms.values() {
            match &slot.mm {
                Some(mm) => mapped.extend(mm.device_ids().map(|(id, _)| id)),
                None => busy = true,
            }
        }
        if busy {
            // A fork copy has a space out: try again later.
            self.shm.sweep = true;
            return;
        }
        let dead: Vec<u64> = self
            .shm
            .objs
            .iter()
            .filter(|(id, o)| {
                let in_use = match o.file {
                    Some(b) => files.contains(&b.obj),
                    None => referenced.contains(id),
                };
                !in_use && !o.pages.iter().any(|p| mapped.contains(&p.id()))
            })
            .map(|(&id, _)| id)
            .collect();
        for id in dead {
            let Some(o) = self.shm.objs.remove(&id) else { continue };
            self.shm.pages -= o.pages.len();
            if let Some(b) = o.file {
                self.shm.by_file.remove(&b.obj);
                if o.dirty || o.wmapped {
                    self.deferred.writeback.push(crate::jobs::Writeback {
                        agent: self.cfg.agent,
                        vol: self.own_vol_of(b.obj),
                        cap: b.cap,
                        size: o.size,
                        pages: o.pages,
                    });
                } else {
                    self.close_vol(b.cap, false);
                }
            }
        }
    }

    /// `/proc/<pid>/fd` link of a memfd.
    pub(crate) fn memfd_link(&self, id: u64) -> String {
        let name = self.shm.objs.get(&id).map_or("", |o| o.name.as_str());
        alloc::format!("/memfd:{name} (deleted)")
    }

    /// Shared objects and the pages they hold (leak accounting).
    pub fn shm_residue(&self) -> (usize, usize) {
        (self.shm.objs.len(), self.shm.pages)
    }
}
