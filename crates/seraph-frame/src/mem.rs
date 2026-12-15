//! Physical memory ownership.
//!
//! The frame keeps one state byte per 4 KiB physical frame. It is the ground
//! truth for *who owns which RAM*; allocation **policy** lives in `cherub-mm`.
//! The only way to own RAM is a [`PhysFrame`] token minted by [`claim`], which
//! atomically moves every covered frame FREE -> OWNED. So even a buggy (safe)
//! allocator can never hand out the same memory twice, map page tables, or
//! touch the kernel image.
//!
//! Contents of owned frames are only reachable by copy (`read_u64` /
//! `write_u64` / `zero` through the HHDM), never by Rust reference, so a
//! frame that is simultaneously mapped elsewhere can't create aliasing UB.
//!
//! **Scrubbing.** A [`PhysFrame`] from [`claim`] is always all zeroes, and
//! [`release`] zeroes a block before it becomes FREE again, so no data
//! (keys, page contents, DMA buffers, a dead thread's stack, freed heap
//! pages) outlives its owner in free RAM. Usable RAM starts DIRTY (whatever
//! firmware and the bootloader left there); `claim` zeroes a DIRTY frame
//! before handing it out, so FREE means "free and zero". Callers never need
//! to zero a fresh frame.

use core::fmt;
use core::ptr;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::addr::{PAGE_SIZE, PageSize, align_up};
use crate::sync::InitOnce;

/// Not RAM, or RAM the frame never hands out (kernel image, firmware, pfn 0...).
const UNUSABLE: u8 = 0;
// `init` zero-fills the array, which must mean "unusable".
const _: () = assert!(UNUSABLE == 0);
/// Usable RAM, not owned.
const FREE: u8 = 1;
/// Owned by a `PhysFrame` token (possibly mapped through a `KernelMapping`).
const OWNED: u8 = 2;
/// Owned by the frame's paging code as a page table.
const PAGE_TABLE: u8 = 3;
/// Permanently owned by the frame (this metadata, boot allocations).
const RESERVED: u8 = 4;
/// Mapped into a frame-managed kernel region (heap page, thread stack page);
/// no token exists while in this state.
const KERNEL: u8 = 5;
/// Usable RAM, not owned, not zeroed yet (boot state; `claim` zeroes it).
const DIRTY: u8 = 6;

struct MemState {
    meta: &'static [AtomicU8],
    hhdm: u64,
}

static MEM: InitOnce<MemState> = InitOnce::new(MemState { meta: &[], hhdm: 0 });

fn state() -> Option<&'static MemState> {
    MEM.get()
}

/// Number of tracked frames (= highest usable physical address / 4 KiB).
pub fn max_pfn() -> u64 {
    state().map_or(0, |s| s.meta.len() as u64)
}

/// Bytes used by the frame's per-frame metadata.
pub fn metadata_bytes() -> u64 {
    align_up(max_pfn(), PAGE_SIZE)
}

pub(crate) fn hhdm() -> u64 {
    state().map_or(0, |s| s.hhdm)
}

/// Build the metadata array from the boot memory map. Called once by the
/// frame before the kernel runs.
#[cfg(target_os = "none")]
pub(crate) fn init(info: &crate::boot::BootInfo) -> Result<(), &'static str> {
    use crate::addr::align_down;
    use crate::boot::MemoryKind;

    let usable = || info.memory_map().iter().filter(|r| r.kind == MemoryKind::Usable);
    let max_pfn = usable().map(|r| align_down(r.end(), PAGE_SIZE) / PAGE_SIZE).max().ok_or("no usable memory")?;
    let meta_len = usize::try_from(max_pfn).map_err(|_| "too much memory")?;
    let meta_bytes = align_up(max_pfn, PAGE_SIZE);

    // Place the array in the first usable region (above pfn 0) big enough for it.
    let meta_pa = usable()
        .map(|r| (align_up(r.base.max(PAGE_SIZE), PAGE_SIZE), align_down(r.end(), PAGE_SIZE)))
        .find(|&(s, e)| e > s && e - s >= meta_bytes)
        .map(|(s, _)| s)
        .ok_or("no usable region can hold the frame metadata")?;

    let hhdm = info.hhdm_offset();
    let base = (hhdm + meta_pa) as *mut AtomicU8;
    // SAFETY: `[meta_pa, meta_pa + meta_bytes)` is usable RAM that nothing
    // owns yet (the kernel has not run; no tokens exist), mapped writable through
    // the bootloader's HHDM. We zero it (all UNUSABLE) and from then on only
    // access it as atomics; `AtomicU8` has no alignment requirement. It is
    // marked RESERVED below, so it is never handed out or unmapped.
    let meta: &'static [AtomicU8] = unsafe {
        ptr::write_bytes(base.cast::<u8>(), 0, meta_bytes as usize);
        core::slice::from_raw_parts(base, meta_len)
    };

    for r in usable() {
        let start = align_up(r.base, PAGE_SIZE) / PAGE_SIZE;
        let end = align_down(r.end(), PAGE_SIZE) / PAGE_SIZE;
        for pfn in start.max(1)..end {
            meta[pfn as usize].store(DIRTY, Ordering::Relaxed);
        }
    }
    for pfn in meta_pa / PAGE_SIZE..(meta_pa + meta_bytes) / PAGE_SIZE {
        meta[pfn as usize].store(RESERVED, Ordering::Relaxed);
    }
    MEM.init(|s| *s = MemState { meta, hhdm }).ok_or("frame memory initialised twice")?;
    Ok(())
}

/// A read-modify-write of a `u32` ([`PhysFrame::rmw_u32`], and the
/// user-atomic primitive `AddressSpace::rmw_user_u32` built on it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rmw {
    /// Store the operand.
    Swap(u32),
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
            Rmw::Swap(v) => v,
            Rmw::Add(v) => old.wrapping_add(v),
            Rmw::Or(v) => old | v,
            Rmw::AndNot(v) => old & !v,
            Rmw::Xor(v) => old ^ v,
        }
    }
}

/// Compare-and-exchange attempts of a bitwise [`Rmw`] before it gives up
/// (every failed one means another CPU stored to the word in between).
pub const RMW_ATTEMPTS: usize = 4096;

/// Why a [`PhysFrame::rmw_u32`] changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RmwError {
    /// The offset is misaligned or outside the block.
    Bounds,
    /// The word changed under every one of [`RMW_ATTEMPTS`] attempts.
    Contended,
}

/// Exclusive ownership of a physically contiguous, size-aligned block of RAM.
///
/// Not `Clone`/`Copy`; only [`claim`] creates one. Dropping it leaks the
/// memory (safe, just wasteful); return it with [`release`].
#[must_use = "dropping a PhysFrame leaks the memory; pass it to mem::release"]
pub struct PhysFrame {
    pfn: u64,
    size: PageSize,
}

impl PhysFrame {
    /// Physical start address.
    pub fn start(&self) -> u64 {
        self.pfn * PAGE_SIZE
    }

    /// First 4 KiB frame number.
    pub fn pfn(&self) -> u64 {
        self.pfn
    }

    /// Block size.
    pub fn size(&self) -> PageSize {
        self.size
    }

    fn hhdm_ptr(&self, offset: u64) -> Option<*mut u64> {
        if offset % 8 != 0 || offset >= self.size.bytes() {
            return None;
        }
        Some((hhdm() + self.start() + offset) as *mut u64)
    }

    /// Read the `u64` at `offset` (8-byte aligned, in bounds) via the HHDM.
    pub fn read_u64(&self, offset: u64) -> Option<u64> {
        let p = self.hhdm_ptr(offset)?;
        // SAFETY: this token owns the frame, which is usable RAM mapped through
        // the HHDM; offset is aligned and in bounds. Volatile, no reference made.
        Some(unsafe { ptr::read_volatile(p) })
    }

    /// Write the `u64` at `offset` via the HHDM. Returns `false` if out of bounds.
    pub fn write_u64(&self, offset: u64, value: u64) -> bool {
        let Some(p) = self.hhdm_ptr(offset) else { return false };
        // SAFETY: as for `read_u64`; the frame is owned RAM, not used by any
        // Rust object, so overwriting it cannot affect memory safety.
        unsafe { ptr::write_volatile(p, value) };
        true
    }

    /// HHDM address of the naturally aligned `size`-byte item at `offset`.
    fn item(&self, offset: u64, size: u64) -> Option<u64> {
        if !offset.is_multiple_of(size) || offset.checked_add(size)? > self.size.bytes() {
            return None;
        }
        Some(hhdm() + self.start() + offset)
    }

    /// Read the `u16` at `offset` (2-byte aligned) as **one** access, so a
    /// device writing it concurrently (a virtqueue index) is never seen
    /// half-updated.
    pub fn read_u16(&self, offset: u64) -> Option<u16> {
        let p = self.item(offset, 2)?;
        // SAFETY: owned RAM in this block, mapped through the HHDM, aligned;
        // volatile, by copy, no reference made.
        Some(unsafe { ptr::read_volatile(p as *const u16) })
    }

    /// Write the `u16` at `offset` (2-byte aligned) as one access.
    pub fn write_u16(&self, offset: u64, value: u16) -> bool {
        let Some(p) = self.item(offset, 2) else { return false };
        // SAFETY: as for `write_u64`.
        unsafe { ptr::write_volatile(p as *mut u16, value) };
        true
    }

    /// Read the `u32` at `offset` (4-byte aligned) as one access.
    pub fn read_u32(&self, offset: u64) -> Option<u32> {
        let p = self.item(offset, 4)?;
        // SAFETY: as for `read_u16`.
        Some(unsafe { ptr::read_volatile(p as *const u32) })
    }

    /// Write the `u32` at `offset` (4-byte aligned) as one access.
    pub fn write_u32(&self, offset: u64, value: u32) -> bool {
        let Some(p) = self.item(offset, 4) else { return false };
        // SAFETY: as for `write_u64`.
        unsafe { ptr::write_volatile(p as *mut u32, value) };
        true
    }

    /// One locked read-modify-write of the `u32` at `offset` (4-byte
    /// aligned): another CPU accessing the word at the same time (user code
    /// on a mapping of this frame, with its own atomics or plain stores) sees
    /// it before or after, never torn, and none of its updates is lost.
    /// `Swap` is `XCHG`, `Add` is `LOCK XADD`, the bitwise operations are a
    /// `LOCK CMPXCHG` loop of at most [`RMW_ATTEMPTS`] tries. Returns the old
    /// value.
    pub fn rmw_u32(&self, offset: u64, op: Rmw) -> Result<u32, RmwError> {
        let p = self.item(offset, 4).ok_or(RmwError::Bounds)?;
        match op {
            Rmw::Swap(v) => {
                let old: u32;
                // SAFETY: owned RAM in this block (checked by `item`), mapped
                // rw- through the HHDM, 4-byte aligned; the frame is not used
                // by any Rust object (see `write_u64`) and the instruction
                // reaches it through a raw address: no reference is made. It
                // touches those 4 bytes and the declared register only.
                unsafe {
                    core::arch::asm!(
                        "xchg dword ptr [{p}], {v:e}",
                        p = in(reg) p,
                        v = inout(reg) v => old,
                        options(nostack, preserves_flags),
                    );
                }
                Ok(old)
            }
            Rmw::Add(v) => {
                let old: u32;
                // SAFETY: as for `Swap`; XADD also writes the flags (not
                // preserved).
                unsafe {
                    core::arch::asm!(
                        "lock xadd dword ptr [{p}], {v:e}",
                        p = in(reg) p,
                        v = inout(reg) v => old,
                        options(nostack),
                    );
                }
                Ok(old)
            }
            Rmw::Or(_) | Rmw::AndNot(_) | Rmw::Xor(_) => {
                // SAFETY: as for `read_u32`: owned RAM, aligned, volatile, by copy.
                let mut old = unsafe { ptr::read_volatile(p as *const u32) };
                for _ in 0..RMW_ATTEMPTS {
                    let found: u32;
                    // SAFETY: as for `Swap`; CMPXCHG also uses EAX and the
                    // flags (both declared).
                    unsafe {
                        core::arch::asm!(
                            "lock cmpxchg dword ptr [{p}], {new:e}",
                            p = in(reg) p,
                            new = in(reg) op.apply(old),
                            inout("eax") old => found,
                            options(nostack),
                        );
                    }
                    if found == old {
                        return Ok(old);
                    }
                    old = found;
                }
                Err(RmwError::Contended)
            }
        }
    }

    /// Copy `out.len()` bytes starting at byte `offset` of the block into
    /// `out`. Returns `false` (copying nothing) if the range is out of
    /// bounds. Volatile loads, by copy, so a device writing the frame by DMA
    /// at the same time cannot create a Rust-level data race.
    pub fn read_bytes(&self, offset: u64, out: &mut [u8]) -> bool {
        let Some(base) = self.byte_range(offset, out.len()) else { return false };
        let mut i = 0;
        while i < out.len() {
            let p = base + i as u64;
            if p.is_multiple_of(8) && out.len() - i >= 8 {
                // SAFETY: owned RAM inside this block (checked by `byte_range`),
                // mapped through the HHDM, 8-byte aligned; volatile, no reference made.
                let w = unsafe { ptr::read_volatile(p as *const u64) };
                out[i..i + 8].copy_from_slice(&w.to_le_bytes());
                i += 8;
            } else {
                // SAFETY: as above, one byte.
                out[i] = unsafe { ptr::read_volatile(p as *const u8) };
                i += 1;
            }
        }
        true
    }

    /// Copy `data` into the block at byte `offset`. Returns `false` (writing
    /// nothing) if the range is out of bounds.
    pub fn write_bytes(&self, offset: u64, data: &[u8]) -> bool {
        let Some(base) = self.byte_range(offset, data.len()) else { return false };
        let mut i = 0;
        while i < data.len() {
            let p = base + i as u64;
            if p.is_multiple_of(8) && data.len() - i >= 8 {
                let w = u64::from_le_bytes(data[i..i + 8].try_into().expect("8 bytes"));
                // SAFETY: owned RAM inside this block, not used by any Rust
                // object (see `write_u64`); aligned; volatile.
                unsafe { ptr::write_volatile(p as *mut u64, w) };
                i += 8;
            } else {
                // SAFETY: as above, one byte.
                unsafe { ptr::write_volatile(p as *mut u8, data[i]) };
                i += 1;
            }
        }
        true
    }

    /// HHDM address of byte `offset` if `[offset, offset + len)` lies in the block.
    fn byte_range(&self, offset: u64, len: usize) -> Option<u64> {
        let end = offset.checked_add(len as u64)?;
        (end <= self.size.bytes()).then(|| hhdm() + self.start() + offset)
    }

    /// Zero the whole block.
    pub fn zero(&self) {
        let p = (hhdm() + self.start()) as *mut u8;
        // SAFETY: as for `write_u64`, for the whole owned block.
        unsafe { ptr::write_bytes(p, 0, self.size.bytes() as usize) }
    }

    /// Convert a 4 KiB frame into a page table owned by the frame: zeroed, and
    /// never reachable through a token again. Returns its physical address.
    pub(crate) fn into_page_table(self) -> Option<u64> {
        if self.size != PageSize::Size4K {
            return None;
        }
        self.zero();
        let meta = state()?.meta;
        meta[self.pfn as usize].compare_exchange(OWNED, PAGE_TABLE, Ordering::AcqRel, Ordering::Relaxed).ok()?;
        Some(self.start())
    }

    /// Hand a 4 KiB frame to a frame-managed kernel region (heap, stacks):
    /// the token is consumed and only [`from_kernel`] can mint it again.
    pub(crate) fn into_kernel(self) -> Option<u64> {
        if self.size != PageSize::Size4K {
            return None;
        }
        let meta = state()?.meta;
        meta[self.pfn as usize].compare_exchange(OWNED, KERNEL, Ordering::AcqRel, Ordering::Relaxed).ok()?;
        Some(self.start())
    }
}

fn mint(pa: u64, from: u8) -> Option<PhysFrame> {
    let meta = state()?.meta;
    if !pa.is_multiple_of(PAGE_SIZE) {
        return None;
    }
    let pfn = pa / PAGE_SIZE;
    meta.get(pfn as usize)?.compare_exchange(from, OWNED, Ordering::AcqRel, Ordering::Relaxed).ok()?;
    Some(PhysFrame { pfn, size: PageSize::Size4K })
}

/// Take back a frame from a kernel region once it is unmapped everywhere.
pub(crate) fn from_kernel(pa: u64) -> Option<PhysFrame> {
    mint(pa, KERNEL)
}

/// Take back a page-table frame once no table references it. The caller must
/// have unlinked it and invalidated the paging-structure caches.
pub(crate) fn from_page_table(pa: u64) -> Option<PhysFrame> {
    mint(pa, PAGE_TABLE)
}

impl fmt::Debug for PhysFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PhysFrame({:#x}, {})", self.start(), self.size.label())
    }
}

/// Why a claim failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimError {
    /// Frame memory not initialised yet.
    NotReady,
    /// `pfn` is not aligned to the requested size.
    Misaligned,
    /// Beyond the highest usable frame.
    OutOfRange,
    /// A covered frame is not FREE (owned, reserved, page table or not RAM).
    NotFree {
        /// The first offending frame.
        pfn: u64,
    },
}

/// Zero the 4 KiB frame `pfn` through the HHDM. The caller owns it in the
/// metadata (OWNED, no token handed out yet, or a token being released).
fn zero_frame(hhdm: u64, pfn: u64) {
    let p = (hhdm + pfn * PAGE_SIZE) as *mut u8;
    // SAFETY: `pfn` is usable RAM (it was FREE/DIRTY or is owned by a token
    // being consumed), HHDM-mapped writable in every address space; the
    // caller holds it exclusively in the metadata, so no other owner exists,
    // and safe code only ever reaches RAM by copy through the HHDM, never
    // through a Rust reference that this write could invalidate.
    unsafe { ptr::write_bytes(p, 0, PAGE_SIZE as usize) }
}

/// Atomically take ownership of the `size` block starting at `pfn`. Every
/// byte of the block is zero when this returns (DIRTY frames are zeroed
/// here, FREE ones already are).
pub fn claim(pfn: u64, size: PageSize) -> Result<PhysFrame, ClaimError> {
    let s = state().ok_or(ClaimError::NotReady)?;
    let meta = s.meta;
    if !pfn.is_multiple_of(size.frames()) {
        return Err(ClaimError::Misaligned);
    }
    let end = pfn.checked_add(size.frames()).ok_or(ClaimError::OutOfRange)?;
    if end > meta.len() as u64 {
        return Err(ClaimError::OutOfRange);
    }
    for p in pfn..end {
        let m = &meta[p as usize];
        if m.compare_exchange(FREE, OWNED, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            continue;
        }
        if m.compare_exchange(DIRTY, OWNED, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            zero_frame(s.hhdm, p);
            continue;
        }
        // Everything taken so far is zero now: it goes back FREE.
        for q in pfn..p {
            meta[q as usize].store(FREE, Ordering::Release);
        }
        return Err(ClaimError::NotFree { pfn: p });
    }
    Ok(PhysFrame { pfn, size })
}

/// Give a block back: it is zeroed, then becomes FREE. Returns its
/// `(pfn, size)` so the allocator can reuse it.
pub fn release(frame: PhysFrame) -> (u64, PageSize) {
    if let Some(s) = state() {
        frame.zero();
        for p in frame.pfn..frame.pfn + frame.size.frames() {
            s.meta[p as usize].store(FREE, Ordering::Release);
        }
    }
    (frame.pfn, frame.size)
}

/// Visit every maximal run `[start_pfn, end_pfn)` of unowned usable frames
/// (FREE or DIRTY: [`claim`] takes both).
pub fn for_each_free_range(mut f: impl FnMut(u64, u64)) {
    let Some(s) = state() else { return };
    let mut run: Option<u64> = None;
    for (pfn, m) in s.meta.iter().enumerate() {
        let free = matches!(m.load(Ordering::Relaxed), FREE | DIRTY);
        match (free, run) {
            (true, None) => run = Some(pfn as u64),
            (false, Some(start)) => {
                f(start, pfn as u64);
                run = None;
            }
            _ => {}
        }
    }
    if let Some(start) = run {
        f(start, s.meta.len() as u64);
    }
}

/// Frame-state census.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct FrameCensus {
    /// Free and zero.
    pub free: u64,
    /// Free, not zeroed yet (boot RAM never claimed).
    pub dirty: u64,
    pub owned: u64,
    pub page_tables: u64,
    pub reserved: u64,
    /// Heap and thread-stack pages.
    pub kernel: u64,
}

/// Count frames by state (linear scan).
pub fn census() -> FrameCensus {
    let mut c = FrameCensus::default();
    if let Some(s) = state() {
        for m in s.meta {
            match m.load(Ordering::Relaxed) {
                FREE => c.free += 1,
                DIRTY => c.dirty += 1,
                OWNED => c.owned += 1,
                PAGE_TABLE => c.page_tables += 1,
                RESERVED => c.reserved += 1,
                KERNEL => c.kernel += 1,
                _ => {}
            }
        }
    }
    c
}

/// Permanently allocate `words` zeroed atomic words from free RAM, for
/// boot-time data structures such as `cherub-mm`'s allocator bitmap.
pub fn boot_alloc_atomics(words: usize) -> Option<&'static [AtomicU64]> {
    let s = state()?;
    let pages = align_up(words as u64 * 8, PAGE_SIZE) / PAGE_SIZE;
    if pages == 0 {
        return Some(&[]);
    }
    // First fit over FREE runs, claimed frame by frame.
    let mut start = None;
    for_each_free_range(|a, b| {
        if start.is_none() && b - a >= pages {
            start = Some(a);
        }
    });
    let start = start?;
    for pfn in start..start + pages {
        let m = &s.meta[pfn as usize];
        let taken = m.compare_exchange(FREE, RESERVED, Ordering::AcqRel, Ordering::Relaxed).is_ok()
            || m.compare_exchange(DIRTY, RESERVED, Ordering::AcqRel, Ordering::Relaxed).is_ok();
        if !taken {
            // Possibly dirty frames go back DIRTY (conservative: a FREE
            // frame marked DIRTY is only zeroed once more).
            for q in start..pfn {
                s.meta[q as usize].store(DIRTY, Ordering::Release);
            }
            return None;
        }
    }
    let base = (s.hhdm + start * PAGE_SIZE) as *mut AtomicU64;
    // SAFETY: we just moved these frames FREE -> RESERVED, so nothing else owns
    // them now or ever will; they are HHDM-mapped writable RAM in both the
    // bootloader's and Aetherion's tables. Zeroed before the slice is created;
    // page alignment satisfies `AtomicU64` alignment.
    Some(unsafe {
        ptr::write_bytes(base.cast::<u8>(), 0, (pages * PAGE_SIZE) as usize);
        core::slice::from_raw_parts(base, words)
    })
}

#[cfg(test)]
mod tests {
    use super::Rmw;

    #[test]
    fn rmw_operations() {
        assert_eq!(Rmw::Swap(7).apply(3), 7);
        assert_eq!(Rmw::Add(1).apply(u32::MAX), 0, "wraps");
        assert_eq!(Rmw::Add(u32::MAX).apply(5), 4, "a negative operand");
        assert_eq!(Rmw::Or(0b1010).apply(0b0101), 0b1111);
        assert_eq!(Rmw::AndNot(0b0110).apply(0b1111), 0b1001);
        assert_eq!(Rmw::Xor(1 << 31).apply(1), (1 << 31) | 1);
    }
}
