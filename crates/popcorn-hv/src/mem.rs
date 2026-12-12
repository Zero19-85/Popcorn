//! A guest's physical address space.
//!
//! RAM regions are whole pages of a [`Backing`], each with one [`Access`]
//! (r--, rw- or r-x: there is no rwx, so W^X holds for guests by
//! construction), below [`GPA_LIMIT`], outside [`GPA_RESERVED`], never
//! overlapping each other or an MMIO window. MMIO windows are never mapped
//! into the nested tables: every access traps and is forwarded.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::{Backing, GPA_LIMIT, GPA_RESERVED, HvError, PAGE};

/// Guest permissions of a RAM region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// r--.
    Read,
    /// rw- (never executable).
    ReadWrite,
    /// r-x (never writable).
    ReadExecute,
}

impl Access {
    /// The guest may write.
    pub fn writable(self) -> bool {
        self == Access::ReadWrite
    }
    /// The guest may execute.
    pub fn executable(self) -> bool {
        self == Access::ReadExecute
    }
}

/// One RAM region.
#[derive(Debug)]
pub struct Region<B> {
    /// First guest physical address.
    pub gpa: u64,
    /// Permissions.
    pub access: Access,
    /// The memory.
    pub backing: B,
}

impl<B: Backing> Region<B> {
    /// Bytes.
    pub fn len(&self) -> u64 {
        self.backing.pages() as u64 * PAGE
    }
    /// Empty (never: regions have at least one page).
    pub fn is_empty(&self) -> bool {
        self.backing.pages() == 0
    }
    /// End (exclusive).
    pub fn end(&self) -> u64 {
        self.gpa + self.len()
    }
}

/// A trapped MMIO window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// First guest physical address.
    pub gpa: u64,
    /// Bytes.
    pub len: u64,
}

/// What a guest physical address is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// RAM: region index and byte offset.
    Ram {
        /// Region index.
        region: usize,
        /// Offset in it.
        off: u64,
    },
    /// An MMIO window: window index and byte offset.
    Mmio {
        /// Window index.
        window: usize,
        /// Offset in it.
        off: u64,
    },
    /// Nothing: an access is a guest fault.
    Unmapped,
}

/// A refused guest memory access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemFault {
    /// Faulting guest physical address.
    pub gpa: u64,
    /// A write.
    pub write: bool,
    /// An instruction fetch.
    pub fetch: bool,
}

/// One nested-table entry to install: guest page -> region page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NestedEntry {
    /// Guest physical address.
    pub gpa: u64,
    /// Region index.
    pub region: usize,
    /// Page in the region.
    pub page: usize,
    /// Permissions.
    pub access: Access,
}

/// A guest physical address space.
#[derive(Debug)]
pub struct GuestMemory<B> {
    regions: Vec<Region<B>>,
    windows: Vec<Window>,
}

impl<B> Default for GuestMemory<B> {
    fn default() -> Self {
        Self { regions: Vec::new(), windows: Vec::new() }
    }
}

fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

impl<B: Backing> GuestMemory<B> {
    /// An empty space.
    pub fn new() -> Self {
        Self::default()
    }

    fn check(&self, gpa: u64, len: u64) -> Result<(), HvError> {
        let end = gpa.checked_add(len).ok_or(HvError::BadLayout)?;
        let ok = gpa.is_multiple_of(PAGE)
            && len > 0
            && len.is_multiple_of(PAGE)
            && end <= GPA_LIMIT
            && !overlaps((gpa, end), GPA_RESERVED)
            && !self.regions.iter().any(|r| overlaps((gpa, end), (r.gpa, r.end())))
            && !self.windows.iter().any(|w| overlaps((gpa, end), (w.gpa, w.gpa + w.len)));
        ok.then_some(()).ok_or(HvError::BadLayout)
    }

    /// Add a RAM region at `gpa`. Returns its index.
    pub fn add_ram(&mut self, gpa: u64, access: Access, backing: B) -> Result<usize, HvError> {
        let len = backing.pages() as u64 * PAGE;
        if backing.words().len() as u64 != len / 8 {
            return Err(HvError::BadLayout);
        }
        self.check(gpa, len)?;
        self.regions.push(Region { gpa, access, backing });
        Ok(self.regions.len() - 1)
    }

    /// Add a trapped MMIO window. Returns its index.
    pub fn add_mmio(&mut self, gpa: u64, len: u64) -> Result<usize, HvError> {
        self.check(gpa, len)?;
        self.windows.push(Window { gpa, len });
        Ok(self.windows.len() - 1)
    }

    /// Remove the last MMIO window (an assignment that failed).
    pub fn pop_mmio(&mut self) {
        self.windows.pop();
    }

    /// The RAM regions.
    pub fn regions(&self) -> &[Region<B>] {
        &self.regions
    }

    /// The MMIO windows.
    pub fn windows(&self) -> &[Window] {
        &self.windows
    }

    /// RAM pages.
    pub fn ram_pages(&self) -> usize {
        self.regions.iter().map(|r| r.backing.pages()).sum()
    }

    /// What `gpa` is.
    pub fn lookup(&self, gpa: u64) -> Kind {
        if let Some((i, r)) = self.regions.iter().enumerate().find(|(_, r)| (r.gpa..r.end()).contains(&gpa)) {
            return Kind::Ram { region: i, off: gpa - r.gpa };
        }
        if let Some((i, w)) = self.windows.iter().enumerate().find(|(_, w)| (w.gpa..w.gpa + w.len).contains(&gpa)) {
            return Kind::Mmio { window: i, off: gpa - w.gpa };
        }
        Kind::Unmapped
    }

    /// The region holding all of `gpa..gpa + len`, with the offset.
    fn span(&self, gpa: u64, len: usize) -> Option<(&Region<B>, u64)> {
        match self.lookup(gpa) {
            Kind::Ram { region, off } => {
                let r = &self.regions[region];
                (off + len as u64 <= r.len()).then_some((r, off))
            }
            _ => None,
        }
    }

    fn byte(words: &[core::sync::atomic::AtomicU64], off: u64) -> u8 {
        let w = words[(off / 8) as usize].load(Ordering::Acquire);
        (w >> ((off % 8) * 8)) as u8
    }

    /// Guest read of `buf.len()` bytes (`fetch`: an instruction fetch, which
    /// needs an executable region). All inside one region, or nothing.
    pub fn read(&self, gpa: u64, buf: &mut [u8], fetch: bool) -> Result<(), MemFault> {
        let fault = MemFault { gpa, write: false, fetch };
        let (r, off) = self.span(gpa, buf.len()).ok_or(fault)?;
        if fetch && !r.access.executable() {
            return Err(fault);
        }
        let words = r.backing.words();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = Self::byte(words, off + i as u64);
        }
        Ok(())
    }

    /// Guest write (needs a writable region). All inside one region, or
    /// nothing.
    pub fn write(&self, gpa: u64, data: &[u8]) -> Result<(), MemFault> {
        let fault = MemFault { gpa, write: true, fetch: false };
        let (r, off) = self.span(gpa, data.len()).ok_or(fault)?;
        if !r.access.writable() {
            return Err(fault);
        }
        Self::store(r.backing.words(), off, data);
        Ok(())
    }

    fn store(words: &[core::sync::atomic::AtomicU64], off: u64, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            let at = off + i as u64;
            let shift = (at % 8) * 8;
            let _ = words[(at / 8) as usize].try_update(Ordering::AcqRel, Ordering::Acquire, |w| {
                Some((w & !(0xFF << shift)) | (u64::from(b) << shift))
            });
        }
    }

    /// Host read of guest RAM, whatever its guest permissions.
    pub fn peek(&self, gpa: u64, buf: &mut [u8]) -> bool {
        match self.span(gpa, buf.len()) {
            Some((r, off)) => {
                let words = r.backing.words();
                for (i, b) in buf.iter_mut().enumerate() {
                    *b = Self::byte(words, off + i as u64);
                }
                true
            }
            None => false,
        }
    }

    /// Host write into guest RAM (loading an image), whatever its guest
    /// permissions.
    pub fn poke(&self, gpa: u64, data: &[u8]) -> bool {
        match self.span(gpa, data.len()) {
            Some((r, off)) => {
                Self::store(r.backing.words(), off, data);
                true
            }
            None => false,
        }
    }

    /// Every nested-table entry the guest gets: exactly its RAM pages, with
    /// their region's permissions; MMIO windows are left out (they trap).
    pub fn nested_plan(&self) -> Vec<NestedEntry> {
        let mut out = Vec::with_capacity(self.ram_pages());
        for (i, r) in self.regions.iter().enumerate() {
            for p in 0..r.backing.pages() {
                out.push(NestedEntry { gpa: r.gpa + p as u64 * PAGE, region: i, page: p, access: r.access });
            }
        }
        out
    }
}
