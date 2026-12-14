//! The checkpoint image.
//!
//! ```text
//! serialized: "PSNAP\x01\0\0" | u32 manifest length | manifest | MAC (32) | page 0 | page 1 | ...
//! manifest:   meta | threads | regions | page entries (va, prot, digest) | handles | process | fs scope
//! page digest = keyed BLAKE3(page key; id | va | prot | contents)
//! MAC         = keyed BLAKE3(MAC key; manifest)
//! ```
//!
//! Both keys are derived from the kernel's per-boot checkpoint key, so an
//! image only verifies on the machine and boot that sealed it, a page
//! cannot be moved to another address or checkpoint, and changing any byte
//! of any field (a register, a region, a descriptor offset, the scope)
//! breaks the MAC.

use alloc::string::String;
use alloc::vec::Vec;

use cherub_crypto::blake3;
use cherub_crypto::ct_eq;

use crate::wire::{Reader, Writer};

/// Page size.
pub const PAGE: usize = 4096;
/// Serialized-image magic.
pub const MAGIC: [u8; 8] = *b"PSNAP\x01\0\0";

/// Bounds on what one image may hold.
pub mod limits {
    /// Threads.
    pub const THREADS: usize = 1024;
    /// Bytes of one thread's context or state.
    pub const THREAD_BYTES: usize = 4096;
    /// Regions.
    pub const REGIONS: usize = 1 << 16;
    /// Pages (1 GiB).
    pub const PAGES: usize = 1 << 18;
    /// Handles.
    pub const HANDLES: usize = 4096;
    /// Bytes of a path or name.
    pub const STR: usize = 4096;
    /// Bytes of the personality's process state.
    pub const PROCESS: usize = 1 << 20;
}

/// A part of an image (for errors and audit records).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    /// Magic, lengths, trailing bytes.
    Header,
    /// [`Meta`].
    Meta,
    /// Thread contexts.
    Threads,
    /// The memory map.
    Regions,
    /// Page entries or contents.
    Pages,
    /// Open handles.
    Handles,
    /// Personality process state.
    Process,
    /// The AetherionFS scope.
    Fs,
    /// The manifest MAC.
    Mac,
}

impl Section {
    /// Stable code (audit records).
    pub fn code(self) -> u64 {
        self as u64 + 1
    }
}

/// Why an image was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapError {
    /// It does not decode (truncated, bad lengths, out-of-order pages, ...).
    Malformed(Section),
    /// The MAC does not match: some field was changed.
    Tampered(Section),
    /// A page's contents do not match its digest.
    PageTampered {
        /// Its address.
        va: u64,
    },
    /// Not sealed.
    Unsealed,
    /// No memory for the pages.
    NoMemory,
    /// More than the image limits allow.
    TooLarge,
}

impl SnapError {
    /// The errno a bus client sees (`EBADMSG` for anything about integrity).
    pub fn errno(self) -> i64 {
        match self {
            SnapError::Malformed(_) | SnapError::Tampered(_) | SnapError::PageTampered { .. } => 74,
            SnapError::Unsealed => 22,
            SnapError::NoMemory => 12,
            SnapError::TooLarge => 7,
        }
    }

    /// The section at fault.
    pub fn section(self) -> Section {
        match self {
            SnapError::Malformed(s) | SnapError::Tampered(s) => s,
            SnapError::PageTampered { .. } => Section::Pages,
            _ => Section::Header,
        }
    }
}

/// Where page contents live (kernel-only memory in the kernel).
pub trait PageStore {
    /// One stored page.
    type Page;
    /// Store a copy of `data`.
    fn store(&mut self, data: &[u8; PAGE]) -> Result<Self::Page, SnapError>;
    /// Copy a stored page out.
    fn load(&self, page: &Self::Page, out: &mut [u8; PAGE]);
    /// Give a page back.
    fn release(&mut self, page: Self::Page);
}

/// A heap page store (tests, tools).
#[derive(Debug, Default)]
pub struct VecStore {
    /// Pages currently stored.
    pub live: usize,
}

impl PageStore for VecStore {
    type Page = alloc::boxed::Box<[u8; PAGE]>;
    fn store(&mut self, data: &[u8; PAGE]) -> Result<Self::Page, SnapError> {
        self.live += 1;
        Ok(alloc::boxed::Box::new(*data))
    }
    fn load(&self, page: &Self::Page, out: &mut [u8; PAGE]) {
        out.copy_from_slice(&page[..]);
    }
    fn release(&mut self, _page: Self::Page) {
        self.live -= 1;
    }
}

/// Identity of a checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Meta {
    /// Checkpoint id (unique per boot).
    pub id: u64,
    /// The process it was taken of.
    pub pid: i32,
    /// Its command name.
    pub comm: String,
    /// Monotonic time of capture.
    pub created_ns: u64,
    /// Process generation at capture (bumped by every restore).
    pub generation: u64,
}

/// One thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadImage {
    /// Thread id.
    pub tid: i32,
    /// The frame's serialized user context (opaque here).
    pub context: Vec<u8>,
    /// The thread was inside system call `nr`: its context was rewound to
    /// re-issue it, so a restore restarts the call.
    pub restart: Option<u64>,
    /// Personality thread state (opaque here).
    pub state: Vec<u8>,
}

/// One memory region `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    /// Start (page-aligned).
    pub start: u64,
    /// End (page-aligned, exclusive).
    pub end: u64,
    /// Protection bits (`PROT_*`).
    pub prot: u8,
    /// Personality-defined kind.
    pub kind: u8,
}

/// One populated page.
#[derive(Debug)]
pub struct PageImage<P> {
    /// Address (page-aligned).
    pub va: u64,
    /// Protection it was mapped with (0: kept unmapped, `PROT_NONE`).
    pub prot: u8,
    /// Its contents.
    pub page: P,
    /// Keyed digest (set when the page is added).
    pub digest: [u8; 32],
}

/// One open descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handle {
    /// Descriptor number.
    pub fd: i32,
    /// The open file description it names (personality id).
    pub file: u64,
    /// Personality-defined kind.
    pub kind: u8,
    /// Open flags.
    pub flags: u32,
    /// Close on exec.
    pub cloexec: bool,
    /// File offset.
    pub offset: u64,
    /// Path (volume files), for status and checks.
    pub path: String,
}

/// The AetherionFS part of a checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsScope {
    /// Volume id.
    pub volume: u64,
    /// Name of the volume snapshot holding the scope's contents.
    pub snapshot: String,
    /// The directory captured (and rewound).
    pub path: String,
    /// Digest of the directory tree at capture.
    pub digest: [u8; 32],
}

/// A process checkpoint whose page contents live in `P`s.
#[derive(Debug)]
pub struct Checkpoint<P> {
    /// Identity.
    pub meta: Meta,
    /// Every thread.
    pub threads: Vec<ThreadImage>,
    /// The memory map, sorted, non-overlapping.
    pub regions: Vec<Region>,
    /// Populated pages, sorted by address.
    pub pages: Vec<PageImage<P>>,
    /// Open descriptors, sorted by number.
    pub handles: Vec<Handle>,
    /// Personality process state (opaque here).
    pub process: Vec<u8>,
    /// The AetherionFS scope, if any.
    pub fs: Option<FsScope>,
    mac: Option<[u8; 32]>,
}

fn keys(key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (blake3::derive_key("ophanim-snap v1 page digest", key), blake3::derive_key("ophanim-snap v1 manifest mac", key))
}

fn page_digest(page_key: &[u8; 32], id: u64, va: u64, prot: u8, data: &[u8; PAGE]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(page_key);
    h.update(&id.to_le_bytes()).update(&va.to_le_bytes()).update(&[prot]).update(data);
    *h.finalize().as_bytes()
}

impl<P> Checkpoint<P> {
    /// An empty checkpoint.
    pub fn new(meta: Meta) -> Self {
        Self {
            meta,
            threads: Vec::new(),
            regions: Vec::new(),
            pages: Vec::new(),
            handles: Vec::new(),
            process: Vec::new(),
            fs: None,
            mac: None,
        }
    }

    /// Store a copy of the page at `va` (pages must be added in increasing
    /// address order). Unseals the image.
    pub fn add_page<S: PageStore<Page = P>>(
        &mut self,
        store: &mut S,
        key: &[u8; 32],
        va: u64,
        prot: u8,
        data: &[u8; PAGE],
    ) -> Result<(), SnapError> {
        if self.pages.len() >= limits::PAGES {
            return Err(SnapError::TooLarge);
        }
        if !va.is_multiple_of(PAGE as u64) || self.pages.last().is_some_and(|p| p.va >= va) {
            return Err(SnapError::Malformed(Section::Pages));
        }
        let digest = page_digest(&keys(key).0, self.meta.id, va, prot, data);
        let page = store.store(data)?;
        self.pages.push(PageImage { va, prot, page, digest });
        self.mac = None;
        Ok(())
    }

    /// Bytes of page contents held.
    pub fn page_bytes(&self) -> u64 {
        (self.pages.len() * PAGE) as u64
    }

    /// Sealed (and not changed since).
    pub fn is_sealed(&self) -> bool {
        self.mac.is_some()
    }

    /// Canonical encoding of everything but page contents.
    fn manifest(&self) -> Vec<u8> {
        let mut w = Writer::default();
        let m = &self.meta;
        w.u64(m.id);
        w.i32(m.pid);
        w.str(&m.comm);
        w.u64(m.created_ns);
        w.u64(m.generation);
        w.u32(self.threads.len() as u32);
        for t in &self.threads {
            w.i32(t.tid);
            w.bytes(&t.context);
            match t.restart {
                Some(nr) => {
                    w.u8(1);
                    w.u64(nr);
                }
                None => w.u8(0),
            }
            w.bytes(&t.state);
        }
        w.u32(self.regions.len() as u32);
        for r in &self.regions {
            w.u64(r.start);
            w.u64(r.end);
            w.u8(r.prot);
            w.u8(r.kind);
        }
        w.u32(self.pages.len() as u32);
        for p in &self.pages {
            w.u64(p.va);
            w.u8(p.prot);
            w.fixed(&p.digest);
        }
        w.u32(self.handles.len() as u32);
        for h in &self.handles {
            w.i32(h.fd);
            w.u64(h.file);
            w.u8(h.kind);
            w.u32(h.flags);
            w.u8(u8::from(h.cloexec));
            w.u64(h.offset);
            w.str(&h.path);
        }
        w.bytes(&self.process);
        match &self.fs {
            Some(f) => {
                w.u8(1);
                w.u64(f.volume);
                w.str(&f.snapshot);
                w.str(&f.path);
                w.fixed(&f.digest);
            }
            None => w.u8(0),
        }
        w.0
    }

    /// Structural rules every image obeys (checked again on decode).
    fn check_structure(&self) -> Result<(), SnapError> {
        let pg = PAGE as u64;
        if self.threads.is_empty() || self.threads.len() > limits::THREADS {
            return Err(SnapError::Malformed(Section::Threads));
        }
        let mut prev_end = 0;
        for r in &self.regions {
            if r.start % pg != 0 || r.end % pg != 0 || r.start >= r.end || r.start < prev_end {
                return Err(SnapError::Malformed(Section::Regions));
            }
            prev_end = r.end;
        }
        let mut prev = None;
        for p in &self.pages {
            if p.va % pg != 0 || prev.is_some_and(|v| v >= p.va) {
                return Err(SnapError::Malformed(Section::Pages));
            }
            if !self.regions.iter().any(|r| r.start <= p.va && p.va < r.end) {
                return Err(SnapError::Malformed(Section::Pages));
            }
            prev = Some(p.va);
        }
        let mut prev_fd = None;
        for h in &self.handles {
            if h.fd < 0 || prev_fd.is_some_and(|f| f >= h.fd) {
                return Err(SnapError::Malformed(Section::Handles));
            }
            prev_fd = Some(h.fd);
        }
        Ok(())
    }

    /// Seal: compute the MAC over the manifest under `key`.
    pub fn seal(&mut self, key: &[u8; 32]) -> Result<(), SnapError> {
        self.check_structure()?;
        self.mac = Some(*blake3::keyed_hash(&keys(key).1, &self.manifest()).as_bytes());
        Ok(())
    }

    /// Re-read every page and recompute every digest and the MAC.
    pub fn verify<S: PageStore<Page = P>>(&self, store: &S, key: &[u8; 32]) -> Result<(), SnapError> {
        let mac = self.mac.ok_or(SnapError::Unsealed)?;
        self.check_structure()?;
        let (page_key, mac_key) = keys(key);
        if !ct_eq(blake3::keyed_hash(&mac_key, &self.manifest()).as_bytes(), &mac) {
            return Err(SnapError::Tampered(Section::Mac));
        }
        let mut buf = [0u8; PAGE];
        for p in &self.pages {
            store.load(&p.page, &mut buf);
            if !ct_eq(&page_digest(&page_key, self.meta.id, p.va, p.prot, &buf), &p.digest) {
                return Err(SnapError::PageTampered { va: p.va });
            }
        }
        Ok(())
    }

    /// Give every page back.
    pub fn release<S: PageStore<Page = P>>(self, store: &mut S) {
        for p in self.pages {
            store.release(p.page);
        }
    }

    /// The sealed image as a self-contained byte stream.
    pub fn to_bytes<S: PageStore<Page = P>>(&self, store: &S) -> Result<Vec<u8>, SnapError> {
        let mac = self.mac.ok_or(SnapError::Unsealed)?;
        let manifest = self.manifest();
        let mut out = Vec::with_capacity(8 + 4 + manifest.len() + 32 + self.pages.len() * PAGE);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&(manifest.len() as u32).to_le_bytes());
        out.extend_from_slice(&manifest);
        out.extend_from_slice(&mac);
        let mut buf = [0u8; PAGE];
        for p in &self.pages {
            store.load(&p.page, &mut buf);
            out.extend_from_slice(&buf);
        }
        Ok(out)
    }

    /// Decode and verify a serialized image, storing its pages in `store`.
    /// The MAC is checked before the manifest is decoded, and every page
    /// before it is stored; on any failure nothing stays in the store.
    pub fn from_bytes<S: PageStore<Page = P>>(bytes: &[u8], store: &mut S, key: &[u8; 32]) -> Result<Self, SnapError> {
        let mut r = Reader::new(bytes, Section::Header);
        if r.array::<8>()? != MAGIC {
            return Err(SnapError::Malformed(Section::Header));
        }
        let n = r.u32()? as usize;
        let manifest = r.take(n)?;
        let mac: [u8; 32] = r.array()?;
        let (page_key, mac_key) = keys(key);
        if !ct_eq(blake3::keyed_hash(&mac_key, manifest).as_bytes(), &mac) {
            return Err(SnapError::Tampered(Section::Mac));
        }
        let (mut cp, entries) = decode_manifest::<P>(manifest)?;
        let rest = &bytes[r.pos()..];
        if rest.len() != entries.len() * PAGE {
            return Err(SnapError::Malformed(Section::Header));
        }
        for (i, (va, prot, digest)) in entries.into_iter().enumerate() {
            let data: &[u8; PAGE] = rest[i * PAGE..(i + 1) * PAGE].try_into().expect("page");
            if !ct_eq(&page_digest(&page_key, cp.meta.id, va, prot, data), &digest) {
                cp.release(store);
                return Err(SnapError::PageTampered { va });
            }
            match store.store(data) {
                Ok(page) => cp.pages.push(PageImage { va, prot, page, digest }),
                Err(e) => {
                    cp.release(store);
                    return Err(e);
                }
            }
        }
        if let Err(e) = cp.check_structure() {
            cp.release(store);
            return Err(e);
        }
        cp.mac = Some(mac);
        Ok(cp)
    }
}

type PageEntry = (u64, u8, [u8; 32]);

fn decode_manifest<P>(b: &[u8]) -> Result<(Checkpoint<P>, Vec<PageEntry>), SnapError> {
    let mut r = Reader::new(b, Section::Meta);
    let meta =
        Meta { id: r.u64()?, pid: r.i32()?, comm: r.str(limits::STR)?, created_ns: r.u64()?, generation: r.u64()? };
    let mut cp = Checkpoint::new(meta);
    r.section(Section::Threads);
    let n = r.count(13, limits::THREADS)?;
    for _ in 0..n {
        let tid = r.i32()?;
        let context = r.bytes(limits::THREAD_BYTES)?;
        let restart = match r.u8()? {
            0 => None,
            1 => Some(r.u64()?),
            _ => return Err(SnapError::Malformed(Section::Threads)),
        };
        let state = r.bytes(limits::THREAD_BYTES)?;
        cp.threads.push(ThreadImage { tid, context, restart, state });
    }
    r.section(Section::Regions);
    let n = r.count(18, limits::REGIONS)?;
    for _ in 0..n {
        cp.regions.push(Region { start: r.u64()?, end: r.u64()?, prot: r.u8()?, kind: r.u8()? });
    }
    r.section(Section::Pages);
    let n = r.count(41, limits::PAGES)?;
    let mut entries = Vec::with_capacity(n);
    for _ in 0..n {
        entries.push((r.u64()?, r.u8()?, r.array()?));
    }
    r.section(Section::Handles);
    let n = r.count(30, limits::HANDLES)?;
    for _ in 0..n {
        let fd = r.i32()?;
        let file = r.u64()?;
        let kind = r.u8()?;
        let flags = r.u32()?;
        let cloexec = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(SnapError::Malformed(Section::Handles)),
        };
        let offset = r.u64()?;
        let path = r.str(limits::STR)?;
        cp.handles.push(Handle { fd, file, kind, flags, cloexec, offset, path });
    }
    r.section(Section::Process);
    cp.process = r.bytes(limits::PROCESS)?;
    r.section(Section::Fs);
    cp.fs = match r.u8()? {
        0 => None,
        1 => Some(FsScope {
            volume: r.u64()?,
            snapshot: r.str(limits::STR)?,
            path: r.str(limits::STR)?,
            digest: r.array()?,
        }),
        _ => return Err(SnapError::Malformed(Section::Fs)),
    };
    if !r.is_empty() {
        return Err(SnapError::Malformed(Section::Header));
    }
    Ok((cp, entries))
}
