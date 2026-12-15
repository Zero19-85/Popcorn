//! ELF64 x86-64 executables: parse and validate.
//!
//! Accepted: `ET_EXEC` (fixed addresses) and `ET_DYN` (position independent:
//! static-pie, PIE, shared objects), each with or without a `PT_INTERP`
//! naming a program interpreter (a dynamic linker such as
//! `/lib/ld-musl-x86_64.so.1`). An `ET_DYN` image is loaded at the bias the
//! caller chooses: [`DYN_BASE`] for programs, [`INTERP_BASE`] for the
//! interpreter (which the loader then refuses to have a `PT_INTERP` of its
//! own). Refused: anything that is not little-endian ELF64 for x86-64
//! version 1, program headers outside the file, segments whose file data
//! lies outside the file, `p_filesz > p_memsz`, file offset and address that
//! disagree modulo the page size, overlapping segments, a segment that is
//! writable *and* executable, two segments with W and X sharing a page, an
//! executable stack (`PT_GNU_STACK` with X), an entry point outside every
//! executable segment, addresses outside the user range, an `ET_DYN` image
//! spanning more than [`MAX_DYN_SPAN`], and a malformed interpreter path
//! (not absolute, not NUL-terminated inside the file, too long, or two of
//! them).

use alloc::vec::Vec;

use crate::mm::{PAGE, Prot, page_down, page_up};

/// Load bias for `ET_DYN` programs (PIE / static-pie).
pub const DYN_BASE: u64 = 0x5555_5555_0000;
/// Load bias for an `ET_DYN` program interpreter (the dynamic linker): a
/// clean base of its own, far from the program, its heap, the stack and
/// the top-down `mmap` area.
pub const INTERP_BASE: u64 = 0x7f00_0000_0000;
/// Largest span (first to last byte) of an `ET_DYN` image: keeps a biased
/// program clear of the interpreter and the interpreter clear of the stack.
pub const MAX_DYN_SPAN: u64 = 4 << 30;
/// Longest interpreter path (`PATH_MAX`).
pub const MAX_INTERP: u64 = 4096;
/// First address above user memory (exclusive): the 47-bit user half minus
/// its top page, Linux's `TASK_SIZE_MAX` (`2^47 - 4096`). The frame never
/// maps that page (`paging::user_top`), so no instruction ends on the
/// canonical boundary; mappings, FS/GS bases, TLS, SUD ranges and signal
/// stacks all stay below this.
pub const USER_TOP: u64 = (1 << 47) - 4096;
/// Lowest address an image may occupy.
pub const USER_BOTTOM: u64 = 0x1_0000;
const MAX_PHNUM: u16 = 64;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PT_TLS: u32 = 7;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

/// Why an image was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    /// Shorter than its headers.
    Truncated,
    /// No `\x7fELF` magic.
    BadMagic,
    /// Not ELFCLASS64 / little-endian / version 1 / SysV-or-Linux ABI.
    BadIdent,
    /// `e_machine` is not x86-64.
    NotX86_64,
    /// Neither `ET_EXEC` nor `ET_DYN`.
    BadType,
    /// Bad header sizes or program-header table.
    BadHeader,
    /// A malformed `PT_INTERP` (not absolute, not NUL-terminated inside the
    /// file, not UTF-8, too long, two of them), or an interpreter that
    /// itself asks for one.
    Interpreter,
    /// No loadable segment.
    NoSegments,
    /// A segment's file data lies outside the file, or `filesz > memsz`.
    BadSegment,
    /// File offset and address differ modulo the page size.
    Misaligned,
    /// Two segments overlap.
    Overlap,
    /// A writable and executable segment, or W and X sharing a page.
    WriteExecute,
    /// `PT_GNU_STACK` asks for an executable stack.
    ExecStack,
    /// Addresses outside `[USER_BOTTOM, USER_TOP)` (after the load bias), or
    /// an `ET_DYN` image wider than [`MAX_DYN_SPAN`].
    OutOfRange,
    /// Entry point is not in an executable segment.
    BadEntry,
}

impl ElfError {
    /// The `execve` errno.
    pub fn errno(self) -> crate::errno::Errno {
        match self {
            Self::WriteExecute | Self::ExecStack => crate::errno::EACCES,
            _ => crate::errno::ENOEXEC,
        }
    }
}

/// A loadable segment (addresses include the load bias).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    /// First byte.
    pub vaddr: u64,
    /// Bytes in memory.
    pub memsz: u64,
    /// Bytes from the file (the rest is zero).
    pub filesz: u64,
    /// File offset of the first byte.
    pub offset: u64,
    /// Permissions.
    pub prot: Prot,
}

impl Segment {
    /// End of the segment in memory.
    pub fn end(&self) -> u64 {
        self.vaddr + self.memsz
    }
}

/// Thread-local storage template (`PT_TLS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tls {
    /// Address of the initialisation image.
    pub vaddr: u64,
    /// Initialised bytes.
    pub filesz: u64,
    /// Total bytes.
    pub memsz: u64,
    /// Alignment.
    pub align: u64,
}

/// A validated executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// Position independent (`ET_DYN`).
    pub pie: bool,
    /// Load bias added to every address.
    pub bias: u64,
    /// Entry point.
    pub entry: u64,
    /// Address of the program headers in memory (`AT_PHDR`).
    pub phdr: u64,
    /// Number of program headers (`AT_PHNUM`).
    pub phnum: u64,
    /// Loadable segments, sorted by address.
    pub segments: Vec<Segment>,
    /// TLS template.
    pub tls: Option<Tls>,
    /// Has a `PT_DYNAMIC` (relocation data: the program's own, for
    /// static-pie, or the dynamic linker's to process).
    pub dynamic: bool,
    /// The program interpreter (`PT_INTERP`), an absolute path.
    pub interp: Option<alloc::string::String>,
}

impl Image {
    /// First page after the highest segment (initial program break).
    pub fn end(&self) -> u64 {
        page_up(self.segments.iter().map(Segment::end).max().unwrap_or(self.bias))
    }

    /// Permissions of the page at `page` (union over the segments touching it).
    pub fn page_prot(&self, page: u64) -> Prot {
        self.segments
            .iter()
            .filter(|s| page_down(s.vaddr) <= page && page < page_up(s.end()))
            .fold(Prot::NONE, |p, s| p.union(s.prot))
    }
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("4 bytes"))
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"))
}

struct Phdr {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

/// Parse and validate a program (`ET_DYN` biased by [`DYN_BASE`]).
pub fn parse(file: &[u8]) -> Result<Image, ElfError> {
    parse_at(file, DYN_BASE)
}

/// Parse and validate `file`, biasing an `ET_DYN` image by `dyn_bias`
/// ([`INTERP_BASE`] for a program interpreter; `ET_EXEC` is never biased).
pub fn parse_at(file: &[u8], dyn_bias: u64) -> Result<Image, ElfError> {
    parse_head(file, file.len() as u64, dyn_bias)
}

/// Bytes of a program the loader reads before it parses: the ELF header,
/// the program headers and the interpreter path must lie in them.
pub const HEAD: usize = 64 << 10;

/// Parse and validate a program from its first bytes `file` (at least the
/// headers and the `PT_INTERP` string: [`HEAD`] bytes, or the whole file if
/// shorter) and its size: segments are checked against `size`, so the rest
/// of the file need not be read (it is mapped on demand).
pub fn parse_head(file: &[u8], size: u64, dyn_bias: u64) -> Result<Image, ElfError> {
    if file.len() < 64 {
        return Err(ElfError::Truncated);
    }
    if file[0..4] != *b"\x7fELF" {
        return Err(ElfError::BadMagic);
    }
    // class 64, little-endian, version 1, OS ABI SysV (0) or GNU/Linux (3).
    if file[4] != 2 || file[5] != 1 || file[6] != 1 || !matches!(file[7], 0 | 3) {
        return Err(ElfError::BadIdent);
    }
    let e_type = u16_at(file, 16);
    if u16_at(file, 18) != 62 {
        return Err(ElfError::NotX86_64);
    }
    let pie = match e_type {
        2 => false,
        3 => true,
        _ => return Err(ElfError::BadType),
    };
    if u32_at(file, 20) != 1 || u16_at(file, 52) != 64 {
        return Err(ElfError::BadHeader);
    }
    let entry = u64_at(file, 24);
    let phoff = u64_at(file, 32);
    let (phentsize, phnum) = (u16_at(file, 54), u16_at(file, 56));
    if phentsize != 56 || phnum == 0 || phnum > MAX_PHNUM {
        return Err(ElfError::BadHeader);
    }
    let table_end = phoff.checked_add(u64::from(phnum) * 56).ok_or(ElfError::BadHeader)?;
    if table_end > file.len() as u64 {
        return Err(ElfError::Truncated);
    }
    let bias = if pie { dyn_bias } else { 0 };
    let phdrs: Vec<Phdr> = (0..usize::from(phnum))
        .map(|i| {
            let o = phoff as usize + i * 56;
            Phdr {
                kind: u32_at(file, o),
                flags: u32_at(file, o + 4),
                offset: u64_at(file, o + 8),
                vaddr: u64_at(file, o + 16),
                filesz: u64_at(file, o + 32),
                memsz: u64_at(file, o + 40),
                align: u64_at(file, o + 48),
            }
        })
        .collect();

    let mut segments = Vec::new();
    let (mut tls, mut phdr_vaddr, mut dynamic, mut interp) = (None, None, false, None);
    for p in &phdrs {
        match p.kind {
            PT_INTERP => {
                if interp.is_some() {
                    return Err(ElfError::Interpreter);
                }
                interp = Some(interp_path(file, p)?);
            }
            PT_GNU_STACK if p.flags & PF_X != 0 => return Err(ElfError::ExecStack),
            PT_PHDR => phdr_vaddr = Some(p.vaddr),
            PT_DYNAMIC => dynamic = true,
            PT_TLS => {
                tls = Some(Tls {
                    vaddr: p.vaddr.checked_add(bias).ok_or(ElfError::OutOfRange)?,
                    filesz: p.filesz,
                    memsz: p.memsz,
                    align: p.align,
                })
            }
            PT_LOAD if p.memsz > 0 => {
                if p.filesz > p.memsz || p.offset.checked_add(p.filesz).is_none_or(|e| e > size) {
                    return Err(ElfError::BadSegment);
                }
                if p.vaddr % PAGE != p.offset % PAGE {
                    return Err(ElfError::Misaligned);
                }
                if p.flags & PF_W != 0 && p.flags & PF_X != 0 {
                    return Err(ElfError::WriteExecute);
                }
                let vaddr = p.vaddr.checked_add(bias).ok_or(ElfError::OutOfRange)?;
                let end = vaddr.checked_add(p.memsz).ok_or(ElfError::OutOfRange)?;
                if vaddr < USER_BOTTOM || page_up(end) > USER_TOP {
                    return Err(ElfError::OutOfRange);
                }
                let prot = Prot::from_bits(
                    (if p.flags & PF_R != 0 { Prot::READ.bits() } else { 0 })
                        | (if p.flags & PF_W != 0 { Prot::WRITE.bits() } else { 0 })
                        | (if p.flags & PF_X != 0 { Prot::EXEC.bits() } else { 0 }),
                );
                segments.push(Segment { vaddr, memsz: p.memsz, filesz: p.filesz, offset: p.offset, prot });
            }
            _ => {}
        }
    }
    if segments.is_empty() {
        return Err(ElfError::NoSegments);
    }
    segments.sort_by_key(|s| s.vaddr);
    if pie {
        let lo = page_down(segments[0].vaddr);
        let hi = segments.iter().map(Segment::end).max().unwrap_or(lo);
        if hi - lo > MAX_DYN_SPAN {
            return Err(ElfError::OutOfRange);
        }
    }
    for w in segments.windows(2) {
        if w[1].vaddr < w[0].end() {
            return Err(ElfError::Overlap);
        }
        // Sharing a page: the page gets both permissions, which must not
        // add up to W+X.
        if page_up(w[0].end()) > page_down(w[1].vaddr) && w[0].prot.union(w[1].prot).is_wx() {
            return Err(ElfError::WriteExecute);
        }
    }
    let entry = entry.checked_add(bias).ok_or(ElfError::BadEntry)?;
    if !segments.iter().any(|s| s.prot.contains(Prot::EXEC) && s.vaddr <= entry && entry < s.end()) {
        return Err(ElfError::BadEntry);
    }
    // Where the program headers are in memory: PT_PHDR, else the load
    // segment whose file data contains them.
    let phdr = match phdr_vaddr {
        Some(v) => v.checked_add(bias).ok_or(ElfError::OutOfRange)?,
        None => segments
            .iter()
            .find(|s| s.offset <= phoff && table_end <= s.offset + s.filesz)
            .map(|s| s.vaddr + (phoff - s.offset))
            .unwrap_or(0),
    };
    Ok(Image { pie, bias, entry, phdr, phnum: u64::from(phnum), segments, tls, dynamic, interp })
}

/// The interpreter path of a `PT_INTERP` header: absolute, NUL-terminated
/// inside the header's file data, UTF-8, at most [`MAX_INTERP`] bytes.
fn interp_path(file: &[u8], p: &Phdr) -> Result<alloc::string::String, ElfError> {
    let end = p.offset.checked_add(p.filesz).ok_or(ElfError::Interpreter)?;
    if p.filesz == 0 || p.filesz > MAX_INTERP || end > file.len() as u64 {
        return Err(ElfError::Interpreter);
    }
    let raw = &file[p.offset as usize..end as usize];
    let nul = raw.iter().position(|&b| b == 0).ok_or(ElfError::Interpreter)?;
    let path = core::str::from_utf8(&raw[..nul]).map_err(|_| ElfError::Interpreter)?;
    if !path.starts_with('/') || path.len() < 2 {
        return Err(ElfError::Interpreter);
    }
    Ok(path.into())
}

/// Test helper: [`build`] plus a `PT_INTERP` naming `interp`, whose string
/// is placed at file offset `at` (which must lie in the first segment's
/// file data or past every segment).
#[cfg(test)]
pub(crate) fn build_dynamic(
    e_type: u16,
    entry: u64,
    phdrs: &[(u32, u32, u64, u64, u64, u64)],
    interp: &str,
    at: u64,
) -> Vec<u8> {
    let mut all = phdrs.to_vec();
    let len = interp.len() as u64 + 1;
    all.push((PT_INTERP, PF_R, at, at, len, len));
    let mut f = build(e_type, entry, &all);
    let end = (at + len) as usize;
    if f.len() < end {
        f.resize(end, 0);
    }
    f[at as usize..end - 1].copy_from_slice(interp.as_bytes());
    f[end - 1] = 0;
    f
}

/// Test helper: build an ELF64 image from `(type, flags, offset, vaddr,
/// filesz, memsz)` program headers (file padded to cover every segment).
#[cfg(test)]
pub(crate) fn build(e_type: u16, entry: u64, phdrs: &[(u32, u32, u64, u64, u64, u64)]) -> Vec<u8> {
    let phoff = 64u64;
    let mut f = alloc::vec![0u8; 64 + phdrs.len() * 56];
    f[0..4].copy_from_slice(b"\x7fELF");
    f[4] = 2;
    f[5] = 1;
    f[6] = 1;
    f[16..18].copy_from_slice(&e_type.to_le_bytes());
    f[18..20].copy_from_slice(&62u16.to_le_bytes());
    f[20..24].copy_from_slice(&1u32.to_le_bytes());
    f[24..32].copy_from_slice(&entry.to_le_bytes());
    f[32..40].copy_from_slice(&phoff.to_le_bytes());
    f[52..54].copy_from_slice(&64u16.to_le_bytes());
    f[54..56].copy_from_slice(&56u16.to_le_bytes());
    f[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
    let mut len = f.len() as u64;
    for (i, &(kind, flags, offset, vaddr, filesz, memsz)) in phdrs.iter().enumerate() {
        let o = 64 + i * 56;
        f[o..o + 4].copy_from_slice(&kind.to_le_bytes());
        f[o + 4..o + 8].copy_from_slice(&flags.to_le_bytes());
        f[o + 8..o + 16].copy_from_slice(&offset.to_le_bytes());
        f[o + 16..o + 24].copy_from_slice(&vaddr.to_le_bytes());
        f[o + 24..o + 32].copy_from_slice(&vaddr.to_le_bytes());
        f[o + 32..o + 40].copy_from_slice(&filesz.to_le_bytes());
        f[o + 40..o + 48].copy_from_slice(&memsz.to_le_bytes());
        f[o + 48..o + 56].copy_from_slice(&PAGE.to_le_bytes());
        if kind == PT_LOAD {
            len = len.max(offset + filesz);
        }
    }
    f.resize(len as usize, 0);
    // Fill segment data with a recognisable pattern (offset-derived).
    for (i, b) in f.iter_mut().enumerate().skip(64 + phdrs.len() * 56) {
        *b = (i % 251) as u8;
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: u32 = PF_R;
    const RX: u32 = PF_R | PF_X;
    const RW: u32 = PF_R | PF_W;

    fn good() -> Vec<u8> {
        build(
            2,
            0x40_1000,
            &[
                (PT_LOAD, R, 0, 0x40_0000, 0x200, 0x200),
                (PT_LOAD, RX, 0x1000, 0x40_1000, 0x800, 0x800),
                (PT_LOAD, RW, 0x2000, 0x40_2000, 0x100, 0x3000),
                (PT_GNU_STACK, RW, 0, 0, 0, 0),
            ],
        )
    }

    #[test]
    fn accepts_a_static_executable() {
        let img = parse(&good()).unwrap();
        assert!(!img.pie);
        assert_eq!(img.entry, 0x40_1000);
        assert_eq!(img.segments.len(), 3);
        assert_eq!(img.segments[1].prot, Prot::READ.union(Prot::EXEC));
        assert_eq!(img.phdr, 0x40_0040, "program headers found inside the first segment");
        assert_eq!(img.end(), 0x40_5000, "bss rounds the break up");
        assert_eq!(img.page_prot(0x40_1000), Prot::READ.union(Prot::EXEC));
    }

    #[test]
    fn static_pie_is_biased() {
        let f = build(
            3,
            0x1000,
            &[
                (PT_LOAD, R, 0, 0, 0x200, 0x200),
                (PT_LOAD, RX, 0x1000, 0x1000, 0x10, 0x10),
                (PT_DYNAMIC, RW, 0, 0, 0, 0),
            ],
        );
        let img = parse(&f).unwrap();
        assert!(img.pie && img.dynamic);
        assert_eq!(img.entry, DYN_BASE + 0x1000);
        assert_eq!(img.segments[0].vaddr, DYN_BASE);
        assert_eq!(img.phdr, DYN_BASE + 64);
    }

    #[test]
    fn rejects_bad_headers() {
        let g = good();
        assert_eq!(parse(&g[..40]), Err(ElfError::Truncated));
        let mut f = g.clone();
        f[0] = 0x7e;
        assert_eq!(parse(&f), Err(ElfError::BadMagic));
        let mut f = g.clone();
        f[4] = 1; // ELFCLASS32
        assert_eq!(parse(&f), Err(ElfError::BadIdent));
        let mut f = g.clone();
        f[5] = 2; // big-endian
        assert_eq!(parse(&f), Err(ElfError::BadIdent));
        let mut f = g.clone();
        f[18] = 0xb7; // aarch64
        assert_eq!(parse(&f), Err(ElfError::NotX86_64));
        let mut f = g.clone();
        f[16] = 1; // ET_REL
        assert_eq!(parse(&f), Err(ElfError::BadType));
        let mut f = g.clone();
        f[54] = 32; // phentsize
        assert_eq!(parse(&f), Err(ElfError::BadHeader));
        let mut f = g.clone();
        f[32..40].copy_from_slice(&u64::MAX.to_le_bytes()); // phoff overflow
        assert_eq!(parse(&f), Err(ElfError::BadHeader));
        let mut f = g;
        f[32..40].copy_from_slice(&0x10_0000u64.to_le_bytes()); // table past the end
        assert_eq!(parse(&f), Err(ElfError::Truncated));
    }

    #[test]
    fn rejects_rwx_and_wx_sharing_a_page() {
        let f = build(2, 0x40_0000, &[(PT_LOAD, PF_R | PF_W | PF_X, 0, 0x40_0000, 0x100, 0x100)]);
        assert_eq!(parse(&f), Err(ElfError::WriteExecute));
        assert_eq!(ElfError::WriteExecute.errno(), crate::errno::EACCES);
        // Text and data in one page (no separate-code layout): W and X meet.
        let f =
            build(2, 0x40_0000, &[(PT_LOAD, RX, 0, 0x40_0000, 0x100, 0x100), (PT_LOAD, RW, 0x100, 0x40_0100, 8, 8)]);
        assert_eq!(parse(&f), Err(ElfError::WriteExecute));
        // R and RX sharing a page is fine (the page becomes r-x).
        let f = build(2, 0x40_0100, &[(PT_LOAD, R, 0, 0x40_0000, 0x100, 0x100), (PT_LOAD, RX, 0x100, 0x40_0100, 8, 8)]);
        let img = parse(&f).unwrap();
        assert_eq!(img.page_prot(0x40_0000), Prot::READ.union(Prot::EXEC));
        let f = build(
            2,
            0x40_1000,
            &[(PT_LOAD, RX, 0x1000, 0x40_1000, 8, 8), (PT_GNU_STACK, PF_R | PF_W | PF_X, 0, 0, 0, 0)],
        );
        assert_eq!(parse(&f), Err(ElfError::ExecStack));
    }

    #[test]
    fn rejects_overlapping_and_malformed_segments() {
        let f = build(
            2,
            0x40_1000,
            &[(PT_LOAD, RX, 0x1000, 0x40_1000, 0x2000, 0x2000), (PT_LOAD, R, 0x2000, 0x40_2000, 8, 8)],
        );
        assert_eq!(parse(&f), Err(ElfError::Overlap));
        let f = build(2, 0x40_1000, &[(PT_LOAD, RX, 0x1000, 0x40_1000, 0x20, 0x10)]);
        assert_eq!(parse(&f), Err(ElfError::BadSegment), "filesz > memsz");
        let mut f = build(2, 0x40_1000, &[(PT_LOAD, RX, 0x1000, 0x40_1000, 0x20, 0x20)]);
        f.truncate(0x1010);
        assert_eq!(parse(&f), Err(ElfError::BadSegment), "data beyond the file");
        let f = build(2, 0x40_1000, &[(PT_LOAD, RX, 0x1000, 0x40_1800, 0x20, 0x20)]);
        assert_eq!(parse(&f), Err(ElfError::Misaligned));
        let f = build(2, 0x1000, &[(PT_LOAD, RX, 0x1000, 0x1000, 0x20, 0x20)]);
        assert_eq!(parse(&f), Err(ElfError::OutOfRange), "below the user floor");
        let f = build(2, 0x7fff_ffff_f000, &[(PT_LOAD, RX, 0x1000, 0x7fff_ffff_f000, 0x20, 0x2000)]);
        assert_eq!(parse(&f), Err(ElfError::OutOfRange), "past the 47-bit user half");
        let f = build(
            2,
            0x40_2000,
            &[(PT_LOAD, RX, 0x1000, 0x40_1000, 0x20, 0x20), (PT_LOAD, RW, 0x2000, 0x40_2000, 8, 8)],
        );
        assert_eq!(parse(&f), Err(ElfError::BadEntry), "entry in a data segment");
        let f = build(2, 0x40_1000, &[(PT_LOAD, RX, 0x1000, 0x40_1000, 8, 8), (PT_INTERP, R, 0, 0, 0, 0)]);
        assert_eq!(parse(&f), Err(ElfError::Interpreter), "empty interpreter path");
        let f = build(2, 0x40_1000, &[(PT_GNU_STACK, RW, 0, 0, 0, 0)]);
        assert_eq!(parse(&f), Err(ElfError::NoSegments));
    }

    #[test]
    fn dynamic_programs_name_their_interpreter() {
        let phdrs = [(PT_LOAD, R, 0, 0, 0x300, 0x300), (PT_LOAD, RX, 0x1000, 0x1000, 0x10, 0x10)];
        let f = build_dynamic(3, 0x1000, &phdrs, "/lib/ld-musl-x86_64.so.1", 0x200);
        let img = parse(&f).unwrap();
        assert!(img.pie);
        assert_eq!(img.interp.as_deref(), Some("/lib/ld-musl-x86_64.so.1"));
        assert_eq!(img.entry, DYN_BASE + 0x1000);
        // The interpreter itself is biased elsewhere.
        let ld = build(3, 0x1000, &phdrs);
        let li = parse_at(&ld, INTERP_BASE).unwrap();
        assert_eq!((li.bias, li.entry, li.interp.clone()), (INTERP_BASE, INTERP_BASE + 0x1000, None));
        // A dynamically linked fixed-address executable.
        let e = build_dynamic(2, 0x40_1000, &[(PT_LOAD, RX, 0x1000, 0x40_1000, 8, 8)], "/lib/ld.so", 0x400);
        assert_eq!(parse(&e).unwrap().interp.as_deref(), Some("/lib/ld.so"));
        // Malformed paths.
        assert_eq!(parse(&build_dynamic(3, 0x1000, &phdrs, "lib/ld.so", 0x200)), Err(ElfError::Interpreter));
        let mut bad = build_dynamic(3, 0x1000, &phdrs, "/lib/ld.so", 0x200);
        bad[0x200 + 10] = b'x'; // no NUL inside the header's bytes
        assert_eq!(parse(&bad), Err(ElfError::Interpreter));
        let mut two = phdrs.to_vec();
        two.push((PT_INTERP, R, 0x200, 0x200, 4, 4));
        two.push((PT_INTERP, R, 0x200, 0x200, 4, 4));
        assert_eq!(parse(&build(3, 0x1000, &two)), Err(ElfError::Interpreter));
        // W^X still holds for dynamic images.
        let wx = build_dynamic(3, 0x1000, &[(PT_LOAD, PF_R | PF_W | PF_X, 0x1000, 0x1000, 8, 8)], "/lib/ld.so", 0x100);
        assert_eq!(parse(&wx), Err(ElfError::WriteExecute));
        // An ET_DYN image wider than the span limit.
        let wide = build(3, 0x1000, &[(PT_LOAD, RX, 0x1000, 0x1000, 8, 8), (PT_LOAD, RW, 0x2000, 0x1_0000_2000, 8, 8)]);
        assert_eq!(parse(&wide), Err(ElfError::OutOfRange));
    }
}
