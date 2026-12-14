//! The dynamic-loading test pair on the Linux image, hand-assembled (no
//! toolchain, no libc): `/lib/ld-aetherion-x86_64.so.1`, a minimal program
//! interpreter (`ET_DYN`, one r-x segment), and `/bin/pie`, a
//! position-independent executable (`ET_DYN`) whose `PT_INTERP` names it.
//!
//! The kernel maps both (the program at a PIE base, the interpreter at its
//! own base) and enters the interpreter, which walks the initial stack to the
//! auxiliary vector, checks `AT_BASE` against its own load address,
//! `AT_PAGESZ` = 4096, `AT_PHENT` = 56 and non-zero `AT_PHDR`,
//! `AT_RANDOM`, `AT_ENTRY`, prints one line and jumps to `AT_ENTRY` with the
//! original stack (exit 127 on a bad vector). The program checks that it was
//! relocated (a non-zero, page-aligned base), prints one line and exits 0.
//!
//! The code is position-independent (RIP-relative only, every label local so
//! the assembler resolved it: no relocations). It was assembled with GNU as
//! (`as --64`, Intel syntax) from the sources in the comments, checked with
//! `objdump -d`, and the same pair (interpreter path made relative) runs on a
//! host Linux kernel. Each image ends with a one-page rw- bss segment like
//! real interpreters: Linux zero-fills past the last segment's file end,
//! which an r-x-only image would fault on.

/// The interpreter's path (the program's `PT_INTERP`).
pub const INTERP_PATH: &str = "/lib/ld-aetherion-x86_64.so.1";
/// The program's path.
pub const PIE_PATH: &str = "/bin/pie";

/// Where each image's code starts (file offset = virtual address).
const INTERP_CODE: usize = 0xc0;
const PIE_CODE: usize = 0x140;

/// Interpreter code at [`INTERP_CODE`]:
///
/// ```text
/// _start: mov rbx, rsp ; mov rcx, [rbx] ; lea r8, [rbx + rcx*8 + 16]   # envp
/// 1:      cmp qword ptr [r8], 0 ; lea r8, [r8 + 8] ; jne 1b              # -> auxv
///         xor r9d..r14d                                                  # entry base pagesz random phent phdr
/// 2:      mov rax, [r8] ; mov rdx, [r8 + 8] ; add r8, 16 ; test rax, rax ; jz 3f
///         AT_ENTRY(9) -> r9, AT_BASE(7) -> r10, AT_PAGESZ(6) -> r11,
///         AT_RANDOM(25) -> r12, AT_PHENT(4) -> r13, AT_PHDR(3) -> r14 ; jmp 2b
/// 3:      lea rax, [rip + _start] ; sub rax, 0xc0 ; cmp rax, r10 ; jne bad
///         cmp r11, 4096 ; jne bad ; cmp r13, 56 ; jne bad
///         test r12, r12 ; jz bad ; test r14, r14 ; jz bad ; test r9, r9 ; jz bad
///         write(1, msg, len) ; mov rsp, rbx ; xor edx, edx ; jmp r9
/// bad:    write(2, badmsg, len) ; exit_group(127)
/// msg:    "ld-aetherion: auxv ok (...); entering the program\n"
/// badmsg: "ld-aetherion: bad auxv\n"
/// ```
#[rustfmt::skip]
const INTERP_TEXT: &[u8] = &[
    0x48, 0x89, 0xe3, 0x48, 0x8b, 0x0b, 0x4c, 0x8d, 0x44, 0xcb, 0x10, 0x49, 0x83, 0x38, 0x00, 0x4d,
    0x8d, 0x40, 0x08, 0x75, 0xf6, 0x45, 0x31, 0xc9, 0x45, 0x31, 0xd2, 0x45, 0x31, 0xdb, 0x45, 0x31,
    0xe4, 0x45, 0x31, 0xed, 0x45, 0x31, 0xf6, 0x49, 0x8b, 0x00, 0x49, 0x8b, 0x50, 0x08, 0x49, 0x83,
    0xc0, 0x10, 0x48, 0x85, 0xc0, 0x74, 0x42, 0x48, 0x83, 0xf8, 0x09, 0x75, 0x05, 0x49, 0x89, 0xd1,
    0xeb, 0xe5, 0x48, 0x83, 0xf8, 0x07, 0x75, 0x05, 0x49, 0x89, 0xd2, 0xeb, 0xda, 0x48, 0x83, 0xf8,
    0x06, 0x75, 0x05, 0x49, 0x89, 0xd3, 0xeb, 0xcf, 0x48, 0x83, 0xf8, 0x19, 0x75, 0x05, 0x49, 0x89,
    0xd4, 0xeb, 0xc4, 0x48, 0x83, 0xf8, 0x04, 0x75, 0x05, 0x49, 0x89, 0xd5, 0xeb, 0xb9, 0x48, 0x83,
    0xf8, 0x03, 0x75, 0xb3, 0x49, 0x89, 0xd6, 0xeb, 0xae, 0x48, 0x8d, 0x05, 0x80, 0xff, 0xff, 0xff,
    0x48, 0x2d, 0xc0, 0x00, 0x00, 0x00, 0x4c, 0x39, 0xd0, 0x75, 0x3e, 0x49, 0x81, 0xfb, 0x00, 0x10,
    0x00, 0x00, 0x75, 0x35, 0x49, 0x83, 0xfd, 0x38, 0x75, 0x2f, 0x4d, 0x85, 0xe4, 0x74, 0x2a, 0x4d,
    0x85, 0xf6, 0x74, 0x25, 0x4d, 0x85, 0xc9, 0x74, 0x20, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x01,
    0x00, 0x00, 0x00, 0x48, 0x8d, 0x35, 0x33, 0x00, 0x00, 0x00, 0xba, 0x69, 0x00, 0x00, 0x00, 0x0f,
    0x05, 0x48, 0x89, 0xdc, 0x31, 0xd2, 0x41, 0xff, 0xe1, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x02,
    0x00, 0x00, 0x00, 0x48, 0x8d, 0x35, 0x7c, 0x00, 0x00, 0x00, 0xba, 0x17, 0x00, 0x00, 0x00, 0x0f,
    0x05, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0xbf, 0x7f, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x6c, 0x64, 0x2d,
    0x61, 0x65, 0x74, 0x68, 0x65, 0x72, 0x69, 0x6f, 0x6e, 0x3a, 0x20, 0x61, 0x75, 0x78, 0x76, 0x20,
    0x6f, 0x6b, 0x20, 0x28, 0x41, 0x54, 0x5f, 0x42, 0x41, 0x53, 0x45, 0x2c, 0x20, 0x41, 0x54, 0x5f,
    0x45, 0x4e, 0x54, 0x52, 0x59, 0x2c, 0x20, 0x41, 0x54, 0x5f, 0x50, 0x48, 0x44, 0x52, 0x2c, 0x20,
    0x41, 0x54, 0x5f, 0x50, 0x48, 0x45, 0x4e, 0x54, 0x2c, 0x20, 0x41, 0x54, 0x5f, 0x50, 0x41, 0x47,
    0x45, 0x53, 0x5a, 0x2c, 0x20, 0x41, 0x54, 0x5f, 0x52, 0x41, 0x4e, 0x44, 0x4f, 0x4d, 0x29, 0x3b,
    0x20, 0x65, 0x6e, 0x74, 0x65, 0x72, 0x69, 0x6e, 0x67, 0x20, 0x74, 0x68, 0x65, 0x20, 0x70, 0x72,
    0x6f, 0x67, 0x72, 0x61, 0x6d, 0x0a, 0x6c, 0x64, 0x2d, 0x61, 0x65, 0x74, 0x68, 0x65, 0x72, 0x69,
    0x6f, 0x6e, 0x3a, 0x20, 0x62, 0x61, 0x64, 0x20, 0x61, 0x75, 0x78, 0x76, 0x0a,
];

/// Program code at [`PIE_CODE`]:
///
/// ```text
/// _start: lea rax, [rip + _start] ; sub rax, 0x140          # load base
///         test rax, rax ; jz bad ; test eax, 0xfff ; jnz bad # relocated, page-aligned
///         write(1, msg, len) ; exit_group(0)
/// bad:    exit_group(1)
/// msg:    "pie: hello from a dynamic PIE, relocated and entered through /lib/ld-aetherion-x86_64.so.1\n"
/// ```
#[rustfmt::skip]
const PIE_TEXT: &[u8] = &[
    0x48, 0x8d, 0x05, 0xf9, 0xff, 0xff, 0xff, 0x48, 0x2d, 0x40, 0x01, 0x00, 0x00, 0x48, 0x85, 0xc0,
    0x74, 0x28, 0xa9, 0xff, 0x0f, 0x00, 0x00, 0x75, 0x21, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x01,
    0x00, 0x00, 0x00, 0x48, 0x8d, 0x35, 0x1c, 0x00, 0x00, 0x00, 0xba, 0x5b, 0x00, 0x00, 0x00, 0x0f,
    0x05, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0xbf,
    0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x70, 0x69, 0x65, 0x3a, 0x20, 0x68, 0x65, 0x6c, 0x6c, 0x6f,
    0x20, 0x66, 0x72, 0x6f, 0x6d, 0x20, 0x61, 0x20, 0x64, 0x79, 0x6e, 0x61, 0x6d, 0x69, 0x63, 0x20,
    0x50, 0x49, 0x45, 0x2c, 0x20, 0x72, 0x65, 0x6c, 0x6f, 0x63, 0x61, 0x74, 0x65, 0x64, 0x20, 0x61,
    0x6e, 0x64, 0x20, 0x65, 0x6e, 0x74, 0x65, 0x72, 0x65, 0x64, 0x20, 0x74, 0x68, 0x72, 0x6f, 0x75,
    0x67, 0x68, 0x20, 0x2f, 0x6c, 0x69, 0x62, 0x2f, 0x6c, 0x64, 0x2d, 0x61, 0x65, 0x74, 0x68, 0x65,
    0x72, 0x69, 0x6f, 0x6e, 0x2d, 0x78, 0x38, 0x36, 0x5f, 0x36, 0x34, 0x2e, 0x73, 0x6f, 0x2e, 0x31,
    0x0a,
];

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

/// An `ET_DYN` x86-64 ELF: header, `phdrs` (type, flags, offset/vaddr,
/// size), entry at `entry`, `body` placed at each of its (offset, bytes).
/// A rw- bss segment (no file bytes) is appended after the file's end.
fn elf(phdrs: &[(u32, u32, u64, u64)], entry: u64, body: &[(usize, &[u8])]) -> Vec<u8> {
    let end = body.iter().map(|(o, b)| o + b.len()).max().unwrap_or(0);
    let bss = 0x1000 + end as u64; // congruent to the file offset `end`
    let mut all = phdrs.to_vec();
    all.push((PT_LOAD, PF_R | PF_W, end as u64, 0));
    let phdrs = &all[..];
    let mut f = vec![0u8; end];
    f[0..4].copy_from_slice(b"\x7fELF");
    f[4..7].copy_from_slice(&[2, 1, 1]); // ELF64, little-endian, version 1
    f[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    f[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86-64
    f[20..24].copy_from_slice(&1u32.to_le_bytes());
    f[24..32].copy_from_slice(&entry.to_le_bytes());
    f[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    f[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    f[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    f[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
    for (i, &(kind, flags, at, size)) in phdrs.iter().enumerate() {
        let is_bss = i == phdrs.len() - 1;
        let (vaddr, filesz, memsz) = match (is_bss, size) {
            (true, _) => (bss, 0, 16),
            (false, 0) => (at, end as u64, end as u64),
            (false, n) => (at, n, n),
        };
        let p = &mut f[64 + i * 56..120 + i * 56];
        p[0..4].copy_from_slice(&kind.to_le_bytes());
        p[4..8].copy_from_slice(&flags.to_le_bytes());
        p[8..16].copy_from_slice(&at.to_le_bytes()); // offset
        p[16..24].copy_from_slice(&vaddr.to_le_bytes());
        p[24..32].copy_from_slice(&vaddr.to_le_bytes()); // paddr
        p[32..40].copy_from_slice(&filesz.to_le_bytes());
        p[40..48].copy_from_slice(&memsz.to_le_bytes());
        p[48..56].copy_from_slice(&(if kind == PT_LOAD { 0x1000u64 } else { 8 }).to_le_bytes());
    }
    for (o, b) in body {
        f[*o..o + b.len()].copy_from_slice(b);
    }
    f
}

/// The interpreter image.
pub fn interpreter() -> Vec<u8> {
    elf(&[(PT_LOAD, PF_R | PF_X, 0, 0)], INTERP_CODE as u64, &[(INTERP_CODE, INTERP_TEXT)])
}

/// The PIE image (`PT_PHDR`, `PT_INTERP`, one r-x `PT_LOAD` from offset 0,
/// the bss).
pub fn pie() -> Vec<u8> {
    let interp = [INTERP_PATH.as_bytes(), b"\0"].concat();
    let at = 64 + 4 * 56; // after PT_PHDR, PT_INTERP, PT_LOAD and the bss
    const { assert!(INTERP_CODE >= 64 + 2 * 56) };
    assert!(at + interp.len() <= PIE_CODE);
    elf(
        &[(PT_PHDR, PF_R, 64, 4 * 56), (PT_INTERP, PF_R, at as u64, interp.len() as u64), (PT_LOAD, PF_R | PF_X, 0, 0)],
        PIE_CODE as u64,
        &[(at, &interp), (PIE_CODE, PIE_TEXT)],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16_at(f: &[u8], o: usize) -> u16 {
        u16::from_le_bytes([f[o], f[o + 1]])
    }
    fn u64_at(f: &[u8], o: usize) -> u64 {
        u64::from_le_bytes(f[o..o + 8].try_into().unwrap())
    }

    #[test]
    fn images_are_position_independent_et_dyn_with_one_rx_segment() {
        for (img, code, text) in [(interpreter(), INTERP_CODE, INTERP_TEXT), (pie(), PIE_CODE, PIE_TEXT)] {
            assert_eq!(&img[..4], b"\x7fELF");
            assert_eq!(u16_at(&img, 16), 3, "ET_DYN");
            assert_eq!(u64_at(&img, 24), code as u64, "entry at the code");
            assert_eq!(&img[code..code + text.len()], text);
            let n = usize::from(u16_at(&img, 56));
            let loads: Vec<_> = (0..n).map(|i| 64 + i * 56).filter(|&p| img[p] == 1).collect();
            assert_eq!(loads.len(), 2, "code + bss");
            let bss = loads[1];
            assert_eq!(u32::from_le_bytes(img[bss + 4..bss + 8].try_into().unwrap()), PF_R | PF_W);
            assert_eq!((u64_at(&img, bss + 8), u64_at(&img, bss + 32)), (img.len() as u64, 0), "no file bytes");
            assert_eq!(u64_at(&img, bss + 16) % 0x1000, img.len() as u64 % 0x1000, "offset and vaddr congruent");
            assert!(u64_at(&img, bss + 16) >= 0x1000, "its own page");
            let p = loads[0];
            assert_eq!(u32::from_le_bytes(img[p + 4..p + 8].try_into().unwrap()), PF_R | PF_X, "r-x, never W+X");
            assert_eq!(u64_at(&img, p + 32), img.len() as u64, "the segment covers the file");
        }
        let p = pie();
        let at = 64 + 4 * 56;
        assert_eq!(&p[at..at + INTERP_PATH.len() + 1], [INTERP_PATH.as_bytes(), b"\0"].concat().as_slice());
        // Both messages are in the code blobs (RIP-relative from the code).
        let has = |t: &[u8], s: &[u8]| t.windows(s.len()).any(|w| w == s);
        assert!(has(INTERP_TEXT, b"ld-aetherion: auxv ok"));
        assert!(has(PIE_TEXT, b"pie: hello from a dynamic PIE"));
    }
}
