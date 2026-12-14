//! Demand-paged programs and file mappings ([`crate::fill`], issue #21).

use super::*;
use crate::ExitStatus::Signal;
use crate::Prot;
use crate::mm::{CHUNK, MAX_CLEAN, MAX_PAGES, PAGE, page_down};

const SIGSEGV: i32 = 11;
const SIGBUS: i32 = 7;

/// Size of the big program's read-only segment.
const BIG: u64 = 80 << 20;
/// Where it starts in the file and in memory.
const RO_OFF: u64 = 0x2000;
const RO_VA: u64 = 0x40_2000;
/// `.data` (0x123 file bytes, the rest of its memory `.bss`).
const DATA_OFF: u64 = RO_OFF + BIG;
const DATA_VA: u64 = RO_VA + BIG;
const DATA_FILESZ: u64 = 0x123;
/// The file's size.
const SIZE: u64 = DATA_OFF + DATA_FILESZ;
/// A marker near the end of the big segment.
const MARK_OFF: u64 = DATA_OFF - 0x1000 + 0x80;
const MARK: &[u8] = b"popcorn: the end of a big program";

/// The big file's byte at `off` past the headers and text: periodic per
/// 64 KiB (so PopcornFS stores one extent for most of it), with the marker
/// and `.data` where they belong.
fn big_byte(off: u64) -> u8 {
    if (MARK_OFF..MARK_OFF + MARK.len() as u64).contains(&off) {
        return MARK[(off - MARK_OFF) as usize];
    }
    if off >= DATA_OFF {
        return (off - DATA_OFF) as u8 | 1;
    }
    ((off % CHUNK) % 251) as u8 ^ 0x5a
}

fn big_bytes(off: u64, len: u64) -> Vec<u8> {
    (off..off + len).map(big_byte).collect()
}

/// What `elf::build` puts in a segment at file offset `off`.
fn built(off: u64, len: u64) -> Vec<u8> {
    (off..off + len).map(|i| (i % 251) as u8).collect()
}

/// The big program, written to the volume at `path` in 64 KiB pieces.
/// Returns its SHA-256.
fn put_big(w: &mut World, path: &str) -> [u8; 32] {
    let head = crate::elf::build(
        2,
        ENTRY,
        &[
            (1, 5, 0x1000, 0x40_1000, 0x800, 0x800),
            (1, 4, RO_OFF, RO_VA, BIG, BIG),
            (1, 6, DATA_OFF, DATA_VA, DATA_FILESZ, 0x3000),
            (0x6474_e551, 6, 0, 0, 0, 0),
        ],
    );
    let root = w.l.cfg.vol.unwrap();
    let me = w.me;
    let reg = &mut w.h.reg;
    let vol = w.h.vol.as_mut().unwrap();
    let f = vol.open(reg, me, root, path, open::WRITE | open::CREATE | open::TRUNCATE).unwrap();
    let mut sha = popcorn_crypto::sha2::Sha256::new();
    let mut off = 0;
    while off < SIZE {
        let n = (SIZE - off).min(CHUNK);
        let mut b = big_bytes(off, n);
        if off == 0 {
            b[..RO_OFF as usize].copy_from_slice(&head[..RO_OFF as usize]);
        }
        vol.write(reg, me, f, off, &b).unwrap();
        sha.update(&b);
        off += n;
    }
    reg.delete(me, f).unwrap();
    vol.sync(reg, me, root).unwrap();
    sha.finalize()
}

#[test]
fn limits_count_private_and_clean_pages_apart() {
    assert_eq!(crate::jobs::MAX_PROGRAM, 1 << 30, "1 GiB programs");
    assert_eq!(MAX_PAGES as u64 * PAGE, 2 << 30, "2 GiB of private memory");
    assert_eq!(MAX_CLEAN as u64 * PAGE, 2 << 30, "2 GiB of clean file pages");
}

#[test]
fn a_big_program_is_paged_in_on_demand() {
    let mut w = world();
    let sha = put_big(&mut w, "/bin/big");
    let pid = w.start("/bin/big", &["big"], rw());
    // Measured whole, before it ran; nothing read-only populated yet.
    assert_eq!(w.l.procs[&pid].exe_digest, sha, "PCR 9 gets the file's SHA-256");
    assert_eq!(w.l.backing_residue(), 1, "the program's backing");
    let m = w.l.mm(pid).unwrap();
    assert_eq!(m.clean_pages(), 0);
    assert!(m.unfilled_pages() as u64 > BIG / PAGE, "{}", m.unfilled_pages());
    assert!(m.pages() < 16, "only .data and the stack: {}", m.pages());
    // `.data`: its file bytes, then zeros (the .bss tail of its page and the
    // pages after it).
    let data = w.peek(pid, DATA_VA, PAGE as usize);
    assert_eq!(data[..DATA_FILESZ as usize], big_bytes(DATA_OFF, DATA_FILESZ), ".data from the file");
    assert!(data[DATA_FILESZ as usize..].iter().all(|&b| b == 0), "the page past p_filesz is zero");
    assert_eq!(w.peek(pid, DATA_VA + 0x2000, 16), [0; 16], ".bss");
    assert_eq!(w.l.stats().file_fills, 0, "nothing filled for .data or .bss");
    // A Ring-3 load near the end of the 80 MiB segment: one 64 KiB fill.
    let mut c = w.ctx[&pid].clone();
    let mark = MARK_OFF - RO_OFF + RO_VA;
    assert_eq!(w.fault_on(pid, &mut c, 14, 4, mark), Step::Resume);
    assert_eq!(w.l.stats().file_fills, 1);
    let clean = w.l.mm(pid).unwrap().clean_pages();
    assert!(clean > 0 && clean <= 16, "one window: {clean}");
    assert_eq!(w.peek(pid, mark, MARK.len()), MARK, "the marker near the end");
    assert_eq!(w.l.stats().file_fills, 1, "already there");
    // A kernel copy from a page never touched (write(2) from .rodata):
    // filled on the way, the call runs again and writes the file's bytes.
    let fds = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::PIPE2, &[fds, 0]), 0);
    let raw = w.peek(pid, fds, 8);
    let (r, wr) = (u64::from(raw[0]), u64::from(raw[4]));
    let mid = RO_VA + BIG / 2 + 0x123;
    assert_eq!(w.call(pid, nr::WRITE, &[wr, mid, 64]), 64);
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::READ, &[r, buf, 64]), 64);
    assert_eq!(w.peek(pid, buf, 64), big_bytes(mid - RO_VA + RO_OFF, 64));
    assert_eq!(w.l.stats().file_fills, 2);
    // Text: an instruction fetch fills it.
    assert_eq!(w.fault_on(pid, &mut c, 14, 0x14, ENTRY), Step::Resume);
    assert_eq!(w.peek(pid, ENTRY, 16), built(0x1000, 16));
    let m = w.l.mm(pid).unwrap();
    assert!(m.clean_pages() <= 48, "only what was touched: {}", m.clean_pages());
    assert!(m.pages() < 80, "{}", m.pages());
    for fd in [r, wr] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    }
    w.exit(pid, 0);
    assert_eq!(w.l.reap(pid), Some(ExitStatus::Code(0)));
    w.assert_no_leaks();
}

#[test]
fn file_pages_keep_wx_and_fault_codes() {
    let mut w = world();
    put_big(&mut w, "/bin/big");
    let pid = w.start("/bin/big", &["big"], rw());
    // A store to .rodata: SEGV_ACCERR, decided before anything is read.
    let mut c = w.ctx[&pid].clone();
    assert_eq!(w.fault_on(pid, &mut c, 14, 6, RO_VA + 0x5000), Step::Exit);
    assert_eq!(w.l.stats().file_fills, 0, "a refused access reads nothing");
    assert_eq!(w.l.reap(pid), Some(Signal(SIGSEGV)));
    // mprotect cannot make it W+X; making it writable fills it first.
    let pid = w.start("/bin/big", &["big"], rw());
    assert_eq!(w.call(pid, nr::MPROTECT, &[RO_VA, PAGE, 7]), -EACCES);
    assert_eq!(w.call(pid, nr::MPROTECT, &[RO_VA, 2 * PAGE, 3]), 0);
    assert_eq!(w.l.mm(pid).unwrap().page_prot(RO_VA), Some(Prot::RW));
    let want = big_bytes(RO_OFF, 8);
    assert_eq!(w.peek(pid, RO_VA, 8), want, "the file's bytes, now private");
    w.poke(pid, RO_VA, b"private!");
    // A private copy: another run of the program sees the file.
    let other = w.start("/bin/big", &["big"], rw());
    assert_eq!(w.peek(other, RO_VA, 8), want);
    assert_eq!(w.peek(pid, RO_VA, 8), b"private!");
    // PROT_NONE drops clean pages; reading again refills them.
    let far = RO_VA + BIG - 2 * PAGE;
    assert_eq!(w.peek(other, far, 8), big_bytes(far - RO_VA + RO_OFF, 8));
    let clean = w.l.mm(other).unwrap().clean_pages();
    assert!(clean > 0);
    assert_eq!(w.call(other, nr::MPROTECT, &[page_down(far), PAGE, 0]), 0);
    assert_eq!(w.l.mm(other).unwrap().clean_pages(), clean - 1);
    assert_eq!(w.call(other, nr::MPROTECT, &[page_down(far), PAGE, 1]), 0);
    assert_eq!(w.peek(other, far, 8), big_bytes(far - RO_VA + RO_OFF, 8));
    for p in [pid, other] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}

#[test]
fn fork_refills_clean_pages_and_copies_private_ones() {
    let mut w = world();
    put_big(&mut w, "/bin/big");
    let pid = w.start("/bin/big", &["big"], rw());
    let far = RO_VA + BIG - 3 * PAGE;
    let want = big_bytes(far - RO_VA + RO_OFF, 32);
    assert_eq!(w.peek(pid, far, 32), want);
    w.poke(pid, DATA_VA, b"parent");
    assert!(w.l.mm(pid).unwrap().clean_pages() > 0);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.l.mm(child).unwrap().clean_pages(), 0, "clean pages are not copied");
    assert_eq!(w.peek(child, DATA_VA, 6), b"parent", "private pages are");
    let fills = w.l.stats().file_fills;
    assert_eq!(w.peek(child, far, 32), want, "the child fills from the same backing");
    assert_eq!(w.l.stats().file_fills, fills + 1);
    w.poke(child, DATA_VA, b"child!");
    assert_eq!(w.peek(pid, DATA_VA, 6), b"parent", "the parent keeps its .data");
    // The child execs the program again: a fresh image.
    let path = w.cstr(child, "/bin/big");
    let argv = w.scratch(child, 4096);
    w.poke(child, argv, &path.to_le_bytes());
    assert_eq!(w.call(child, nr::EXECVE, &[path, argv, 0]), 0);
    assert_eq!(w.l.mm(child).unwrap().clean_pages(), 0);
    assert_eq!(w.peek(child, far, 32), want);
    assert_eq!(w.peek(child, DATA_VA, 6), big_bytes(DATA_OFF, 6));
    assert_eq!(w.sys(child, nr::EXIT_GROUP, &[0]), Out::Exit);
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::WAIT4, &[u64::MAX, st, 0, 0]), child as i64);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn a_changed_program_is_refused_at_its_next_fill() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // While it runs, the file cannot be opened for writing or truncated.
    assert_eq!(w.open(pid, "/bin/prog", O_WRONLY), -ETXTBSY);
    assert_eq!(w.open(pid, "/bin/prog", O_RDWR), -ETXTBSY);
    assert_eq!(w.open(pid, "/bin/prog", 0o1000), -ETXTBSY, "O_RDONLY | O_TRUNC");
    let fd = w.open(pid, "/bin/prog", 0);
    assert!(fd >= 0, "reading is fine");
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    let p = w.cstr(pid, "/bin/prog");
    assert_eq!(w.call(pid, nr::TRUNCATE, &[p, 0]), -ETXTBSY);
    // Something with more authority changes it anyway: the next page the
    // program needs no longer matches what was measured.
    let root = w.l.cfg.vol.unwrap();
    let me = w.me;
    let reg = &mut w.h.reg;
    let vol = w.h.vol.as_mut().unwrap();
    let f = vol.open(reg, me, root, "/bin/prog", open::WRITE).unwrap();
    vol.write(reg, me, f, 0x1000, b"\xcc\xcc\xcc\xcc").unwrap();
    reg.delete(me, f).unwrap();
    let mut c = w.ctx[&pid].clone();
    assert_eq!(w.fault_on(pid, &mut c, 14, 0x14, ENTRY), Step::Exit);
    assert_eq!(w.l.stats().fill_errors, 1);
    assert_eq!(w.l.reap(pid), Some(Signal(SIGBUS)), "as for a mapping that cannot be read");
    // A new run measures the new contents and runs them.
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.peek(pid, ENTRY, 4), b"\xcc\xcc\xcc\xcc");
    // A kernel copy from a page that cannot be filled: EFAULT, not a kill.
    let fds = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::PIPE2, &[fds, 0]), 0);
    let raw = w.peek(pid, fds, 8);
    let reg = &mut w.h.reg;
    let vol = w.h.vol.as_mut().unwrap();
    let f = vol.open(reg, me, root, "/bin/prog", open::WRITE).unwrap();
    vol.write(reg, me, f, 0, b"\x7fELG").unwrap();
    reg.delete(me, f).unwrap();
    assert_eq!(w.call(pid, nr::WRITE, &[u64::from(raw[4]), 0x40_0000, 16]), -EFAULT);
    assert_eq!(w.l.stats().fill_errors, 2);
    for fd in [raw[0], raw[4]] {
        assert_eq!(w.call(pid, nr::CLOSE, &[u64::from(fd)]), 0);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn unlink_and_rename_over_keep_what_is_mapped() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert!(w.l.mm(pid).unwrap().unfilled_pages() > 0);
    // Replace the program by renaming another file over it (an update).
    let fd = w.open(pid, "/bin/new", O_WRONLY | O_CREAT);
    assert!(fd >= 0);
    assert_eq!(w.write_str(pid, fd, b"new contents"), 12);
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    let (a, b) = (w.cstr(pid, "/bin/new"), w.cstr(pid, "/bin/prog"));
    assert_eq!(w.call(pid, nr::RENAME, &[a, b]), 0);
    let m = w.l.mm(pid).unwrap();
    assert_eq!(m.unfilled_pages(), 0, "read in before the old file went");
    assert_eq!(m.clean_pages(), 0, "and private now (nothing to fill them from)");
    assert_eq!(w.peek(pid, ENTRY, 16), built(0x1000, 16), "the old program, still");
    assert_eq!(w.slurp(pid, "/bin/prog"), b"new contents");
    // Unlinking a mapped file keeps the mapping's bytes too.
    let fd = w.open(pid, "/tmp/data", O_RDWR | O_CREAT);
    for i in 0..3u8 {
        assert_eq!(w.write_str(pid, fd, &[i + 7; 4096]), 4096);
    }
    let map = w.call(pid, nr::MMAP, &[0, 3 * PAGE, 1, 2, fd as u64, 0]);
    assert!(map > 0);
    assert_eq!(w.l.mm(pid).unwrap().unfilled_pages(), 3);
    let p = w.cstr(pid, "/tmp/data");
    assert_eq!(w.call(pid, nr::UNLINK, &[p]), 0);
    assert_eq!(w.l.mm(pid).unwrap().unfilled_pages(), 0);
    assert_eq!(w.peek(pid, map as u64 + 2 * PAGE, 4), [9; 4]);
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn big_file_mappings_read_to_their_end() {
    let mut w = world();
    put_big(&mut w, "/tmp/blob");
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/tmp/blob", 0);
    assert!(fd >= 0);
    // Read-only: filled on demand, every byte of the 80 MiB file.
    let map = w.call(pid, nr::MMAP, &[0, SIZE, 1, 2, fd as u64, 0]);
    assert!(map > 0, "{map}");
    let map = map as u64;
    assert_eq!(w.peek(pid, map + MARK_OFF, MARK.len()), MARK, "past 64 MiB");
    assert_eq!(w.peek(pid, map + SIZE - 4, 4), big_bytes(SIZE - 4, 4));
    assert_eq!(w.peek(pid, map + SIZE, 8), [0; 8], "past the end of the file: zeros");
    // A second mapping of the same file at an offset.
    let map2 = w.call(pid, nr::MMAP, &[0, PAGE, 1, 2, fd as u64, 0x10_0000]) as u64;
    assert_eq!(w.peek(pid, map2, 16), big_bytes(0x10_0000, 16));
    assert_eq!(w.l.backing_residue(), 2, "the program's and one for the file, shared by both mappings");
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    let at = 0x30_0123;
    assert_eq!(w.peek(pid, map + at, 16), big_bytes(at, 16), "the mapping outlives the descriptor");
    // Writable private copies are read at mmap: past 64 MiB is ENOMEM.
    let fd = w.open(pid, "/tmp/blob", 0);
    assert_eq!(w.call(pid, nr::MMAP, &[0, SIZE, 3, 2, fd as u64, 0]), -ENOMEM);
    let small = w.call(pid, nr::MMAP, &[0, 2 * PAGE, 3, 2, fd as u64, 0]) as u64;
    assert_eq!(w.peek(pid, small + 0x1ff0, 16), built(0x1ff0, 16));
    // A wide writable mapping of a small file is fine (past its end: zeros).
    let fd2 = w.open(pid, "/etc/motd", 0);
    let wide = w.call(pid, nr::MMAP, &[0, 80 << 20, 3, 2, fd2 as u64, 0]);
    assert!(wide > 0, "{wide}");
    assert_eq!(w.peek(pid, wide as u64, 14), b"hello popcorn\n");
    assert_eq!(w.call(pid, nr::MUNMAP, &[wide as u64, 80 << 20]), 0);
    for f in [fd, fd2] {
        assert_eq!(w.call(pid, nr::CLOSE, &[f as u64]), 0);
    }
    assert_eq!(w.call(pid, nr::MUNMAP, &[map, SIZE]), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn programs_over_1_gib_are_refused() {
    let mut w = world();
    let root = w.l.cfg.vol.unwrap();
    let me = w.me;
    let reg = &mut w.h.reg;
    let vol = w.h.vol.as_mut().unwrap();
    let f = vol.open(reg, me, root, "/bin/huge", open::WRITE | open::CREATE).unwrap();
    vol.write(reg, me, f, 0, &prog()).unwrap();
    vol.truncate(reg, me, f, (1 << 30) + 1).unwrap();
    reg.delete(me, f).unwrap();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let path = w.cstr(pid, "/bin/huge");
    let argv = w.scratch(pid, 4096);
    w.poke(pid, argv, &path.to_le_bytes());
    assert_eq!(w.call(pid, nr::EXECVE, &[path, argv, 0]), -ENOMEM);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
