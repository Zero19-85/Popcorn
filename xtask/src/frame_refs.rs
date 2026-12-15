//! `check-unsafe`, part two: every place where `seraph-frame` turns a raw
//! pointer into a Rust reference (or a fn pointer) is reviewed and listed here.
//!
//! Inside `unsafe { ... }` blocks of the frame, these forms create a
//! reference the compiler trusts: `from_raw_parts` (and `_mut`), a raw
//! pointer's `.as_ref()` / `.as_mut()`, `&*` / `&mut *`, and `transmute`.
//! Each occurrence must match exactly one [`SITES`] entry (same file, same
//! trimmed source line), and every entry must still match, so a changed or
//! new site fails the check until it is reviewed again. (`MaybeUninit`'s
//! `assume_init_ref` / `_mut` count too. Raw place projections such as
//! `&raw const (*p).field` or `(*p).field = v` make no reference.)
//!
//! **No reference over side-effecting reads.** A Rust reference is
//! `dereferenceable`: the compiler may load through it speculatively, at any
//! time, even an atomic. That is harmless over RAM and a framebuffer, and a
//! real bug over device registers (read-to-clear status, FIFOs, doorbells).
//! So [`View`] has no device-register kind, an entry may not live in one of
//! the [`MMIO_FILES`] (registers are reached only through bounds-checked
//! volatile copies there: `mmio::MmioRegion`, port I/O, MSRs), and a site
//! whose line or unsafe block names an `Atomic` type must be declared as an
//! atomic view of RAM or of the framebuffer.

use std::fs;
use std::path::Path;

/// What memory a reference views. There is deliberately no variant for
/// device registers: they are never reached through a reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// `&[Atomic*]` / `&Atomic*` over RAM (frame metadata, bitmaps, shared
    /// memory, the bootloader's MP slots): no read side effects.
    AtomicRam,
    /// `&[AtomicU32]` over the bootloader's framebuffer (plain VRAM, mapped
    /// write-combining: reads have no side effects).
    AtomicFramebuffer,
    /// A shared or exclusive reference to ordinary RAM (bootloader
    /// responses, per-CPU blocks, the kernel image).
    Ram,
    /// The contents of an `UnsafeCell` owned by a frame synchronisation type.
    Cell,
    /// A fn pointer recovered from the `AtomicPtr<()>` it was stored in.
    FnPointer,
}

impl View {
    const fn atomic(self) -> bool {
        matches!(self, View::AtomicRam | View::AtomicFramebuffer)
    }
}

/// One reviewed site.
#[derive(Debug)]
pub struct Site {
    /// Path below `crates/seraph-frame/src`.
    pub file: &'static str,
    /// The trimmed source line.
    pub code: &'static str,
    pub view: View,
}

/// Frame files that touch device registers: no reference site may be in them.
pub const MMIO_FILES: &[&str] = &[
    "mmio.rs",
    "apic.rs",
    "ioapic.rs",
    "hpet.rs",
    "pmtimer.rs",
    "port.rs",
    "pci.rs",
    "power.rs",
    "rtc.rs",
    "serial.rs",
    "tpm.rs",
    "virtio.rs",
    "iommu/",
];

/// The reviewed sites. Keep each `// SAFETY:` comment in the source in step.
pub const SITES: &[Site] = &[
    // Bootloader responses: initialised by Limine in bootloader-reclaimable
    // RAM, HHDM-mapped and never reclaimed while they are read.
    Site {
        file: "boot/limine.rs",
        code: "let goto_slot = &*(&raw const (*self.info).goto_address).cast::<core::sync::atomic::AtomicU64>();",
        view: View::AtomicRam,
    },
    Site { file: "boot/limine.rs", code: "let r = unsafe { ptr.as_ref() }?;", view: View::Ram },
    Site { file: "boot/limine.rs", code: "unsafe { ptr.as_ref() }", view: View::Ram },
    Site { file: "boot/limine.rs", code: "let fb = unsafe { &**resp.framebuffers.add(i as usize) };", view: View::Ram },
    Site { file: "boot/limine.rs", code: "let f = unsafe { &**resp.modules.add(i as usize) };", view: View::Ram },
    Site { file: "boot/limine.rs", code: "let f = unsafe { resp.executable_file.as_ref() }?;", view: View::Ram },
    Site { file: "boot/limine.rs", code: "let e = unsafe { &**mm.entries.add(i) };", view: View::Ram },
    // One-time boot info slot (claimed flag) and the frame's lock / once cells.
    Site { file: "boot/mod.rs", code: "let slot = unsafe { &mut *BOOT.info.get() };", view: View::Cell },
    Site { file: "boot/mod.rs", code: "Some(unsafe { &*BOOT.info.get() })", view: View::Cell },
    Site { file: "sync.rs", code: "f(unsafe { &mut *self.value.get() });", view: View::Cell },
    Site { file: "sync.rs", code: "Some(unsafe { &*self.value.get() })", view: View::Cell },
    Site {
        file: "sync.rs",
        code: "self.ready.load(Ordering::Acquire).then(|| unsafe { &*self.value.get() })",
        view: View::Cell,
    },
    Site { file: "sync.rs", code: "unsafe { &*self.lock.value.get() }", view: View::Cell },
    Site { file: "sync.rs", code: "unsafe { &mut *self.lock.value.get() }", view: View::Cell },
    // The GOP framebuffer: VRAM, write-combining, no read side effects.
    Site {
        file: "framebuffer.rs",
        code: "let pixels = unsafe { core::slice::from_raw_parts(base.cast::<AtomicU32>(), stride * height) };",
        view: View::AtomicFramebuffer,
    },
    // Frame metadata and bitmaps: RESERVED RAM, zeroed, atomics only.
    Site { file: "mem.rs", code: "core::slice::from_raw_parts(base, meta_len)", view: View::AtomicRam },
    Site { file: "mem.rs", code: "core::slice::from_raw_parts(base, words)", view: View::AtomicRam },
    // Shared memory: owned, zeroed RAM frames (Ring 3 and DMA reach the same RAM).
    Site {
        file: "shm.rs",
        code: "unsafe { core::slice::from_raw_parts(self.0.va as *const AtomicU64, len) }",
        view: View::AtomicRam,
    },
    // The kernel image's text + rodata (never writable) and the embedded
    // Ring-3 test program in rodata.
    Site {
        file: "paging.rs",
        code: "unsafe { core::slice::from_raw_parts(l.text_start as *const u8, len) }",
        view: View::Ram,
    },
    Site {
        file: "selftest.rs",
        code: "unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }",
        view: View::Ram,
    },
    // Per-CPU blocks: the BSP static or leaked boxes, never freed.
    Site { file: "smp.rs", code: "unsafe { p.as_ref() }", view: View::Ram },
    Site { file: "smp.rs", code: "unsafe { &*(p as *const PerCpu) }", view: View::Ram },
    // Handler slots: only fn pointers of the slot's type are ever stored.
    Site {
        file: "smp.rs",
        code: "(!p.is_null()).then(|| unsafe { core::mem::transmute::<*mut (), IdleHook>(p) })",
        view: View::FnPointer,
    },
    Site {
        file: "irq.rs",
        code: "Some(unsafe { core::mem::transmute_copy::<*mut (), F>(&p) })",
        view: View::FnPointer,
    },
    Site {
        file: "trap.rs",
        code: "Some(unsafe { core::mem::transmute::<*mut (), TrapHandler>(p) })",
        view: View::FnPointer,
    },
];

/// Forms that make a reference (or fn pointer) out of a raw value.
const PATTERNS: &[&str] = &[
    "from_raw_parts",
    ".as_ref()",
    ".as_mut()",
    "&*",
    "&mut *",
    "transmute",
    ".assume_init_ref()",
    ".assume_init_mut()",
];

/// One occurrence inside an unsafe block.
#[derive(Debug, PartialEq, Eq)]
pub struct Hit {
    /// 1-based line number.
    pub line: usize,
    pub code: String,
    /// The line or the line its unsafe block opened on names an `Atomic` type.
    pub atomic: bool,
}

/// Blank out comments, string and char literals (keeping columns), so that
/// braces and patterns are only seen in code.
fn code_only(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut block = 0usize; // nested /* */ depth
    let mut in_str = false;
    for line in src.lines() {
        let c: Vec<char> = line.chars().collect();
        let mut s = String::with_capacity(line.len());
        let mut i = 0;
        while i < c.len() {
            if block > 0 {
                if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    block -= 1;
                    s.push_str("  ");
                    i += 2;
                } else if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    block += 1;
                    s.push_str("  ");
                    i += 2;
                } else {
                    s.push(' ');
                    i += 1;
                }
                continue;
            }
            if in_str {
                if c[i] == '\\' {
                    s.push_str("  ");
                    i += 2;
                    continue;
                }
                if c[i] == '"' {
                    in_str = false;
                }
                s.push(' ');
                i += 1;
                continue;
            }
            match c[i] {
                '/' if c.get(i + 1) == Some(&'/') => break,
                '/' if c.get(i + 1) == Some(&'*') => {
                    block += 1;
                    s.push_str("  ");
                    i += 2;
                }
                '"' => {
                    in_str = true;
                    s.push(' ');
                    i += 1;
                }
                // A char literal: 'x' or '\x'; lifetimes have no closing quote.
                '\'' if c.get(i + 2) == Some(&'\'') => {
                    s.push_str("   ");
                    i += 3;
                }
                '\'' if c.get(i + 1) == Some(&'\\') => {
                    let end = (i + 2..c.len()).find(|&j| c[j] == '\'').unwrap_or(c.len() - 1);
                    s.extend(std::iter::repeat_n(' ', end + 1 - i));
                    i = end + 1;
                }
                ch => {
                    s.push(ch);
                    i += 1;
                }
            }
        }
        out.push(s);
    }
    out
}

fn ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Every pattern occurrence inside an `unsafe { ... }` block of `src`.
pub fn scan(src: &str) -> Result<Vec<Hit>, String> {
    let raw: Vec<&str> = src.lines().collect();
    let code = code_only(src);
    let mut depth = 0usize;
    // (brace depth inside the block, line the block opened on)
    let mut blocks: Vec<(usize, usize)> = Vec::new();
    let mut pending_unsafe: Option<usize> = None;
    let mut hits = Vec::new();
    for (n, line) in code.iter().enumerate() {
        let c: Vec<char> = line.chars().collect();
        let mut hit = false;
        let mut i = 0;
        while i < c.len() {
            if c[i..].starts_with(&['u', 'n', 's', 'a', 'f', 'e'])
                && (i == 0 || !ident_char(c[i - 1]))
                && c.get(i + 6).is_none_or(|&ch| !ident_char(ch))
            {
                pending_unsafe = Some(n);
                i += 6;
                continue;
            }
            match c[i] {
                '{' => {
                    depth += 1;
                    if let Some(opened) = pending_unsafe.take() {
                        blocks.push((depth, opened));
                    }
                }
                '}' => {
                    if blocks.last().is_some_and(|b| b.0 == depth) {
                        blocks.pop();
                    }
                    depth = depth.checked_sub(1).ok_or_else(|| format!("line {}: unbalanced `}}`", n + 1))?;
                }
                ch if !ch.is_whitespace() => pending_unsafe = None,
                _ => {}
            }
            if !blocks.is_empty() && !hit && matches!(c[i], 'f' | '.' | '&' | 't') {
                let rest: String = c[i..c.len().min(i + 16)].iter().collect();
                hit = PATTERNS.iter().any(|p| rest.starts_with(p));
            }
            i += 1;
        }
        if hit {
            let opened = blocks.last().map_or(n, |b| b.1);
            hits.push(Hit {
                line: n + 1,
                code: raw[n].trim().to_owned(),
                atomic: code[n].contains("Atomic") || code[opened].contains("Atomic"),
            });
        }
    }
    if depth != 0 {
        return Err(format!("{depth} unclosed `{{` at the end of the file"));
    }
    Ok(hits)
}

fn frame_files(dir: &Path, base: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            frame_files(&p, base, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/"));
        }
    }
}

fn is_mmio(file: &str) -> bool {
    MMIO_FILES.iter().any(|m| if m.ends_with('/') { file.starts_with(m) } else { file == *m })
}

/// Check `src_dir` (seraph-frame's `src`) against `sites`.
pub fn check(src_dir: &Path, sites: &[Site], problems: &mut Vec<String>) -> Result<usize, String> {
    let mut files = Vec::new();
    frame_files(src_dir, src_dir, &mut files);
    files.sort();
    let mut used = vec![false; sites.len()];
    let mut count = 0;
    for s in sites.iter().filter(|s| is_mmio(s.file)) {
        problems.push(format!(
            "frame reference allowlist: {} is a device-register file; no reference may be made there ({:?})",
            s.file, s.code
        ));
    }
    for file in &files {
        let src = fs::read_to_string(src_dir.join(file)).map_err(|e| format!("{file}: {e}"))?;
        let hits = scan(&src).map_err(|e| format!("seraph-frame/src/{file}: {e}"))?;
        for h in hits {
            count += 1;
            let at = format!("crates/seraph-frame/src/{file}:{}", h.line);
            if is_mmio(file) {
                problems.push(format!(
                    "{at}: a reference in a device-register file (use volatile copies through MmioRegion): `{}`",
                    h.code
                ));
                continue;
            }
            let entry = sites.iter().enumerate().find(|(i, s)| !used[*i] && s.file == file && s.code == h.code);
            match entry {
                Some((i, s)) => {
                    used[i] = true;
                    if h.atomic && !s.view.atomic() {
                        problems.push(format!(
                            "{at}: names an Atomic type but is listed as {:?}; atomic views must be AtomicRam or AtomicFramebuffer",
                            s.view
                        ));
                    }
                }
                None => problems.push(format!(
                    "{at}: raw pointer -> reference not in the frame reference allowlist (xtask/src/frame_refs.rs); review it, then list it: `{}`",
                    h.code
                )),
            }
        }
    }
    for (s, _) in sites.iter().zip(&used).filter(|(_, u)| !**u) {
        problems
            .push(format!("frame reference allowlist: stale entry {}: `{}` (no such site any more)", s.file, s.code));
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unsafe_blocks_count() {
        let src = "\
fn a(p: *const u8) -> Option<&'static u8> {
    let x = opt.as_ref();
    // unsafe { &*p } in a comment
    let s = \"unsafe { &*p }\";
    unsafe { p.as_ref() }
}
unsafe fn b() {}
fn c(p: *const AtomicU8, n: usize) -> &'static [AtomicU8] {
    let v: &'static [AtomicU8] = unsafe {
        let q = p;
        core::slice::from_raw_parts(q, n)
    };
    let w = &*guard;
    v
}
";
        let hits = scan(src).unwrap();
        assert_eq!(
            hits,
            vec![
                Hit { line: 5, code: "unsafe { p.as_ref() }".into(), atomic: false },
                Hit { line: 11, code: "core::slice::from_raw_parts(q, n)".into(), atomic: true },
            ]
        );
    }

    #[test]
    fn braces_in_literals_and_nested_blocks() {
        let src = "\
fn f() {
    let c = '{';
    let s = \"}}}\";
    unsafe {
        if x { y(); }
        let r = &mut *p;
    }
    let after = &*q;
}
";
        let hits = scan(src).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, 6);
        assert!(scan("fn f() {\n").is_err());
    }

    #[test]
    fn unsafe_attributes_and_impls_open_no_block() {
        let src = "\
#[unsafe(no_mangle)]
unsafe impl Sync for X {
    fn f() { let a = &*b; }
}
";
        assert!(scan(src).unwrap().is_empty());
    }

    #[test]
    fn allowlist_matches_once_and_flags_stale_entries_and_mmio() {
        let dir = std::env::temp_dir().join(format!("aeth-frame-refs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("iommu")).unwrap();
        fs::write(dir.join("a.rs"), "fn f() { unsafe { &*p } }\nfn g() { unsafe { &*p } }\n").unwrap();
        fs::write(dir.join("iommu/x.rs"), "fn f() { unsafe { p.as_ref() } }\n").unwrap();
        fs::write(dir.join("b.rs"), "fn f() -> &'static [AtomicU8] { unsafe { from_raw_parts(p, n) } }\n").unwrap();
        let sites = [
            Site { file: "a.rs", code: "fn f() { unsafe { &*p } }", view: View::Ram },
            Site { file: "a.rs", code: "fn gone() {}", view: View::Ram },
            Site {
                file: "b.rs",
                code: "fn f() -> &'static [AtomicU8] { unsafe { from_raw_parts(p, n) } }",
                view: View::Ram,
            },
        ];
        let mut problems = Vec::new();
        let n = check(&dir, &sites, &mut problems).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(n, 4);
        assert_eq!(problems.len(), 4, "{problems:#?}");
        assert!(problems.iter().any(|p| p.contains("a.rs:2") && p.contains("not in the frame reference allowlist")));
        assert!(problems.iter().any(|p| p.contains("iommu/x.rs:1") && p.contains("device-register file")));
        assert!(problems.iter().any(|p| p.contains("b.rs:1") && p.contains("atomic views must be")));
        assert!(problems.iter().any(|p| p.contains("stale entry a.rs")));
    }
}
