//! `cargo xtask stack-check`: static stack bounds of the kernel image.
//!
//! The kernel is built once more, into its own target directory, with
//! `-Z emit-stack-sizes` (LLVM's `.stack_sizes` section: every function's
//! fixed frame) and `-Z build-std`, so that core, alloc and compiler_builtins
//! are sized too. The call graph comes from `llvm-objdump` (llvm-tools):
//!
//! - `call ADDR` is a call (the frame + an 8-byte return address), a `jmp` or
//!   `jcc` to another function a tail call (the caller's frame is gone);
//! - `call *slot(%rip)` / `jmp *slot(%rip)` through a slot in a read-only
//!   section (`.got` lives in `.rodata`) is resolved from the image;
//! - `jmp *table(,%reg,8)` is a jump table inside the function;
//! - any other indirect call or jump is **unbounded** and reported.
//!
//! Functions without a `.stack_sizes` entry (naked entry stubs) are sized
//! from their own pushes and `sub $N, %rsp`. Recursion (a call-graph cycle)
//! is reported as unbounded. The check fails on a single frame over
//! [`FRAME_LIMIT`] or a static #DF / NMI / #MC path over the IST stack size
//! (`seraph_frame::stack::IST_STACK_PAGES`); unbounded parts are listed.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::{KERNEL_BIN, KERNEL_TARGET, Result, cargo, host_triple, root, status};

/// No single function frame may be larger than this.
pub const FRAME_LIMIT: u64 = 16 << 10;
/// What the CPU pushes on an interrupt or exception in 64-bit mode
/// (SS, RSP, RFLAGS, CS, RIP; the error code is the stub's business).
const HW_FRAME: u64 = 40;
/// The vectors that run on their own IST stack (`seraph_frame::idt::ist_for`).
const IST_VECTORS: [(u8, &str); 3] = [(8, "#DF"), (2, "NMI"), (18, "#MC")];
/// Indirect call sites whose targets are known: (caller, number of its
/// indirect sites the hint resolves, targets). Inlining may add other sites to
/// the caller (release builds inline `irq::dispatch` into `trap::dispatch`):
/// those stay unbounded. A caller with fewer sites than the hint resolves, or
/// a name missing from the image, fails the check: review the hint again.
const HINTS: &[(&str, usize, &[&str])] = &[
    // The frame's trap-handler slot (`trap::set_handler`): the kernel registers
    // exactly one handler, its exception policy.
    ("seraph_frame::trap::dispatch", 1, &["aetherion_kernel::trap::on_trap"]),
];
/// Informational roots: (symbol, stack they run on).
const INFO_ROOTS: [(&str, &str); 2] = [("_start", "boot stack"), ("seraph_frame::smp::ap_entry", "AP idle stack")];

/// One function of the image.
#[derive(Debug, Default, Clone)]
pub struct Func {
    pub start: u64,
    pub end: u64,
    pub name: String,
    /// Fixed frame in bytes (below the return address).
    pub own: u64,
    /// `own` was estimated from pushes (no `.stack_sizes` entry).
    pub estimated: bool,
    pub edges: Vec<Edge>,
    /// Unresolved indirect call/jump sites (instruction addresses).
    pub indirect: Vec<u64>,
    /// Direct branches to addresses that are not a function start.
    pub unknown: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edge {
    Call(usize),
    Tail(usize),
}

/// The analysed bound of one function.
#[derive(Debug, Clone, Copy, Default)]
pub struct Depth {
    /// Static worst case below the function's return address.
    pub bytes: u64,
    /// The edge on the worst path.
    pub next: Option<Edge>,
    /// Something reachable is unbounded (indirect call, recursion, unknown target).
    pub unbounded: bool,
}

/// One disassembled instruction, as far as the analysis cares.
#[derive(Debug, PartialEq, Eq)]
pub enum Insn {
    Call(u64),
    Jump(u64),
    /// Indirect through a RIP-relative memory slot.
    CallSlot(u64),
    JumpSlot(u64),
    JumpTable,
    CallIndirect,
    JumpIndirect,
    /// Stack growth of a push / `sub $N, %rsp` (estimates only).
    Grow(u64),
    Other,
}

/// Classify one `llvm-objdump -d --no-show-raw-insn` instruction line
/// (`addr: \tmnemonic\toperands`); `None` for anything else.
pub fn parse_line(line: &str) -> Option<(u64, Insn)> {
    let (addr, rest) = line.split_once(':')?;
    let addr = u64::from_str_radix(addr.trim(), 16).ok()?;
    let mut words = rest.split_whitespace().peekable();
    while words
        .peek()
        .is_some_and(|w| matches!(*w, "lock" | "rep" | "repe" | "repne" | "notrack" | "bnd" | "cs" | "ds"))
    {
        words.next();
    }
    let mnemonic = words.next()?;
    let operands: Vec<&str> = words.collect();
    let op = operands.first().copied().unwrap_or("");
    let comment = operands.iter().position(|w| *w == "#").and_then(|i| operands.get(i + 1)).and_then(|w| hex(w));
    let is_call = matches!(mnemonic, "call" | "callq");
    let is_jump = mnemonic.starts_with('j');
    let insn = if is_call || is_jump {
        if let Some(target) = hex(op) {
            if is_call { Insn::Call(target) } else { Insn::Jump(target) }
        } else if op.starts_with('*') {
            if op.contains("(%rip)") {
                match comment {
                    Some(slot) if is_call => Insn::CallSlot(slot),
                    Some(slot) => Insn::JumpSlot(slot),
                    None if is_call => Insn::CallIndirect,
                    None => Insn::JumpIndirect,
                }
            } else if !is_call && op.contains("(,%") {
                Insn::JumpTable
            } else if is_call {
                Insn::CallIndirect
            } else {
                Insn::JumpIndirect
            }
        } else {
            Insn::Other
        }
    } else if matches!(mnemonic, "push" | "pushq" | "pushfq" | "pushf") {
        Insn::Grow(8)
    } else if matches!(mnemonic, "sub" | "subq") && op.ends_with(",") && operands.get(1) == Some(&"%rsp") {
        op.strip_prefix('$').and_then(|n| hex(n.trim_end_matches(','))).map_or(Insn::Other, Insn::Grow)
    } else {
        Insn::Other
    };
    Some((addr, insn))
}

fn hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s.strip_prefix("0x")?, 16).ok()
}

// --------------------------------------------------------------------------
// ELF
// --------------------------------------------------------------------------

struct Section {
    name: String,
    kind: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
}

const SHT_SYMTAB: u32 = 2;
const SHT_NOBITS: u32 = 8;
const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const STT_FUNC: u8 = 2;

const PT_LOAD: u32 = 1;

/// A loadable segment: where its file bytes are and where they go.
pub struct Load {
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
}

pub struct Elf {
    data: Vec<u8>,
    sections: Vec<Section>,
}

fn rd<const N: usize>(d: &[u8], at: u64) -> Option<[u8; N]> {
    let at = usize::try_from(at).ok()?;
    d.get(at..at.checked_add(N)?)?.try_into().ok()
}
fn u16_at(d: &[u8], at: u64) -> Option<u16> {
    rd::<2>(d, at).map(u16::from_le_bytes)
}
fn u32_at(d: &[u8], at: u64) -> Option<u32> {
    rd::<4>(d, at).map(u32::from_le_bytes)
}
fn u64_at(d: &[u8], at: u64) -> Option<u64> {
    rd::<8>(d, at).map(u64::from_le_bytes)
}

fn cstr(d: &[u8], at: u64) -> String {
    let at = usize::try_from(at).unwrap_or(usize::MAX).min(d.len());
    let end = d[at..].iter().position(|&b| b == 0).map_or(d.len(), |n| at + n);
    String::from_utf8_lossy(&d[at..end]).into_owned()
}

/// Unsigned LEB128 at `*at`, advancing it.
pub fn uleb(d: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let b = *d.get(*at)?;
        *at += 1;
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

impl Elf {
    pub fn parse(data: Vec<u8>) -> Result<Self> {
        let bad = || "kernel is not a parseable ELF64 file".to_owned();
        if data.get(..5) != Some(b"\x7fELF\x02") {
            return Err(bad());
        }
        let shoff = u64_at(&data, 0x28).ok_or_else(bad)?;
        let shentsize = u64::from(u16_at(&data, 0x3a).ok_or_else(bad)?);
        let shnum = u64::from(u16_at(&data, 0x3c).ok_or_else(bad)?);
        let shstrndx = u64::from(u16_at(&data, 0x3e).ok_or_else(bad)?);
        let mut raw = Vec::new();
        for i in 0..shnum {
            let h = shoff + i * shentsize;
            raw.push((
                u32_at(&data, h).ok_or_else(bad)?,
                Section {
                    name: String::new(),
                    kind: u32_at(&data, h + 4).ok_or_else(bad)?,
                    flags: u64_at(&data, h + 8).ok_or_else(bad)?,
                    addr: u64_at(&data, h + 16).ok_or_else(bad)?,
                    offset: u64_at(&data, h + 24).ok_or_else(bad)?,
                    size: u64_at(&data, h + 32).ok_or_else(bad)?,
                    link: u32_at(&data, h + 40).ok_or_else(bad)?,
                },
            ));
        }
        let strtab = raw.get(shstrndx as usize).map(|(_, s)| s.offset).ok_or_else(bad)?;
        let sections = raw
            .into_iter()
            .map(|(name, mut s)| {
                s.name = cstr(&data, strtab + u64::from(name));
                s
            })
            .collect();
        Ok(Self { data, sections })
    }

    fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    fn bytes(&self, s: &Section) -> &[u8] {
        let start = (s.offset as usize).min(self.data.len());
        let end = start.saturating_add(s.size as usize).min(self.data.len());
        &self.data[start..end]
    }

    /// `.stack_sizes`: function address -> fixed frame size.
    pub fn stack_sizes(&self) -> Result<HashMap<u64, u64>> {
        let s = self.section(".stack_sizes").ok_or("the image has no .stack_sizes section")?;
        let d = self.bytes(s);
        let mut out = HashMap::new();
        let mut at = 0;
        while at < d.len() {
            let addr = u64_at(d, at as u64).ok_or("truncated .stack_sizes")?;
            at += 8;
            let size = uleb(d, &mut at).ok_or("truncated .stack_sizes")?;
            out.insert(addr, size);
        }
        Ok(out)
    }

    /// Function symbols: (start, size, mangled name).
    pub fn functions(&self) -> Result<Vec<(u64, u64, String)>> {
        let sym = self.sections.iter().find(|s| s.kind == SHT_SYMTAB).ok_or("the image has no symbol table")?;
        let strtab = self.sections.get(sym.link as usize).ok_or("bad symbol string table")?.offset;
        let d = self.bytes(sym);
        let mut out = Vec::new();
        for e in d.as_chunks::<24>().0 {
            let (Some(name), Some(value), Some(size)) = (u32_at(e, 0), u64_at(e, 8), u64_at(e, 16)) else { continue };
            if e[4] & 0xf == STT_FUNC && value != 0 {
                out.push((value, size, cstr(&self.data, strtab + u64::from(name))));
            }
        }
        out.sort();
        out.dedup_by_key(|f| f.0);
        Ok(out)
    }

    /// The value of the symbol `name` (any type), if the image has one.
    pub fn symbol(&self, name: &str) -> Option<u64> {
        let sym = self.sections.iter().find(|s| s.kind == SHT_SYMTAB)?;
        let strtab = self.sections.get(sym.link as usize)?.offset;
        self.bytes(sym)
            .as_chunks::<24>()
            .0
            .iter()
            .find(|e| u32_at(&e[..], 0).is_some_and(|n| n != 0 && cstr(&self.data, strtab + u64::from(n)) == name))
            .and_then(|e| u64_at(&e[..], 8))
    }

    /// The `PT_LOAD` program headers.
    pub fn loads(&self) -> Result<Vec<Load>> {
        let bad = || "kernel program headers are malformed".to_owned();
        let phoff = u64_at(&self.data, 0x20).ok_or_else(bad)?;
        let phentsize = u64::from(u16_at(&self.data, 0x36).ok_or_else(bad)?);
        let phnum = u64::from(u16_at(&self.data, 0x38).ok_or_else(bad)?);
        let mut out = Vec::new();
        for i in 0..phnum {
            let h = phoff + i * phentsize;
            if u32_at(&self.data, h).ok_or_else(bad)? != PT_LOAD {
                continue;
            }
            out.push(Load {
                offset: u64_at(&self.data, h + 8).ok_or_else(bad)?,
                vaddr: u64_at(&self.data, h + 16).ok_or_else(bad)?,
                filesz: u64_at(&self.data, h + 32).ok_or_else(bad)?,
            });
        }
        Ok(out)
    }

    /// `len` bytes of the file at `offset`, if it has them.
    pub fn file_bytes(&self, offset: u64, len: u64) -> Option<&[u8]> {
        let start = usize::try_from(offset).ok()?;
        self.data.get(start..start.checked_add(usize::try_from(len).ok()?)?)
    }

    /// The 8-byte value at `addr` if it lies in a loaded, read-only section.
    pub fn read_only_u64(&self, addr: u64) -> Option<u64> {
        let s = self.sections.iter().find(|s| {
            s.flags & SHF_ALLOC != 0
                && s.flags & SHF_WRITE == 0
                && s.kind != SHT_NOBITS
                && addr >= s.addr
                && addr.checked_add(8).is_some_and(|e| e <= s.addr + s.size)
        })?;
        u64_at(&self.data, s.offset + (addr - s.addr))
    }
}

// --------------------------------------------------------------------------
// Graph
// --------------------------------------------------------------------------

/// Build the call graph from the symbol table, `.stack_sizes` and the
/// disassembly.
pub fn graph(elf: &Elf, disasm: &str) -> Result<Vec<Func>> {
    let sizes = elf.stack_sizes()?;
    let mut names = HashMap::new();
    for l in disasm.lines() {
        if let Some((addr, rest)) = l.split_once(" <")
            && let Some(name) = rest.strip_suffix(">:")
            && let Ok(a) = u64::from_str_radix(addr, 16)
        {
            names.entry(a).or_insert_with(|| name.to_owned());
        }
    }
    let mut funcs: Vec<Func> = elf
        .functions()?
        .into_iter()
        .map(|(start, size, mangled)| Func {
            start,
            end: start + size.max(1),
            name: clean_name(names.remove(&start).unwrap_or(mangled)),
            own: sizes.get(&start).copied().unwrap_or(0),
            estimated: !sizes.contains_key(&start),
            ..Func::default()
        })
        .collect();
    let index: HashMap<u64, usize> = funcs.iter().enumerate().map(|(i, f)| (f.start, i)).collect();
    let containing = |addr: u64, funcs: &[Func]| -> Option<usize> {
        let i = funcs.partition_point(|f| f.start <= addr).checked_sub(1)?;
        (addr < funcs[i].end).then_some(i)
    };
    let mut grow = vec![0u64; funcs.len()];
    for l in disasm.lines() {
        let Some((addr, insn)) = parse_line(l) else { continue };
        let Some(i) = containing(addr, &funcs) else { continue };
        let target = |t: u64| index.get(&t).copied();
        match insn {
            Insn::Call(t) => match target(t) {
                Some(j) => funcs[i].edges.push(Edge::Call(j)),
                None if containing(t, &funcs) == Some(i) => grow[i] += 8,
                None => funcs[i].unknown.push(t),
            },
            Insn::Jump(t) => {
                if containing(t, &funcs) != Some(i) {
                    match target(t) {
                        Some(j) => funcs[i].edges.push(Edge::Tail(j)),
                        None => funcs[i].unknown.push(t),
                    }
                }
            }
            Insn::CallSlot(slot) | Insn::JumpSlot(slot) => {
                let call = matches!(insn, Insn::CallSlot(_));
                match elf.read_only_u64(slot).and_then(target) {
                    Some(j) => funcs[i].edges.push(if call { Edge::Call(j) } else { Edge::Tail(j) }),
                    None => funcs[i].indirect.push(addr),
                }
            }
            Insn::CallIndirect | Insn::JumpIndirect => funcs[i].indirect.push(addr),
            Insn::Grow(n) => grow[i] += n,
            Insn::JumpTable | Insn::Other => {}
        }
    }
    for (f, g) in funcs.iter_mut().zip(grow) {
        if f.estimated {
            f.own = g;
        }
        f.edges.sort_by_key(|e| match e {
            Edge::Call(j) => (*j, 0),
            Edge::Tail(j) => (*j, 1),
        });
        f.edges.dedup();
    }
    Ok(funcs)
}

/// Drop LLVM's ` (.llvm.NNN)` suffix of internalised symbols.
fn clean_name(mut name: String) -> String {
    if let Some(at) = name.find(" (.llvm.") {
        name.truncate(at);
    }
    name
}

/// Turn the indirect sites named in `hints` into call edges.
pub fn apply_hints(funcs: &mut [Func], hints: &[(&str, usize, &[&str])]) -> Result {
    let find = |funcs: &[Func], name: &str| {
        funcs
            .iter()
            .position(|f| f.name == name)
            .ok_or_else(|| format!("stack-check hint: no function {name} in the image"))
    };
    for &(caller, sites, targets) in hints {
        let c = find(funcs, caller)?;
        let have = funcs[c].indirect.len();
        if have < sites {
            return Err(format!(
                "stack-check hint: {caller} has {have} indirect call sites, the hint resolves {sites}: review it (xtask/src/stack.rs)"
            ));
        }
        for t in targets {
            let j = find(funcs, t)?;
            funcs[c].edges.push(Edge::Call(j));
        }
        funcs[c].indirect.truncate(have - sites);
        funcs[c].edges.sort_by_key(|e| match e {
            Edge::Call(j) => (*j, 0),
            Edge::Tail(j) => (*j, 1),
        });
        funcs[c].edges.dedup();
    }
    Ok(())
}

/// Strongly connected components (Tarjan, iterative), in reverse
/// topological order: every component comes after all it can reach.
pub fn sccs(funcs: &[Func]) -> Vec<Vec<usize>> {
    const NONE: usize = usize::MAX;
    let n = funcs.len();
    let (mut index, mut low, mut on) = (vec![NONE; n], vec![0; n], vec![false; n]);
    let (mut stack, mut out, mut next) = (Vec::new(), Vec::new(), 0);
    let succ = |v: usize, k: usize| {
        funcs[v].edges.get(k).map(|e| match e {
            Edge::Call(j) | Edge::Tail(j) => *j,
        })
    };
    for root in 0..n {
        if index[root] != NONE {
            continue;
        }
        let mut work = vec![(root, 0usize)];
        while let Some(&mut (v, ref mut k)) = work.last_mut() {
            if *k == 0 && index[v] == NONE {
                index[v] = next;
                low[v] = next;
                next += 1;
                stack.push(v);
                on[v] = true;
            }
            if let Some(w) = succ(v, *k) {
                *k += 1;
                if index[w] == NONE {
                    work.push((w, 0));
                } else if on[w] {
                    low[v] = low[v].min(index[w]);
                }
                continue;
            }
            work.pop();
            if let Some(&(parent, _)) = work.last() {
                low[parent] = low[parent].min(low[v]);
            }
            if low[v] == index[v] {
                let mut comp = Vec::new();
                while let Some(w) = stack.pop() {
                    on[w] = false;
                    comp.push(w);
                    if w == v {
                        break;
                    }
                }
                out.push(comp);
            }
        }
    }
    out
}

/// Worst static depth of every function; edges inside a recursive component
/// are not followed (the component is marked unbounded instead).
pub fn depths(funcs: &[Func]) -> (Vec<Depth>, Vec<bool>) {
    let comps = sccs(funcs);
    let mut comp_of = vec![0; funcs.len()];
    for (c, members) in comps.iter().enumerate() {
        for &m in members {
            comp_of[m] = c;
        }
    }
    let mut recursive = vec![false; funcs.len()];
    let mut out = vec![Depth::default(); funcs.len()];
    for (c, members) in comps.iter().enumerate() {
        let cyclic = members.len() > 1
            || funcs[members[0]].edges.iter().any(|e| matches!(e, Edge::Call(j) | Edge::Tail(j) if *j == members[0]));
        for &v in members {
            let f = &funcs[v];
            recursive[v] = cyclic;
            let mut d = Depth {
                bytes: f.own,
                next: None,
                unbounded: cyclic || !f.indirect.is_empty() || !f.unknown.is_empty(),
            };
            for &e in &f.edges {
                let (j, cost) = match e {
                    Edge::Call(j) => (j, f.own + 8),
                    Edge::Tail(j) => (j, if f.estimated { f.own } else { 0 }),
                };
                if comp_of[j] == c {
                    continue;
                }
                d.unbounded |= out[j].unbounded;
                if cost + out[j].bytes > d.bytes {
                    d.bytes = cost + out[j].bytes;
                    d.next = Some(e);
                }
            }
            out[v] = d;
        }
    }
    (out, recursive)
}

/// Every function reachable from `root`.
pub fn reachable(funcs: &[Func], root: usize) -> Vec<usize> {
    let mut seen = vec![false; funcs.len()];
    let mut todo = vec![root];
    let mut out = Vec::new();
    while let Some(v) = todo.pop() {
        if std::mem::replace(&mut seen[v], true) {
            continue;
        }
        out.push(v);
        for e in &funcs[v].edges {
            let (Edge::Call(j) | Edge::Tail(j)) = *e;
            todo.push(j);
        }
    }
    out
}

// --------------------------------------------------------------------------
// The command
// --------------------------------------------------------------------------

fn kib(b: u64) -> String {
    if b >= 1024 { format!("{:.1} KiB", b as f64 / 1024.0) } else { format!("{b} B") }
}

/// Short display name: generic arguments and long paths cut.
fn short(name: &str) -> String {
    const MAX: usize = 110;
    if name.chars().count() <= MAX {
        name.to_owned()
    } else {
        format!("{}...", name.chars().take(MAX).collect::<String>())
    }
}

/// `pub const NAME: usize = N;` from a frame source file.
fn frame_const(file: &str, name: &str) -> Result<u64> {
    let path = root().join("crates/seraph-frame/src").join(file);
    let src = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let prefix = format!("pub const {name}: usize = ");
    src.lines()
        .find_map(|l| l.trim().strip_prefix(&prefix)?.strip_suffix(';')?.trim().parse().ok())
        .ok_or_else(|| format!("{}: no `{prefix}N;`", path.display()))
}

fn tool(name: &str) -> Result<PathBuf> {
    let out =
        Command::new("rustc").args(["--print", "sysroot"]).current_dir(root()).output().map_err(|e| e.to_string())?;
    let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let p = sysroot.join("lib/rustlib").join(host_triple()?).join("bin").join(name);
    if p.exists() { Ok(p) } else { Err(format!("{} not found: `rustup component add llvm-tools`", p.display())) }
}

fn build(release: bool) -> Result<PathBuf> {
    let dir = root().join("target").join("stack-check");
    let mut cmd = cargo();
    cmd.current_dir(root())
        // Appended to the target's rustflags in .cargo/config.toml.
        .args(["--config", &format!("target.{KERNEL_TARGET}.rustflags=[\"-Z\", \"emit-stack-sizes\"]")])
        .args(["build", "--package", KERNEL_BIN, "--target", KERNEL_TARGET, "--target-dir"])
        .arg(&dir)
        .args(["-Z", "build-std=core,alloc,compiler_builtins", "-Z", "build-std-features=compiler-builtins-mem"]);
    if release {
        cmd.arg("--release");
    }
    status(&mut cmd)?;
    Ok(dir.join(KERNEL_TARGET).join(if release { "release" } else { "debug" }).join(KERNEL_BIN))
}

/// Print the worst path from `root` (`base` bytes already on the stack).
fn print_path(funcs: &[Func], depth: &[Depth], root: usize, base: u64) {
    let mut v = root;
    let mut at = base;
    let mut cost = 0;
    for _ in 0..64 {
        at += cost;
        let f = &funcs[v];
        let est = if f.estimated { ", estimated" } else { "" };
        println!("      {:>9}  {:>6}{est}  {}", kib(at + f.own), f.own, short(&f.name));
        match depth[v].next {
            Some(Edge::Call(j)) => {
                cost = f.own + 8;
                v = j;
            }
            Some(Edge::Tail(j)) => {
                cost = if f.estimated { f.own } else { 0 };
                v = j;
            }
            None => return,
        }
    }
}

/// What makes the bound from `root` incomplete.
fn print_unbounded(funcs: &[Func], recursive: &[bool], root: usize) {
    let reach = reachable(funcs, root);
    let mut indirect: Vec<(usize, usize)> =
        reach.iter().filter(|&&v| !funcs[v].indirect.is_empty()).map(|&v| (funcs[v].indirect.len(), v)).collect();
    indirect.sort_by(|a, b| b.cmp(a));
    let sites: usize = indirect.iter().map(|p| p.0).sum();
    if sites == 0 {
        println!("    no unresolved indirect calls");
    } else {
        println!("    unbounded: {sites} indirect call/jump sites in {} functions, e.g.", indirect.len());
        for (n, v) in indirect.iter().take(8) {
            println!("      {n:>4}  {}", short(&funcs[*v].name));
        }
    }
    let rec: Vec<usize> = reach.iter().copied().filter(|&v| recursive[v]).collect();
    if !rec.is_empty() {
        println!("    unbounded: {} functions in recursive cycles, e.g.", rec.len());
        for v in rec.iter().take(6) {
            println!("            {}", short(&funcs[*v].name));
        }
    }
    let unknown: usize = reach.iter().map(|&v| funcs[v].unknown.len()).sum();
    if unknown > 0 {
        println!("    unbounded: {unknown} branches to addresses that start no function");
    }
}

pub fn stack_check(release: bool) -> Result {
    let ist_limit = frame_const("stack.rs", "IST_STACK_PAGES")? * 4096;
    let elf_path = build(release)?;
    let data = fs::read(&elf_path).map_err(|e| format!("{}: {e}", elf_path.display()))?;
    let elf = Elf::parse(data)?;
    let objdump = tool("llvm-objdump")?;
    let out = Command::new(&objdump)
        .args(["-d", "--no-show-raw-insn", "-C", "--section=.text"])
        .arg(&elf_path)
        .output()
        .map_err(|e| format!("{}: {e}", objdump.display()))?;
    if !out.status.success() {
        return Err(format!("llvm-objdump failed: {}", String::from_utf8_lossy(&out.stderr)));
    }
    let disasm = String::from_utf8_lossy(&out.stdout);
    let mut funcs = graph(&elf, &disasm)?;
    apply_hints(&mut funcs, HINTS)?;
    let (depth, recursive) = depths(&funcs);
    let estimated = funcs.iter().filter(|f| f.estimated).count();
    let profile = if release { "release" } else { "debug" };
    println!(
        "xtask: stack-check ({profile}): {} functions, {} sized by LLVM, {estimated} from their own pushes (naked / asm)",
        funcs.len(),
        funcs.len() - estimated
    );
    let mut problems = Vec::new();

    let mut by_frame: Vec<usize> = (0..funcs.len()).collect();
    by_frame.sort_by_key(|&v| std::cmp::Reverse(funcs[v].own));
    println!("  largest frames (limit {}):", kib(FRAME_LIMIT));
    for &v in by_frame.iter().take(8) {
        println!("    {:>9}  {}", kib(funcs[v].own), short(&funcs[v].name));
    }
    for &v in by_frame.iter().take_while(|&&v| funcs[v].own > FRAME_LIMIT) {
        problems.push(format!("{} has a {} frame (limit {})", funcs[v].name, kib(funcs[v].own), kib(FRAME_LIMIT)));
    }

    let by_name: BTreeMap<&str, usize> = funcs.iter().enumerate().map(|(i, f)| (f.name.as_str(), i)).collect();
    for (vector, label) in IST_VECTORS {
        let stub = [
            format!("seraph_frame::idt::stub_no_error::<{vector}>"),
            format!("seraph_frame::idt::stub_with_error::<{vector}>"),
        ]
        .into_iter()
        .find_map(|n| by_name.get(n.as_str()).copied())
        .ok_or_else(|| format!("no entry stub for vector {vector} ({label}) in the image"))?;
        let total = HW_FRAME + depth[stub].bytes;
        let verdict = if total > ist_limit { "OVER" } else { "ok" };
        println!(
            "  {label} (vector {vector}, IST stack {}): static bound {} {verdict}{}",
            kib(ist_limit),
            kib(total),
            if depth[stub].unbounded { " + unbounded parts" } else { "" }
        );
        println!("      {:>9}  {:>6}  CPU exception frame", kib(HW_FRAME), HW_FRAME);
        print_path(&funcs, &depth, stub, HW_FRAME);
        print_unbounded(&funcs, &recursive, stub);
        if total > ist_limit {
            problems.push(format!("{label} path needs {} of its {} IST stack", kib(total), kib(ist_limit)));
        }
    }
    for (name, stack) in INFO_ROOTS {
        if let Some(&v) = by_name.get(name) {
            println!(
                "  {name} ({stack}, info): static bound {}{}",
                kib(depth[v].bytes),
                if depth[v].unbounded { " + unbounded parts" } else { "" }
            );
        }
    }
    if problems.is_empty() {
        println!("xtask: stack-check ok");
        Ok(())
    } else {
        Err(format!("stack-check failed:\n  {}", problems.join("\n  ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(name: &str, own: u64, edges: Vec<Edge>) -> Func {
        Func { name: name.into(), own, edges, ..Func::default() }
    }

    #[test]
    fn instruction_lines() {
        let p = |l: &str| parse_line(l).map(|x| x.1);
        assert_eq!(p("ffffffff80001036:      \tcallq\t0xffffffff8019c130 <foo>"), Some(Insn::Call(0xffffffff8019c130)));
        assert_eq!(
            p("ffffffff80001040:      \tje\t0xffffffff800010b0 <foo+0xb0>"),
            Some(Insn::Jump(0xffffffff800010b0))
        );
        assert_eq!(
            p("ffffffff8000152c:      \tcallq\t*0x432ac6(%rip) # 0xffffffff80433ff8 <anon.1+0xd8>"),
            Some(Insn::CallSlot(0xffffffff80433ff8))
        );
        assert_eq!(
            p("ffffffff8000152c:      \tjmpq\t*0x10(%rip)  # 0xffffffff80433ff8 <x>"),
            Some(Insn::JumpSlot(0xffffffff80433ff8))
        );
        assert_eq!(p("ffffffff80001000:      \tjmpq\t*-0x7fc68ff8(,%rax,8)"), Some(Insn::JumpTable));
        assert_eq!(p("ffffffff80001000:      \tnotrack jmpq\t*-0x7fc68ff8(,%rax,8)"), Some(Insn::JumpTable));
        assert_eq!(p("ffffffff80001000:      \tcallq\t*-0x60(%rbp)"), Some(Insn::CallIndirect));
        assert_eq!(p("ffffffff80001000:      \tcallq\t*%rax"), Some(Insn::CallIndirect));
        assert_eq!(p("ffffffff80001000:      \tjmpq\t*(%rdi)"), Some(Insn::JumpIndirect));
        assert_eq!(p("ffffffff80001000:      \tpushq\t%rbp"), Some(Insn::Grow(8)));
        assert_eq!(p("ffffffff80001000:      \tpushq\t$0x2"), Some(Insn::Grow(8)));
        assert_eq!(p("ffffffff80001000:      \tsubq\t$0x58, %rsp"), Some(Insn::Grow(0x58)));
        assert_eq!(p("ffffffff80001000:      \tsubq\t$0x58, %rax"), Some(Insn::Other));
        assert_eq!(p("ffffffff80001000 <foo>:"), None);
        assert_eq!(p(""), None);
    }

    #[test]
    fn leb128() {
        let d = [0xe5, 0x8e, 0x26, 0x7f];
        let mut at = 0;
        assert_eq!(uleb(&d, &mut at), Some(624485));
        assert_eq!(uleb(&d, &mut at), Some(127));
        assert_eq!(uleb(&d, &mut at), None);
    }

    #[test]
    fn calls_add_frames_and_return_addresses_tail_calls_do_not() {
        // a calls b (a: 32), b tail-calls c (b: 64), c: 100.
        let funcs = vec![f("a", 32, vec![Edge::Call(1)]), f("b", 64, vec![Edge::Tail(2)]), f("c", 100, vec![])];
        let (d, rec) = depths(&funcs);
        assert_eq!(d[2].bytes, 100);
        assert_eq!(d[1].bytes, 100);
        assert_eq!(d[0].bytes, 32 + 8 + 100);
        assert_eq!(d[0].next, Some(Edge::Call(1)));
        assert!(!d[0].unbounded && !rec.iter().any(|&r| r));
    }

    #[test]
    fn estimated_stubs_keep_their_pushes_across_a_tail_jump() {
        let mut stub = f("stub", 16, vec![Edge::Tail(1)]);
        stub.estimated = true;
        let funcs = vec![stub, f("common", 128, vec![])];
        assert_eq!(depths(&funcs).0[0].bytes, 16 + 128);
    }

    #[test]
    fn recursion_and_indirect_calls_are_unbounded() {
        // a -> b <-> c (a cycle), d -> e, e has an indirect call.
        let mut e = f("e", 8, vec![]);
        e.indirect.push(0x1000);
        let funcs = vec![
            f("a", 8, vec![Edge::Call(1)]),
            f("b", 8, vec![Edge::Call(2)]),
            f("c", 8, vec![Edge::Call(1)]),
            f("d", 8, vec![Edge::Call(4)]),
            e,
            f("self", 8, vec![Edge::Call(5)]),
        ];
        let (d, rec) = depths(&funcs);
        assert!(d[0].unbounded && rec[1] && rec[2] && !rec[0]);
        assert!(d[3].unbounded && !rec[3]);
        assert!(d[5].unbounded && rec[5]);
        assert_eq!(d[3].bytes, 8 + 8 + 8);
        let mut r = reachable(&funcs, 0);
        r.sort();
        assert_eq!(r, vec![0, 1, 2]);
    }

    #[test]
    fn hints_resolve_indirect_sites_and_go_stale_loudly() {
        let mut d = f("dispatch", 16, vec![]);
        d.indirect.push(0x10);
        let mut funcs = vec![d, f("handler (.llvm.123)", 64, vec![])];
        funcs[1].name = clean_name(funcs[1].name.clone());
        let mut stale = funcs.clone();
        apply_hints(&mut funcs, &[("dispatch", 1, &["handler"])]).unwrap();
        let (depth, _) = depths(&funcs);
        assert_eq!(depth[0].bytes, 16 + 8 + 64);
        assert!(!depth[0].unbounded);
        assert!(apply_hints(&mut stale.clone(), &[("dispatch", 2, &["handler"])]).is_err());
        let mut more = stale.clone();
        more[0].indirect.push(0x20);
        apply_hints(&mut more, &[("dispatch", 1, &["handler"])]).unwrap();
        assert_eq!(more[0].indirect.len(), 1);
        assert!(depths(&more).0[0].unbounded);
        assert!(apply_hints(&mut stale, &[("dispatch", 1, &["gone"])]).is_err());
    }

    #[test]
    fn sccs_come_in_reverse_topological_order() {
        let funcs = vec![f("a", 0, vec![Edge::Call(1)]), f("b", 0, vec![Edge::Call(2)]), f("c", 0, vec![])];
        assert_eq!(sccs(&funcs), vec![vec![2], vec![1], vec![0]]);
    }
}
