//! Parsing and validating a module binary.
//!
//! [`Module::parse`] reads every section in order, checks every index and
//! limit, resolves imports against the host table ([`crate::host`]) and
//! validates + compiles every function body ([`crate::validate`]). A
//! `Module` therefore only exists for code that is safe to run: the
//! interpreter relies on validation for operand types and stack depths, and
//! bounds-checks everything that depends on run-time values.

use alloc::string::String;
use alloc::vec::Vec;

use cherub_crypto::blake3;

use crate::exec::Op;
use crate::host::{Class, HostFn};
use crate::reader::{Reader, malformed};
use crate::{FuncType, Limits, LoadError, ValType};

/// An imported host function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    /// Field name in module `aetherion`.
    pub name: String,
    /// The host function it resolved to.
    pub host: HostFn,
    /// Its signature.
    pub ty: FuncType,
}

/// A branch target: jump to `to`, keeping the top `keep` values and
/// discarding the `drop` values below them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    /// Op index.
    pub to: u32,
    /// Values discarded beneath the kept ones.
    pub drop: u32,
    /// Values carried (the label's arity).
    pub keep: u32,
}

/// A validated, compiled function.
#[derive(Clone, Debug)]
pub struct Func {
    /// Type index.
    pub ty: u32,
    /// Parameter count.
    pub params: u32,
    /// Declared locals after the parameters (zero-initialised).
    pub locals: u32,
    /// Result count.
    pub results: u32,
    /// Compiled body.
    pub code: Vec<Op>,
    /// `br_table` targets (the default last).
    pub tables: Vec<Vec<Target>>,
    /// Highest operand-stack depth (validated).
    pub max_height: u32,
}

/// The module's memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryType {
    /// Initial pages.
    pub min: u32,
    /// Maximum pages (the declared maximum, capped by policy).
    pub max: u32,
}

/// A global.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Global {
    /// Type.
    pub ty: ValType,
    /// `global.set` allowed.
    pub mutable: bool,
    /// Initial value (an `i32` zero-extended).
    pub init: u64,
}

/// What an export names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportKind {
    /// A function index.
    Func(u32),
    /// The memory.
    Memory,
    /// A global index.
    Global(u32),
}

/// A validated module.
#[derive(Clone, Debug)]
pub struct Module {
    pub(crate) types: Vec<FuncType>,
    pub(crate) imports: Vec<Import>,
    pub(crate) funcs: Vec<Func>,
    pub(crate) memory: Option<MemoryType>,
    pub(crate) globals: Vec<Global>,
    pub(crate) exports: Vec<(String, ExportKind)>,
    pub(crate) start: Option<u32>,
    pub(crate) data: Vec<(u32, Vec<u8>)>,
    digest: [u8; 32],
    size: usize,
}

mod section {
    pub const CUSTOM: u8 = 0;
    pub const TYPE: u8 = 1;
    pub const IMPORT: u8 = 2;
    pub const FUNCTION: u8 = 3;
    pub const TABLE: u8 = 4;
    pub const MEMORY: u8 = 5;
    pub const GLOBAL: u8 = 6;
    pub const EXPORT: u8 = 7;
    pub const START: u8 = 8;
    pub const ELEMENT: u8 = 9;
    pub const CODE: u8 = 10;
    pub const DATA: u8 = 11;
    pub const DATA_COUNT: u8 = 12;

    /// Position in the required order (custom sections excepted).
    pub fn rank(id: u8) -> Option<u8> {
        Some(match id {
            TYPE => 1,
            IMPORT => 2,
            FUNCTION => 3,
            TABLE => 4,
            MEMORY => 5,
            GLOBAL => 6,
            EXPORT => 7,
            START => 8,
            ELEMENT => 9,
            DATA_COUNT => 10,
            CODE => 11,
            DATA => 12,
            _ => return None,
        })
    }
}

/// A constant expression: `i32.const` / `i64.const` then `end`.
fn const_expr(r: &mut Reader<'_>, ty: ValType) -> Result<u64, LoadError> {
    let at = r.at();
    let v = match (r.byte()?, ty) {
        (0x41, ValType::I32) => u64::from(r.i32()? as u32),
        (0x42, ValType::I64) => r.i64()? as u64,
        (0x23, _) => return Err(LoadError::Unsupported { at, what: "imported globals" }),
        (0x41 | 0x42, _) => return Err(LoadError::Invalid { func: u32::MAX, at, why: crate::Invalid::TypeMismatch }),
        _ => return Err(LoadError::Unsupported { at, what: "non-constant initializer" }),
    };
    if r.byte()? != 0x0b {
        return Err(LoadError::Unsupported { at, what: "non-constant initializer" });
    }
    Ok(v)
}

impl Module {
    /// Parse, validate and compile `bytes` under `limits`.
    pub fn parse(bytes: &[u8], limits: &Limits) -> Result<Module, LoadError> {
        if bytes.len() > limits.module_bytes {
            return Err(LoadError::Limit("module size"));
        }
        let mut r = Reader::new(bytes, 0);
        if r.bytes(4).map_err(|_| malformed(0, "no magic"))? != b"\0asm" {
            return Err(malformed(0, "bad magic"));
        }
        if r.bytes(4).map_err(|_| malformed(4, "no version"))? != [1, 0, 0, 0] {
            return Err(malformed(4, "unknown version"));
        }
        let mut m = Module {
            types: Vec::new(),
            imports: Vec::new(),
            funcs: Vec::new(),
            memory: None,
            globals: Vec::new(),
            exports: Vec::new(),
            start: None,
            data: Vec::new(),
            digest: *blake3::hash(bytes).as_bytes(),
            size: bytes.len(),
        };
        // Function section: type index of every defined function, until the
        // code section supplies the bodies.
        let mut declared: Vec<u32> = Vec::new();
        let mut code_seen = false;
        let mut data_count: Option<u32> = None;
        let mut last_rank = 0u8;
        while !r.is_empty() {
            let id_at = r.at();
            let id = r.byte()?;
            let size = r.u32()? as usize;
            let mut s = r.sub(size).map_err(|_| malformed(id_at, "section runs past the end"))?;
            if id == section::CUSTOM {
                s.name()?; // the rest is ignored
                continue;
            }
            let rank = section::rank(id).ok_or(malformed(id_at, "unknown section"))?;
            if rank <= last_rank {
                return Err(malformed(id_at, "section out of order or repeated"));
            }
            last_rank = rank;
            match id {
                section::TYPE => m.read_types(&mut s, limits)?,
                section::IMPORT => m.read_imports(&mut s, limits)?,
                section::FUNCTION => {
                    let n = s.len(limits.funcs, "functions")?;
                    for _ in 0..n {
                        let at = s.at();
                        let t = s.u32()?;
                        if t as usize >= m.types.len() {
                            return Err(LoadError::Invalid { func: u32::MAX, at, why: crate::Invalid::BadType });
                        }
                        declared.push(t);
                    }
                    if m.imports.len() + declared.len() > limits.funcs {
                        return Err(LoadError::Limit("functions"));
                    }
                }
                section::TABLE => {
                    if s.u32()? != 0 {
                        return Err(LoadError::Unsupported { at: id_at, what: "tables" });
                    }
                }
                section::MEMORY => m.read_memory(&mut s, limits)?,
                section::GLOBAL => m.read_globals(&mut s, limits)?,
                section::EXPORT => m.read_exports(&mut s, limits, declared.len())?,
                section::START => {
                    let at = s.at();
                    let f = s.u32()?;
                    let ok = m.func_type_of(f, &declared).is_some_and(|t| t.params.is_empty() && t.results.is_empty());
                    if !ok {
                        return Err(LoadError::Invalid { func: f, at, why: crate::Invalid::BadFunction });
                    }
                    m.start = Some(f);
                }
                section::ELEMENT => {
                    if s.u32()? != 0 {
                        return Err(LoadError::Unsupported { at: id_at, what: "element segments" });
                    }
                }
                section::DATA_COUNT => data_count = Some(s.u32()?),
                section::CODE => {
                    code_seen = true;
                    m.read_code(&mut s, limits, &declared)?;
                }
                section::DATA => m.read_data(&mut s, limits, data_count)?,
                _ => unreachable!("ranked above"),
            }
            if !s.is_empty() {
                return Err(malformed(s.at(), "section has trailing bytes"));
            }
        }
        if !code_seen && !declared.is_empty() {
            return Err(malformed(bytes.len(), "functions without a code section"));
        }
        if let Some(n) = data_count
            && n as usize != m.data.len()
        {
            return Err(malformed(bytes.len(), "data count differs from the data section"));
        }
        Ok(m)
    }

    /// Type of function `f` while the code section is being read.
    pub(crate) fn func_type_of<'a>(&'a self, f: u32, declared: &[u32]) -> Option<&'a FuncType> {
        let f = f as usize;
        let ty = if f < self.imports.len() {
            return Some(&self.imports[f].ty);
        } else {
            *declared.get(f - self.imports.len())?
        };
        self.types.get(ty as usize)
    }

    fn read_types(&mut self, s: &mut Reader<'_>, limits: &Limits) -> Result<(), LoadError> {
        let n = s.len(limits.types, "types")?;
        for _ in 0..n {
            let at = s.at();
            if s.byte()? != 0x60 {
                return Err(malformed(at, "type is not a function type"));
            }
            let np = s.len(limits.locals, "parameters")?;
            let params = (0..np).map(|_| s.valtype()).collect::<Result<Vec<_>, _>>()?;
            let nr = s.len(16, "results")?;
            let results = (0..nr).map(|_| s.valtype()).collect::<Result<Vec<_>, _>>()?;
            self.types.push(FuncType { params, results });
        }
        Ok(())
    }

    fn read_imports(&mut self, s: &mut Reader<'_>, limits: &Limits) -> Result<(), LoadError> {
        let n = s.len(limits.funcs, "imports")?;
        for _ in 0..n {
            let module = s.name()?;
            let name = s.name()?;
            let at = s.at();
            match s.byte()? {
                0x00 => {}
                0x01 => return Err(LoadError::Unsupported { at, what: "imported tables" }),
                0x02 => return Err(LoadError::Unsupported { at, what: "imported memories" }),
                0x03 => return Err(LoadError::Unsupported { at, what: "imported globals" }),
                _ => return Err(malformed(at, "bad import kind")),
            }
            let t = s.u32()?;
            let ty = self.types.get(t as usize).ok_or(LoadError::Invalid {
                func: self.imports.len() as u32,
                at,
                why: crate::Invalid::BadType,
            })?;
            let host = match HostFn::by_name(&name) {
                Some(h) if module == "aetherion" && h.signature_matches(ty) => h,
                _ => return Err(LoadError::UnknownImport),
            };
            let ty = ty.clone();
            self.imports.push(Import { name, host, ty });
        }
        Ok(())
    }

    fn read_memory(&mut self, s: &mut Reader<'_>, limits: &Limits) -> Result<(), LoadError> {
        let n = s.u32()?;
        if n > 1 {
            return Err(LoadError::Unsupported { at: s.at(), what: "multiple memories" });
        }
        if n == 1 {
            let at = s.at();
            let (min, max) = match s.byte()? {
                0x00 => (s.u32()?, None),
                0x01 => (s.u32()?, Some(s.u32()?)),
                0x02 | 0x03 => return Err(LoadError::Unsupported { at, what: "shared memory" }),
                0x04..=0x07 => return Err(LoadError::Unsupported { at, what: "64-bit memory" }),
                _ => return Err(malformed(at, "bad memory limits")),
            };
            if max.is_some_and(|m| m < min) {
                return Err(malformed(at, "memory maximum below minimum"));
            }
            if min > limits.memory_pages {
                return Err(LoadError::Limit("memory pages"));
            }
            let max = max.unwrap_or(limits.memory_pages).min(limits.memory_pages);
            self.memory = Some(MemoryType { min, max });
        }
        Ok(())
    }

    fn read_globals(&mut self, s: &mut Reader<'_>, limits: &Limits) -> Result<(), LoadError> {
        let n = s.len(limits.globals, "globals")?;
        for _ in 0..n {
            let ty = s.valtype()?;
            let at = s.at();
            let mutable = match s.byte()? {
                0 => false,
                1 => true,
                _ => return Err(malformed(at, "bad global mutability")),
            };
            let init = const_expr(s, ty)?;
            self.globals.push(Global { ty, mutable, init });
        }
        Ok(())
    }

    fn read_exports(&mut self, s: &mut Reader<'_>, limits: &Limits, defined: usize) -> Result<(), LoadError> {
        let n = s.len(limits.exports, "exports")?;
        for _ in 0..n {
            let name = s.name()?;
            let at = s.at();
            let kind = s.byte()?;
            let idx = s.u32()?;
            let bad = |why| LoadError::Invalid { func: idx, at, why };
            let e = match kind {
                0x00 if (idx as usize) < self.imports.len() + defined => ExportKind::Func(idx),
                0x00 => return Err(bad(crate::Invalid::BadFunction)),
                0x01 => return Err(LoadError::Unsupported { at, what: "tables" }),
                0x02 if idx == 0 && self.memory.is_some() => ExportKind::Memory,
                0x02 => return Err(bad(crate::Invalid::NoMemory)),
                0x03 if (idx as usize) < self.globals.len() => ExportKind::Global(idx),
                0x03 => return Err(bad(crate::Invalid::BadGlobal)),
                _ => return Err(malformed(at, "bad export kind")),
            };
            if self.exports.iter().any(|(n, _)| *n == name) {
                return Err(malformed(at, "duplicate export name"));
            }
            self.exports.push((name, e));
        }
        Ok(())
    }

    fn read_code(&mut self, s: &mut Reader<'_>, limits: &Limits, declared: &[u32]) -> Result<(), LoadError> {
        let at = s.at();
        let n = s.u32()? as usize;
        if n != declared.len() {
            return Err(malformed(at, "function and code sections differ in length"));
        }
        for (i, &ty) in declared.iter().enumerate() {
            let size_at = s.at();
            let size = s.u32()? as usize;
            if size > limits.body_bytes {
                return Err(LoadError::Limit("function body size"));
            }
            let mut body = s.sub(size).map_err(|_| malformed(size_at, "body runs past its section"))?;
            let index = (self.imports.len() + i) as u32;
            let f = crate::validate::function(self, declared, index, ty, &mut body, limits)?;
            self.funcs.push(f);
        }
        Ok(())
    }

    fn read_data(&mut self, s: &mut Reader<'_>, limits: &Limits, count: Option<u32>) -> Result<(), LoadError> {
        let n = s.len(usize::MAX, "data segments")?;
        if count.is_some_and(|c| c as usize != n) {
            return Err(malformed(s.at(), "data count differs from the data section"));
        }
        let mut total = 0usize;
        for _ in 0..n {
            let at = s.at();
            match s.u32()? {
                0 => {}
                2 => {
                    if s.u32()? != 0 {
                        return Err(LoadError::Invalid { func: u32::MAX, at, why: crate::Invalid::NoMemory });
                    }
                }
                1 => return Err(LoadError::Unsupported { at, what: "passive data segments" }),
                _ => return Err(malformed(at, "bad data segment kind")),
            }
            if self.memory.is_none() {
                return Err(LoadError::Invalid { func: u32::MAX, at, why: crate::Invalid::NoMemory });
            }
            let offset = const_expr(s, ValType::I32)? as u32;
            let len = s.u32()? as usize;
            total = total.saturating_add(len);
            if total > limits.data_bytes {
                return Err(LoadError::Limit("data bytes"));
            }
            let bytes = s.bytes(len)?.to_vec();
            self.data.push((offset, bytes));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    /// BLAKE3 of the binary.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Size of the binary in bytes.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Type of function `f` (imports first).
    pub fn func_type(&self, f: u32) -> Option<&FuncType> {
        let f = f as usize;
        if f < self.imports.len() {
            return Some(&self.imports[f].ty);
        }
        self.types.get(self.funcs.get(f - self.imports.len())?.ty as usize)
    }

    /// Index of the exported function `name`.
    pub fn export_func(&self, name: &str) -> Option<u32> {
        self.exports.iter().find_map(|(n, e)| match e {
            ExportKind::Func(i) if n == name => Some(*i),
            _ => None,
        })
    }

    /// Index of the exported global `name`.
    pub fn export_global(&self, name: &str) -> Option<u32> {
        self.exports.iter().find_map(|(n, e)| match e {
            ExportKind::Global(i) if n == name => Some(*i),
            _ => None,
        })
    }

    /// The memory, if the module has one.
    pub fn memory(&self) -> Option<MemoryType> {
        self.memory
    }

    /// Imported host functions, in index order.
    pub fn imports(&self) -> &[Import] {
        &self.imports
    }

    /// Every host-function class the module imports from.
    pub fn classes(&self) -> Class {
        self.imports.iter().fold(Class::NONE, |c, i| c | i.host.class())
    }

    /// Defined functions (imports excluded).
    pub fn functions(&self) -> usize {
        self.funcs.len()
    }

    /// Compiled ops over all functions.
    pub fn ops(&self) -> usize {
        self.funcs.iter().map(|f| f.code.len()).sum()
    }

    pub(crate) fn global(&self, i: u32) -> Option<&Global> {
        self.globals.get(i as usize)
    }

    pub(crate) fn types(&self) -> &[FuncType] {
        &self.types
    }
}
