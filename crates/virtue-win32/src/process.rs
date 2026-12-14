//! One process's Win32 state and the dispatcher.
//!
//! A process imports symbols ([`Win32Process::import`]: the loader's
//! `GetProcAddress`), getting a slot per `(dll, symbol)`, and calls slots
//! ([`Win32Process::call`]) with up to [`MAX_ARGS`] integer arguments
//! (pointers are caller addresses, copied in and out through [`Env`]).
//!
//! Rules the dispatcher keeps:
//!
//! * **Nothing changes before the last slow step.** Every native decodes
//!   and checks its arguments, then does its host work (which may ask for
//!   a job: [`Fail::Defer`], or sleep: [`Fail::Block`], after which the
//!   call is dispatched again from the start), and only then changes
//!   handles or allocations. A failed write of an out-parameter after a
//!   change undoes the change where Windows would not leak it (new handles
//!   are closed again).
//! * **W^X is absolute.** `PAGE_EXECUTE_READWRITE` / `EXECUTE_WRITECOPY`
//!   are refused with `STATUS_DYNAMIC_CODE_BLOCKED` (what Windows'
//!   arbitrary-code guard answers), at allocation and at every protection
//!   change; the host refuses W+X again. Flipping between RW and RX is
//!   allowed (one at a time).
//! * **Handles are capabilities** ([`crate::handles`]): every operation
//!   re-checks the handle's capability with the rights it needs.
//! * **Value-only calls** (`values_only`) never write caller memory: a
//!   native that would is refused (`STATUS_INVALID_PARAMETER`) and shims
//!   never touch process memory at all.
//! * A slot nothing implements returns [`Outcome::Missing`]: a structured
//!   trap the host turns into a Virtue soft-start incident (or
//!   `STATUS_ENTRYPOINT_NOT_FOUND`), never a crash.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use cherub_cap::Rights;
use ophanim_agent::ntsync::{NtError, ObjId, SyncObject, WaitStart, Woken};

use crate::env::{Env, Fail, OpenRequest, Prot, Service};
use crate::handles::{Entry, HandleTable, Kind};
use crate::nt::{self, disposition, info, mem, page, status};
use crate::registry::{Binding, Func, MissingSymbol, Returns, ShimRef, Win32Registry, signature};

/// Most arguments one call passes.
pub const MAX_ARGS: usize = 16;
/// Most arguments a shim takes.
pub const MAX_SHIM_ARGS: usize = 6;
/// Most imports one process may hold.
pub const MAX_IMPORTS: usize = 4096;
/// Largest single file transfer.
pub const MAX_IO: usize = 16 << 20;
/// Most handles one wait names (`MAXIMUM_WAIT_OBJECTS`).
pub const MAX_WAIT: usize = 64;
/// Page size.
pub const PAGE: u64 = 4096;

/// What a call produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The value for the caller's `rax` (an `NTSTATUS`, a `BOOL`, or a
    /// shim's result).
    Return(u64),
    /// Nothing implements the slot's symbol.
    Missing {
        /// The import slot.
        slot: u32,
        /// What is missing.
        symbol: MissingSymbol,
    },
}

/// One import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    /// The symbol (canonical) and the importer's signature hint.
    pub symbol: MissingSymbol,
    /// Soft-start gave up on it for this process.
    pub unavailable: bool,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Native calls.
    pub natives: u64,
    /// Shim calls.
    pub shims: u64,
    /// Calls of missing symbols.
    pub missing: u64,
    /// Handle operations refused by a capability.
    pub denied: u64,
    /// Writable + executable requests refused.
    pub wx_refused: u64,
}

/// A process's Win32 state.
#[derive(Debug, Default)]
pub struct Win32Process {
    imports: Vec<Import>,
    /// Handles.
    pub handles: HandleTable,
    /// Regions from `NtAllocateVirtualMemory` (base -> length).
    allocations: BTreeMap<u64, u64>,
    /// Shims bound for this process only (under Virtue verification).
    bindings: BTreeMap<(String, String), ShimRef>,
    stats: Stats,
}

fn rd_u64<E: Env>(env: &mut E, addr: u64) -> Result<u64, Fail> {
    let mut b = [0u8; 8];
    env.read(addr, &mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn wr_u64<E: Env>(env: &mut E, addr: u64, v: u64) -> Result<(), Fail> {
    env.write(addr, &v.to_le_bytes())
}

fn wr_u32<E: Env>(env: &mut E, addr: u64, v: u32) -> Result<(), Fail> {
    env.write(addr, &v.to_le_bytes())
}

/// `PAGE_*` -> protection (W^X refusals included).
pub fn protection(p: u32) -> Result<Prot, u32> {
    if p & page::MODIFIERS != 0 {
        return Err(status::NOT_SUPPORTED);
    }
    Ok(Prot(match p {
        page::NOACCESS => 0,
        page::READONLY => Prot::READ,
        page::READWRITE | page::WRITECOPY => Prot::READ | Prot::WRITE,
        page::EXECUTE | page::EXECUTE_READ => Prot::READ | Prot::EXEC,
        page::EXECUTE_READWRITE | page::EXECUTE_WRITECOPY => return Err(status::DYNAMIC_CODE_BLOCKED),
        _ => return Err(status::INVALID_PAGE_PROTECTION),
    }))
}

/// Protection -> `PAGE_*`.
pub fn page_of(p: Prot) -> u32 {
    let (r, w, x) = (p.0 & Prot::READ != 0, p.0 & Prot::WRITE != 0, p.0 & Prot::EXEC != 0);
    match (r || w || x, w, x) {
        (false, _, _) => page::NOACCESS,
        (_, true, _) => page::READWRITE,
        (_, false, true) => page::EXECUTE_READ,
        _ => page::READONLY,
    }
}

fn nt_status(e: NtError) -> u32 {
    match e {
        NtError::Invalid => status::INVALID_PARAMETER,
        NtError::Overflow => status::SEMAPHORE_LIMIT_EXCEEDED,
        NtError::NotOwner => status::MUTANT_NOT_OWNED,
        NtError::NoObject => status::INVALID_HANDLE,
    }
}

fn woken_status(w: Woken) -> u32 {
    if w.ownerdead { status::ABANDONED_WAIT_0 + w.index } else { status::WAIT_0 + w.index }
}

impl Win32Process {
    /// Empty state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Imports (slot order).
    pub fn imports(&self) -> &[Import] {
        &self.imports
    }

    /// Regions allocated through `NtAllocateVirtualMemory` (base, length).
    pub fn allocations(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.allocations.iter().map(|(&b, &l)| (b, l))
    }

    /// Put back imports and allocations (a restored checkpoint; handles are
    /// re-created by the host with [`HandleTable::insert_at`]).
    pub fn restore_parts(&mut self, imports: Vec<Import>, allocations: Vec<(u64, u64)>) -> Result<(), u32> {
        if imports.len() > MAX_IMPORTS {
            return Err(status::INSUFFICIENT_RESOURCES);
        }
        let mut map = BTreeMap::new();
        let mut end = 0;
        for (b, l) in allocations {
            if b % PAGE != 0 || l == 0 || l % PAGE != 0 || b < end || b.checked_add(l).is_none() {
                return Err(status::INVALID_PARAMETER);
            }
            end = b + l;
            map.insert(b, l);
        }
        self.imports = imports;
        self.allocations = map;
        Ok(())
    }

    /// `GetProcAddress`: the slot for `(dll, symbol)` (the same slot again
    /// for a repeated import). Names are validated and canonicalized.
    pub fn import(&mut self, dll: &str, symbol: &str, hint: &str) -> Result<u32, u32> {
        let m = MissingSymbol::new(dll, symbol, hint).ok_or(status::INVALID_PARAMETER)?;
        if let Some(i) = self.imports.iter().position(|i| i.symbol.dll == m.dll && i.symbol.symbol == m.symbol) {
            return Ok(i as u32);
        }
        if self.imports.len() >= MAX_IMPORTS {
            return Err(status::INSUFFICIENT_RESOURCES);
        }
        self.imports.push(Import { symbol: m, unavailable: false });
        Ok(self.imports.len() as u32 - 1)
    }

    /// The import in `slot`.
    pub fn slot(&self, slot: u32) -> Option<&Import> {
        self.imports.get(slot as usize)
    }

    /// Bind `shim` to `m` for this process only (Virtue verification).
    pub fn bind(&mut self, m: &MissingSymbol, shim: ShimRef) {
        self.bindings.insert((m.dll.clone(), m.symbol.clone()), shim);
        for i in &mut self.imports {
            if i.symbol.dll == m.dll && i.symbol.symbol == m.symbol {
                i.unavailable = false;
            }
        }
    }

    /// Drop this process's binding of shim `id`; returns whether it had one.
    pub fn unbind(&mut self, id: u64) -> bool {
        let before = self.bindings.len();
        self.bindings.retain(|_, s| s.id != id);
        before != self.bindings.len()
    }

    /// Shims bound for this process only.
    pub fn bindings(&self) -> usize {
        self.bindings.len()
    }

    /// Soft-start gave up on `m` for this process: its calls fail with
    /// `STATUS_ENTRYPOINT_NOT_FOUND` from now on.
    pub fn give_up(&mut self, m: &MissingSymbol) {
        for i in &mut self.imports {
            if i.symbol.dll == m.dll && i.symbol.symbol == m.symbol {
                i.unavailable = true;
            }
        }
    }

    /// What `slot` resolves to now: natives, then this process's shim, then
    /// a promoted one.
    pub fn resolve(&self, reg: &Win32Registry, slot: u32) -> Option<Binding> {
        let i = self.imports.get(slot as usize)?;
        let (dll, sym) = (&i.symbol.dll, &i.symbol.symbol);
        Some(match reg.resolve(dll, sym) {
            Binding::Native(f) => Binding::Native(f),
            other => match self.bindings.get(&(dll.clone(), sym.clone())) {
                Some(s) => Binding::Shim(*s),
                None if i.unavailable => Binding::Unavailable,
                None => other,
            },
        })
    }

    /// Call `slot` with `args` (missing arguments are 0). `values_only`:
    /// the caller passed no pointers it lets the kernel write through.
    pub fn call<E: Env>(
        &mut self,
        env: &mut E,
        reg: &Win32Registry,
        slot: u32,
        args: &[u64],
        values_only: bool,
    ) -> Result<Outcome, Fail> {
        if args.len() > MAX_ARGS {
            return Ok(Outcome::Return(u64::from(status::INVALID_PARAMETER)));
        }
        let mut a = [0u64; MAX_ARGS];
        a[..args.len()].copy_from_slice(args);
        let Some(binding) = self.resolve(reg, slot) else {
            return Ok(Outcome::Return(u64::from(status::INVALID_PARAMETER)));
        };
        match binding {
            Binding::Native(f) => {
                let sig = signature(f);
                if values_only && sig.writes {
                    return Ok(Outcome::Return(u64::from(status::INVALID_PARAMETER)));
                }
                let r = self.native(env, f, &a);
                if !matches!(r, Err(Fail::Defer | Fail::Block)) {
                    self.stats.natives += 1;
                }
                match r {
                    Ok(v) => Ok(Outcome::Return(v)),
                    Err(Fail::Status(s)) => Ok(Outcome::Return(match sig.returns {
                        Returns::Status => u64::from(s),
                        Returns::Bool => 0,
                    })),
                    Err(e) => Err(e),
                }
            }
            Binding::Shim(s) => {
                let n = s.args.min(MAX_SHIM_ARGS);
                let r = env.shim(s.id, &a[..n]);
                if !matches!(r, Err(Fail::Defer | Fail::Block)) {
                    self.stats.shims += 1;
                }
                match r {
                    Ok(v) => Ok(Outcome::Return(v)),
                    Err(Fail::Status(st)) => Ok(Outcome::Return(u64::from(st))),
                    Err(e) => Err(e),
                }
            }
            Binding::Missing => {
                self.stats.missing += 1;
                let symbol = self.imports[slot as usize].symbol.clone();
                Ok(Outcome::Missing { slot, symbol })
            }
            Binding::Unavailable => Ok(Outcome::Return(u64::from(status::ENTRYPOINT_NOT_FOUND))),
        }
    }

    /// Release what a removed handle held.
    pub fn release<E: Env>(env: &mut E, e: &Entry) {
        Self::release_obj(env, e.kind, e.obj);
    }

    /// Release one reference to a handle's object.
    pub fn release_obj<E: Env>(env: &mut E, kind: Kind, obj: u64) {
        match kind {
            Kind::Event | Kind::Semaphore | Kind::Mutant => {
                let (ns, _, _) = env.ntsync();
                ns.put(obj);
                env.sync_wake();
            }
            Kind::File => env.file_close(obj),
            Kind::Lane => env.lane_detach(obj),
        }
    }

    /// Close every handle (process teardown, or before a restore).
    pub fn close_all<E: Env>(&mut self, env: &mut E) {
        let agent = env.agent();
        for (_, e) in self.handles.drain() {
            let _ = env.registry(|r| r.delete(agent, e.cap));
            Self::release(env, &e);
        }
    }

    /// Check the process's `s` capability for `needed` (creating objects);
    /// a refusal is counted and reported like a handle refusal.
    fn authorize<E: Env>(&mut self, env: &mut E, s: Service, needed: Rights) -> Result<Rights, Fail> {
        let agent = env.agent();
        let ok = env.service_cap(s).filter(|&cap| env.registry(|r| r.lookup(agent, cap, needed)).is_ok());
        let Some(cap) = ok else {
            self.stats.denied += 1;
            env.denied(0, status::ACCESS_DENIED);
            return Err(Fail::Status(status::ACCESS_DENIED));
        };
        Ok(cap.rights())
    }

    fn denied(&mut self, s: u32) {
        if s == status::ACCESS_DENIED {
            self.stats.denied += 1;
        }
    }

    fn get<E: Env>(&mut self, env: &mut E, h: u64, kinds: &[Kind], needed: Rights) -> Result<Entry, Fail> {
        self.handles.get(env, h, kinds, needed).map_err(|s| {
            self.denied(s);
            Fail::Status(s)
        })
    }

    /// Give a new object a handle and write it to `out`; undone if the
    /// write fails.
    fn new_handle<E: Env>(&mut self, env: &mut E, kind: Kind, obj: u64, rights: Rights, out: u64) -> Result<u64, Fail> {
        let h = match self.handles.insert(env, kind, obj, rights) {
            Ok(h) => h,
            Err(s) => {
                Self::release_obj(env, kind, obj);
                return Err(Fail::Status(s));
            }
        };
        if let Err(e) = wr_u64(env, out, u64::from(h)) {
            if let Some(entry) = self.handles.remove(env, u64::from(h)) {
                Self::release(env, &entry);
            }
            return Err(e);
        }
        Ok(u64::from(status::SUCCESS))
    }

    /// Unnamed objects only: `OBJECT_ATTRIBUTES` may be absent or carry no
    /// name.
    fn unnamed<E: Env>(env: &mut E, oa: u64) -> Result<(), Fail> {
        if oa != 0 && rd_u64(env, oa + 16)? != 0 {
            return Err(Fail::Status(status::NOT_SUPPORTED));
        }
        Ok(())
    }

    fn create_sync<E: Env>(
        &mut self,
        env: &mut E,
        kind: Kind,
        state: SyncObject,
        out: u64,
        mask: u32,
        oa: u64,
    ) -> Result<u64, Fail> {
        Self::unnamed(env, oa)?;
        let parent = self.authorize(env, Service::Sync, Rights::WRITE)?;
        let rights = kind.rights_for(mask, parent);
        let (ns, _, dev) = env.ntsync();
        let obj = ns.create(dev, state).map_err(|e| Fail::Status(nt_status(e)))?;
        self.new_handle(env, kind, obj, rights, out)
    }

    fn timeout<E: Env>(env: &mut E, ptr: u64) -> Result<Option<u64>, Fail> {
        if ptr == 0 {
            return Ok(None);
        }
        let t = rd_u64(env, ptr)? as i64;
        let now = env.now_ns();
        Ok(Some(if t <= 0 {
            now.saturating_add(t.unsigned_abs().saturating_mul(100))
        } else {
            // Absolute FILETIME (100 ns since 1601) on the wall clock.
            let unix_ns = (t as u64).saturating_sub(nt::FILETIME_UNIX_EPOCH).saturating_mul(100);
            now.saturating_add(unix_ns.saturating_sub(env.realtime_ns()))
        }))
    }

    fn wait<E: Env>(&mut self, env: &mut E, handles: &[u64], all: bool, timeout: u64) -> Result<u64, Fail> {
        // A restarted wait: collect its result, or keep sleeping.
        if let Some((id, deadline)) = env.sync_pending() {
            let (ns, _, _) = env.ntsync();
            if ns.poll(id).is_some() {
                let w = ns.finish(id).expect("satisfied");
                return Ok(u64::from(woken_status(w)));
            }
            if deadline.is_some_and(|d| env.now_ns() >= d) {
                env.ntsync().0.finish(id);
                return Ok(u64::from(status::TIMEOUT));
            }
            return Err(env.sync_block(id, deadline));
        }
        let mut objs: Vec<ObjId> = Vec::with_capacity(handles.len());
        for &h in handles {
            objs.push(self.get(env, h, &[Kind::Event, Kind::Semaphore, Kind::Mutant], Rights::READ)?.obj);
        }
        let deadline = Self::timeout(env, timeout)?;
        let owner = env.tid();
        let (ns, who, dev) = env.ntsync();
        match ns.wait(who, dev, &objs, None, owner, all).map_err(|e| Fail::Status(nt_status(e)))? {
            WaitStart::Done(w) => Ok(u64::from(woken_status(w))),
            WaitStart::Queued(id) => {
                if deadline.is_some_and(|d| env.now_ns() >= d) {
                    env.ntsync().0.finish(id);
                    return Ok(u64::from(status::TIMEOUT));
                }
                Err(env.sync_block(id, deadline))
            }
        }
    }

    /// The allocation containing `[addr, addr+len)`.
    fn allocation(&self, addr: u64, len: u64) -> Option<(u64, u64)> {
        let (&b, &l) = self.allocations.range(..=addr).next_back()?;
        (addr.checked_add(len)? <= b + l).then_some((b, l))
    }

    fn wx(&mut self, p: u32) -> Result<Prot, Fail> {
        protection(p).map_err(|s| {
            if s == status::DYNAMIC_CODE_BLOCKED {
                self.stats.wx_refused += 1;
            }
            Fail::Status(s)
        })
    }

    fn page_range(base: u64, size: u64) -> Result<(u64, u64), Fail> {
        let start = base & !(PAGE - 1);
        let end = base
            .checked_add(size)
            .and_then(|e| e.checked_add(PAGE - 1))
            .ok_or(Fail::Status(status::INVALID_PARAMETER))?
            & !(PAGE - 1);
        if end <= start {
            return Err(Fail::Status(status::INVALID_PARAMETER));
        }
        Ok((start, end - start))
    }

    fn alloc_vm<E: Env>(&mut self, env: &mut E, a: &[u64; MAX_ARGS]) -> Result<u64, Fail> {
        let (process, base_ptr, zero_bits, size_ptr, ty, prot) = (a[0], a[1], a[2], a[3], a[4] as u32, a[5] as u32);
        if process != nt::CURRENT_PROCESS {
            return Err(Fail::Status(status::INVALID_HANDLE));
        }
        if zero_bits > 21
            || ty & !(mem::COMMIT | mem::RESERVE | mem::TOP_DOWN) != 0
            || ty & (mem::COMMIT | mem::RESERVE) == 0
        {
            return Err(Fail::Status(status::INVALID_PARAMETER));
        }
        let prot = self.wx(prot)?;
        let (base, size) = (rd_u64(env, base_ptr)?, rd_u64(env, size_ptr)?);
        if size == 0 {
            return Err(Fail::Status(status::INVALID_PARAMETER));
        }
        let (start, len) = Self::page_range(base, size)?;
        if base != 0
            && let Some(_) = self.allocation(start, len)
        {
            // Committing (part of) an existing reservation.
            if ty & mem::COMMIT == 0 {
                return Err(Fail::Status(status::CONFLICTING_ADDRESSES));
            }
            env.vm_protect(start, len, prot)?;
        } else {
            if base != 0
                && self.allocations.range(..start.saturating_add(len)).next_back().is_some_and(|(&b, &l)| b + l > start)
            {
                return Err(Fail::Status(status::CONFLICTING_ADDRESSES));
            }
            let eff = if ty & mem::COMMIT != 0 { prot } else { Prot::NONE };
            let at = env.vm_map(if base == 0 { 0 } else { start }, len, eff)?;
            self.allocations.insert(at, len);
            let out = wr_u64(env, base_ptr, at).and_then(|()| wr_u64(env, size_ptr, len));
            if let Err(e) = out {
                self.allocations.remove(&at);
                let _ = env.vm_unmap(at, len);
                return Err(e);
            }
            return Ok(u64::from(status::SUCCESS));
        }
        wr_u64(env, base_ptr, start)?;
        wr_u64(env, size_ptr, len)?;
        Ok(u64::from(status::SUCCESS))
    }

    fn free_vm<E: Env>(&mut self, env: &mut E, a: &[u64; MAX_ARGS]) -> Result<u64, Fail> {
        let (process, base_ptr, size_ptr, ty) = (a[0], a[1], a[2], a[3] as u32);
        if process != nt::CURRENT_PROCESS {
            return Err(Fail::Status(status::INVALID_HANDLE));
        }
        let (base, size) = (rd_u64(env, base_ptr)?, rd_u64(env, size_ptr)?);
        match ty {
            mem::RELEASE => {
                let len = *self.allocations.get(&base).ok_or(Fail::Status(status::MEMORY_NOT_ALLOCATED))?;
                if size != 0 {
                    return Err(Fail::Status(status::INVALID_PARAMETER));
                }
                env.vm_unmap(base, len)?;
                self.allocations.remove(&base);
                wr_u64(env, size_ptr, len)?;
                Ok(u64::from(status::SUCCESS))
            }
            mem::DECOMMIT => {
                let (start, len) = Self::page_range(base, size.max(1))?;
                self.allocation(start, len).ok_or(Fail::Status(status::MEMORY_NOT_ALLOCATED))?;
                // Decommitted pages lose their contents: unmap, then
                // reserve again (inaccessible).
                env.vm_unmap(start, len)?;
                env.vm_map(start, len, Prot::NONE)?;
                wr_u64(env, base_ptr, start)?;
                wr_u64(env, size_ptr, len)?;
                Ok(u64::from(status::SUCCESS))
            }
            _ => Err(Fail::Status(status::INVALID_PARAMETER)),
        }
    }

    fn protect_vm<E: Env>(&mut self, env: &mut E, a: &[u64; MAX_ARGS]) -> Result<u64, Fail> {
        let (process, base_ptr, size_ptr, new, old_ptr) = (a[0], a[1], a[2], a[3] as u32, a[4]);
        if process != nt::CURRENT_PROCESS {
            return Err(Fail::Status(status::INVALID_HANDLE));
        }
        let prot = self.wx(new)?;
        let (base, size) = (rd_u64(env, base_ptr)?, rd_u64(env, size_ptr)?);
        let (start, len) = Self::page_range(base, size.max(1))?;
        // Only memory this personality allocated (image pages keep their
        // loader-chosen protections).
        self.allocation(start, len).ok_or(Fail::Status(status::CONFLICTING_ADDRESSES))?;
        let old = env.vm_protect(start, len, prot)?;
        wr_u32(env, old_ptr, page_of(old))?;
        wr_u64(env, base_ptr, start)?;
        wr_u64(env, size_ptr, len)?;
        Ok(u64::from(status::SUCCESS))
    }

    fn create_file<E: Env>(&mut self, env: &mut E, a: &[u64; MAX_ARGS]) -> Result<u64, Fail> {
        let (out, mask, oa, iosb) = (a[0], a[1] as u32, a[2], a[3]);
        let (disp, options, ea, ea_len) = (a[7] as u32, a[8] as u32, a[9], a[10]);
        if ea != 0 || ea_len != 0 || options & 1 != 0 {
            // Extended attributes, directories: not here.
            return Err(Fail::Status(status::NOT_SUPPORTED));
        }
        let mut hdr = [0u8; 24];
        env.read(oa, &mut hdr)?;
        let length = u32::from_le_bytes(hdr[0..4].try_into().expect("4"));
        let root = u64::from_le_bytes(hdr[8..16].try_into().expect("8"));
        let name = u64::from_le_bytes(hdr[16..24].try_into().expect("8"));
        if length != 48 || name == 0 {
            return Err(Fail::Status(status::INVALID_PARAMETER));
        }
        if root != 0 {
            return Err(Fail::Status(status::NOT_SUPPORTED));
        }
        let mut us = [0u8; 16];
        env.read(name, &mut us)?;
        let bytes = u16::from_le_bytes([us[0], us[1]]) as usize;
        let buf = u64::from_le_bytes(us[8..16].try_into().expect("8"));
        if bytes % 2 != 0 || bytes > crate::names::MAX_PATH * 2 {
            return Err(Fail::Status(status::OBJECT_NAME_INVALID));
        }
        let mut raw = alloc::vec![0u8; bytes];
        env.read(buf, &mut raw)?;
        let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        let path = crate::names::nt_path(&units).map_err(Fail::Status)?;
        let (create, exclusive, truncate) = match disp {
            disposition::OPEN => (false, false, false),
            disposition::CREATE => (true, true, false),
            disposition::OPEN_IF => (true, false, false),
            disposition::OVERWRITE => (false, false, true),
            disposition::OVERWRITE_IF | disposition::SUPERSEDE => (true, false, true),
            _ => return Err(Fail::Status(status::INVALID_PARAMETER)),
        };
        // The volume capability must cover the access asked for (creating
        // or truncating is writing): a refusal is a counted, audited denial,
        // never a silently narrower handle.
        let all = Rights::READ | Rights::WRITE | Rights::EXECUTE | Rights::GRANT;
        let mut needed = Kind::File.rights_for(mask, all) & (Rights::READ | Rights::WRITE);
        if create || truncate {
            needed = needed | Rights::WRITE;
        }
        let parent = self.authorize(env, Service::Files, needed)?;
        let rights = Kind::File.rights_for(mask, parent);
        let write = rights.contains(Rights::WRITE);
        if truncate && !write {
            return Err(Fail::Status(status::ACCESS_DENIED));
        }
        let req = OpenRequest { read: rights.contains(Rights::READ), write, create, exclusive, truncate };
        let opened = env.file_open(&path, req)?;
        let information = match (opened.created, truncate) {
            (true, _) => info::CREATED,
            (false, true) if disp == disposition::SUPERSEDE => info::SUPERSEDED,
            (false, true) => info::OVERWRITTEN,
            (false, false) => info::OPENED,
        };
        self.new_handle(env, Kind::File, opened.file, rights, out)?;
        let mut io = [0u8; 16];
        io[8..].copy_from_slice(&information.to_le_bytes());
        if let Err(e) = env.write(iosb, &io) {
            let h = rd_u64(env, out).unwrap_or(0);
            if let Some(entry) = self.handles.remove(env, h) {
                Self::release(env, &entry);
            }
            return Err(e);
        }
        Ok(u64::from(status::SUCCESS))
    }

    fn file_io<E: Env>(&mut self, env: &mut E, a: &[u64; MAX_ARGS], write: bool) -> Result<u64, Fail> {
        let (h, event, apc, iosb, buf, len, off_ptr) = (a[0], a[1], a[2], a[4], a[5], a[6] as usize, a[7]);
        if event != 0 || apc != 0 {
            // Asynchronous I/O completion: not in this personality.
            return Err(Fail::Status(status::NOT_SUPPORTED));
        }
        if len > MAX_IO {
            return Err(Fail::Status(status::INVALID_PARAMETER));
        }
        let e = self.get(env, h, &[Kind::File], if write { Rights::WRITE } else { Rights::READ })?;
        let at = if off_ptr == 0 {
            None
        } else {
            match rd_u64(env, off_ptr)? as i64 {
                nt::USE_FILE_POINTER => None,
                o if o < 0 => return Err(Fail::Status(status::INVALID_PARAMETER)),
                o => Some(o as u64),
            }
        };
        let n = if write { env.file_write(e.obj, at, buf, len)? } else { env.file_read(e.obj, at, buf, len)? };
        let st = if !write && n == 0 && len > 0 { status::END_OF_FILE } else { status::SUCCESS };
        let mut io = [0u8; 16];
        io[..8].copy_from_slice(&u64::from(st).to_le_bytes());
        io[8..].copy_from_slice(&(n as u64).to_le_bytes());
        env.write(iosb, &io)?;
        Ok(u64::from(st))
    }

    fn duplicate<E: Env>(&mut self, env: &mut E, a: &[u64; MAX_ARGS]) -> Result<u64, Fail> {
        let (sp, sh, tp, out, mask, options) = (a[0], a[1], a[2], a[3], a[4] as u32, a[6] as u32);
        if sp != nt::CURRENT_PROCESS || tp != nt::CURRENT_PROCESS {
            return Err(Fail::Status(status::NOT_SUPPORTED));
        }
        let all = [Kind::Event, Kind::Semaphore, Kind::Mutant, Kind::File, Kind::Lane];
        let src = self.get(env, sh, &all, Rights::NONE)?;
        let rights =
            if options & crate::nt::dup::SAME_ACCESS != 0 { src.rights } else { src.kind.rights_for(mask, src.rights) };
        if !src.rights.contains(rights) {
            return Err(Fail::Status(status::ACCESS_DENIED));
        }
        if out != 0 {
            match src.kind {
                Kind::Event | Kind::Semaphore | Kind::Mutant => {
                    env.ntsync().0.add_ref(src.obj).map_err(|e| Fail::Status(nt_status(e)))?;
                }
                Kind::File => env.file_dup(src.obj),
                Kind::Lane => env.lane_dup(src.obj),
            }
            self.new_handle(env, src.kind, src.obj, rights, out)?;
        }
        if options & crate::nt::dup::CLOSE_SOURCE != 0
            && let Some(e) = self.handles.remove(env, sh)
        {
            Self::release(env, &e);
        }
        Ok(u64::from(status::SUCCESS))
    }

    fn native<E: Env>(&mut self, env: &mut E, f: Func, a: &[u64; MAX_ARGS]) -> Result<u64, Fail> {
        let ok = u64::from(status::SUCCESS);
        match f {
            Func::NtClose => {
                if a[0] == nt::CURRENT_PROCESS || a[0] == nt::CURRENT_THREAD {
                    return Ok(ok);
                }
                let e = self.handles.remove(env, a[0]).ok_or(Fail::Status(status::INVALID_HANDLE))?;
                Self::release(env, &e);
                Ok(ok)
            }
            Func::NtDuplicateObject => self.duplicate(env, a),
            Func::NtCreateEvent => {
                let manual = match a[3] {
                    0 => true,
                    1 => false,
                    _ => return Err(Fail::Status(status::INVALID_PARAMETER)),
                };
                let st = SyncObject::Event { manual, signaled: a[4] as u8 != 0 };
                self.create_sync(env, Kind::Event, st, a[0], a[1] as u32, a[2])
            }
            Func::NtSetEvent | Func::NtResetEvent => {
                let e = self.get(env, a[0], &[Kind::Event], Rights::WRITE)?;
                let ns = env.ntsync().0;
                let prev = if f == Func::NtSetEvent { ns.event_set(e.obj) } else { ns.event_reset(e.obj) };
                let prev = prev.map_err(|e| Fail::Status(nt_status(e)))?;
                env.sync_wake();
                if a[1] != 0 {
                    wr_u32(env, a[1], u32::from(prev))?;
                }
                Ok(ok)
            }
            Func::NtCreateSemaphore => {
                let (initial, max) = (a[3] as i32, a[4] as i32);
                if max <= 0 || initial < 0 || initial > max {
                    return Err(Fail::Status(status::INVALID_PARAMETER));
                }
                let st = SyncObject::Semaphore { count: initial as u32, max: max as u32 };
                self.create_sync(env, Kind::Semaphore, st, a[0], a[1] as u32, a[2])
            }
            Func::NtReleaseSemaphore => {
                let n = a[1] as i32;
                if n <= 0 {
                    return Err(Fail::Status(status::INVALID_PARAMETER));
                }
                let e = self.get(env, a[0], &[Kind::Semaphore], Rights::WRITE)?;
                let prev = env.ntsync().0.sem_release(e.obj, n as u32);
                env.sync_wake();
                let prev = prev.map_err(|e| Fail::Status(nt_status(e)))?;
                if a[2] != 0 {
                    wr_u32(env, a[2], prev)?;
                }
                Ok(ok)
            }
            Func::NtCreateMutant => {
                let owned = a[3] as u8 != 0;
                let owner = env.tid();
                let st = SyncObject::Mutex {
                    owner: if owned { owner } else { 0 },
                    count: u32::from(owned),
                    ownerdead: false,
                };
                self.create_sync(env, Kind::Mutant, st, a[0], a[1] as u32, a[2])
            }
            Func::NtReleaseMutant => {
                let e = self.get(env, a[0], &[Kind::Mutant], Rights::READ)?;
                let owner = env.tid();
                let prev = env.ntsync().0.mutex_unlock(e.obj, owner);
                env.sync_wake();
                let prev = prev.map_err(|e| Fail::Status(nt_status(e)))?;
                if a[1] != 0 {
                    wr_u32(env, a[1], prev)?;
                }
                Ok(ok)
            }
            Func::NtWaitForSingleObject => self.wait(env, &[a[0]], false, a[2]),
            Func::NtWaitForMultipleObjects => {
                let (count, ptr, ty) = (a[0] as usize, a[1], a[2]);
                if count == 0 || count > MAX_WAIT || ty > 1 {
                    return Err(Fail::Status(status::INVALID_PARAMETER));
                }
                let mut raw = alloc::vec![0u8; count * 8];
                env.read(ptr, &mut raw)?;
                let hs: Vec<u64> = raw.as_chunks::<8>().0.iter().map(|c| u64::from_le_bytes(*c)).collect();
                // WAIT_TYPE: 0 = WaitAll, 1 = WaitAny.
                self.wait(env, &hs, ty == 0, a[4])
            }
            Func::NtQueryPerformanceCounter => {
                let t = env.now_ns() / (1_000_000_000 / nt::QPC_HZ);
                wr_u64(env, a[0], t)?;
                if a[1] != 0 {
                    wr_u64(env, a[1], nt::QPC_HZ)?;
                }
                Ok(ok)
            }
            Func::QueryPerformanceCounter => {
                let t = env.now_ns() / (1_000_000_000 / nt::QPC_HZ);
                wr_u64(env, a[0], t)?;
                Ok(1)
            }
            Func::QueryPerformanceFrequency => {
                wr_u64(env, a[0], nt::QPC_HZ)?;
                Ok(1)
            }
            Func::NtAllocateVirtualMemory => self.alloc_vm(env, a),
            Func::NtFreeVirtualMemory => self.free_vm(env, a),
            Func::NtProtectVirtualMemory => self.protect_vm(env, a),
            Func::NtCreateFile => self.create_file(env, a),
            Func::NtReadFile => self.file_io(env, a, false),
            Func::NtWriteFile => self.file_io(env, a, true),
            Func::DxgiOpenLane => {
                let parent = self.authorize(env, Service::Gpu, Rights::WRITE)?;
                let fd = i32::try_from(a[0] as i64).map_err(|_| Fail::Status(status::INVALID_HANDLE))?;
                let lane = env.lane_attach(fd)?;
                let rights = Kind::Lane.rights_for(0, parent) & parent;
                self.new_handle(env, Kind::Lane, lane, rights, a[1])
            }
            Func::DxgiPresent => {
                let e = self.get(env, a[0], &[Kind::Lane], Rights::WRITE)?;
                let (fb, x, y, w, h) = (a[1] as u32, a[2], a[3], a[4], a[5]);
                let fits = |o: u64, l: u64| l > 0 && o + l <= 0xffff;
                if !(fits(x, w) && fits(y, h)) {
                    return Err(Fail::Status(status::INVALID_PARAMETER));
                }
                env.present(e.obj, fb, [x as u32, y as u32, w as u32, h as u32])?;
                Ok(ok)
            }
            Func::DxgiSubmit => {
                let e = self.get(env, a[0], &[Kind::Lane], Rights::EXECUTE)?;
                let n = env.submit(e.obj, a[1] as u32)?;
                if a[2] != 0 {
                    wr_u64(env, a[2], n)?;
                }
                Ok(ok)
            }
        }
    }
}
