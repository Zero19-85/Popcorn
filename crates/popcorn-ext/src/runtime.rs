//! Loaded extensions, their invocations and event hooks.
//!
//! The runtime holds every loaded extension: its validated module, its
//! instance (memory + globals, which persist between invocations), the
//! host-function classes it was granted at load, its per-invocation fuel
//! limit and counters. It decides nothing about authority itself: the
//! embedder passes a [`Host`] whose [`Host::allowed`] answers for the
//! extension being run (in the kernel, a live capability lookup).
//!
//! **Hooks.** An extension loaded with a [`Hook`] runs on every event of
//! that kind ([`Runtime::run_hook`]): the event bytes are copied into its
//! memory at the offset in its exported `input` global (0 without one) and
//! the exported hook function is called as `f(ptr, len) -> i32`:
//!
//! * [`Hook::Filter`] (`filter`): non-zero passes, zero drops. Extensions
//!   run in load order and the first drop wins. A trap **drops** (fails
//!   closed) and is counted.
//! * [`Hook::Telemetry`] (`observe`): the result is ignored; a trap is
//!   counted and the event goes on (fails open).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::exec::{Execution, Fuel, Instance, Status, Trap};
use crate::host::{Class, Host};
use crate::module::Module;
use crate::{Limits, LoadError, ValType};

/// An event hook kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hook {
    /// Packet / event filter: export `filter(ptr, len) -> i32`.
    Filter,
    /// Telemetry observer: export `observe(ptr, len) -> i32`.
    Telemetry,
}

impl Hook {
    /// Wire code (`ext.load`'s `hook` field): 1 filter, 2 telemetry.
    pub fn from_code(c: u64) -> Option<Hook> {
        match c {
            1 => Some(Hook::Filter),
            2 => Some(Hook::Telemetry),
            _ => None,
        }
    }

    /// The function the module must export.
    pub fn export(self) -> &'static str {
        match self {
            Hook::Filter => "filter",
            Hook::Telemetry => "observe",
        }
    }
}

/// A filter decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Let it through.
    Pass,
    /// Drop it.
    Drop,
}

/// What one event did on a hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HookReport {
    /// The combined verdict (telemetry: always pass).
    pub verdict: Verdict,
    /// Extensions run.
    pub ran: usize,
    /// Of those, how many trapped.
    pub trapped: usize,
    /// Fuel used by all of them.
    pub fuel: u64,
}

/// Counters of one extension.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtStats {
    /// Invocations started (hooks included).
    pub invocations: u64,
    /// Of those, trapped.
    pub traps: u64,
    /// Fuel used in total.
    pub fuel: u64,
    /// Host calls refused.
    pub denied: u64,
}

/// How an extension is loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadOptions {
    /// Name (status, logs).
    pub name: String,
    /// Event hook to attach to.
    pub hook: Option<Hook>,
    /// Fuel per invocation (capped by [`Runtime::MAX_FUEL`]).
    pub fuel: u64,
    /// Host-function classes granted (what the loader's capability allows).
    /// Every import must be in it, or the load is refused.
    pub classes: Class,
}

/// A loaded extension.
#[derive(Debug)]
pub struct Extension {
    id: u64,
    name: String,
    instance: Instance,
    hook: Option<Hook>,
    fuel: u64,
    classes: Class,
    stats: ExtStats,
    /// An invocation of it is paused between [`Runtime::step`] slices: it
    /// owns the instance's memory and globals until it finishes or traps,
    /// so nothing else may run the extension meanwhile.
    busy: bool,
}

impl Extension {
    /// Id.
    pub fn id(&self) -> u64 {
        self.id
    }
    /// Name.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// The instance (memory, globals, module).
    pub fn instance(&self) -> &Instance {
        &self.instance
    }
    /// Mutable instance (embedders copying input in).
    pub fn instance_mut(&mut self) -> &mut Instance {
        &mut self.instance
    }
    /// Attached hook.
    pub fn hook(&self) -> Option<Hook> {
        self.hook
    }
    /// Fuel per invocation.
    pub fn fuel(&self) -> u64 {
        self.fuel
    }
    /// Host classes granted at load.
    pub fn classes(&self) -> Class {
        self.classes
    }
    /// Counters.
    pub fn stats(&self) -> ExtStats {
        self.stats
    }
}

/// Why an invocation did not produce results.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvokeError {
    /// No such extension.
    NoSuchExtension,
    /// No exported function of that name.
    NoSuchExport,
    /// The input does not fit at the requested offset.
    InputOutOfBounds,
    /// It trapped (the extension stays loaded; its memory keeps whatever
    /// the trapped run wrote).
    Trap(Trap),
    /// An earlier invocation of it is paused between slices (hooks treat
    /// this like a trap: a filter drops, telemetry carries on).
    Busy,
}

impl InvokeError {
    /// The errno a bus client sees.
    pub fn errno(self) -> i64 {
        match self {
            InvokeError::NoSuchExtension => 2, // ENOENT
            InvokeError::NoSuchExport => 38,   // ENOSYS
            InvokeError::InputOutOfBounds => 14,
            InvokeError::Busy => 16, // EBUSY
            InvokeError::Trap(t) => t.errno(),
        }
    }
}

/// A finished invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Results (`i32`s zero-extended).
    pub results: Vec<u64>,
    /// Fuel used.
    pub fuel: u64,
}

/// An invocation that can be run in slices ([`Runtime::step`]).
#[derive(Debug)]
pub struct Pending {
    ext: u64,
    ex: Execution,
    fuel: Fuel,
    /// `i32` results are sign-extended in [`Outcome::results`] when set.
    signed: Vec<bool>,
}

impl Pending {
    /// The extension.
    pub fn ext(&self) -> u64 {
        self.ext
    }
    /// Fuel used so far.
    pub fn fuel_used(&self) -> u64 {
        self.fuel.used()
    }
}

/// Every loaded extension.
#[derive(Debug)]
pub struct Runtime {
    exts: BTreeMap<u64, Extension>,
    next: u64,
    limits: Limits,
    max_extensions: usize,
}

impl Runtime {
    /// Most fuel one invocation may get.
    pub const MAX_FUEL: u64 = 1 << 32;

    /// An empty runtime enforcing `limits`, holding at most `max_extensions`.
    pub fn new(limits: Limits, max_extensions: usize) -> Self {
        Self { exts: BTreeMap::new(), next: 1, limits, max_extensions }
    }

    /// The limits.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Loaded extensions.
    pub fn len(&self) -> usize {
        self.exts.len()
    }

    /// None loaded.
    pub fn is_empty(&self) -> bool {
        self.exts.is_empty()
    }

    /// Extension `id`.
    pub fn get(&self, id: u64) -> Option<&Extension> {
        self.exts.get(&id)
    }

    /// Extension `id`, mutably.
    pub fn get_mut(&mut self, id: u64) -> Option<&mut Extension> {
        self.exts.get_mut(&id)
    }

    /// Ids of every loaded extension.
    pub fn ids(&self) -> Vec<u64> {
        self.exts.keys().copied().collect()
    }

    /// Validate `bytes`, instantiate it and run its start function (with
    /// the extension's fuel, under `host`). Returns the new extension's id.
    pub fn load(&mut self, bytes: &[u8], opts: LoadOptions, host: &mut dyn Host) -> Result<u64, LoadError> {
        if self.exts.len() >= self.max_extensions {
            return Err(LoadError::Limit("extensions loaded"));
        }
        let module = Module::parse(bytes, &self.limits)?;
        // Imports outside the granted classes: refused up front (calls are
        // still re-checked one by one at run time).
        if !opts.classes.contains(module.classes()) {
            return Err(LoadError::UnknownImport);
        }
        if let Some(h) = opts.hook {
            let ok = module
                .export_func(h.export())
                .and_then(|f| module.func_type(f))
                .is_some_and(|t| t.params == [ValType::I32, ValType::I32] && t.results == [ValType::I32]);
            if !ok || module.memory().is_none() {
                return Err(LoadError::Invalid { func: u32::MAX, at: 0, why: crate::Invalid::BadFunction });
            }
        }
        let mut instance = Instance::new(module, &self.limits)?;
        let fuel = opts.fuel.clamp(1, Self::MAX_FUEL);
        if let Some(start) = instance.start_function() {
            let mut f = Fuel::new(fuel);
            instance.invoke(start, &[], &mut f, host).map_err(LoadError::StartTrapped)?;
        }
        let id = self.next;
        self.next += 1;
        self.exts.insert(
            id,
            Extension {
                id,
                name: opts.name,
                instance,
                hook: opts.hook,
                fuel,
                classes: opts.classes,
                stats: ExtStats::default(),
                busy: false,
            },
        );
        Ok(id)
    }

    /// Remove extension `id`; whether it was loaded.
    pub fn unload(&mut self, id: u64) -> bool {
        self.exts.remove(&id).is_some()
    }

    /// Begin invoking exported function `func` of extension `id` with
    /// `args` (missing parameters are 0, extra arguments ignored), after
    /// copying `input` into its memory at `at`. `fuel` is capped by the
    /// extension's limit (0: the limit). The extension is busy until the
    /// invocation finishes, traps or is [`abandon`](Self::abandon)ed:
    /// another `begin` on it (a hook included) gets [`InvokeError::Busy`].
    pub fn begin(
        &mut self,
        id: u64,
        func: &str,
        args: &[u64],
        input: Option<(u64, &[u8])>,
        fuel: u64,
    ) -> Result<Pending, InvokeError> {
        let e = self.exts.get_mut(&id).ok_or(InvokeError::NoSuchExtension)?;
        if e.busy {
            return Err(InvokeError::Busy);
        }
        let f = e.instance.module().export_func(func).ok_or(InvokeError::NoSuchExport)?;
        let ty = e.instance.module().func_type(f).ok_or(InvokeError::NoSuchExport)?;
        let n = ty.params.len();
        let signed = ty.results.iter().map(|&t| t == ValType::I32).collect();
        let mut a: Vec<u64> = args.iter().copied().take(n).collect();
        a.resize(n, 0);
        if let Some((at, data)) = input
            && !e.instance.write(at, data)
        {
            return Err(InvokeError::InputOutOfBounds);
        }
        let ex = e.instance.start(f, &a).map_err(InvokeError::Trap)?;
        let fuel = if fuel == 0 { e.fuel } else { fuel.min(e.fuel) };
        e.stats.invocations += 1;
        e.busy = true;
        Ok(Pending { ext: id, ex, fuel: Fuel::new(fuel), signed })
    }

    /// Give up a paused invocation: the extension is free again (its memory
    /// keeps whatever the invocation wrote so far).
    pub fn abandon(&mut self, p: Pending) {
        if let Some(e) = self.exts.get_mut(&p.ext) {
            e.busy = false;
        }
    }

    /// Run `p` for at most `slice` fuel units. `Ok(None)`: paused, call
    /// again. On a trap, counters are updated and the trap is returned.
    pub fn step(&mut self, p: &mut Pending, slice: u64, host: &mut dyn Host) -> Result<Option<Outcome>, InvokeError> {
        let e = self.exts.get_mut(&p.ext).ok_or(InvokeError::NoSuchExtension)?;
        let before = p.fuel.used();
        let r = e.instance.run(&mut p.ex, &mut p.fuel, slice, host);
        e.stats.fuel += p.fuel.used() - before;
        e.busy = matches!(r, Ok(Status::Paused));
        match r {
            Ok(Status::Paused) => Ok(None),
            Ok(Status::Done(mut v)) => {
                // i32 results as signed values (what a C or Rust caller means).
                for (x, &s) in v.iter_mut().zip(&p.signed) {
                    if s {
                        *x = *x as u32 as i32 as i64 as u64;
                    }
                }
                Ok(Some(Outcome { results: v, fuel: p.fuel.used() }))
            }
            Err(t) => {
                e.stats.traps += 1;
                if matches!(t, Trap::HostDenied(_)) {
                    e.stats.denied += 1;
                }
                Err(InvokeError::Trap(t))
            }
        }
    }

    /// Invoke to completion (no pauses).
    pub fn invoke(
        &mut self,
        id: u64,
        func: &str,
        args: &[u64],
        input: Option<(u64, &[u8])>,
        fuel: u64,
        host: &mut dyn Host,
    ) -> Result<Outcome, InvokeError> {
        let mut p = self.begin(id, func, args, input, fuel)?;
        loop {
            if let Some(o) = self.step(&mut p, u64::MAX, host)? {
                return Ok(o);
            }
        }
    }

    /// Run `event` through every extension on `hook`, in load order.
    /// [`Host::select`] tells `host` which extension runs next.
    pub fn run_hook(&mut self, hook: Hook, event: &[u8], host: &mut dyn Host) -> HookReport {
        let mut rep = HookReport { verdict: Verdict::Pass, ran: 0, trapped: 0, fuel: 0 };
        let ids: Vec<u64> = self.exts.values().filter(|e| e.hook == Some(hook)).map(|e| e.id).collect();
        for id in ids {
            let at = {
                let e = &self.exts[&id];
                let m = e.instance.module();
                m.export_global("input").and_then(|g| e.instance.global(g)).map_or(0, |v| v & 0xffff_ffff)
            };
            rep.ran += 1;
            host.select(id);
            let r = self.invoke(id, hook.export(), &[at, event.len() as u64], Some((at, event)), 0, host);
            match r {
                Ok(o) => {
                    rep.fuel += o.fuel;
                    if hook == Hook::Filter && o.results.first() == Some(&0) {
                        rep.verdict = Verdict::Drop;
                        break;
                    }
                }
                Err(_) => {
                    rep.trapped += 1;
                    if hook == Hook::Filter {
                        rep.verdict = Verdict::Drop;
                        break;
                    }
                }
            }
        }
        rep
    }
}
