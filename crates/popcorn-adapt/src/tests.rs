//! Host tests: the whole soft-start pipeline against a simulated machine
//! (a process whose memory is checkpointed with real `popcorn-snap`
//! images, a working directory snapshotted copy-on-write, the real bus,
//! registry, `popcorn-ext` runtime and `popcorn-win32-rs` bindings).

use std::collections::{BTreeMap, VecDeque};
use std::string::{String, ToString};
use std::sync::Arc;
use std::vec;
use std::vec::Vec;

use popcorn_agent::{AgentId, AuditKind, Budget, Object, Registry};
use popcorn_bus::{Bus, Connection, Inbound};
use popcorn_cap::{CapId, Rights};
use popcorn_ext::ValType::{I32, I64};
use popcorn_ext::build::{Bt, Code as W, ModuleBuilder, op};
use popcorn_ring::{Backing, zeroed};
use popcorn_snap::{Checkpoint, Meta, PAGE, PageStore, Region, ThreadImage, VecStore};
use popcorn_win32_rs::{Binding, MissingSymbol, ShimRef, Win32Process, Win32Registry};

use crate::Policy;
use crate::bundle::{Bundle, BundleCode, BundleError, Forbidden, SignedBundle, strip_custom};
use crate::engine::{Action, Engine, Event, Stage};
use crate::service::{self, Adapt, Notice};
use crate::shim::{Code, NativeShim, ShimError, Shims, SigTest, encode_tests};

const KEY: [u8; 32] = [7; 32];
const PID: i32 = 42;
const SAVE: &str = "saves/slot1.dat";
const COUNTER: u64 = 0x10_000;
const MS: u64 = 1_000_000;

/// The case's symbol: an XInput call a game makes at start-up.
fn xinput() -> MissingSymbol {
    MissingSymbol::new("xinput1_4", "XInputGetStateEx", "u32(u32,ptr)").unwrap()
}

/// A stand-in for `XInputGetStateEx(index, state*)`: no pad connected
/// (`ERROR_DEVICE_NOT_CONNECTED`, 1167) for pads 0-3, `ERROR_BAD_ARGUMENTS`
/// (160) beyond.
fn pads(code: W) -> W {
    code.local_get(0).i32_const(4).op(op::I32_LT_U).if_(Bt::Val(I32)).i32_const(1167).else_().i32_const(160).end()
}

fn good_shim() -> Vec<u8> {
    let mut m = ModuleBuilder::new();
    let f = m.func(&[I32, I64], &[I32], &[], pads(W::new()));
    m.export_func("shim", f);
    m.build()
}

/// Right answers for two calls; from the third call on it reads past the
/// end of its memory (a trap).
fn bad_shim() -> Vec<u8> {
    let mut m = ModuleBuilder::new();
    m.memory(1, Some(1));
    let calls = m.global(I32, true, 0);
    let code = W::new()
        .global_get(calls)
        .i32_const(1)
        .op(op::I32_ADD)
        .global_set(calls)
        .global_get(calls)
        .i32_const(3)
        .op(op::I32_GE_U)
        .if_(Bt::Empty)
        .i32_const(0x10_000)
        .mem(op::I32_LOAD, 2, 0)
        .drop()
        .end();
    let f = m.func(&[I32, I64], &[I32], &[], pads(code));
    m.export_func("shim", f);
    m.build()
}

/// Never returns (fuel trap).
fn spin_shim() -> Vec<u8> {
    let mut m = ModuleBuilder::new();
    let f = m.func(&[I32, I64], &[I32], &[], W::new().loop_(Bt::Empty).br(0).end().i32_const(0));
    m.export_func("shim", f);
    m.build()
}

fn pad_tests() -> Vec<SigTest> {
    vec![SigTest { args: vec![0, 0x5000], expect: 1167 }, SigTest { args: vec![7, 0], expect: 160 }]
}

/// Append a custom section (`name`, `payload`).
fn with_custom(mut wasm: Vec<u8>, name: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = vec![name.len() as u8];
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(payload);
    wasm.push(0);
    wasm.push(body.len() as u8);
    wasm.extend_from_slice(&body);
    wasm
}

fn native_pads(a: &[u64]) -> Option<u64> {
    Some(if a[0] < 4 { 1167 } else { 160 })
}
fn native_broken(_: &[u64]) -> Option<u64> {
    None
}
static NATIVES: [NativeShim; 2] = [
    NativeShim { name: "xinput_no_pads", args: 2, f: native_pads },
    NativeShim { name: "broken", args: 2, f: native_broken },
];

type Image = Checkpoint<Box<[u8; PAGE]>>;

/// The kernel, the process and the provider, simulated.
struct Machine {
    reg: Registry,
    bus: Bus,
    adapt: Adapt,
    adapt_agent: AgentId,
    provider: AgentId,
    rogue: AgentId,
    /// The provider's `Object::Adapt` handle (WRITE | EXECUTE | READ).
    provider_cap: u64,
    /// The rogue's (WRITE only: no export opt-in).
    rogue_cap: u64,
    adapt_orig: CapId,
    init: AgentId,
    /// adapt -> provider (`adapt.missing_symbol`).
    notify: (Connection, Inbound),
    /// provider / rogue -> adapt: install, export, retire.
    provider_conns: Vec<(Connection, Inbound)>,
    rogue_conns: Vec<(Connection, Inbound)>,
    // The process.
    proc: Win32Process,
    w32: Win32Registry,
    slot: u32,
    mem: BTreeMap<u64, Box<[u8; PAGE]>>,
    dir: BTreeMap<String, Vec<u8>>,
    outside: BTreeMap<String, Vec<u8>>,
    store: VecStore,
    images: BTreeMap<u64, (Image, BTreeMap<String, Vec<u8>>)>,
    next_image: u64,
    sandboxed: bool,
    paused: bool,
    killed: bool,
    now: u64,
    notices: Vec<Notice>,
    log: Vec<Action>,
}

impl Machine {
    fn new(policy: Policy) -> Self {
        let mut reg = Registry::new();
        let mut bus = Bus::new();
        let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
        let auth = reg.agent(init).unwrap().self_cap();
        let (adapt_agent, to_adapt) = reg.spawn(init, auth, "adapt", Budget::ZERO, Rights::READ).unwrap();
        let (provider, to_provider) = reg.spawn(init, auth, "shim-provider", Budget::ZERO, Rights::READ).unwrap();
        let (rogue, to_rogue) = reg.spawn(init, auth, "rogue", Budget::ZERO, Rights::READ).unwrap();
        // The service registers its intents in an `adapt` namespace.
        let root = bus.create_root(&mut reg, init).unwrap();
        let ns = bus.create_namespace(&mut reg, init, root, "adapt").unwrap();
        let ns_a = reg.delegate(init, ns, to_adapt, Rights::WRITE).unwrap();
        let intents: Vec<CapId> =
            service::schemas().into_iter().map(|s| bus.register(&mut reg, adapt_agent, ns_a, s).unwrap().1).collect();
        // It may hand its intents to the provider and the rogue.
        let p_ref = reg.delegate(init, to_provider, to_adapt, Rights::GRANT).unwrap();
        let r_ref = reg.delegate(init, to_rogue, to_adapt, Rights::GRANT).unwrap();
        // The provider is authorized to hear about missing symbols (READ).
        let listen = reg.delegate(adapt_agent, intents[0], p_ref, Rights::READ).unwrap();
        let mem: Arc<dyn Backing> = Arc::new(zeroed(512));
        let conn = bus.connect(&mut reg, adapt_agent, intents[0], mem, 8).unwrap();
        let notify = (conn, bus.listen(&mut reg, provider, listen).unwrap().accept().unwrap());
        let conns = |reg: &mut Registry, bus: &mut Bus, who: AgentId, to: CapId| -> Vec<(Connection, Inbound)> {
            intents[1..]
                .iter()
                .map(|&i| {
                    let c = reg.delegate(adapt_agent, i, to, Rights::EXECUTE).unwrap();
                    let mem: Arc<dyn Backing> = Arc::new(zeroed(2048));
                    let conn = bus.connect(reg, who, c, mem, 4).unwrap();
                    (conn, bus.listen(reg, adapt_agent, i).unwrap().accept().unwrap())
                })
                .collect()
        };
        let provider_conns = conns(&mut reg, &mut bus, provider, p_ref);
        let rogue_conns = conns(&mut reg, &mut bus, rogue, r_ref);
        // `init` holds the service capability; the provider opted in to
        // exports (EXECUTE), the rogue did not.
        let adapt_orig = reg.grant_original(init, Object::Adapt(1), Rights::ALL).unwrap();
        let pc = reg.delegate(init, adapt_orig, to_provider, Rights::READ | Rights::WRITE | Rights::EXECUTE).unwrap();
        let rc = reg.delegate(init, adapt_orig, to_rogue, Rights::WRITE).unwrap();

        let mut adapt = Adapt::new(policy, adapt_agent, &NATIVES, [9; 32]);
        // What identifies this user, machine and process.
        for s in ["alice", "/home/alice/Games/Quest", "quest.exe", "alice-desktop"] {
            adapt.forbidden.string(s);
        }
        adapt.forbidden.word(0xdead_beef_0042);

        let mut proc = Win32Process::new();
        let slot = proc.import("XINPUT1_4.DLL", "XInputGetStateEx", "u32(u32,ptr)").unwrap();
        let mut mem = BTreeMap::new();
        for p in 0..4u64 {
            mem.insert(COUNTER + p * PAGE as u64, Box::new([p as u8; PAGE]));
        }
        let dir =
            BTreeMap::from([(SAVE.to_string(), b"level 1".to_vec()), ("config.ini".to_string(), b"vsync=1".to_vec())]);
        let outside = BTreeMap::from([("/home/alice/notes.txt".to_string(), b"private".to_vec())]);
        let mut m = Machine {
            reg,
            bus,
            adapt,
            adapt_agent,
            provider,
            rogue,
            provider_cap: pc.handle(),
            rogue_cap: rc.handle(),
            adapt_orig,
            init,
            notify,
            provider_conns,
            rogue_conns,
            proc,
            w32: Win32Registry::new(),
            slot,
            mem,
            dir,
            outside,
            store: VecStore::default(),
            images: BTreeMap::new(),
            next_image: 1,
            sandboxed: false,
            paused: false,
            killed: false,
            now: 1_000 * MS,
            notices: Vec::new(),
            log: Vec::new(),
        };
        m.set_counter(0);
        m
    }

    fn counter(&self) -> u64 {
        u64::from_le_bytes(self.mem[&COUNTER][..8].try_into().unwrap())
    }

    fn set_counter(&mut self, v: u64) {
        self.mem.get_mut(&COUNTER).unwrap()[..8].copy_from_slice(&v.to_le_bytes());
    }

    /// The kernel side of every action.
    fn apply(&mut self, actions: Vec<Action>) {
        let mut q: VecDeque<Action> = actions.into();
        while let Some(a) = q.pop_front() {
            self.log.push(a.clone());
            match a {
                Action::Checkpoint { case, pid } => {
                    assert_eq!(pid, PID);
                    let id = self.next_image;
                    self.next_image += 1;
                    let mut cp = Checkpoint::new(Meta { id, pid, ..Meta::default() });
                    // The paused thread, parked in its call (re-issued on restore).
                    cp.threads.push(ThreadImage {
                        tid: pid,
                        context: vec![0; 16],
                        restart: Some(0x5732_0002),
                        state: vec![],
                    });
                    cp.regions.push(Region { start: COUNTER, end: COUNTER + 4 * PAGE as u64, prot: 3, kind: 0 });
                    for (&va, page) in &self.mem {
                        cp.add_page(&mut self.store, &KEY, va, 3, page).unwrap();
                    }
                    cp.seal(&KEY).unwrap();
                    // The working directory: an O(1) copy-on-write snapshot.
                    self.images.insert(id, (cp, self.dir.clone()));
                    let more = self.adapt.checkpointed(&mut self.reg, case, Ok(id), self.now);
                    q.extend(more);
                }
                Action::Notify { case } => {
                    let n = self.adapt.notice(case).unwrap();
                    let (conn, inbound) = &mut self.notify;
                    let len = service::write_notice(conn.writer(0), &n).unwrap();
                    self.bus.invoke(&mut self.reg, conn, 0, len, case).unwrap();
                    let mut got = None;
                    inbound
                        .serve(1, |d| {
                            got = Some(service::read_notice(d));
                            0
                        })
                        .unwrap();
                    self.notices.push(got.unwrap().unwrap());
                }
                Action::Bind { pid, symbol, shim, .. } => {
                    assert_eq!(pid, PID);
                    self.proc.bind(&symbol, shim);
                    self.sandboxed = true;
                    self.paused = false;
                }
                Action::Rollback { case, checkpoint, shim, .. } => {
                    let (cp, fs) = &self.images[&checkpoint];
                    // Verify everything first, then rewind memory and files.
                    cp.verify(&self.store, &KEY).unwrap();
                    for p in &cp.pages {
                        let mut buf = [0u8; PAGE];
                        self.store.load(&p.page, &mut buf);
                        **self.mem.get_mut(&p.va).unwrap() = buf;
                    }
                    self.dir = fs.clone();
                    self.proc.unbind(shim.id);
                    self.paused = true; // re-issues the call: missing again
                    let more = self.adapt.rolled_back(&mut self.reg, case, Ok(()), self.now);
                    q.extend(more);
                }
                Action::Leave { .. } => self.sandboxed = false,
                Action::Release { checkpoint } => {
                    let (cp, _) = self.images.remove(&checkpoint).unwrap();
                    cp.release(&mut self.store);
                }
                Action::Promote { symbol, shim } => assert!(self.w32.promote(&symbol, shim)),
                Action::GiveUp { symbol, .. } => {
                    self.proc.give_up(&symbol);
                    self.paused = false;
                }
                Action::Retire { shim } => {
                    self.w32.retire(shim);
                    self.proc.unbind(shim);
                }
                Action::Kill { .. } => self.killed = true,
            }
        }
    }

    /// The program's main loop body: poll pad `counter % 6`, record the
    /// answer in the save file. `None`: the thread is paused or failed.
    fn step(&mut self) -> Option<u64> {
        if self.paused || self.killed {
            return None;
        }
        match self.proc.resolve(&self.w32, self.slot).unwrap() {
            Binding::Shim(r) => {
                let n = self.counter();
                let mut acts = Vec::new();
                let r = self.adapt.call(&mut self.reg, PID, r.id, &[n % 6, 0x5000], &mut acts);
                if let Ok(v) = r {
                    self.set_counter(n + 1);
                    self.dir.get_mut(SAVE).unwrap().extend_from_slice(format!(" {v}").as_bytes());
                }
                self.apply(acts);
                r.ok()
            }
            Binding::Missing => {
                self.paused = true;
                let a = self.adapt.missing(PID, xinput());
                self.apply(a);
                None
            }
            Binding::Unavailable => None,
            Binding::Native(_) => unreachable!(),
        }
    }

    fn tick(&mut self, dt: u64) {
        self.now += dt;
        let a = self.adapt.tick(&mut self.reg, self.now);
        self.apply(a);
    }

    fn event(&mut self, ev: Event) {
        let a = self.adapt.event(&mut self.reg, PID, ev);
        self.apply(a);
    }

    /// Send an intent (`k`: 0 install, 1 export, 2 retire) as the provider
    /// or the rogue; the service handles it. Returns the reply.
    fn send(
        &mut self,
        rogue: bool,
        k: usize,
        build: &dyn Fn(popcorn_bus::MessageWriter<'_>) -> popcorn_bus::MessageWriter<'_>,
    ) -> i64 {
        let (conn, inbound) = if rogue { &mut self.rogue_conns[k] } else { &mut self.provider_conns[k] };
        let n = build(conn.writer(0)).finish().unwrap();
        self.bus.invoke(&mut self.reg, conn, 0, n, 1).unwrap();
        let (adapt, reg, now) = (&mut self.adapt, &mut self.reg, self.now);
        let mut acts = Vec::new();
        inbound
            .serve(1, |d| {
                let (r, a) = adapt.handle(reg, d, now);
                acts = a;
                r
            })
            .unwrap();
        let reply = conn.reap().unwrap().unwrap().result;
        self.apply(acts);
        reply
    }

    fn install(
        &mut self,
        rogue: bool,
        case: u64,
        module: Option<&[u8]>,
        native: Option<&str>,
        tests: &[SigTest],
    ) -> i64 {
        let cap = if rogue { self.rogue_cap } else { self.provider_cap };
        let tests = encode_tests(tests);
        self.send(rogue, 0, &|w| {
            let w = w.u64("adapt", cap).u64("case", case).u64("args", 2).bytes("tests", &tests);
            let w = match module {
                Some(m) => w.bytes("module", m),
                None => w,
            };
            match native {
                Some(n) => w.str("native", n),
                None => w,
            }
        })
    }

    fn export(&mut self, rogue: bool, shim: i64) -> i64 {
        self.send(rogue, 1, &|w| w.u64("shim", shim as u64))
    }

    fn retire(&mut self, shim: i64) -> i64 {
        self.send(false, 2, &|w| w.u64("shim", shim as u64))
    }

    fn audits(&self, agent: AgentId, kind: AuditKind) -> usize {
        self.reg.agent(agent).unwrap().audit().count(kind)
    }

    /// Run until the program pauses on the missing symbol (checkpointed,
    /// provider told). Returns the case.
    fn until_missing(&mut self) -> u64 {
        assert_eq!(self.step(), None);
        assert!(self.paused);
        self.notices.last().expect("the provider was told").case
    }
}

#[test]
fn missing_symbol_wraps_the_process_in_a_checkpoint_and_tells_the_provider() {
    let mut m = Machine::new(Policy::default());
    let case = m.until_missing();
    assert!(matches!(m.log[..], [Action::Checkpoint { .. }, Action::Notify { .. }]));
    assert_eq!(m.images.len(), 1);
    assert_eq!(m.store.live, 4, "every page copied");
    // The provider learns the symbol and nothing about the process.
    assert_eq!(m.notices, vec![Notice { case, attempt: 0, symbol: xinput() }]);
    let schemas = service::schemas();
    let fields: Vec<&str> = schemas[0].fields().iter().map(|f| f.name()).collect();
    assert_eq!(fields, ["case", "attempt", "dll", "symbol", "hint"]);
    // Another thread hitting it, or the call re-issued: no second case.
    assert_eq!(m.adapt.missing(PID, xinput()), vec![]);
    // A second missing symbol waits for this case.
    let other = MissingSymbol::new("d3d12", "D3D12CreateDevice", "").unwrap();
    assert_eq!(m.adapt.missing(PID, other.clone()), vec![]);
    assert_eq!(m.adapt.engine.queued(), 1);
    // Only an authorized provider can listen.
    let intent = m.reg.resolve_handle(m.rogue, 1).ok();
    assert!(intent.is_none_or(|c| m.bus.listen(&mut m.reg, m.rogue, c).is_err()));
    // Giving up fails the symbol cleanly and starts the queued one.
    let a = m.adapt.give_up(&mut m.reg, case);
    assert!(matches!(
        &a[..],
        [Action::GiveUp { .. }, Action::Leave { .. }, Action::Release { .. }, Action::Checkpoint { .. }]
    ));
    m.apply(a);
    assert_eq!(m.proc.resolve(&m.w32, m.slot), Some(Binding::Unavailable));
    assert_eq!(m.adapt.engine.case_of(PID).unwrap().symbol, other);
}

#[test]
fn a_faulting_shim_is_rolled_back_and_a_good_one_promoted() {
    let mut m = Machine::new(Policy { window_ns: 50 * MS, ..Policy::default() });
    let mem0 = m.mem.clone();
    let dir0 = m.dir.clone();
    let case = m.until_missing();

    // Stage 2: a shim that passes its vectors (in a throw-away instance)
    // but faults on its third call in the process.
    let bad = m.install(false, case, Some(&bad_shim()), None, &pad_tests());
    assert!(bad > 0, "installed: {bad}");
    assert!(m.sandboxed && !m.paused);
    assert_eq!(m.audits(m.provider, AuditKind::AdaptShimInstalled), 1);
    assert_eq!(m.step(), Some(1167));
    assert_eq!(m.step(), Some(1167));
    assert_eq!(m.counter(), 2);
    assert_eq!(m.dir[SAVE], b"level 1 1167 1167");
    // Stage 3: the third call traps -> the process and its directory are
    // rewound to the pre-shim checkpoint; nothing outside is touched.
    assert_eq!(m.step(), None);
    assert!(m.log.iter().any(|a| matches!(a, Action::Rollback { reason: 2, .. })));
    assert_eq!(m.mem, mem0);
    assert_eq!(m.dir, dir0, "the save file is as it was before the shim");
    assert_eq!(m.outside["/home/alice/notes.txt"], b"private");
    assert!(m.paused && !m.killed);
    assert_eq!(m.audits(m.adapt_agent, AuditKind::AdaptRolledBack), 1);
    assert_eq!(m.audits(m.provider, AuditKind::AdaptRolledBack), 1);
    // The failed shim is retired: unloaded, capability gone, unbound.
    assert_eq!(m.adapt.shims.len(), 0);
    assert_eq!(m.adapt.shims.instances(), 0);
    assert_eq!(m.export(false, bad), -13);
    assert_eq!(m.proc.resolve(&m.w32, m.slot), Some(Binding::Missing));
    // The provider is asked again, with the attempt count.
    assert_eq!(m.notices.last().unwrap(), &Notice { case, attempt: 1, symbol: xinput() });
    assert_eq!(m.images.len(), 1, "the checkpoint stays for the next attempt");

    // A good shim: runs cleanly through the window and is promoted.
    let good = m.install(false, case, Some(&good_shim()), None, &pad_tests());
    assert!(good > 0);
    let answers: Vec<u64> = (0..8).map(|_| m.step().unwrap()).collect();
    assert_eq!(answers, [1167, 1167, 1167, 1167, 160, 160, 1167, 1167]);
    m.tick(10 * MS);
    assert!(m.sandboxed, "still on trial");
    m.tick(50 * MS);
    assert!(!m.sandboxed);
    assert!(matches!(
        &m.log[m.log.len() - 3..],
        [Action::Leave { .. }, Action::Release { .. }, Action::Promote { .. }]
    ));
    assert!(m.adapt.engine.case_of(PID).is_none());
    assert!(m.images.is_empty());
    assert_eq!(m.store.live, 0, "checkpoint pages released");
    assert_eq!(m.adapt.engine.stats(), (1, 0, 1));
    assert_eq!(m.audits(m.provider, AuditKind::AdaptPromoted), 1);
    // The state the good shim produced is kept (committed).
    assert_eq!(m.counter(), 8);
    // Promoted: another process gets it without a soft-start.
    let mut other = Win32Process::new();
    let s = other.import("xinput1_4", "XInputGetStateEx", "").unwrap();
    assert!(matches!(other.resolve(&m.w32, s), Some(Binding::Shim(ShimRef { args: 2, .. }))));
}

#[test]
fn faults_denials_and_bad_exits_on_trial_roll_back_and_attempts_run_out() {
    let mut m = Machine::new(Policy { max_attempts: 3, ..Policy::default() });
    let case = m.until_missing();
    for (i, ev) in [Event::Fault, Event::Denied, Event::Exit(3)].into_iter().enumerate() {
        m.dir.get_mut(SAVE).unwrap().extend_from_slice(b" stale");
        assert!(m.install(false, case, Some(&good_shim()), None, &pad_tests()) > 0);
        assert_eq!(m.step(), Some(1167));
        m.dir.insert("new-file.tmp".to_string(), b"junk".to_vec());
        m.event(ev);
        assert_eq!(m.dir[SAVE], b"level 1", "attempt {i}");
        assert!(!m.dir.contains_key("new-file.tmp"));
        assert_eq!(m.counter(), 0);
    }
    // Three attempts failed: the symbol is given up, the checkpoint dropped,
    // the call fails cleanly with STATUS_ENTRYPOINT_NOT_FOUND.
    assert!(m.log.iter().any(|a| matches!(a, Action::GiveUp { .. })));
    assert_eq!(m.proc.resolve(&m.w32, m.slot), Some(Binding::Unavailable));
    assert!(!m.paused && !m.sandboxed);
    assert_eq!(m.store.live, 0);
    assert_eq!(m.adapt.engine.stats(), (0, 1, 3));
    assert_eq!(m.adapt.shims.len(), 0);
}

#[test]
fn a_clean_exit_passes_and_a_fuel_trap_fails() {
    let mut m = Machine::new(Policy::default());
    let case = m.until_missing();
    // A shim that never returns runs out of fuel on its first vector.
    assert_eq!(m.install(false, case, Some(&spin_shim()), None, &pad_tests()), -33);
    let mut fuelled = Machine::new(Policy::default());
    let c2 = fuelled.until_missing();
    // A native shim that fails once bound.
    assert_eq!(fuelled.install(false, c2, None, Some("broken"), &pad_tests()), -33);
    assert!(fuelled.install(false, c2, None, Some("xinput_no_pads"), &pad_tests()) > 0);
    assert_eq!(fuelled.step(), Some(1167));
    // Exit 0 inside the window: passes at once.
    fuelled.event(Event::Exit(0));
    assert!(fuelled.log.iter().any(|a| matches!(a, Action::Promote { .. })));
    assert!(!fuelled.sandboxed);
    // Events outside a trial change nothing.
    fuelled.event(Event::Fault);
    assert_eq!(fuelled.adapt.engine.stats(), (1, 0, 0));
}

#[test]
fn shims_are_verified_before_binding() {
    let sym = xinput();
    let mut s = Shims::new(&NATIVES, 100_000);
    let t = pad_tests();
    assert_eq!(s.install(&sym, 2, Code::Wasm(vec![0; 10]), t.clone()), Err(ShimError::BadModule));
    assert_eq!(s.install(&sym, 2, Code::Wasm(vec![0; 5000]), t.clone()), Err(ShimError::TooLarge));
    // Imports are refused: a shim has no host functions.
    let mut mb = ModuleBuilder::new();
    let log = mb.import("popcorn", "log", &[I32, I32], &[]);
    let f = mb.func(&[I32, I64], &[I32], &[], W::new().i32_const(0).i32_const(0).call(log).i32_const(1));
    mb.export_func("shim", f);
    assert_eq!(s.install(&sym, 2, Code::Wasm(mb.build()), t.clone()), Err(ShimError::BadModule));
    // Wrong export name or type.
    let mut mb = ModuleBuilder::new();
    let f = mb.func(&[I32], &[I32], &[], W::new().i32_const(1));
    mb.export_func("shim", f);
    assert_eq!(s.install(&sym, 2, Code::Wasm(mb.build()), t.clone()), Err(ShimError::BadExport));
    // Arity must match the hint; vectors must fit the arity.
    assert_eq!(s.install(&sym, 3, Code::Wasm(good_shim()), t.clone()), Err(ShimError::BadArity));
    assert_eq!(s.install(&sym, 2, Code::Wasm(good_shim()), vec![]), Err(ShimError::BadTests));
    let wrong = vec![SigTest { args: vec![0, 0], expect: 1 }];
    assert_eq!(s.install(&sym, 2, Code::Wasm(good_shim()), wrong), Err(ShimError::TestFailed(0)));
    assert_eq!(s.install(&sym, 2, Code::Native("nope".into()), t.clone()), Err(ShimError::UnknownNative));
    assert_eq!(s.instances(), 0, "every probe instance unloaded");
    // Accepted: i32 results are zero-extended, i32 arguments truncated.
    let id = s.install(&sym, 2, Code::Wasm(good_shim()), t.clone()).unwrap();
    assert_eq!(s.call(id, &[0x1_0000_0002, 0]), Ok(1167));
    assert_eq!(s.call(id, &[9]), Ok(160), "missing arguments are 0");
    assert_eq!(s.instances(), 1);
    let bad = s.install(&sym, 2, Code::Wasm(bad_shim()), t.clone()).unwrap();
    assert_eq!(s.call(bad, &[0, 0]), Ok(1167), "a fresh instance: the vectors did not count");
    assert_eq!(s.call(bad, &[0, 0]), Ok(1167));
    assert!(matches!(s.call(bad, &[0, 0]), Err(crate::Fault::Trap(popcorn_ext::Trap::MemoryOutOfBounds))));
    assert_eq!(s.get(bad).unwrap().faults, 1);
    s.remove(bad);
    s.remove(id);
    assert_eq!((s.len(), s.instances()), (0, 0));
    assert_eq!(s.call(id, &[]), Err(crate::Fault::Gone));
}

#[test]
fn install_is_capability_gated_and_case_checked() {
    let mut m = Machine::new(Policy::default());
    // No such case yet.
    assert_eq!(m.install(false, 1, Some(&good_shim()), None, &pad_tests()), -2);
    let case = m.until_missing();
    // A bad handle; module and native together; malformed vectors.
    let mut fake = m.install(true, case, Some(&good_shim()), None, &pad_tests());
    assert!(fake > 0, "WRITE is enough to install");
    m.event(Event::Fault);
    assert_eq!(m.export(true, fake), -13, "no export without the EXECUTE opt-in");
    fake = m.send(false, 0, &|w| w.u64("adapt", 999).u64("case", 1).u64("args", 2).bytes("tests", &[0; 24]));
    assert_eq!(fake, -13);
    let pc = m.provider_cap;
    let both = m.send(false, 0, &|w| {
        w.u64("adapt", pc)
            .u64("case", case)
            .u64("args", 2)
            .bytes("tests", &[0; 24])
            .bytes("module", &[1])
            .str("native", "x")
    });
    assert_eq!(both, -22);
    let short = m.send(false, 0, &|w| w.u64("adapt", pc).u64("case", case).u64("args", 2).bytes("tests", &[0; 20]));
    assert_eq!(short, -22);
    // While a shim is on trial the case takes no other.
    assert!(m.install(false, case, Some(&good_shim()), None, &pad_tests()) > 0);
    assert_eq!(m.install(false, case, Some(&good_shim()), None, &pad_tests()), -16);
    assert!(m.audits(m.provider, AuditKind::AdaptDenied) >= 3);
    // Revoking the service capability retires every shim derived from it:
    // the trial is rewound.
    m.reg.revoke(m.init, m.adapt_orig).unwrap();
    let a = m.adapt.sweep(&mut m.reg);
    assert!(matches!(&a[0], Action::Rollback { reason: crate::engine::RETIRED, .. }));
    m.apply(a);
    assert_eq!(m.adapt.shims.len(), 0);
    assert_eq!(m.dir[SAVE], b"level 1");
    assert_eq!(m.install(false, case, Some(&good_shim()), None, &pad_tests()), -13);
}

#[test]
fn exported_bundles_are_signed_and_anonymous() {
    let mut m = Machine::new(Policy::default());
    let case = m.until_missing();
    // The provider's module carries a custom section naming the user.
    let tagged = with_custom(good_shim(), "producers", b"built by alice on alice-desktop");
    let shim = m.install(false, case, Some(&tagged), None, &pad_tests());
    assert!(shim > 0);
    assert_eq!(m.export(false, shim), -11, "not verified yet");
    m.event(Event::Exit(0));
    let ticket = m.export(false, shim);
    assert!(ticket > 0);
    assert_eq!(m.audits(m.provider, AuditKind::AdaptExported), 1);
    assert_eq!(m.adapt.take_bundle(m.rogue, ticket as u64), None, "only the requester");
    let bytes = m.adapt.take_bundle(m.provider, ticket as u64).unwrap();
    assert_eq!(m.adapt.take_bundle(m.provider, ticket as u64), None, "handed out once");
    let signed = SignedBundle::from_bytes(&bytes).unwrap();
    let (b, fp) = signed.verify().unwrap();
    assert_eq!(
        (b.dll.as_str(), b.symbol.as_str(), b.signature_hint.as_str(), b.args),
        ("xinput1_4.dll", "XInputGetStateEx", "u32(u32,ptr)", 2)
    );
    assert_eq!(b.tests, pad_tests());
    let BundleCode::Wasm(code) = &b.code else { panic!("wasm") };
    assert_eq!(code, &good_shim(), "custom sections stripped, the code intact");
    // Zero PII: no protected identifier in any encoding, nowhere in the
    // signed bytes.
    m.adapt.forbidden.check(&signed.body).unwrap();
    for needle in [&b"alice"[..], b"Games", b"quest", b"42\0\0", &0xdead_beef_0042u64.to_le_bytes()] {
        assert!(!bytes.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle)), "{needle:?}");
    }
    // Integrity: any flipped bit is caught.
    for at in [10, signed.body.len() + 40, bytes.len() - 1] {
        let mut t = bytes.clone();
        t[at] ^= 1;
        let r = SignedBundle::from_bytes(&t).and_then(|s| s.verify());
        assert!(matches!(r, Err(BundleError::BadDigest | BundleError::BadSignature | BundleError::Malformed)), "{at}");
    }
    // A fresh key per bundle: two exports are unlinkable.
    let t2 = m.export(false, shim);
    let b2 = SignedBundle::from_bytes(&m.adapt.take_bundle(m.provider, t2 as u64).unwrap()).unwrap();
    let (_, fp2) = b2.verify().unwrap();
    assert_ne!(fp, fp2);
    assert_eq!(b2.body, signed.body, "same content");
    // Retiring stops it everywhere.
    assert_eq!(m.retire(shim), 0);
    assert!(m.log.iter().any(|a| matches!(a, Action::Retire { .. })));
    assert_eq!(m.export(false, shim), -13);
    assert_eq!(m.adapt.shims.instances(), 0);
}

#[test]
fn bundles_with_identifiers_are_refused() {
    let sym = xinput();
    let mut f = Forbidden::new();
    f.string("C:\\Users\\alice\\Saved Games");
    f.word(0x7ff6_1234_0000);
    f.word(7); // too small to scan for
    f.string("ab");
    assert_eq!(f.len(), 5, "the whole path, its 3 long components, one word");
    // A data segment holding the user name, in UTF-16 as Windows keeps it.
    let mut mb = ModuleBuilder::new();
    mb.memory(1, Some(1));
    let wide: Vec<u8> = "Alice".encode_utf16().flat_map(u16::to_le_bytes).collect();
    mb.data(0, &wide);
    let fn_ = mb.func(&[I32, I64], &[I32], &[], pads(W::new()));
    mb.export_func("shim", fn_);
    let b = Bundle::new(&sym, 2, &Code::Wasm(mb.build()), &pad_tests()).unwrap();
    assert!(matches!(SignedBundle::seal(&b, &f, &[1; 32], &[2; 32]), Err(BundleError::Leak(_))));
    // An address observed in the process, as a test vector.
    let t = vec![SigTest { args: vec![0x7ff6_1234_0000, 0], expect: 1167 }];
    let b = Bundle::new(&sym, 2, &Code::Wasm(good_shim()), &t).unwrap();
    assert!(matches!(SignedBundle::seal(&b, &f, &[1; 32], &[2; 32]), Err(BundleError::Leak(_))));
    // Clean.
    let b = Bundle::new(&sym, 2, &Code::Native("xinput_no_pads".into()), &pad_tests()).unwrap();
    let s = SignedBundle::seal(&b, &f, &[1; 32], &[2; 32]).unwrap();
    assert_eq!(s.verify().unwrap().0, b);
    // Names are re-validated; non-canonical bodies refused.
    let bad = MissingSymbol { dll: "C:\\x.dll".into(), symbol: "f".into(), signature_hint: String::new() };
    assert_eq!(Bundle::new(&bad, 0, &Code::Native("x".into()), &[]), Err(BundleError::BadName));
    let mut body = b.encode();
    body.push(0);
    assert_eq!(Bundle::decode(&body), Err(BundleError::Malformed));
    assert_eq!(strip_custom(b"\0asm\x01\0\0\0\x01\x05"), Err(BundleError::BadModule));
}

#[test]
fn a_failed_rewind_kills_and_waits_time_out() {
    let mut e = Engine::new(Policy { wait_ns: 100, window_ns: 10, ..Policy::default() });
    let [Action::Checkpoint { case, .. }] = &e.missing(7, xinput())[..] else { panic!() };
    let case = *case;
    assert_eq!(e.case(case).unwrap().stage, Stage::Checkpointing);
    assert_eq!(e.checkpointed(case, Ok(5), 0), vec![Action::Notify { case }]);
    let shim = ShimRef { id: 1, args: 2 };
    assert!(matches!(&e.installed(case, shim, 0).unwrap()[..], [Action::Bind { .. }]));
    assert!(e.on_trial(7));
    assert!(matches!(&e.event(7, Event::Fault)[..], [Action::Rollback { checkpoint: 5, .. }]));
    assert_eq!(e.rolled_back(case, Err(-5), 0), vec![Action::Kill { pid: 7 }, Action::Release { checkpoint: 5 }]);
    assert!(e.case_of(7).is_none());
    // No provider answers in time: given up.
    let [Action::Checkpoint { case, .. }] = &e.missing(8, xinput())[..] else { panic!() };
    let case = *case;
    e.checkpointed(case, Ok(6), 1_000);
    assert_eq!(e.tick(1_050), vec![]);
    assert!(matches!(
        &e.tick(1_100)[..],
        [Action::GiveUp { pid: 8, .. }, Action::Leave { .. }, Action::Release { checkpoint: 6 }]
    ));
    // A failed checkpoint gives up at once; a late one is released.
    let [Action::Checkpoint { case, .. }] = &e.missing(9, xinput())[..] else { panic!() };
    let case = *case;
    assert!(matches!(&e.checkpointed(case, Err(-95), 0)[..], [Action::GiveUp { .. }, Action::Leave { .. }]));
    assert_eq!(e.checkpointed(case, Ok(8), 0), vec![Action::Release { checkpoint: 8 }]);
    // A process that exits while waiting: its checkpoint is dropped.
    let [Action::Checkpoint { case, .. }] = &e.missing(10, xinput())[..] else { panic!() };
    let case = *case;
    e.checkpointed(case, Ok(9), 0);
    assert_eq!(e.exited(10), vec![Action::Release { checkpoint: 9 }]);
    assert_eq!(e.cases().count(), 0);
    assert!(e.case(case).is_none());
}
