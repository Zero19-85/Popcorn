//! Ring-3 self-test (feature `selftest-user`): SYSCALL/SYSRET round trips
//! on the BSP and an AP, a user-space producer driving a dominion-ring in
//! shared memory through a doorbell syscall, user faults turned into exits,
//! timer preemption and resumption, entry refusals, and teardown.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use cherub_cap::Rights;
use dominion_ring::queue::{HEAD, HEADER_WORDS};
use dominion_ring::{Cqe, Entry, RingConfig, Server, Sqe};
use ophanim_agent::{Budget, with_registry};
use seraph_frame::addr::PageSize;
use seraph_frame::paging::{self, AddressSpace, UserAccess};
use seraph_frame::selftest::{sentinel, user_mode, user_sys, user_test_program};
use seraph_frame::shm::SharedMemory;
use seraph_frame::sync::SpinLock;
use seraph_frame::user::{self, Exit, Refusal, UserContext};
use seraph_frame::{mem, smp};

use crate::ipc::{self, RINGS};
use crate::{kprintln, platform};

const CODE_VA: u64 = 0x40_0000;
const STACK_VA: u64 = 0x7fff_0000;
const STACK_PAGES: u64 = 2;
const STACK_TOP: u64 = STACK_VA + STACK_PAGES * 4096;
const RING_VA: u64 = 0x1000_0000;
const ECHOES: u64 = 20_000;
const RING_OPS: u64 = 1_000;
const ENOSYS: u64 = (-38i64) as u64;

/// How a program run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// SYS_EXIT(status, value, extra).
    Exited([u64; 3]),
    Fault {
        vector: u8,
        error_code: u64,
        cr2: u64,
    },
    Refused(Refusal),
    /// Preempted more often than allowed.
    TimedOut,
}

#[derive(Clone, Copy, Debug, Default)]
struct Stats {
    syscalls: u64,
    preemptions: u64,
}

fn frame() -> mem::PhysFrame {
    // Claimed frames are zero (`mem::claim`).
    cherub_mm::frames().and_then(|a| a.alloc(PageSize::Size4K)).expect("selftest: out of frames")
}

/// A process with the test program at `CODE_VA` (r-x) and a stack (rw-).
fn process() -> AddressSpace {
    let space = AddressSpace::new().expect("selftest: address space");
    let code = user_test_program();
    assert!(code.len() <= 4096, "selftest: user program larger than a page");
    let page = frame();
    for (i, chunk) in code.chunks(8).enumerate() {
        let mut w = [0u8; 8];
        w[..chunk.len()].copy_from_slice(chunk);
        page.write_u64(i as u64 * 8, u64::from_le_bytes(w));
    }
    space.map_user_frame(CODE_VA, page, UserAccess::ReadExecute).map_err(|(e, _)| e).expect("map code");
    for i in 0..STACK_PAGES {
        space
            .map_user_frame(STACK_VA + i * 4096, frame(), UserAccess::ReadWrite)
            .map_err(|(e, _)| e)
            .expect("map stack");
    }
    space
}

fn context(mode: u64) -> UserContext {
    let mut c = UserContext::new(CODE_VA, STACK_TOP);
    c.regs.rdi = mode;
    c
}

/// Run until exit/fault; serve syscalls (echo, ring doorbell through `ring`).
fn drive(
    ctx: &mut UserContext,
    space: &AddressSpace,
    mut ring: Option<&mut Server>,
    max_preempt: u64,
) -> (Outcome, Stats) {
    let mut st = Stats::default();
    loop {
        match user::run(ctx, space) {
            Exit::Syscall => {
                st.syscalls += 1;
                let sc = ctx.syscall();
                let ret = match sc.nr {
                    user_sys::EXIT => return (Outcome::Exited([sc.args[0], sc.args[1], sc.args[2]]), st),
                    user_sys::ECHO => sc.args[0].wrapping_add(1),
                    user_sys::REWRITE => {
                        ctx.regs.rcx = sentinel(1);
                        ctx.regs.r11 = sentinel(11);
                        ctx.regs.rflags |= 1; // CF
                        0
                    }
                    user_sys::RING_ENTER => match ring.as_deref_mut() {
                        Some(s) => match s.serve(usize::MAX, |sqe| {
                            if sqe.opcode == 1 { sqe.addr.wrapping_add(sqe.arg) as i64 } else { -22 }
                        }) {
                            Ok(n) => n as u64,
                            Err(_) => (-5i64) as u64,
                        },
                        None => ENOSYS,
                    },
                    _ => ENOSYS,
                };
                ctx.set_return(ret);
            }
            Exit::Interrupted { vector } => {
                assert_eq!(vector, seraph_frame::irq::TIMER_VECTOR, "selftest: unexpected preempting vector");
                st.preemptions += 1;
                if st.preemptions > max_preempt {
                    return (Outcome::TimedOut, st);
                }
            }
            Exit::Fault { vector, error_code, cr2 } => return (Outcome::Fault { vector, error_code, cr2 }, st),
            Exit::Refused(r) => return (Outcome::Refused(r), st),
        }
    }
}

static AP_SPACE: SpinLock<Option<AddressSpace>> = SpinLock::new(None);
static AP_RESULT: SpinLock<Option<(Outcome, Stats, u64, u64)>> = SpinLock::new(None);
static AP_GS: AtomicU64 = AtomicU64::new(0);

/// Echo round trips on the calling CPU; returns (outcome, stats, ns, final RFLAGS).
fn echo(space: &AddressSpace) -> (Outcome, Stats, u64, u64) {
    let mut ctx = context(user_mode::ECHO);
    ctx.regs.rsi = ECHOES;
    // Hostile RFLAGS (IOPL 3, NT, AC, TF) must be sanitised away.
    ctx.regs.rflags = 0x3000 | (1 << 14) | (1 << 18) | (1 << 8);
    let t0 = platform::now_ns();
    let (out, st) = drive(&mut ctx, space, None, 10_000);
    (out, st, platform::now_ns() - t0, ctx.regs.rflags)
}

fn echo_on_ap(_: usize) {
    let space = AP_SPACE.lock().clone().expect("space");
    let r = echo(&space);
    AP_GS.store(smp::read_gs_base(), Ordering::Relaxed);
    *AP_RESULT.lock() = Some(r);
}

fn check_echo(cpu: usize, (out, st, ns, rflags): (Outcome, Stats, u64, u64)) {
    assert_eq!(out, Outcome::Exited([0, ECHOES, out_extra(out)]), "selftest: echo on cpu{cpu} failed: {out:?}");
    assert_eq!(st.syscalls, ECHOES + 2, "selftest: syscall count");
    assert_eq!(rflags & 0x3000, 0, "selftest: user ran with IOPL 3");
    assert_eq!(rflags & (1 << 14 | 1 << 18 | 1 << 8), 0, "selftest: NT/AC/TF leaked into Ring 3");
    kprintln!(
        "selftest: cpu{} {} SYSCALL/SYSRET round trips in {} ms ({} ns each), {} preemptions resumed via IRETQ; callee state + sentinels intact",
        cpu,
        ECHOES,
        ns / 1_000_000,
        ns / ECHOES,
        st.preemptions
    );
}

fn out_extra(o: Outcome) -> u64 {
    match o {
        Outcome::Exited(a) => a[2],
        _ => 0,
    }
}

pub fn user() {
    assert!(smp::cpu_count() >= 2, "selftest: user needs -smp >= 2");
    let f = user::features();
    assert!(f.syscall, "selftest: SYSCALL not configured");
    let owned0 = mem::census().owned;
    let shared0 = paging::region_stats().shared;
    let freed0 = paging::region_stats().tables_freed;

    // ---- Address-space isolation as the page tables see it ----
    let space = process();
    let t = space.translate_user(CODE_VA).expect("code mapped");
    assert!(t.user && t.executable && !t.writable, "selftest: code page {t:?}");
    let t = space.translate_user(STACK_VA).expect("stack mapped");
    assert!(t.user && t.writable && !t.executable, "selftest: stack page {t:?}");
    let kernel_va = user as fn() as usize as u64;
    let t = space.translate_user(kernel_va).expect("kernel half shared");
    assert!(!t.user, "selftest: kernel text reachable from Ring 3");
    assert!(space.translate_user(CODE_VA + 0x10_0000).is_none());

    // ---- SYSCALL/SYSRET round trips: BSP, then an AP ----
    let gs = smp::read_gs_base();
    let r0 = smp::return_stats();
    let bsp = echo(&space);
    let r1 = smp::return_stats();
    // Every echo (and the unknown call) resumes with SYSRETQ; only the first
    // entry and the preemptions take IRETQ (no other CPU runs Ring 3 now).
    assert_eq!(r1.sysret - r0.sysret, ECHOES + 1, "selftest: SYSCALL returns not on SYSRETQ");
    assert_eq!(r1.iret - r0.iret, 1 + bsp.1.preemptions, "selftest: IRETQ entries");
    check_echo(0, bsp);
    assert_eq!(smp::read_gs_base(), gs, "selftest: GS base not restored after Ring 3 (user loaded a null GS)");
    *AP_SPACE.lock() = Some(space.clone());
    smp::run_on(1, echo_on_ap, 0).expect("run_on cpu1");
    check_echo(1, AP_RESULT.lock().take().expect("AP result"));
    assert_eq!(AP_GS.load(Ordering::Relaxed), smp::cpu_info(1).expect("cpu1").gs_base, "selftest: AP GS base");
    drop(AP_SPACE.lock().take());

    // ---- Resume hygiene: SYSRETQ only when RCX/R11 still hold RIP/RFLAGS ----
    let r0 = smp::return_stats();
    let mut ctx = context(user_mode::RESUME);
    let (out, st) = drive(&mut ctx, &space, None, 100);
    let r1 = smp::return_stats();
    assert_eq!(out, Outcome::Exited([0, 2, out_extra(out)]), "selftest: resume hygiene (6 + step = failed step)");
    // First entry + the REWRITE return (+ preemptions) on IRETQ, the echo on SYSRETQ.
    assert_eq!(r1.sysret - r0.sysret, 1, "selftest: plain return not on SYSRETQ");
    assert_eq!(r1.iret - r0.iret, 2 + st.preemptions, "selftest: rewritten context not resumed with IRETQ");
    kprintln!(
        "selftest: a rewritten RCX/R11/RFLAGS came back exactly via IRETQ, a plain return via SYSRETQ (RCX = next RIP, R11 = RFLAGS), SS 0x2b"
    );

    // ---- User-space producer on a shared-memory dominion-ring ----
    assert_eq!((HEAD, HEADER_WORDS, Sqe::WORDS, Cqe::WORDS), (8, 16, 4, 2), "selftest: ring ABI used by the program");
    let init = ipc::init_agent();
    let (proc_agent, to_proc) = with_registry(|r| {
        let auth = r.agent(init).expect("init").self_cap();
        r.spawn(init, auth, "user0", Budget::ZERO, Rights::READ)
    })
    .expect("spawn user0");
    let cfg = RingConfig::new(32, Some(16), false).expect("geometry");
    let shm = SharedMemory::new(1).expect("shared memory");
    assert!(cfg.words() <= shm.words().len());
    let (claim, mut server, cap) = {
        let mut rings = RINGS.lock();
        with_registry(|r| {
            let (_, cap) = rings.create(r, init, cfg, Arc::new(shm.clone())).expect("ring");
            let user_cap = r.delegate(init, cap, to_proc, Rights::READ | Rights::WRITE).expect("delegate");
            let claim = rings.attach_user(r, proc_agent, user_cap).expect("attach user");
            assert!(rings.attach_user(r, proc_agent, user_cap).is_err(), "selftest: two user claims");
            (claim, rings.server(r, init, cap).expect("server"), cap)
        })
    };
    let region = claim.ring().backing().shared_memory().expect("frame-backed ring").clone();
    space.map_user_shared(RING_VA, &region, true).expect("map ring");
    let t = space.translate_user(RING_VA).expect("ring mapped");
    assert!(t.user && t.writable && !t.executable && t.pa == region.page_pa(0));
    let mut ctx = context(user_mode::RING);
    ctx.regs.rsi = RING_VA + cfg.sq_offset() as u64 * 8;
    ctx.regs.rdx = RING_VA + cfg.cq_offset() as u64 * 8;
    ctx.regs.r10 = RING_OPS;
    ctx.regs.r8 = 32;
    ctx.regs.r9 = 16;
    let (out, st) = drive(&mut ctx, &space, Some(&mut server), 10_000);
    let expect: u64 = (0..RING_OPS).map(|i| i + 1000).sum();
    let Outcome::Exited([0, sum, doorbells]) = out else { panic!("selftest: user ring program: {out:?}") };
    assert_eq!(sum, expect, "selftest: completion results");
    assert!(doorbells >= RING_OPS / 16, "selftest: CQ backpressure not exercised ({doorbells} doorbells)");
    assert_eq!(claim.ring().sq().expect("sq").len_hint(), 0, "selftest: SQ not drained");
    kprintln!(
        "selftest: Ring 3 produced {} SQEs into a shared SPSC ring at {:#x} (SQ 32, CQ 16); {} doorbell syscalls, completions reaped in user space, sum {}",
        RING_OPS,
        RING_VA,
        doorbells,
        sum
    );
    let _ = st;
    // Revocation: the kernel sees it through the claim and unmaps the ring;
    // then the owner destroys it (the memory goes with the last endpoint).
    {
        let mut rings = RINGS.lock();
        with_registry(|r| {
            assert_eq!(rings.revoke(r, init, cap), Ok(1));
            assert_eq!(
                rings.destroy(r, proc_agent, cap),
                Err(dominion_ring::RingError::Denied(ophanim_agent::AgentError::Cap(cherub_cap::CapError::WrongTable)))
            );
            assert_eq!(rings.destroy(r, init, cap), Ok(1));
        });
    }
    assert!(claim.is_revoked());
    assert_eq!(server.take(), Err(dominion_ring::RingError::Revoked));
    assert!(matches!(space.unmap_user(RING_VA), Ok(None)), "selftest: unmap shared ring");
    assert!(space.translate_user(RING_VA).is_none());
    drop((claim, server, region, shm));
    with_registry(|r| r.exit(proc_agent)).expect("user0 exit");

    // ---- Faults become exits; the kernel carries on ----
    let mut ctx = context(user_mode::READ_KERNEL);
    ctx.regs.rsi = kernel_va;
    let (out, _) = drive(&mut ctx, &space, None, 100);
    assert_eq!(out, Outcome::Fault { vector: 14, error_code: 0b101, cr2: kernel_va }, "selftest: kernel read");
    let (out, _) = drive(&mut context(user_mode::PRIVILEGED), &space, None, 100);
    assert_eq!(out, Outcome::Fault { vector: 13, error_code: 0, cr2: out_cr2(out) }, "selftest: cli");
    // UMIP: Ring 3 cannot read the GDT's (kernel) address with SGDT.
    let (out, _) = drive(&mut context(user_mode::SGDT), &space, None, 100);
    let umip = if user::features().umip {
        assert_eq!(out, Outcome::Fault { vector: 13, error_code: 0, cr2: out_cr2(out) }, "selftest: sgdt under UMIP");
        "sgdt #GP (UMIP)"
    } else {
        assert!(matches!(out, Outcome::Exited([0, _, _])), "selftest: sgdt without UMIP: {out:?}");
        "sgdt allowed (no UMIP on this CPU)"
    };
    let (out, _) = drive(&mut context(user_mode::WRITE_CODE), &space, None, 100);
    assert!(
        matches!(out, Outcome::Fault { vector: 14, error_code: 0b111, cr2 } if (CODE_VA..CODE_VA + 4096).contains(&cr2)),
        "selftest: write to code: {out:?}"
    );
    let (out, _) = drive(&mut context(user_mode::EXEC_STACK), &space, None, 100);
    assert!(
        matches!(out, Outcome::Fault { vector: 14, error_code: 0x15, cr2 } if (STACK_VA..STACK_TOP).contains(&cr2)),
        "selftest: execute stack: {out:?}"
    );
    let mut ctx = UserContext::new(CODE_VA + 0x10_0000, STACK_TOP);
    let (out, _) = drive(&mut ctx, &space, None, 100);
    assert_eq!(
        out,
        Outcome::Fault { vector: 14, error_code: 0x14, cr2: CODE_VA + 0x10_0000 },
        "selftest: unmapped fetch"
    );
    kprintln!(
        "selftest: user faults -> exits: kernel read #PF(5), cli #GP, {umip}, code write #PF(7), NX stack #PF(0x15), unmapped #PF(0x14)"
    );

    // ---- Preemption: the timer takes the CPU back; resuming continues exactly ----
    let mut ctx = context(user_mode::SPIN);
    let ss0 = smp::return_stats().ss_reloads;
    let mut last = 0;
    let code_len = user_test_program().len() as u64;
    for round in 0..5 {
        match user::run(&mut ctx, &space) {
            Exit::Interrupted { vector } => assert_eq!(vector, seraph_frame::irq::TIMER_VECTOR),
            other => panic!("selftest: spin round {round}: {other:?}"),
        }
        assert!(ctx.regs.rbx > last, "selftest: spin counter did not advance ({} -> {})", last, ctx.regs.rbx);
        assert!((CODE_VA..CODE_VA + code_len).contains(&ctx.regs.rip), "selftest: preempted outside the program");
        last = ctx.regs.rbx;
    }
    // Each preemption left SS null in the kernel; the next entry reloaded it.
    let ss = smp::return_stats().ss_reloads - ss0;
    assert!(ss >= 4, "selftest: SS not reloaded after Ring-3 traps ({ss})");
    kprintln!(
        "selftest: Ring 3 spin loop preempted 5x by the {} timer and resumed (counter {}); SS reloaded on {} entries after a Ring-3 trap",
        seraph_frame::apic::mode().map_or("LAPIC", |m| m.name()),
        last,
        ss
    );

    // ---- Refusals ----
    let mut bad = UserContext::new(kernel_va, STACK_TOP);
    assert_eq!(user::run(&mut bad, &space), Exit::Refused(Refusal::BadRip));
    let mut bad = UserContext::new(CODE_VA, paging::user_limit());
    assert_eq!(user::run(&mut bad, &space), Exit::Refused(Refusal::BadRsp));
    assert_eq!(user::run(&mut context(0), &AddressSpace::kernel()), Exit::Refused(Refusal::KernelSpace));
    assert_eq!(
        space.map_user_frame(paging::user_limit(), frame(), UserAccess::ReadOnly).map_err(|(e, f)| {
            cherub_mm::frames().expect("frames").free(f);
            e
        }),
        Err(paging::MapError::NotCanonical)
    );
    // The top user page is reserved (Linux's TASK_SIZE_MAX): nothing ends on
    // the canonical boundary, so no SYSCALL can return RCX = user_limit().
    let top = paging::user_top();
    assert_eq!(top, paging::user_limit() - 4096);
    assert_eq!(
        space.map_user_frame(top, frame(), UserAccess::ReadExecute).map_err(|(e, f)| {
            cherub_mm::frames().expect("frames").free(f);
            e
        }),
        Err(paging::MapError::Reserved),
        "selftest: the top user page was mapped"
    );
    space.map_user_frame(top - 4096, frame(), UserAccess::ReadOnly).expect("selftest: the page below the top");
    let below = space.unmap_user(top - 4096).expect("selftest: unmap below the top").expect("frame");
    cherub_mm::frames().expect("frames").free(below);
    // RIP = user_limit() is what a SYSCALL ending there would leave: refused,
    // never entered, never SYSRET.
    let mut bad = UserContext::new(paging::user_limit(), STACK_TOP);
    assert_eq!(user::run(&mut bad, &space), Exit::Refused(Refusal::BadRip));
    let mut bad = UserContext::new(paging::user_limit() - 2, STACK_TOP);
    assert!(
        matches!(user::run(&mut bad, &space), Exit::Fault { vector: 14, cr2, .. } if cr2 == paging::user_limit() - 2),
        "selftest: a fetch from the reserved top page must fault"
    );
    kprintln!(
        "selftest: top user page {:#x}..{:#x} reserved: map refused, RIP {:#x} refused, a fetch at {:#x} faults",
        top,
        paging::user_limit(),
        paging::user_limit(),
        paging::user_limit() - 2
    );

    // ---- Teardown frees every user page and table ----
    drop(space);
    let rs = paging::region_stats();
    assert_eq!(mem::census().owned, owned0, "selftest: user frames leaked");
    assert_eq!(rs.shared, shared0, "selftest: shared region leaked");
    assert!(rs.tables_freed > freed0, "selftest: user page tables not freed");
    kprintln!(
        "selftest: address space dropped: user frames, shared ring and {} page tables returned",
        rs.tables_freed - freed0
    );
    kprintln!(
        "selftest: SMEP {}, SMAP {}, UMIP {}, STAR {:#x}, FMASK {:#x}",
        if f.smep { "on" } else { "off" },
        if f.smap { "on" } else { "off" },
        if f.umip { "on" } else { "off" },
        f.star,
        f.fmask
    );
    kprintln!("selftest: user OK");
}

fn out_cr2(o: Outcome) -> u64 {
    match o {
        Outcome::Fault { cr2, .. } => cr2,
        _ => u64::MAX,
    }
}
