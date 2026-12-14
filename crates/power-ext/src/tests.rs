use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::ValType::{I32, I64};
use crate::build::{Bt, Code, ModuleBuilder, op, samples};
use crate::exec::{Fuel, Instance, Status, Trap};
use crate::host::{Class, Host, NoHost};
use crate::runtime::{Hook, InvokeError, LoadOptions, Runtime, Verdict};
use crate::{Invalid, Limits, LoadError, Module};

fn parse(bytes: &[u8]) -> Result<Module, LoadError> {
    Module::parse(bytes, &Limits::DEFAULT)
}

fn one(params: &[crate::ValType], results: &[crate::ValType], locals: &[(u32, crate::ValType)], code: Code) -> Vec<u8> {
    let mut m = ModuleBuilder::new();
    m.memory(1, Some(2)).export_memory("memory");
    let f = m.func(params, results, locals, code);
    m.export_func("f", f);
    m.build()
}

fn invalid(bytes: &[u8]) -> Invalid {
    match parse(bytes) {
        Err(LoadError::Invalid { why, .. }) => why,
        other => panic!("expected a validation error, got {other:?}"),
    }
}

fn instance(bytes: &[u8]) -> Instance {
    Instance::new(parse(bytes).expect("valid"), &Limits::DEFAULT).expect("instantiates")
}

fn run(bytes: &[u8], args: &[u64]) -> Result<Vec<u64>, Trap> {
    let mut i = instance(bytes);
    let f = i.module().export_func("f").expect("export f");
    i.invoke(f, args, &mut Fuel::new(1_000_000), &mut NoHost)
}

fn run1(bytes: &[u8], args: &[u64]) -> u64 {
    run(bytes, args).expect("no trap")[0]
}

// ---------------------------------------------------------------------
// The verifier
// ---------------------------------------------------------------------

#[test]
fn malformed_binaries_are_refused() {
    let good = samples::fib();
    assert!(parse(&good).is_ok());
    assert!(matches!(parse(b""), Err(LoadError::Malformed { .. })));
    assert!(matches!(parse(b"\0asx\x01\0\0\0"), Err(LoadError::Malformed { what: "bad magic", .. })));
    assert!(matches!(parse(b"\0asm\x02\0\0\0"), Err(LoadError::Malformed { what: "unknown version", .. })));
    // A truncated module is valid only if it ends exactly between sections;
    // every other cut is refused (and nothing panics).
    let mut boundaries = vec![8usize];
    let mut at = 8;
    while at < good.len() {
        let mut size = 0usize;
        let mut shift = 0;
        let mut i = at + 1;
        loop {
            let b = good[i];
            size |= usize::from(b & 0x7f) << shift;
            shift += 7;
            i += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        at = i + size;
        boundaries.push(at);
    }
    for n in 8..good.len() {
        if !boundaries.contains(&n) {
            assert!(parse(&good[..n]).is_err(), "truncated to {n} bytes");
        }
    }
    // Cut between sections: valid only before the function section (a
    // function section without its code section is malformed).
    assert!(parse(&good[..boundaries[1]]).is_ok(), "types only");
    assert!(parse(&good[..boundaries[2]]).is_err(), "functions without code");
    // A section size that runs past the end.
    let mut b = good.clone();
    b[9] = 0x7f;
    assert!(matches!(parse(&b), Err(LoadError::Malformed { .. })));
    // Sections out of order: export (7) before type (1).
    let mut m = Vec::from(&b"\0asm\x01\0\0\0"[..]);
    m.extend_from_slice(&[7, 1, 0, 1, 1, 0]);
    assert!(matches!(parse(&m), Err(LoadError::Malformed { what: "section out of order or repeated", .. })));
    // An overlong LEB128 (u32 in 6 bytes) and unused bits set.
    let mut m = Vec::from(&b"\0asm\x01\0\0\0"[..]);
    m.extend_from_slice(&[1, 6, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00]);
    assert!(matches!(parse(&m), Err(LoadError::Malformed { what: "integer representation too long", .. })));
    let mut m = Vec::from(&b"\0asm\x01\0\0\0"[..]);
    m.extend_from_slice(&[1, 5, 0xff, 0xff, 0xff, 0xff, 0x7f]);
    assert!(matches!(parse(&m), Err(LoadError::Malformed { what: "integer representation too long", .. })));
    // Unknown opcode; body without its end; code after the end.
    let mut mb = ModuleBuilder::new();
    mb.func_raw(&[], &[], &[0x00, 0xff, 0x0b]);
    assert!(matches!(parse(&mb.build()), Err(LoadError::Malformed { what: "unknown opcode", .. })));
    let mut mb = ModuleBuilder::new();
    mb.func_raw(&[], &[], &[0x00, 0x01]);
    assert!(matches!(parse(&mb.build()), Err(LoadError::Malformed { what: "function body without its end", .. })));
    let mut mb = ModuleBuilder::new();
    mb.func_raw(&[], &[], &[0x00, 0x0b, 0x01]);
    assert!(matches!(parse(&mb.build()), Err(LoadError::Malformed { what: "code after the function's end", .. })));
    // Duplicate export names.
    let mut mb = ModuleBuilder::new();
    let f = mb.func(&[], &[], &[], Code::new());
    mb.export_func("a", f).export_func("a", f);
    assert!(matches!(parse(&mb.build()), Err(LoadError::Malformed { what: "duplicate export name", .. })));
}

#[test]
fn stack_underflow_and_type_errors_are_refused() {
    // i32.add with one operand.
    assert_eq!(invalid(&one(&[], &[I32], &[], Code::new().i32_const(1).op(op::I32_ADD))), Invalid::StackUnderflow);
    // drop on an empty stack; return with nothing for an i32 result.
    assert_eq!(invalid(&one(&[], &[], &[], Code::new().drop())), Invalid::StackUnderflow);
    assert_eq!(invalid(&one(&[], &[I32], &[], Code::new().return_())), Invalid::StackUnderflow);
    // A block cannot pop what its parent pushed.
    let c = Code::new().i32_const(1).block(Bt::Empty).drop().end().drop();
    assert_eq!(invalid(&one(&[], &[], &[], c)), Invalid::StackUnderflow);
    // Mixed types.
    assert_eq!(
        invalid(&one(&[], &[I32], &[], Code::new().i32_const(1).i64_const(2).op(op::I32_ADD))),
        Invalid::TypeMismatch
    );
    assert_eq!(invalid(&one(&[], &[I64], &[], Code::new().i32_const(1))), Invalid::TypeMismatch);
    // Extra values at the end of a block / function.
    assert_eq!(invalid(&one(&[], &[], &[], Code::new().i32_const(1))), Invalid::ExtraValues);
    // `if` without `else` must pass its parameters through.
    let c = Code::new().i32_const(1).if_(Bt::Val(I32)).i32_const(2).end().drop();
    assert_eq!(invalid(&one(&[], &[], &[], c)), Invalid::TypeMismatch);
    // `else` outside an `if`.
    assert_eq!(invalid(&one(&[], &[], &[], Code::new().block(Bt::Empty).else_().end())), Invalid::BadNesting);
    // Bad indices.
    assert_eq!(invalid(&one(&[], &[], &[], Code::new().br(1))), Invalid::BadLabel);
    assert_eq!(invalid(&one(&[I32], &[], &[], Code::new().local_get(1).drop())), Invalid::BadLocal);
    assert_eq!(invalid(&one(&[], &[], &[], Code::new().call(9))), Invalid::BadFunction);
    assert_eq!(invalid(&one(&[], &[], &[], Code::new().global_get(0).drop())), Invalid::BadGlobal);
    // An immutable global cannot be set.
    let mut mb = ModuleBuilder::new();
    let g = mb.global(I32, false, 7);
    mb.func(&[], &[], &[], Code::new().i32_const(1).global_set(g));
    assert_eq!(invalid(&mb.build()), Invalid::ImmutableGlobal);
    // Memory instructions need a memory and natural alignment.
    let mut mb = ModuleBuilder::new();
    mb.func(&[], &[I32], &[], Code::new().i32_const(0).mem(op::I32_LOAD, 2, 0));
    assert_eq!(invalid(&mb.build()), Invalid::NoMemory);
    assert_eq!(
        invalid(&one(&[], &[I32], &[], Code::new().i32_const(0).mem(op::I32_LOAD, 3, 0))),
        Invalid::BadAlignment
    );
    // br_table targets of different arity.
    let c = Code::new()
        .block(Bt::Val(I32))
        .block(Bt::Empty)
        .i32_const(0)
        .i32_const(0)
        .br_table(&[0], 1)
        .end()
        .i32_const(0)
        .end()
        .drop();
    assert_eq!(invalid(&one(&[], &[], &[], c)), Invalid::BranchArity);
    // Code after an unconditional branch is type-checked against a
    // polymorphic stack, not skipped.
    let ok = Code::new().block(Bt::Val(I32)).i32_const(1).br(0).op(op::I32_ADD).end();
    assert!(parse(&one(&[], &[I32], &[], ok)).is_ok());
    let bad = Code::new().block(Bt::Val(I32)).i32_const(1).br(0).i64_const(1).op(op::I32_ADD).end();
    assert_eq!(invalid(&one(&[], &[I32], &[], bad)), Invalid::TypeMismatch);
}

#[test]
fn features_outside_the_subset_are_refused() {
    let unsupported = |b: &[u8]| matches!(parse(b), Err(LoadError::Unsupported { .. }));
    // A float type, a float op, call_indirect, a table.
    let mut mb = ModuleBuilder::new();
    mb.func_raw(&[], &[], &[0x01, 0x01, 0x7d, 0x0b]); // one f32 local
    assert!(unsupported(&mb.build()));
    assert!(unsupported(&one(&[], &[], &[], Code::new().op(op::F32_ADD))));
    assert!(unsupported(&one(&[], &[], &[], Code::new().i32_const(0).raw(&[0x11, 0, 0]))));
    let mut m = Vec::from(&b"\0asm\x01\0\0\0"[..]);
    m.extend_from_slice(&[4, 4, 1, 0x70, 0, 1]);
    assert!(unsupported(&m));
    // Imports must be known host functions with their exact signatures.
    let mut mb = ModuleBuilder::new();
    mb.import("aetherion", "format_disk", &[], &[]);
    assert_eq!(parse(&mb.build()).unwrap_err(), LoadError::UnknownImport);
    let mut mb = ModuleBuilder::new();
    mb.import("env", "log", &[I32, I32], &[]);
    assert_eq!(parse(&mb.build()).unwrap_err(), LoadError::UnknownImport);
    let mut mb = ModuleBuilder::new();
    mb.import("aetherion", "log", &[I64], &[]);
    assert_eq!(parse(&mb.build()).unwrap_err(), LoadError::UnknownImport);
    // Limits: memory pages, module size.
    let mut mb = ModuleBuilder::new();
    mb.memory(17, None);
    assert_eq!(parse(&mb.build()).unwrap_err(), LoadError::Limit("memory pages"));
    let big = vec![0u8; Limits::DEFAULT.module_bytes + 1];
    assert_eq!(parse(&big).unwrap_err(), LoadError::Limit("module size"));
    // A data segment past the end of memory fails at instantiation.
    let mut mb = ModuleBuilder::new();
    mb.memory(1, Some(1)).data(65_534, b"abc");
    let m = parse(&mb.build()).unwrap();
    assert_eq!(Instance::new(m, &Limits::DEFAULT).unwrap_err(), LoadError::DataOutOfBounds);
}

// ---------------------------------------------------------------------
// The interpreter
// ---------------------------------------------------------------------

#[test]
fn integer_semantics_match_webassembly() {
    let bin = |o: u8, t: crate::ValType| one(&[t, t], &[t], &[], Code::new().local_get(0).local_get(1).op(o));
    let i32b = |o, a: i32, b: i32| run(&bin(o, I32), &[a as u32 as u64, b as u32 as u64]).map(|v| v[0] as u32 as i32);
    assert_eq!(i32b(op::I32_ADD, i32::MAX, 1), Ok(i32::MIN));
    assert_eq!(i32b(op::I32_SUB, 0, 1), Ok(-1));
    assert_eq!(i32b(op::I32_MUL, 0x10000, 0x10000), Ok(0));
    assert_eq!(i32b(op::I32_DIV_S, -7, 2), Ok(-3));
    assert_eq!(i32b(op::I32_DIV_U, -7, 2), Ok(0x7fff_fffc));
    assert_eq!(i32b(op::I32_REM_S, -7, 2), Ok(-1));
    assert_eq!(i32b(op::I32_REM_S, i32::MIN, -1), Ok(0));
    assert_eq!(i32b(op::I32_DIV_S, 1, 0), Err(Trap::DivideByZero));
    assert_eq!(i32b(op::I32_REM_U, 1, 0), Err(Trap::DivideByZero));
    assert_eq!(i32b(op::I32_DIV_S, i32::MIN, -1), Err(Trap::IntegerOverflow));
    assert_eq!(i32b(op::I32_SHL, 1, 33), Ok(2));
    assert_eq!(i32b(op::I32_SHR_S, -8, 1), Ok(-4));
    assert_eq!(i32b(op::I32_SHR_U, -8, 1), Ok(0x7fff_fffc));
    assert_eq!(i32b(op::I32_ROTL, 0x8000_0001u32 as i32, 1), Ok(3));
    assert_eq!(i32b(op::I32_LT_S, -1, 0), Ok(1));
    assert_eq!(i32b(op::I32_LT_U, -1, 0), Ok(0));
    let i64b = |o, a: i64, b: i64| run(&bin(o, I64), &[a as u64, b as u64]).map(|v| v[0] as i64);
    assert_eq!(i64b(op::I64_MUL, 1 << 40, 1 << 30), Ok(0));
    assert_eq!(i64b(op::I64_DIV_S, i64::MIN, -1), Err(Trap::IntegerOverflow));
    assert_eq!(i64b(op::I64_REM_U, 10, 0), Err(Trap::DivideByZero));
    assert_eq!(i64b(op::I64_SHL, 1, 65), Ok(2));
    assert_eq!(i64b(op::I64_ROTL, i64::MIN, 1), Ok(1));
    // Unary ops and conversions; i32 values never leak high bits.
    let un = |o: u8, from: crate::ValType, to: crate::ValType, a: u64| {
        run1(&one(&[from], &[to], &[], Code::new().local_get(0).op(o)), &[a])
    };
    assert_eq!(un(op::I32_CLZ, I32, I32, 1), 31);
    assert_eq!(un(op::I32_POPCNT, I32, I32, 0xffff_ffff_0000_00ff), 8);
    assert_eq!(un(op::I32_EQZ, I32, I32, 1 << 32), 1, "high bits of an i32 argument are dropped");
    assert_eq!(un(op::I32_EXTEND8_S, I32, I32, 0x80), 0xffff_ff80);
    assert_eq!(un(op::I64_EXTEND_I32_S, I32, I64, 0xffff_ffff), u64::MAX);
    assert_eq!(un(op::I64_EXTEND_I32_U, I32, I64, 0xffff_ffff), 0xffff_ffff);
    assert_eq!(un(op::I32_WRAP_I64, I64, I32, 0x1234_5678_9abc_def0), 0x9abc_def0);
    assert_eq!(un(op::I64_EXTEND32_S, I64, I64, 0x8000_0000), 0xffff_ffff_8000_0000);
    // Recursion and i64 arithmetic.
    let mut i = instance(&samples::fib());
    let fib = i.module().export_func("fib").unwrap();
    assert_eq!(i.invoke(fib, &[20], &mut Fuel::new(10_000_000), &mut NoHost), Ok(vec![6765]));
}

#[test]
fn control_flow_compiles_to_correct_jumps() {
    // br_table: 0 -> 10, 1 -> 20, anything else -> 30.
    let c = Code::new()
        .block(Bt::Empty)
        .block(Bt::Empty)
        .block(Bt::Empty)
        .local_get(0)
        .br_table(&[0, 1], 2)
        .end()
        .i32_const(10)
        .return_()
        .end()
        .i32_const(20)
        .return_()
        .end()
        .i32_const(30);
    let m = one(&[I32], &[I32], &[], c);
    assert_eq!([0, 1, 2, 99].map(|x| run1(&m, &[x])), [10, 20, 30, 30]);
    // A branch out of a block discards what lies beneath its results.
    let c = Code::new()
        .i32_const(100)
        .block(Bt::Val(I32))
        .i32_const(1)
        .i32_const(2)
        .i32_const(3)
        .br(0)
        .end()
        .op(op::I32_ADD);
    assert_eq!(run1(&one(&[], &[I32], &[], c), &[]), 103);
    // Multi-value block type: (i32 i32) -> (i32), and if/else with params.
    let mut mb = ModuleBuilder::new();
    let t = mb.ty(&[I32, I32], &[I32]);
    let c = Code::new()
        .local_get(0)
        .local_get(1)
        .local_get(0)
        .if_(Bt::Type(t))
        .op(op::I32_SUB)
        .else_()
        .op(op::I32_ADD)
        .end();
    let f = mb.func(&[I32, I32], &[I32], &[], c);
    mb.export_func("f", f);
    let m = mb.build();
    assert_eq!(run1(&m, &[7, 3]), 4);
    assert_eq!(run1(&m, &[0, 3]), 3);
    // A loop summing 1..=n with br_if back.
    let c = Code::new()
        .loop_(Bt::Empty)
        .local_get(1)
        .local_get(0)
        .op(op::I32_ADD)
        .local_set(1)
        .local_get(0)
        .i32_const(1)
        .op(op::I32_SUB)
        .local_tee(0)
        .br_if(0)
        .end()
        .local_get(1);
    assert_eq!(run1(&one(&[I32], &[I32], &[(1, I32)], c), &[100]), 5050);
    // select
    let c = Code::new().i32_const(5).i32_const(6).local_get(0).select();
    let m = one(&[I32], &[I32], &[], c);
    assert_eq!((run1(&m, &[1]), run1(&m, &[0])), (5, 6));
}

#[test]
fn linear_memory_is_bounds_checked() {
    let load = |o: u8, align: u32, off: u32, t: crate::ValType| {
        one(&[I32], &[t], &[], Code::new().local_get(0).mem(o, align, off))
    };
    let mut mb = ModuleBuilder::new();
    mb.memory(1, Some(2)).data(0, &[0xff, 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
    let f = mb.func(&[I32], &[I32], &[], Code::new().local_get(0).mem(op::I32_LOAD8_S, 0, 0));
    mb.export_func("f", f);
    assert_eq!(run1(&mb.build(), &[0]), 0xffff_ffff, "load8_s sign-extends into 32 bits only");
    let end = 65_536u64;
    assert_eq!(run(&load(op::I32_LOAD, 2, 0, I32), &[end - 4]), Ok(vec![0]));
    assert_eq!(run(&load(op::I32_LOAD, 2, 0, I32), &[end - 3]), Err(Trap::MemoryOutOfBounds));
    assert_eq!(run(&load(op::I64_LOAD, 3, 0, I64), &[end - 7]), Err(Trap::MemoryOutOfBounds));
    // address + offset is computed in 64 bits: no wrap-around to 0.
    assert_eq!(run(&load(op::I32_LOAD, 2, 0x10, I32), &[0xffff_fff0]), Err(Trap::MemoryOutOfBounds));
    assert_eq!(run(&load(op::I32_LOAD, 2, u32::MAX, I32), &[1]), Err(Trap::MemoryOutOfBounds));
    let store = one(&[I32], &[], &[], Code::new().local_get(0).i64_const(-1).mem(op::I64_STORE, 3, 0));
    assert_eq!(run(&store, &[end - 8]), Ok(vec![]));
    assert_eq!(run(&store, &[end - 1]), Err(Trap::MemoryOutOfBounds));
    // memory.grow within the declared maximum only; then the new page works.
    let grow = Code::new()
        .local_get(0)
        .memory_grow()
        .drop()
        .i32_const(65_536)
        .i32_const(42)
        .mem(op::I32_STORE, 2, 0)
        .memory_size();
    let m = one(&[I32], &[I32], &[], grow);
    assert_eq!(run(&m, &[1]), Ok(vec![2]));
    assert_eq!(run(&m, &[2]), Err(Trap::MemoryOutOfBounds), "grow past max fails, the store traps");
    // memory.copy / fill are bounds-checked as a whole.
    let copy = one(&[I32, I32, I32], &[], &[], Code::new().local_get(0).local_get(1).local_get(2).memory_copy());
    assert_eq!(run(&copy, &[0, 100, 16]), Ok(vec![]));
    assert_eq!(run(&copy, &[end - 8, 0, 16]), Err(Trap::MemoryOutOfBounds));
    assert_eq!(run(&copy, &[0, end - 8, 16]), Err(Trap::MemoryOutOfBounds));
    let fill = one(&[I32, I32, I32], &[], &[], Code::new().local_get(0).local_get(1).local_get(2).memory_fill());
    assert_eq!(run(&fill, &[end - 1, 7, 2]), Err(Trap::MemoryOutOfBounds));
    // The embedder's copies are bounds-checked too.
    let mut i = instance(&samples::packet_filter(&[]));
    assert!(i.write(end - 4, b"abcd"));
    assert!(!i.write(end - 3, b"abcd"));
    assert!(!i.write(u64::MAX - 1, b"ab"));
    let mut out = [0u8; 4];
    assert!(i.read(end - 4, &mut out) && &out == b"abcd");
}

#[test]
fn fuel_exhaustion_traps_deterministically() {
    let mut i = instance(&samples::infinite_loop());
    let spin = i.module().export_func("spin").unwrap();
    let mut f = Fuel::new(10_000);
    assert_eq!(i.invoke(spin, &[], &mut f, &mut NoHost), Err(Trap::OutOfFuel));
    assert_eq!((f.used(), f.remaining()), (10_000, 0));
    // In slices: paused many times, then the same trap at the same count.
    let mut f = Fuel::new(10_000);
    let mut ex = i.start(spin, &[]).unwrap();
    let mut pauses = 0;
    let r = loop {
        match i.run(&mut ex, &mut f, 333, &mut NoHost) {
            Ok(Status::Paused) => pauses += 1,
            other => break other,
        }
    };
    assert_eq!(r, Err(Trap::OutOfFuel));
    assert_eq!(f.used(), 10_000);
    assert_eq!(pauses, 30);
    // A trapped execution cannot be resumed.
    assert_eq!(i.run(&mut ex, &mut Fuel::new(10), 10, &mut NoHost), Err(Trap::BadArguments));
    // A finite computation needs an exact amount: with one unit less it traps.
    let mut i = instance(&samples::fib());
    let fib = i.module().export_func("fib").unwrap();
    let mut f = Fuel::new(u64::MAX);
    assert_eq!(i.invoke(fib, &[15], &mut f, &mut NoHost), Ok(vec![610]));
    let exact = f.used();
    let mut f = Fuel::new(exact);
    assert_eq!(i.invoke(fib, &[15], &mut f, &mut NoHost), Ok(vec![610]));
    assert_eq!(i.invoke(fib, &[15], &mut Fuel::new(exact - 1), &mut NoHost), Err(Trap::OutOfFuel));
    // Sliced or not, the same fuel.
    let mut f = Fuel::new(u64::MAX);
    let mut ex = i.start(fib, &[15]).unwrap();
    let r = loop {
        match i.run(&mut ex, &mut f, 7, &mut NoHost) {
            Ok(Status::Paused) => {}
            other => break other,
        }
    };
    assert_eq!((r, f.used()), (Ok(Status::Done(vec![610])), exact));
}

#[test]
fn call_and_value_stacks_are_bounded() {
    // Unbounded recursion ends at the call-depth limit, not in a crash.
    let mut mb = ModuleBuilder::new();
    let f = mb.func(&[], &[], &[], Code::new().call(0));
    mb.export_func("f", f);
    assert_eq!(run(&mb.build(), &[]), Err(Trap::CallStackExhausted));
    // A function whose locals cannot fit is refused at the call.
    let limits = Limits { value_stack: 64, ..Limits::DEFAULT };
    let mut mb = ModuleBuilder::new();
    let f = mb.func(&[], &[], &[(100, I64)], Code::new());
    mb.export_func("f", f);
    let m = Module::parse(&mb.build(), &limits).unwrap();
    let mut i = Instance::new(m, &limits).unwrap();
    assert_eq!(i.invoke(0, &[], &mut Fuel::new(100), &mut NoHost), Err(Trap::ValueStackExhausted));
    // Arguments must match the signature; host functions are not entry points.
    let mut i = instance(&samples::fib());
    assert_eq!(i.start(0, &[]).err(), Some(Trap::BadArguments));
    let i2 = instance(&samples::telemetry());
    assert_eq!(i2.start(0, &[0, 1]).err(), Some(Trap::BadArguments));
    let _ = &mut i;
}

// ---------------------------------------------------------------------
// Host functions and hooks
// ---------------------------------------------------------------------

#[derive(Default)]
struct TestHost {
    allow: Class,
    logs: Vec<Vec<u8>>,
    emitted: Vec<(u32, u64)>,
    asked: Vec<Class>,
    selected: Vec<u64>,
}

impl Host for TestHost {
    fn select(&mut self, ext: u64) {
        self.selected.push(ext);
    }
    fn allowed(&mut self, class: Class) -> bool {
        self.asked.push(class);
        self.allow.contains(class)
    }
    fn log(&mut self, msg: &[u8]) {
        self.logs.push(msg.to_vec());
    }
    fn now_ns(&mut self) -> u64 {
        1
    }
    fn emit(&mut self, kind: u32, value: u64) -> bool {
        self.emitted.push((kind, value));
        true
    }
    fn random(&mut self) -> u64 {
        4
    }
}

fn opts(classes: Class, hook: Option<Hook>) -> LoadOptions {
    LoadOptions { name: String::from("t"), hook, fuel: 100_000, classes }
}

#[test]
fn host_calls_are_gated_on_every_call() {
    let mut rt = Runtime::new(Limits::DEFAULT, 8);
    let m = samples::telemetry();
    // Imports outside the granted classes: refused at load.
    assert_eq!(rt.load(&m, opts(Class::LOG, None), &mut NoHost), Err(LoadError::UnknownImport));
    let id = rt.load(&m, opts(Class::LOG | Class::TELEMETRY, None), &mut NoHost).unwrap();
    // Allowed: the call runs and sees memory through bounds-checked copies.
    let mut h = TestHost { allow: Class::LOG, ..TestHost::default() };
    assert_eq!(rt.invoke(id, "log_hello", &[], None, 0, &mut h).map(|o| o.results), Ok(vec![0]));
    assert_eq!(h.logs, vec![b"hello".to_vec()]);
    // Not allowed now (e.g. the capability was revoked): the call traps and
    // does not run.
    let mut h = TestHost::default();
    assert_eq!(rt.invoke(id, "log_hello", &[], None, 0, &mut h), Err(InvokeError::Trap(Trap::HostDenied(Class::LOG))));
    assert!(h.logs.is_empty());
    assert_eq!(h.asked, vec![Class::LOG]);
    assert_eq!(rt.get(id).unwrap().stats().denied, 1);
    // Partially allowed: emit goes through, log traps afterwards.
    let mut h = TestHost { allow: Class::TELEMETRY, ..TestHost::default() };
    let r = rt.invoke(id, "observe", &[0, 9], None, 0, &mut h);
    assert_eq!(r, Err(InvokeError::Trap(Trap::HostDenied(Class::LOG))));
    assert_eq!(h.emitted, vec![(1, 9)]);
    // A log pointer out of bounds traps instead of reading.
    let mut mb = ModuleBuilder::new();
    let log = mb.import("aetherion", "log", &[I32, I32], &[]);
    mb.memory(1, Some(1));
    let f = mb.func(&[], &[], &[], Code::new().i32_const(65_530).i32_const(100).call(log));
    mb.export_func("f", f);
    let id2 = rt.load(&mb.build(), opts(Class::LOG, None), &mut NoHost).unwrap();
    let mut h = TestHost { allow: Class::ALL, ..TestHost::default() };
    assert_eq!(rt.invoke(id2, "f", &[], None, 0, &mut h), Err(InvokeError::Trap(Trap::MemoryOutOfBounds)));
    assert!(h.logs.is_empty());
}

#[test]
fn filter_hooks_fail_closed_and_telemetry_fails_open() {
    let mut rt = Runtime::new(Limits::DEFAULT, 8);
    let f = rt.load(&samples::packet_filter(&[22, 3389]), opts(Class::NONE, Some(Hook::Filter)), &mut NoHost).unwrap();
    let mut h = TestHost::default();
    let pkt = |first: u8, port: u16| {
        let p = port.to_be_bytes();
        vec![first, 0, p[0], p[1], 0xaa, 0xbb]
    };
    assert_eq!(rt.run_hook(Hook::Filter, &pkt(0x45, 443), &mut h).verdict, Verdict::Pass);
    assert_eq!(rt.run_hook(Hook::Filter, &pkt(0x45, 22), &mut h).verdict, Verdict::Drop);
    assert_eq!(rt.run_hook(Hook::Filter, &pkt(0x45, 3389), &mut h).verdict, Verdict::Drop);
    assert_eq!(rt.run_hook(Hook::Filter, &pkt(0xbd, 443), &mut h).verdict, Verdict::Drop);
    assert_eq!(rt.run_hook(Hook::Filter, &[1, 2], &mut h).verdict, Verdict::Drop);
    assert_eq!(rt.invoke(f, "count", &[], None, 0, &mut h).unwrap().results, vec![4]);
    // The event is copied to the module's `input` buffer.
    let mut b = [0u8; 6];
    assert!(rt.get(f).unwrap().instance().read(0x100, &mut b));
    assert_eq!(b[..2], [1, 2]);
    // An event that does not fit traps: dropped, counted.
    let huge = vec![0x45u8; 70_000];
    let r = rt.run_hook(Hook::Filter, &huge, &mut h);
    assert_eq!((r.verdict, r.trapped), (Verdict::Drop, 1));
    // A filter that loops forever: out of fuel -> dropped, not hung.
    let mut mb = ModuleBuilder::new();
    mb.memory(1, Some(1));
    let spin = mb.func(&[I32, I32], &[I32], &[], Code::new().loop_(Bt::Empty).br(0).end().i32_const(1));
    mb.export_func("filter", spin);
    let bad = rt.load(&mb.build(), opts(Class::NONE, Some(Hook::Filter)), &mut NoHost).unwrap();
    let r = rt.run_hook(Hook::Filter, &pkt(0x45, 443), &mut h);
    assert_eq!((r.verdict, r.ran, r.trapped), (Verdict::Drop, 2, 1));
    assert_eq!(rt.get(bad).unwrap().stats().traps, 1);
    // Telemetry: traps are counted, the event is not affected.
    let t = rt.load(&samples::telemetry(), opts(Class::ALL, Some(Hook::Telemetry)), &mut NoHost).unwrap();
    let mut h = TestHost { allow: Class::TELEMETRY, ..TestHost::default() };
    let r = rt.run_hook(Hook::Telemetry, b"frame", &mut h);
    assert_eq!((r.verdict, r.ran, r.trapped), (Verdict::Pass, 1, 1));
    assert_eq!(h.emitted, vec![(1, 5)]);
    assert_eq!(h.selected, vec![t]);
    // A hook module must export the hook function with the right type.
    assert!(rt.load(&samples::fib(), opts(Class::NONE, Some(Hook::Filter)), &mut NoHost).is_err());
    assert!(rt.unload(bad) && !rt.unload(bad));
}

#[test]
fn a_paused_invocation_owns_its_extension() {
    let mut rt = Runtime::new(Limits::DEFAULT, 8);
    let mut mb = ModuleBuilder::new();
    mb.memory(1, Some(1));
    let spin = mb.func(&[I32, I32], &[I32], &[], Code::new().loop_(Bt::Empty).br(0).end().i32_const(1));
    mb.export_func("filter", spin);
    let slow = rt.load(&mb.build(), opts(Class::NONE, Some(Hook::Filter)), &mut NoHost).unwrap();
    let mut h = TestHost::default();
    let mut p = rt.begin(slow, "filter", &[0, 0], None, 0).unwrap();
    assert_eq!(rt.step(&mut p, 1_000, &mut h).unwrap(), None);
    // Paused: neither a second invocation nor a hook may touch its memory.
    assert_eq!(rt.begin(slow, "filter", &[0, 0], None, 0).err(), Some(InvokeError::Busy));
    assert_eq!(InvokeError::Busy.errno(), 16);
    let r = rt.run_hook(Hook::Filter, &[0x45, 0, 1, 187], &mut h);
    assert_eq!((r.verdict, r.ran, r.trapped), (Verdict::Drop, 1, 1), "busy filter fails closed");
    // Running out of fuel frees it.
    assert!(matches!(rt.step(&mut p, u64::MAX, &mut h), Err(InvokeError::Trap(Trap::OutOfFuel))));
    let p = rt.begin(slow, "filter", &[0, 0], None, 0).unwrap();
    rt.abandon(p);
    assert!(rt.begin(slow, "filter", &[0, 0], None, 0).is_ok());
}

#[test]
fn start_function_runs_with_fuel_and_can_fail_the_load() {
    let mut rt = Runtime::new(Limits::DEFAULT, 2);
    let mut mb = ModuleBuilder::new();
    let g = mb.global(I32, true, 0);
    let s = mb.func(&[], &[], &[], Code::new().i32_const(7).global_set(g));
    let get = mb.func(&[], &[I32], &[], Code::new().global_get(g));
    mb.start(s).export_func("get", get);
    let id = rt.load(&mb.build(), opts(Class::NONE, None), &mut NoHost).unwrap();
    assert_eq!(rt.invoke(id, "get", &[], None, 0, &mut NoHost).unwrap().results, vec![7]);
    let mut mb = ModuleBuilder::new();
    let s = mb.func(&[], &[], &[], Code::new().loop_(Bt::Empty).br(0).end());
    mb.start(s);
    assert_eq!(
        rt.load(&mb.build(), opts(Class::NONE, None), &mut NoHost),
        Err(LoadError::StartTrapped(Trap::OutOfFuel))
    );
    // The runtime's capacity is a limit.
    rt.load(&samples::fib(), opts(Class::NONE, None), &mut NoHost).unwrap();
    assert_eq!(
        rt.load(&samples::fib(), opts(Class::NONE, None), &mut NoHost),
        Err(LoadError::Limit("extensions loaded"))
    );
}

// ---------------------------------------------------------------------
// The ext.* intents
// ---------------------------------------------------------------------

mod intents {
    use super::*;
    use crate::service::{self, ExtService};
    use cherub_cap::{CapId, Rights};
    use dominion_bus::{Bus, Connection, Inbound, MessageWriter};
    use dominion_ring::{Backing, zeroed};
    use ophanim_agent::{AgentId, AuditKind, Budget, Object, Registry};

    struct World {
        reg: Registry,
        bus: Bus,
        svc: ExtService,
        app: AgentId,
        rogue: AgentId,
        app_rt: CapId,
        app_host: CapId,
        init: AgentId,
        host_orig: CapId,
        /// [load, invoke, unload] per client.
        app_conns: Vec<(Connection, Inbound)>,
        rogue_conns: Vec<(Connection, Inbound)>,
    }

    fn world() -> World {
        let mut reg = Registry::new();
        let mut bus = Bus::new();
        let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
        let auth = reg.agent(init).unwrap().self_cap();
        let (app, to_app) = reg.spawn(init, auth, "app", Budget::ZERO, Rights::READ).unwrap();
        let (rogue, to_rogue) = reg.spawn(init, auth, "rogue", Budget::ZERO, Rights::READ).unwrap();
        let rt = reg.grant_original(init, Object::ExtRuntime(1), Rights::ALL).unwrap();
        let host_orig = reg.grant_original(init, Object::ExtHost(Class::ALL.0), Rights::ALL).unwrap();
        let app_rt = reg.delegate(init, rt, to_app, Rights::WRITE | Rights::EXECUTE | Rights::GRANT).unwrap();
        let app_host = reg.delegate(init, host_orig, to_app, Rights::EXECUTE).unwrap();
        let root = bus.create_root(&mut reg, init).unwrap();
        let ns = bus.create_namespace(&mut reg, init, root, "ext").unwrap();
        let intents: Vec<CapId> =
            service::schemas().into_iter().map(|s| bus.register(&mut reg, init, ns, s).unwrap().1).collect();
        let conns = |reg: &mut Registry, bus: &mut Bus, who: AgentId, to: CapId| -> Vec<(Connection, Inbound)> {
            intents
                .iter()
                .map(|&i| {
                    let c = reg.delegate(init, i, to, Rights::EXECUTE).unwrap();
                    let mem: Arc<dyn Backing> = Arc::new(zeroed(2048));
                    let conn = bus.connect(reg, who, c, mem, 4).unwrap();
                    (conn, bus.listen(reg, init, i).unwrap().accept().unwrap())
                })
                .collect()
        };
        let app_conns = conns(&mut reg, &mut bus, app, to_app);
        let rogue_conns = conns(&mut reg, &mut bus, rogue, to_rogue);
        World {
            reg,
            bus,
            svc: ExtService::new(Limits::DEFAULT, 8),
            app,
            rogue,
            app_rt,
            app_host,
            init,
            host_orig,
            app_conns,
            rogue_conns,
        }
    }

    const LOAD: usize = 0;
    const INVOKE: usize = 1;
    const UNLOAD: usize = 2;

    fn call(w: &mut World, rogue: bool, k: usize, build: &dyn Fn(MessageWriter<'_>) -> MessageWriter<'_>) -> i64 {
        let (conn, inbound) = if rogue { &mut w.rogue_conns[k] } else { &mut w.app_conns[k] };
        let n = build(conn.writer(0)).finish().unwrap();
        w.bus.invoke(&mut w.reg, conn, 0, n, 5).unwrap();
        let (svc, reg) = (&mut w.svc, &mut w.reg);
        inbound.serve(1, |d| svc.handle(reg, d)).unwrap();
        conn.reap().unwrap().unwrap().result
    }

    fn audits(w: &World, who: AgentId, k: AuditKind) -> usize {
        w.reg.agent(who).unwrap().audit().count(k)
    }

    #[test]
    fn load_invoke_unload_are_capability_gated_and_audited() {
        let mut w = world();
        let (rt, host) = (w.app_rt.handle(), w.app_host.handle());
        let filter = samples::packet_filter(&[22]);
        // No runtime capability: refused and audited.
        let r = call(&mut w, true, LOAD, &|m| m.u64("runtime", rt).bytes("module", &filter));
        assert_eq!(r, -13);
        assert_eq!(audits(&w, w.rogue, AuditKind::ExtDenied), 1);
        assert_eq!(w.svc.rt.len(), 0);
        // A malformed module: -ENOEXEC, nothing loaded.
        let r = call(&mut w, false, LOAD, &|m| m.u64("runtime", rt).bytes("module", b"\0asm\x01\0\0\0\x01"));
        assert_eq!(r, -8);
        assert_eq!(w.svc.rt.len(), 0);
        // Loaded: the reply is an Extension capability in the app's table.
        let h = call(&mut w, false, LOAD, &|m| {
            m.u64("runtime", rt).u64("hook", 1).str("name", "fw").bytes("module", &filter)
        });
        assert!(h > 0, "load -> {h}");
        let cap = w.reg.resolve_handle(w.app, h as u64).unwrap();
        let Ok(Object::Extension(id)) = w.reg.lookup(w.app, cap, Rights::EXECUTE) else { panic!("not an extension") };
        assert_eq!(audits(&w, w.app, AuditKind::ExtLoaded), 1);
        // Invoked: drop port 22, pass 443.
        let inv = |w: &mut World, rogue: bool, h: i64, port: u16| {
            let p = port.to_be_bytes();
            let pkt = [0x45, 0, p[0], p[1]];
            call(w, rogue, INVOKE, &|m| {
                m.u64("ext", h as u64)
                    .str("func", "filter")
                    .u64("a0", 0x100)
                    .u64("a1", 4)
                    .bytes("input", &pkt)
                    .u64("at", 0x100)
            })
        };
        assert_eq!(inv(&mut w, false, h, 22), 0);
        assert_eq!(inv(&mut w, false, h, 443), 1);
        assert_eq!(audits(&w, w.app, AuditKind::ExtInvoked), 2);
        // The rogue cannot use a handle it copied from the app's table.
        assert_eq!(inv(&mut w, true, h, 443), -13);
        // An infinite loop over the bus: -ETIME, audited as a trap.
        let spin = call(&mut w, false, LOAD, &|m| {
            m.u64("runtime", rt).u64("fuel", 5000).bytes("module", &samples::infinite_loop())
        });
        assert!(spin > 0);
        let r = call(&mut w, false, INVOKE, &|m| m.u64("ext", spin as u64).str("func", "spin"));
        assert_eq!(r, -62);
        assert_eq!(audits(&w, w.app, AuditKind::ExtTrapped), 1);
        let spin_id = match w.reg.lookup(w.app, w.reg.resolve_handle(w.app, spin as u64).unwrap(), Rights::NONE) {
            Ok(Object::Extension(i)) => i,
            _ => unreachable!(),
        };
        assert_eq!(w.svc.rt.get(spin_id).unwrap().stats().fuel, 5000);
        // Unload: the capability is gone with the extension.
        assert_eq!(call(&mut w, false, UNLOAD, &|m| m.u64("ext", spin as u64)), 0);
        assert_eq!(call(&mut w, false, INVOKE, &|m| m.u64("ext", spin as u64).str("func", "spin")), -13);
        assert_eq!(audits(&w, w.app, AuditKind::ExtUnloaded), 1);
        assert!(w.svc.rt.get(id).is_some() && w.svc.rt.get(spin_id).is_none());
        // Revoking the runtime capability revokes the extension; sweep unloads it.
        w.reg.revoke(w.init, w.reg.agent(w.init).unwrap().self_cap()).ok();
        let rt_cap = w.app_rt;
        let removed = w.reg.delete(w.app, rt_cap).unwrap();
        assert!(removed >= 2, "the extension capability was derived from it");
        assert_eq!(w.svc.sweep(&w.reg), vec![id]);
        assert!(w.svc.rt.is_empty());
        let _ = host;
    }

    #[test]
    fn host_calls_follow_the_host_capability_live() {
        let mut w = world();
        let (rt, host) = (w.app_rt.handle(), w.app_host.handle());
        let tel = samples::telemetry();
        // Without a host capability the imports cannot even be linked.
        assert_eq!(call(&mut w, false, LOAD, &|m| m.u64("runtime", rt).bytes("module", &tel)), -8);
        // Asking for fewer classes than the module imports: refused too.
        let r = call(&mut w, false, LOAD, &|m| {
            m.u64("runtime", rt).u64("host", host).u64("classes", Class::LOG.0).bytes("module", &tel)
        });
        assert_eq!(r, -8);
        let h = call(&mut w, false, LOAD, &|m| m.u64("runtime", rt).u64("host", host).bytes("module", &tel));
        assert!(h > 0);
        let hello = |w: &mut World| call(w, false, INVOKE, &|m| m.u64("ext", h as u64).str("func", "log_hello"));
        assert_eq!(hello(&mut w), 0);
        // Revoke the host capability: the next host call traps with EPERM,
        // audited in the loader's chain with the class.
        let denied0 = audits(&w, w.app, AuditKind::ExtDenied);
        let n = w.reg.revoke(w.init, w.host_orig).unwrap();
        assert_eq!(n, 1);
        assert_eq!(hello(&mut w), -1);
        let audit = w.reg.agent(w.app).unwrap().audit();
        assert_eq!(audit.count(AuditKind::ExtDenied), denied0 + 1);
        let last = audit.iter().rfind(|e| e.kind() == AuditKind::ExtDenied).unwrap();
        assert_eq!(last.args().1, Class::LOG.0);
        assert_eq!(audits(&w, w.app, AuditKind::ExtTrapped), 1);
    }
}

#[test]
fn mutated_modules_never_panic_the_verifier_or_the_interpreter() {
    // Deterministic xorshift mutations of valid modules: whatever the bytes,
    // the verifier refuses or accepts, and accepted code runs to a result or
    // a trap within its fuel. (A panic here would be a kernel panic.)
    let seeds = [samples::fib(), samples::packet_filter(&[22, 80]), samples::telemetry(), samples::infinite_loop()];
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut rng = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let (mut accepted, mut ran) = (0, 0);
    for round in 0..4000 {
        let mut m = seeds[round % seeds.len()].clone();
        for _ in 0..1 + rng() % 4 {
            let i = (rng() as usize) % m.len();
            match rng() % 3 {
                0 => m[i] = rng() as u8,
                1 => m[i] ^= 1 << (rng() % 8),
                _ => {
                    m.truncate(i.max(8));
                }
            }
        }
        let Ok(module) = parse(&m) else { continue };
        accepted += 1;
        let Ok(mut inst) = Instance::new(module, &Limits::DEFAULT) else { continue };
        let funcs: Vec<u32> =
            (0..inst.module().functions() as u32).map(|f| f + inst.module().imports().len() as u32).collect();
        for f in funcs {
            let n = inst.module().func_type(f).unwrap().params.len();
            let args: Vec<u64> = (0..n).map(|_| rng() % 64).collect();
            let mut h = TestHost { allow: Class::ALL, ..TestHost::default() };
            let _ = inst.invoke(f, &args, &mut Fuel::new(20_000), &mut h);
            ran += 1;
        }
    }
    assert!(accepted > 100 && ran > 100, "mutations accepted {accepted}, functions run {ran}");
}
