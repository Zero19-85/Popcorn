//! Boot self-tests (cargo features `selftest-*`). Each fatal test raises one
//! CPU exception; the trap handler dumps it and exits QEMU, which
//! `cargo xtask selftest` checks.

// Each feature uses a different subset of the imports.
#![allow(unused_imports)]

use popcorn_frame::{selftest, stack};
use popcorn_mm::Bytes;

use crate::kprintln;

#[allow(unreachable_code)]
pub fn run() {
    kprintln!();
    kprintln!("\x1b[96mselftest: begin\x1b[0m");

    #[cfg(feature = "selftest-bp")]
    {
        kprintln!("selftest: int3 round trip");
        if !selftest::breakpoint_round_trip() {
            panic!("selftest: registers corrupted across #BP");
        }
        kprintln!("selftest: #BP resumed with all registers preserved");
    }

    #[cfg(feature = "selftest-de")]
    {
        kprintln!("selftest: dividing by zero");
        selftest::divide_error();
    }

    #[cfg(feature = "selftest-ud")]
    {
        kprintln!("selftest: ud2 with sentinel registers {:#x}+n", selftest::sentinel(0));
        selftest::invalid_opcode();
    }

    #[cfg(feature = "selftest-gp")]
    {
        kprintln!("selftest: non-canonical load");
        selftest::general_protection();
    }

    #[cfg(any(feature = "selftest-pf", feature = "selftest-stack-overflow"))]
    if !stack::guards_active() {
        panic!("selftest: stack guard pages are not active");
    }

    #[cfg(feature = "selftest-pf")]
    {
        kprintln!("selftest: expected fault address {:#018x}", stack::boot_stack_guard());
        selftest::page_fault();
    }

    #[cfg(feature = "selftest-stack-overflow")]
    {
        kprintln!("selftest: unbounded recursion on the {} boot stack", Bytes(stack::boot_stack_size() as u64));
        let depth = recurse(0);
        kprintln!("selftest: recursion returned?! depth {}", depth);
    }

    kprintln!("\x1b[96mselftest: end\x1b[0m");
}

/// Burns ~512 bytes of stack per level until it hits the guard page.
#[cfg(feature = "selftest-stack-overflow")]
#[inline(never)]
fn recurse(depth: u64) -> u64 {
    let frame = core::hint::black_box([depth; 64]);
    if frame[0] == u64::MAX {
        return depth;
    }
    recurse(depth + 1).wrapping_add(frame[63])
}
