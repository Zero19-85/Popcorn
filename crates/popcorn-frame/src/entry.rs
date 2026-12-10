//! ELF entry point. Limine jumps here in 64-bit long mode, CPL 0, with
//! interrupts disabled, paging on, and the HHDM + kernel mapped.

use core::arch::naked_asm;

use crate::{boot, cpu, serial};

unsafe extern "Rust" {
    /// Defined by `popcorn_frame::entry_point!` in the kernel crate.
    fn __popcorn_kernel_main(boot: &'static boot::BootInfo) -> !;
}

/// Raw entry: establish a well-defined frame (16-byte aligned stack, null
/// frame pointer to terminate backtraces) before any Rust code runs.
#[unsafe(naked)]
#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    naked_asm!(
        "xor ebp, ebp",
        "and rsp, -16",
        "call {entry}",
        "ud2",
        entry = sym frame_entry,
    )
}

extern "C" fn frame_entry() -> ! {
    serial::init();

    let info = match boot::limine::collect() {
        Ok(info) => info,
        Err(msg) => {
            serial::write_str("popcorn-frame: fatal boot error: ");
            serial::write_str(msg);
            serial::write_str("\n");
            cpu::halt_forever();
        }
    };

    // SAFETY: `__popcorn_kernel_main` is defined exactly once, by the
    // `entry_point!` macro, with precisely this signature (the macro coerces the
    // user function to `fn(&'static BootInfo) -> !`). The linker rejects a
    // missing or duplicate definition. We call it once, after boot info is
    // published, and it never returns.
    unsafe { __popcorn_kernel_main(info) }
}
