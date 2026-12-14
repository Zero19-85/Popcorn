//! ELF entry point. Limine jumps here in 64-bit long mode, CPL 0, with
//! interrupts disabled, paging on, and the HHDM + kernel mapped.

use core::arch::naked_asm;

use crate::{boot, cpu, idt, mem, port, serial, smp, stack};

unsafe extern "Rust" {
    /// Defined by `seraph_frame::entry_point!` in the kernel crate.
    fn __aetherion_kernel_main(boot: &'static boot::BootInfo) -> !;
}

/// Raw entry: move onto the frame-owned, guard-paged boot stack (16-byte
/// aligned) with a null frame pointer to terminate backtraces.
#[unsafe(naked)]
#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    naked_asm!(
        "xor ebp, ebp",
        "lea rsp, [rip + {stack} + {size}]",
        "call {entry}",
        "ud2",
        stack = sym stack::BOOT_STACK,
        size = const stack::BOOT_STACK_BYTES,
        entry = sym frame_entry,
    )
}

fn fatal(msg: &str) -> ! {
    serial::write_str("seraph-frame: fatal boot error: ");
    serial::write_str(msg);
    serial::write_str("\n");
    cpu::halt_forever();
}

extern "C" fn frame_entry() -> ! {
    serial::init();

    // CPU tables first, so every later fault is caught and reported.
    smp::init_bsp();
    idt::init();
    port::mask_legacy_pic();

    let info = boot::limine::collect().unwrap_or_else(|e| fatal(e));
    mem::init(info).unwrap_or_else(|e| fatal(e));

    if let Err(e) = stack::install_guards(info.hhdm_offset()) {
        // Not fatal: the kernel reports `guards_active() == false`.
        serial::write_str("seraph-frame: warning: stack guard pages unavailable: ");
        serial::write_str(e);
        serial::write_str("\n");
    }

    // SAFETY: `__aetherion_kernel_main` is defined exactly once, by the
    // `entry_point!` macro, with precisely this signature (the macro coerces the
    // user function to `fn(&'static BootInfo) -> !`). The linker rejects a
    // missing or duplicate definition. We call it once, after boot info is
    // published, and it never returns.
    unsafe { __aetherion_kernel_main(info) }
}
