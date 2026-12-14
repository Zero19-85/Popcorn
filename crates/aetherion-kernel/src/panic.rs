//! Panic handler: report through the crash console, then halt.

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

use seraph_frame::{cpu, serial};

use crate::{console, kprintln};

static PANICKING: AtomicBool = AtomicBool::new(false);

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    cpu::disable_interrupts();

    if PANICKING.swap(true, Ordering::AcqRel) {
        // Panicked while panicking: bypass every layer that might be broken.
        serial::write_str("\n*** DOUBLE PANIC: halting ***\n");
        crate::stop(crate::Outcome::Panicked);
    }

    console::enter_panic_mode();
    kprintln!();
    kprintln!("\x1b[91m*** AETHERION KERNEL PANIC ***\x1b[0m");
    if let Some(loc) = info.location() {
        kprintln!("  at {}:{}:{}", loc.file(), loc.line(), loc.column());
    }
    kprintln!("  {}", info.message());
    kprintln!("\x1b[91mSystem halted.\x1b[0m");
    crate::stop(crate::Outcome::Panicked)
}
