//! Kernel policy for CPU exceptions: dump everything, in red, then stop.

use core::sync::atomic::{AtomicBool, Ordering};

use popcorn_frame::trap::{self, PageFaultError, SelectorError, TrapContext, TrapFrame};
use popcorn_frame::{cpu, serial, stack};

use crate::{Outcome, console, kprint, kprintln};

/// Register the kernel's handler with the frame.
pub fn init() {
    trap::set_handler(on_trap);
}

fn on_trap(frame: &TrapFrame, ctx: &TrapContext) {
    match frame.vector {
        3 => kprintln!("\x1b[93m[trap] #BP Breakpoint at rip {:#x}; resuming\x1b[0m", frame.rip),
        _ => fatal(frame, ctx),
    }
}

static IN_FATAL: AtomicBool = AtomicBool::new(false);

fn fatal(f: &TrapFrame, ctx: &TrapContext) -> ! {
    if IN_FATAL.swap(true, Ordering::AcqRel) {
        // Faulted while dumping a fault: skip every layer that might be broken.
        serial::write_str("\n*** nested CPU exception while reporting a fatal trap; halting ***\n");
        cpu::halt_forever();
    }
    console::enter_panic_mode();

    let (mnemonic, name) =
        trap::exception_info(f.vector).map_or(("IRQ", "Unexpected Interrupt"), |e| (e.mnemonic, e.name));
    kprintln!();
    kprintln!("\x1b[91m*** CPU EXCEPTION: {} {} (vector {}) ***", mnemonic, name, f.vector);
    match f.vector {
        14 => kprintln!("  error  {:#018x}  [{}]", f.error_code, PageFaultError(f.error_code)),
        10..=13 => kprintln!("  error  {:#018x}  [{}]", f.error_code, SelectorError(f.error_code)),
        v if v < 32 && trap::has_error_code(v as u8) => kprintln!("  error  {:#018x}", f.error_code),
        _ => kprintln!("  error  (none)"),
    }
    kprintln!("  cr2    {:#018x}   cr3 {:#018x}", ctx.cr2, ctx.cr3);
    if matches!(f.vector, 8 | 14)
        && let Some(which) = stack::guard_hit(ctx.cr2)
    {
        kprintln!("  cr2 lies in the {} stack guard page: kernel stack overflow", which);
    }
    kprintln!("  rip    {:#018x}   cs  {:#06x}   rflags {:#010x}", f.rip, f.cs, f.rflags);
    kprintln!("  rsp    {:#018x}   ss  {:#06x}", f.rsp, f.ss);
    for row in f.gprs().chunks(4) {
        for (reg, value) in row {
            kprint!("  {:>3} {:#018x}", reg, value);
        }
        kprintln!();
    }
    kprintln!("System halted.\x1b[0m");
    crate::stop(Outcome::TrapDumped)
}
