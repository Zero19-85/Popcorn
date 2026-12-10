//! Popcorn framekernel core.
//!
//! This crate contains no `unsafe` code. Hardware access goes exclusively
//! through the safe APIs of `popcorn-frame`.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

mod console;
mod panic;

use popcorn_frame::boot::BootInfo;
use popcorn_frame::cpu;
use popcorn_hal::fbcon::FbConsole;
use popcorn_mm::{Bytes, MemoryStats};

popcorn_frame::entry_point!(kmain);

const BANNER: &str = "Popcorn v3.0 Framekernel: Ring 0 Online";

fn kmain(boot: &'static BootInfo) -> ! {
    console::init(boot.framebuffer());

    kprintln!("\x1b[93m{}\x1b[0m", BANNER);
    kprintln!();

    let mut brand = [0u8; 48];
    kprintln!("  bootloader  {}", boot.bootloader());
    kprintln!("  cpu         {}", cpu::brand_string(&mut brand));
    kprintln!("  hhdm        {:#018x}", boot.hhdm_offset());

    match boot.framebuffer() {
        Some(fb) => {
            let f = fb.format();
            kprintln!(
                "  framebuffer {}x{} 32bpp (r{}@{} g{}@{} b{}@{}), console {}x{} cells",
                fb.width(),
                fb.height(),
                f.red_size,
                f.red_shift,
                f.green_size,
                f.green_shift,
                f.blue_size,
                f.blue_shift,
                FbConsole::cols(&fb),
                FbConsole::rows(&fb),
            );
        }
        None => kprintln!("  framebuffer \x1b[91mnone (serial console only)\x1b[0m"),
    }

    check_cpu_baseline();
    report_memory(boot);

    kprintln!();
    kprintln!("\x1b[92mPhase 1.2 complete.\x1b[0m Halting BSP.");
    cpu::halt_forever()
}

/// x86-64-v3 is Popcorn's hardware floor.
fn check_cpu_baseline() {
    let mut missing = cpu::missing_x86_64_v3_features().peekable();
    if missing.peek().is_none() {
        kprintln!("  cpu level   x86-64-v3 \x1b[92mok\x1b[0m");
        return;
    }
    kprint!("  cpu level   \x1b[91mbelow x86-64-v3; missing:");
    for name in missing {
        kprint!(" {}", name);
    }
    kprintln!("\x1b[0m");
    panic!("CPU does not meet the x86-64-v3 baseline");
}

fn report_memory(boot: &BootInfo) {
    let map = boot.memory_map();
    if let Err(e) = popcorn_mm::validate(map) {
        panic!("bootloader memory map violates protocol invariants: {:?}", e);
    }
    let stats = MemoryStats::from_map(map);

    kprintln!(
        "  memory      {} regions{}, top of RAM {:#x}",
        map.len(),
        if boot.memory_map_truncated() { " (truncated)" } else { "" },
        stats.top_of_ram,
    );
    kprintln!(
        "              usable {}, reclaimable {}, kernel {}, reserved {}",
        Bytes(stats.usable),
        Bytes(stats.bootloader_reclaimable + stats.acpi_reclaimable),
        Bytes(stats.kernel),
        Bytes(stats.reserved),
    );
}
