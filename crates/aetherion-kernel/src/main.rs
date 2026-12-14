//! Aetherion framekernel core.
//!
//! This crate contains no `unsafe` code. Hardware access goes exclusively
//! through the safe APIs of `seraph-frame`.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

mod accel;
mod adapt;
#[cfg(feature = "selftest-adapt")]
mod adapttest;
mod attest;
#[cfg(feature = "selftest-attest")]
mod attesttest;
#[cfg(feature = "selftest-usb")]
mod bringuptest;
mod console;
#[cfg(any(feature = "selftest-desktop", feature = "selftest-reboot"))]
mod desktoptest;
mod ext;
#[cfg(feature = "selftest-ext")]
mod exttest;
mod gpu;
#[cfg(feature = "selftest-gpu")]
mod gputest;
#[cfg(feature = "selftest-hub")]
mod hubtest;
mod hv;
#[cfg(feature = "selftest-hv")]
mod hvtest;
#[cfg(feature = "selftest")]
mod hwtest;
mod inventory;
mod ipc;
#[cfg(feature = "selftest")]
mod ipctest;
mod kv;
#[cfg(feature = "selftest-kv")]
mod kvtest;
mod linux;
#[cfg(any(feature = "selftest-linux", feature = "selftest-ramroot"))]
mod linuxtest;
#[cfg(feature = "selftest-mesh")]
mod meshtest;
mod net;
#[cfg(feature = "selftest-netraw")]
mod nettest;
mod panic;
mod platform;
#[cfg(feature = "selftest")]
mod selftest;
mod snap;
#[cfg(feature = "selftest-snap")]
mod snaptest;
mod storage;
#[cfg(feature = "selftest-nvme")]
mod storagetest;
mod trap;
mod usb;
#[cfg(feature = "selftest-xhci")]
mod usbtest;
#[cfg(feature = "selftest")]
mod usertest;
#[cfg(feature = "selftest-win")]
mod wintest;

use cherub_mm::{Bytes, MemoryStats};
use ophanim_agent::{Budget, Process};
use seraph_frame::boot::BootInfo;
use seraph_frame::{cpu, gdt, mem, paging, pte, stack};
use seraph_hal::fbcon::FbConsole;

seraph_frame::entry_point!(kmain);

/// Printed first. Version-free on purpose (the version has its own line);
/// `xtask` matches it verbatim (`BANNER` there), so change both together.
const BANNER: &str = "Aetherion Framekernel: Ring 0 Online";
/// Printed once the boot sequence (and, in self-test builds, the self-test)
/// has finished. Version- and phase-free on purpose; `xtask` matches it
/// verbatim (`BOOT_COMPLETE` there), so change both together.
const BOOT_COMPLETE: &str = "Aetherion Framekernel: Boot complete";
/// The release: the workspace version (`workspace.package.version`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The commit `cargo xtask` built (`AETHERION_COMMIT`: short hash, `-dirty`
/// with uncommitted changes); `unknown` for a plain `cargo build`.
pub const COMMIT: &str = match option_env!("AETHERION_COMMIT") {
    Some(c) => c,
    None => "unknown",
};

fn kmain(boot: &'static BootInfo) -> ! {
    console::init(boot.framebuffer());
    trap::init();

    kprintln!("\x1b[93m{}\x1b[0m", BANNER);
    kprintln!();
    kprintln!("  aetherion   v{} ({})", VERSION, COMMIT);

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
    report_cpu_tables();
    init_memory();
    init_heap();
    init_agents();
    platform::init_acpi();
    platform::init_iommu();
    platform::init_pci();
    platform::init_apic();
    platform::init_rtc();
    platform::init_smp();
    platform::init_ring3();
    ipc::init();
    usb::init();
    attest::init();
    storage::init();
    gpu::init();
    kv::init();
    accel::init();
    linux::init();
    ext::init();
    snap::init();
    adapt::init();
    hv::init();
    net::init();
    linux::attach_net();

    #[cfg(feature = "selftest")]
    selftest::run();
    #[cfg(not(feature = "selftest"))]
    linux::run_init();

    // Last thing on screen before the BSP halts: on a real desktop (no
    // serial console) this is the diagnostic view.
    inventory::print(boot);
    kprintln!();
    // With a USB keyboard, a normal boot stays live: the BSP keeps
    // scheduling (usb_keeper, the controllers' interrupts) and echoes typing.
    #[cfg(not(feature = "selftest"))]
    if usb::keyboard_attached() {
        kprintln!("\x1b[92m{}.\x1b[0m Live key test: type on the USB keyboard.", BOOT_COMPLETE);
        usb::serve_console();
    }
    kprintln!("\x1b[92m{}.\x1b[0m Halting BSP.", BOOT_COMPLETE);
    stop(Outcome::Finished)
}

/// Why the kernel stopped. In self-test builds this becomes the QEMU exit code.
#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub enum Outcome {
    /// `kmain` ran to completion.
    Finished = 0x10,
    /// A fatal CPU exception was caught and dumped.
    TrapDumped = 0x11,
    /// A Rust panic was reported.
    Panicked = 0x12,
}

/// Stop the kernel: halt, or exit QEMU in self-test builds.
pub fn stop(outcome: Outcome) -> ! {
    #[cfg(feature = "selftest")]
    seraph_frame::selftest::qemu_exit(outcome as u8);
    #[cfg(not(feature = "selftest"))]
    {
        let _ = outcome;
        cpu::halt_forever()
    }
}

/// Read back what the frame loaded and check it, so a silently-ignored
/// `lgdt`/`lidt`/`ltr` cannot go unnoticed.
fn report_cpu_tables() {
    let gdtr = cpu::read_gdtr();
    let idtr = cpu::read_idtr();
    let (gdt_base, gdt_limit) = (gdtr.base, gdtr.limit);
    let (idt_base, idt_limit) = (idtr.base, idtr.limit);
    let (cs, tr) = (cpu::read_cs(), cpu::read_tr());

    kprintln!("  gdt         base {:#x} limit {:#x}, cs {:#06x}, tr {:#06x}", gdt_base, gdt_limit, cs, tr);
    kprintln!(
        "  idt         {} gates at {:#x}; IST1 #DF, IST2 NMI, IST3 #MC",
        (usize::from(idt_limit) + 1) / 16,
        idt_base
    );
    let guards = if stack::guards_active() { "\x1b[92mactive\x1b[0m" } else { "\x1b[91mUNAVAILABLE\x1b[0m" };
    kprintln!(
        "  stacks      boot {}, 3x IST {}, guard pages {}",
        Bytes(stack::boot_stack_size() as u64),
        Bytes(stack::ist_stack_size() as u64),
        guards
    );

    assert_eq!(cs, gdt::selector::KERNEL_CODE, "CS is not the Aetherion 64-bit kernel code selector");
    assert_eq!(tr, gdt::selector::TSS, "task register not loaded");
    assert_eq!(usize::from(gdt_limit) + 1, gdt::GDT_ENTRIES * 8, "unexpected GDT size");
    assert_eq!(usize::from(idt_limit) + 1, seraph_frame::idt::IDT_ENTRIES * 16, "IDT is not 256 entries");
}

/// x86-64-v3 is Aetherion's hardware floor.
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
    if let Err(e) = cherub_mm::validate(map) {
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

/// Bring up the frame allocator, then build Aetherion's page tables and switch CR3.
fn init_memory() {
    let frames = cherub_mm::init().unwrap_or_else(|e| panic!("frame allocator: {}", e));
    let bitmap = frames.bitmap();
    kprintln!(
        "  frames      {} free ({}) of {} tracked; bitmap {}, frame metadata {}",
        bitmap.free_frames(),
        Bytes(bitmap.free_frames() * 4096),
        bitmap.capacity(),
        Bytes(bitmap.capacity() / 8),
        Bytes(mem::metadata_bytes()),
    );

    let r = paging::init_kernel_space(frames).unwrap_or_else(|e| panic!("paging: {:?}", e));

    let (cr0, efer, cr3) = (cpu::read_cr0(), cpu::read_efer(), cpu::read_cr3());
    assert_eq!(cr3 & pte::bits::ADDR, r.root, "CR3 does not hold Aetherion's root table");
    assert_ne!(efer & cpu::EFER_NXE, 0, "EFER.NXE is off");
    assert_ne!(cr0 & cpu::CR0_WP, 0, "CR0.WP is off");

    let la57 = if r.mode.levels() == 5 { " (LA57)" } else { "" };
    kprintln!(
        "  paging      {}-level{}, CR3 -> {:#x}; EFER.NXE, CR0.WP on; PAT {:#x} -> {:#x}",
        r.mode.levels(),
        la57,
        r.root,
        r.pat_before,
        cpu::read_pat()
    );
    kprintln!(
        "              kernel text r-x {}, rodata r-- {}, data rw- {} (4K); {} stack guard pages unmapped",
        r.kernel_text,
        r.kernel_rodata,
        r.kernel_data,
        r.guard_pages
    );
    kprintln!(
        "              hhdm rw- {} = {}{}; framebuffer WC {}",
        r.hhdm,
        Bytes(r.hhdm.bytes()),
        if r.huge_1g { "" } else { " (no 1G pages)" },
        r.framebuffer
    );
    kprintln!(
        "              {} page-table frames, dynamic window {:#x}, {} frames free",
        r.table_frames,
        r.window_base,
        frames.bitmap().free_frames()
    );
}

/// Bring up the kernel heap and prove `alloc` works.
fn init_heap() {
    let heap = cherub_mm::init_heap().unwrap_or_else(|e| panic!("heap: {}", e));
    let arena = heap.arena();
    let probe: alloc::vec::Vec<u64> = (0..512).collect();
    let t = paging::translate(probe.as_ptr() as u64).expect("heap memory is mapped");
    assert!(t.writable && !t.executable, "heap must be rw- NX");
    assert_eq!(probe.iter().sum::<u64>(), 511 * 512 / 2);
    kprintln!(
        "  heap        {} reserved at {:#x}, rw- NX, backed on demand; {} slab classes {}..{} B + page runs",
        Bytes(arena.pages() * 4096),
        arena.base(),
        cherub_mm::heap::CLASSES.len(),
        cherub_mm::heap::CLASSES[0],
        cherub_mm::heap::CLASSES[cherub_mm::heap::CLASSES.len() - 1],
    );
}

/// Create the root agent and the kernel process.
fn init_agents() {
    let init = ophanim_agent::with_registry(|r| r.bootstrap("init", Budget::unlimited()))
        .unwrap_or_else(|e| panic!("agents: {:?}", e));
    let kernel = Process::kernel("kernel");
    let caps = ophanim_agent::with_registry(|r| {
        let a = r.agent(init).expect("just created");
        r.caps().len(a.caps())
    });
    kprintln!(
        "  agents      {} 'init' (self-cap {}, {} cap); {} pid {}; cooperative scheduler, {} KiB guarded thread stacks",
        init,
        ophanim_agent::with_registry(|r| r.agent(init).map(|a| a.self_cap().rights())).expect("init"),
        caps,
        kernel.name(),
        kernel.pid().0,
        stack::KernelStack::bytes() / 1024,
    );
}
