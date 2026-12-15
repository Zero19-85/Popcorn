//! Bare-metal bring-up self-test (`selftest-usb`): booted from the raw USB
//! image on QEMU's xHCI stick. Checks what a real desktop depends on and
//! a serial-less boot cannot show otherwise: the wall clock comes from the
//! CMOS RTC (and still agrees with it), the HPET counts at its advertised
//! rate against the calibrated TSC, the xHCI the image booted from is
//! enumerated, and the boot stick is told apart from a second, bootable
//! stick by its GPT GUIDs alone (issue #27a: read-only; xtask checks that
//! both images are unchanged afterwards).

use seraph_frame::boot::MediaKind;
use seraph_frame::{cpu, rtc};
use seraph_hal::gpt::{self, Guid};
use seraph_hal::hpet::Hpet;
use seraph_hal::rtc as wall;

use crate::platform::{self, WallSource};
use crate::{kprintln, usb};

pub fn run() {
    rtc_clock();
    hpet_rate();
    xhci();
    boot_disk();
    kprintln!("selftest: usb OK");
}

fn rtc_clock() {
    let w = platform::wall_clock().expect("selftest: init_rtc did not run");
    let WallSource::Rtc(mode) = w.source else {
        panic!("selftest: wall clock fell back to the fixed epoch under QEMU's CMOS RTC");
    };
    let now = platform::utc_now();
    kprintln!("selftest: rtc {} UTC ({})", now, mode);
    assert!(now.year >= 2026, "selftest: implausible RTC year {}", now.year);

    // Re-read the CMOS clock: the TSC-extrapolated wall clock must still
    // agree with it (whole seconds, so allow 2 s of rounding + update).
    let century = platform::firmware().fadt.and_then(|f| f.century_register());
    let raw = rtc::read(century).or_else(|_| rtc::read(None)).expect("selftest: CMOS re-read");
    let again = wall::decode(&raw).expect("selftest: CMOS date").unix_seconds();
    let ours = platform::realtime_ns() / 1_000_000_000;
    let skew = again.abs_diff(ours);
    kprintln!("selftest: wall clock follows the CMOS RTC (skew {} s)", skew);
    assert!(skew <= 2, "selftest: wall clock {} vs CMOS {}", ours, again);
}

fn hpet_rate() {
    let Some(tsc_hz) = platform::clock().map(|c| c.tsc_hz) else {
        panic!("selftest: no calibrated TSC");
    };
    let hpet = match Hpet::open() {
        Ok(h) => h,
        Err(e) => panic!("selftest: HPET: {:?}", e),
    };
    // ~50 ms of TSC with the tick still running.
    let (t0, h0) = (cpu::rdtsc(), hpet.read());
    let until = t0 + tsc_hz / 20;
    while cpu::rdtsc() < until {
        core::hint::spin_loop();
    }
    let (t1, h1) = (cpu::rdtsc(), hpet.read());
    let ticks = hpet.delta(h0, h1);
    let measured = (u128::from(ticks) * u128::from(tsc_hz) / u128::from((t1 - t0).max(1))) as u64;
    let off = measured.abs_diff(hpet.hz()) * 100 / hpet.hz().max(1);
    kprintln!(
        "selftest: HPET at {:#x} counts {} Hz, advertised {} Hz ({}% off, {}-bit)",
        hpet.base(),
        measured,
        hpet.hz(),
        off,
        if hpet.is_64bit() { 64 } else { 32 }
    );
    assert!(off <= 5, "selftest: HPET rate off by {}%", off);
}

fn xhci() {
    let found = seraph_hal::pci::find_class(platform::devices(), (0x0C, 0x03, 0x30)).next();
    let Some(d) = found else { panic!("selftest: no xHCI (0c:03:30) enumerated") };
    kprintln!(
        "selftest: xHCI USB controller {:04x}:{:04x} at {}",
        d.vendor,
        d.device,
        seraph_hal::inventory::Compact(&d)
    );
}

/// Two sticks, both bootable, with the same files but for one: the boot
/// disk is the one whose GPT disk and partition GUIDs are Limine's, the
/// other one (enumerated first) is not. Both are read here, never written.
fn boot_disk() {
    let m = usb::boot_medium().expect("selftest: Limine reported no executable file");
    assert_eq!(m.kind, MediaKind::Generic, "selftest: booted from {:?}, not a disk", m.kind);
    assert_ne!(m.gpt_disk, [0; 16], "selftest: Limine reported no GPT disk GUID");
    let disks = usb::disks();
    assert_eq!(disks.len(), 2, "selftest: {} USB disk(s), expected the boot stick and the decoy", disks.len());
    let boot = usb::boot_disk().expect("selftest: no boot disk identified");
    let at = disks.iter().position(|d| d.boot).unwrap_or(0);
    assert_ne!(at, 0, "selftest: the boot stick was enumerated first; the decoy must come first");
    let other = &disks[0];
    assert!(!other.boot);
    let (bg, og) = (boot.gpt.as_ref().expect("boot GPT"), other.gpt.as_ref().expect("decoy GPT"));
    assert_eq!(bg.header.disk_guid, Guid(m.gpt_disk));
    assert_ne!(og.header.disk_guid, bg.header.disk_guid, "selftest: the decoy carries the boot disk's GUID");
    assert_eq!(bg.backup, gpt::Backup::Agrees, "selftest: backup GPT header");
    let part = boot.boot_partition().expect("selftest: boot partition not on the boot disk");
    assert_eq!((part.index, part.index == m.partition, part.type_guid), (1, true, gpt::types::ESP));

    // The ESP's boot sector through the driver: FAT32, signed.
    let bs = boot.info.block_size as usize;
    let mut sector = alloc::vec![0u8; bs];
    usb::read_disk(&boot, part.first_lba, &mut sector).expect("selftest: ESP boot sector");
    assert_eq!((&sector[82..90], sector[510], sector[511]), (&b"FAT32   "[..], 0x55, 0xAA));
    // The last block (the backup GPT header), read again directly.
    usb::read_disk(&boot, boot.info.blocks - 1, &mut sector).expect("selftest: last block");
    assert_eq!(&sector[..8], b"EFI PART");
    assert!(usb::read_disk(&boot, boot.info.blocks, &mut sector).is_err(), "selftest: read past the end");
    kprintln!(
        "selftest: boot disk found by GPT GUIDs: port {} (GPT {}, partition {} = ESP, FAT32 boot sector read), not the decoy on port {} (GPT {}) enumerated first; {} + {} blocks of {} B, no write command",
        boot.topo,
        bg.header.disk_guid,
        part.index,
        other.topo,
        og.header.disk_guid,
        boot.info.blocks,
        other.info.blocks,
        bs
    );
}
