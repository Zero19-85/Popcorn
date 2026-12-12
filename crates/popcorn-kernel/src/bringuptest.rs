//! Bare-metal bring-up self-test (`selftest-usb`): booted from the raw USB
//! image on QEMU's xHCI stick. Checks what a real desktop depends on and
//! a serial-less boot cannot show otherwise: the wall clock comes from the
//! CMOS RTC (and still agrees with it), the HPET counts at its advertised
//! rate against the calibrated TSC, and the xHCI the image booted from is
//! enumerated.

use popcorn_frame::{cpu, rtc};
use popcorn_hal::hpet::Hpet;
use popcorn_hal::rtc as wall;

use crate::kprintln;
use crate::platform::{self, WallSource};

pub fn run() {
    rtc_clock();
    hpet_rate();
    xhci();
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
    let found = popcorn_hal::pci::find_class(platform::devices(), (0x0C, 0x03, 0x30)).next();
    let Some(d) = found else { panic!("selftest: no xHCI (0c:03:30) enumerated") };
    kprintln!(
        "selftest: xHCI USB controller {:04x}:{:04x} at {}",
        d.vendor,
        d.device,
        popcorn_hal::inventory::Compact(&d)
    );
}
